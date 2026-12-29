package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/security/audit"
	"github.com/Weiki886/relythra/internal/store"
)

const pendingURL = "/api/v1/alerts/pending"

type pendingFixture struct {
	db               *sql.DB
	handler          http.Handler
	recorder         *capturingAuditRecorder
	project, service string
}

func newPendingFixture(t *testing.T) pendingFixture {
	db := openDiagnosisTestDB(t)
	repo := store.NewPostgres(db)
	rec := &capturingAuditRecorder{}
	h := NewHandlerWithDependencies(Dependencies{
		Catalog: repo, GrafanaAlerts: repo, PendingAlerts: repo, AuditRecorder: rec, AdminAuthenticator: mustAuthenticator(t, catalogToken),
		ManagementActor: "oncall",
	}, discardLogger())
	f := pendingFixture{db: db, handler: h, recorder: rec}
	if err := db.QueryRow(`WITH p AS (INSERT INTO projects(slug,name) VALUES('shop','private-project') RETURNING id)
 INSERT INTO services(project_id,slug,name) SELECT id,'orders','Orders' FROM p RETURNING project_id,id`).Scan(&f.project, &f.service); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f pendingFixture) deliver(t *testing.T, fingerprint, status string) store.GrafanaAlertResult {
	t.Helper()
	input := store.GrafanaAlertInput{
		ProjectSlug: "shop", ServiceSlug: "missing", Environment: "dev", Fingerprint: fingerprint, FingerprintVersion: "grafana-v1",
		Status: status, StartsAt: time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC), Severity: "WARNING",
		Summary: "private-summary", Labels: json.RawMessage(`{"alertname":"HighLatency","service":"missing","env":"dev","token":"private-key","project":"private-spoof"}`),
		Annotations: json.RawMessage(`{"message":"private-message"}`), SourceReference: "https://private-host.test/",
		RedactedPayload: json.RawMessage(`{"payload":"private-data"}`),
	}
	alerts, err := store.NewPostgres(f.db).IngestGrafanaAlerts(t.Context(), []store.GrafanaAlertInput{input}, "webhook-test", defaultRedactionFilter())
	if err != nil || len(alerts) != 1 {
		t.Fatalf("delivery: %v", err)
	}
	return alerts[0]
}

func (f pendingFixture) confirm(a store.GrafanaAlertResult) (string, dataFields) {
	return "/api/v1/alerts/" + a.Alert.ID + "/confirm-mapping", dataFields{
		"expected_version": a.Alert.EventVersion, "incident_id": a.IncidentID, "service_id": f.service, "environment": "prod",
	}
}

func (f pendingFixture) checkWork(t *testing.T, want int) {
	t.Helper()
	for _, query := range []string{
		"SELECT count(*) FROM investigations",
		"SELECT count(*) FROM investigation_collection_jobs",
		"SELECT count(*) FROM investigation_transition_audits",
		"SELECT count(*) FROM audit_events WHERE action='alert.mapping.changed' AND result='SUCCEEDED'",
	} {
		var count int
		if err := f.db.QueryRow(query).Scan(&count); err != nil || count != want {
			t.Fatalf("%s: got %d want %d (%v)", query, count, want, err)
		}
	}
}

func TestPendingAlertsQueue(t *testing.T) {
	f := newPendingFixture(t)
	call := checkedAdminRequest(t, f.handler, f.recorder)
	original := f.deliver(t, "private-fingerprint", "FIRING")
	url, body := f.confirm(original)
	for _, request := range []struct {
		method, path string
		data         dataFields
	}{{"GET", pendingURL, nil}, {"POST", url, body}} {
		w := adminRequest(f.handler, request.method, request.path, "", request.data)
		if w.Code != 401 {
			t.Fatalf("unauthorized %s: %d", request.method, w.Code)
		}
		ev := f.recorder.lastEvent(t)
		if ev.Result != audit.ResultDenied || ev.ObjectType != "pending_alert" {
			t.Fatal(ev)
		}
	}
	for _, suffix := range []string{"?after=", "?after=x", "?token=private-raw", "?after=" + original.Alert.ID + "&after=" + original.Alert.ID} {
		call("GET", pendingURL+suffix, nil, 400)
	}
	call("GET", pendingURL, dataFields{"secret": "private-body"}, 422)
	call("POST", pendingURL, body, 405)
	call("POST", url+"?x=1", body, 400)
	call("POST", url, dataFields{}, 400)
	call("GET", url, nil, 405)
	page := call("GET", pendingURL, nil, 200)
	if strings.Contains(fmt.Sprint(page), "private-") || page["next_after"] != "" || len(page["items"].([]any)) != 1 {
		t.Fatal(page)
	}
	row := page["items"].([]any)[0].(map[string]any)
	if row["project"] != "shop" || row["project_id"] != f.project || row["alert_id"] != original.Alert.ID || row["incident_id"] != original.IncidentID ||
		row["version"] != float64(1) || row["severity"] != "WARNING" || row["alert_name"] != "HighLatency" || row["service_hint"] != "missing" || row["environment_hint"] != "dev" {
		t.Fatal(row)
	}
	if ev := f.recorder.lastEvent(t); ev.Action != audit.ActionToolCalled || ev.ObjectType != "pending_alert" {
		t.Fatal(ev)
	}
	// Service discovery is local even without an outbound policy.
	if items := call("GET", "/api/v1/projects/"+f.project+"/services", nil, 200)["items"].([]any); len(items) != 1 {
		t.Fatal(items)
	}
	call("POST", "/api/v1/projects/"+f.project+"/services", dataFields{"slug": "bad", "name": "Bad"}, 503)
	call("GET", "/api/v1/projects", nil, 503)
	updated := f.deliver(t, "private-fingerprint", "FIRING")
	call("POST", url, body, 409)
	if updated.Alert.EventVersion <= original.Alert.EventVersion || updated.InvestigationID != "" {
		t.Fatal("pending delivery did not invalidate old view")
	}
	_, body = f.confirm(updated)
	f.checkWork(t, 0)

	replies := make(chan int, 6)
	for range cap(replies) {
		go func() { replies <- adminRequest(f.handler, "POST", url, catalogToken, body).Code }()
	}
	successes := 0
	for range cap(replies) {
		switch code := <-replies; code {
		case 201:
			successes++
		case 409:
		default:
			t.Fatalf("confirm status %d", code)
		}
	}
	if successes != 1 {
		t.Fatal(successes)
	}
	f.checkWork(t, 1)
	var id string
	err := f.db.QueryRow(`SELECT i.id FROM investigations i JOIN incidents inc ON inc.id=i.incident_id JOIN alerts a ON a.id=inc.alert_id
 JOIN audit_events e ON e.object_id=a.id::text AND e.action='alert.mapping.changed' AND e.actor='oncall'
 WHERE a.id=$1 AND i.service_id=$2 AND a.service_id=i.service_id AND inc.service_id=i.service_id
 AND i.environment='prod' AND a.environment=i.environment AND inc.environment=i.environment
 AND e.parameters->>'investigation_id'=i.id::text AND e.parameters::text NOT LIKE '%private-%'
 AND EXISTS(SELECT 1 FROM evidence ev WHERE ev.investigation_id=i.id)`, original.Alert.ID, f.service).Scan(&id)
	if err != nil || !domain.IsID(id) {
		t.Fatal("missing ownership, evidence or audit", err)
	}
	if rows := call("GET", pendingURL, nil, 200)["items"].([]any); len(rows) != 0 {
		t.Fatal(rows)
	}
	replay := f.deliver(t, "private-fingerprint", "FIRING")
	if replay.InvestigationID != id || replay.MatchState != "MATCHED" {
		t.Fatal("repeat lost manual mapping")
	}
	// Registering a service with the originally reported slug later must
	// not let an identical redelivery create a second investigation.
	if _, err := f.db.Exec("INSERT INTO services(project_id,slug,name) VALUES($1,'missing','New')", f.project); err != nil {
		t.Fatal(err)
	}
	late := f.deliver(t, "private-fingerprint", "FIRING")
	if late.InvestigationID != id || late.Alert.ServiceID == nil || *late.Alert.ServiceID != f.service {
		t.Fatal("later registration displaced the confirmed service")
	}
	_, body = f.confirm(replay)
	call("POST", url, body, 409)
	f.checkWork(t, 1)
}
func TestPendingAlertGuards(t *testing.T) {
	f := newPendingFixture(t)
	call := checkedAdminRequest(t, f.handler, f.recorder)
	a := f.deliver(t, "resolved", "FIRING")
	path, body := f.confirm(a)
	resolved := f.deliver(t, "resolved", "RESOLVED")
	call("POST", path, body, 409)
	_, body = f.confirm(resolved)
	call("POST", path, body, 409)
	a = f.deliver(t, "active", "FIRING")
	path, body = f.confirm(a)
	foreign := f.deliver(t, "second", "FIRING")
	body["incident_id"] = foreign.IncidentID
	call("POST", path, body, 409)
	body["incident_id"] = a.IncidentID
	var other string
	if err := f.db.QueryRow(`WITH p AS (INSERT INTO projects(slug,name) VALUES('another','Another') RETURNING id)
 INSERT INTO services(project_id,slug,name) SELECT id,'orders','Orders' FROM p RETURNING id`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	body["service_id"] = other
	call("POST", path, body, 400)
	body["service_id"] = f.service
	body["environment"] = "Bad"
	call("POST", path, body, 400)
	body["environment"] = "sk-" + strings.Repeat("a", 20)
	call("POST", path, body, 422)
	body["environment"] = "prod"
	exec := func(query string, id string) {
		t.Helper()
		if _, err := f.db.Exec(query, id); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE services SET deleted_at=now() WHERE id=$1", f.service)
	call("POST", path, body, 400)
	exec("UPDATE services SET deleted_at=NULL WHERE id=$1", f.service)
	exec("UPDATE incidents SET status='CLOSED',ended_at=now() WHERE id=$1", a.IncidentID)
	call("POST", path, body, 409)
	if rows := call("GET", pendingURL, nil, 200)["items"].([]any); len(rows) != 1 {
		t.Fatal(rows)
	}
	path, body = f.confirm(foreign)
	exec("UPDATE projects SET deleted_at=now() WHERE id=$1", f.project)
	if rows := call("GET", pendingURL, nil, 200)["items"].([]any); len(rows) != 0 {
		t.Fatal(rows)
	}
	call("POST", path, body, 409)
	f.checkWork(t, 0)
}

func TestPendingAlertAuditRollback(t *testing.T) {
	f := newPendingFixture(t)
	a := f.deliver(t, "atomic", "FIRING")
	path, body := f.confirm(a)
	if _, err := f.db.Exec(`ALTER TABLE audit_events ADD CONSTRAINT reject_confirmation CHECK(action!='alert.mapping.changed')`); err != nil {
		t.Fatal(err)
	}
	w := adminRequest(f.handler, "POST", path, catalogToken, body)
	if w.Code != 500 || f.recorder.lastEvent(t).Result != audit.ResultFailed {
		t.Fatal(w.Code)
	}
	f.checkWork(t, 0)
	if _, err := f.db.Exec("ALTER TABLE audit_events DROP CONSTRAINT reject_confirmation"); err != nil {
		t.Fatal(err)
	}
	w = adminRequest(f.handler, "POST", path, catalogToken, body)
	if w.Code != 201 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "private-") {
		t.Fatalf("unexpected response (%d)", w.Code)
	}
	var out struct{ Data dataFields }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	d := out.Data
	if d["alert_id"] != a.Alert.ID || d["incident_id"] != a.IncidentID || d["service_id"] != f.service || d["project_id"] != f.project || d["environment"] != "prod" || d["version"] != float64(2) || !domain.IsID(d["investigation_id"].(string)) {
		t.Fatal(d)
	}
	f.checkWork(t, 1)
}

func TestPendingAlertsPages(t *testing.T) {
	f := newPendingFixture(t)
	call := checkedAdminRequest(t, f.handler, f.recorder)
	for i := range 51 {
		f.deliver(t, fmt.Sprintf("fingerprint-%02d", i), "FIRING")
	}
	if _, err := f.db.Exec(`UPDATE alerts SET labels='{"alertname":"<private-script>","service":"https://private-host","env":"private bad"}'`); err != nil {
		t.Fatal(err)
	}
	first := call("GET", pendingURL, nil, 200)
	rows := first["items"].([]any)
	if len(rows) != 50 || strings.Contains(fmt.Sprint(rows), "private-") {
		t.Fatal("unexpected page")
	}
	last := ""
	for _, row := range rows {
		id := row.(map[string]any)["alert_id"].(string)
		if id <= last {
			t.Fatal("unstable order")
		}
		last = id
	}
	if first["next_after"] != last {
		t.Fatal("invalid cursor")
	}
	second := call("GET", pendingURL+"?after="+last, nil, 200)
	tail := second["items"].([]any)
	if len(tail) != 1 || tail[0].(map[string]any)["alert_id"].(string) <= last || second["next_after"] != "" {
		t.Fatal(second)
	}
	f.checkWork(t, 0)
}
