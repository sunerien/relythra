package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/store"
)

func TestWorkbenchAgentHistory(t *testing.T) {
	db := openDiagnosisTestDB(t)
	id, service := insertDiagnosisFixture(t, db)
	var foreign, local string
	if err := db.QueryRow("INSERT INTO investigations (incident_id,service_id,environment,attempt) SELECT incident_id,service_id,environment,2 FROM investigations WHERE id=$1 RETURNING id::text", id).Scan(&foreign); err != nil {
		t.Fatal(err)
	}
	insert := func(owner string) string {
		var ref string
		if err := db.QueryRow(`INSERT INTO evidence (investigation_id,source_type,entity_type,entity_id,observed_start,observed_end,completeness,independence_group,content_hash)
 VALUES($1,'LOKI','SERVICE',$2,now(),now(),'PARTIAL','safe',repeat('a',64)) RETURNING id::text`, owner, service).Scan(&ref); err != nil {
			t.Fatal(err)
		}
		return ref
	}
	local, other := insert(id), insert(foreign)
	_, err := db.Exec(`INSERT INTO tool_calls(investigation_id,tool_name,tool_version,status,started_at,completed_at,duration_ms,error_message,error_code,arguments,result_summary)
 VALUES ($1,'query_log_template','agent-v1','FAILED',now(),now(),5,'hidden','hidden','{"debug":"hidden"}',jsonb_build_object('evidence_ids',jsonb_build_array($2::text,$3::text),'expected_root_cause','hidden'))`, id, local, other)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(store.NewPostgres(db), discardLogger())
	get := func(id, suffix string, status int) string {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/investigations/"+id+"/agent-activity"+suffix, nil))
		if w.Code != status {
			t.Fatalf("agent read: %d want %d", w.Code, status)
		}
		return w.Body.String()
	}
	body := get(id, "", 200)
	for _, s := range []string{other, "hidden", "expected_root_cause", "arguments", "error_message"} {
		if strings.Contains(body, s) {
			t.Fatal("unsafe activity response")
		}
	}
	for _, s := range []string{local, "query_log_template", "PARTIAL", "FAILED", "other_failure"} {
		if !strings.Contains(body, s) {
			t.Fatal("missing " + s)
		}
	}
	if !strings.Contains(get(foreign, "", 200), `"calls":[]`) {
		t.Fatal("expected empty activity")
	}
	get(id, "?limit=1", 400)
	get(reportID, "", 404)
}

func TestWorkbenchRegisterRelease(t *testing.T) {
	db := openDiagnosisTestDB(t)
	_, service := insertDiagnosisFixture(t, db)
	var project string
	if err := db.QueryRow("SELECT project_id FROM services WHERE id=$1", service).Scan(&project); err != nil {
		t.Fatal(err)
	}
	repo := store.NewPostgres(db)
	h := NewHandlerWithDependencies(Dependencies{Reader: repo, Deployments: repo, AdminAuthenticator: mustAuthenticator(t, "management-token-canary"), AuditRecorder: &capturingAuditRecorder{}, ManagementActor: "operator"}, discardLogger())
	body := fmt.Sprintf(`{"register_release":true,"external_deployment_id":"run-1","project_id":%q,"service_id":%q,"release_id":%q,"environment":"prod","status":"SUCCEEDED","started_at":"2026-01-01T00:00:00Z","finished_at":"2026-01-01T00:01:00Z","version":"v1","commit_sha":%q,"image_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","instance_count":1}`, project, service, deploymentID, strings.Repeat("a", 40))
	if _, err := parseDeploymentWriteRequest([]byte(body)); err == nil {
		t.Fatal("webhook accepted manual registration")
	}
	post := func(body string, auth bool, status int) {
		req := authenticatedJSONRequest(http.MethodPost, "/api/v1/deployment-events", body)
		if !auth {
			req.Header.Del("Authorization")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("registration: %d want %d %s", w.Code, status, w.Body.String())
		}
		if status < 300 {
			if strings.Contains(w.Body.String(), "metadata") {
				t.Fatal("raw registration data exposed")
			}
			var out struct{ Data store.DeploymentEvent }
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Data.ReleaseID != deploymentID || out.Data.SourceSystem != "manual" || out.Data.SourceConsistency != "UNVERIFIED" {
				t.Fatal("invalid receipt")
			}
		}
	}
	post(body, false, 401)
	post(strings.Replace(body, project, reportID, 1), true, 400)
	post(strings.Replace(body, "SUCCEEDED", "PENDING", 1), true, 400)
	post(body, true, 201)
	post(body, true, 200)
	post(strings.Replace(body, "SUCCEEDED", "FAILED", 1), true, 409)
	post(strings.Replace(body, "v1", "v2", 1), true, 409)
	post(strings.Replace(strings.Replace(body, "v1", "v2", 1), deploymentID, reportID, 1), true, 409)
	var count int
	if err := db.QueryRow("SELECT count(*) FROM releases").Scan(&count); err != nil || count != 1 {
		t.Fatal("release was not rolled back on conflict")
	}
}
