package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/connector/health"
	"github.com/Weiki886/relythra/internal/security/audit"
	"github.com/Weiki886/relythra/internal/store"
)

const catalogToken = "private-admin-test"
const projectsURL = "/api/v1/projects"
const mappingsURL = "/api/v1/data-source-mappings"

type dataFields map[string]any

func adminRequest(h http.Handler, method, path, token string, body dataFields) *httptest.ResponseRecorder {
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(string(payload)))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func checkedAdminRequest(t *testing.T, h http.Handler, rec *capturingAuditRecorder) func(string, string, dataFields, int) dataFields {
	return func(method, path string, body dataFields, status int) dataFields {
		t.Helper()
		before := rec.eventCount()
		w := adminRequest(h, method, path, catalogToken, body)
		if w.Code != status || strings.Contains(w.Body.String(), "private-") || strings.Contains(w.Body.String(), "PRIVATE_REF") {
			t.Fatalf("%s %s: unexpected or unsafe response %d (want %d)", method, path, w.Code, status)
		}
		if rec.eventCount() <= before {
			t.Fatal("missing audit")
		}
		event := rec.lastEvent(t)
		if (status < 400) != (event.Result == audit.ResultSucceeded) {
			t.Fatalf("incorrect audit: %+v", event)
		}
		assertAuditParametersAreBounded(t, event.Parameters)
		for _, raw := range []string{"private-", "PRIVATE_REF", "metrics.test", "Display Name", "https://"} {
			if strings.Contains(eventText(event), raw) {
				t.Fatal("private information in audit")
			}
		}
		if status >= 400 || status == 204 {
			return nil
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable admin response")
		}
		var out struct{ Data dataFields }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Data == nil {
			t.Fatal("invalid response", err)
		}
		return out.Data
	}
}

func TestCatalogAdministration(t *testing.T) {
	db := openDiagnosisTestDB(t)
	repo := store.NewPostgres(db)
	rec := &capturingAuditRecorder{}
	deps := Dependencies{Catalog: repo, Mappings: repo, AuditRecorder: rec, AdminAuthenticator: mustAuthenticator(t, catalogToken)}
	h := NewHandlerWithDependencies(deps, discardLogger())
	call := checkedAdminRequest(t, h, rec)
	entry := dataFields{"slug": "checkout", "name": "Display Name"}
	if w := adminRequest(h, "POST", projectsURL, "", entry); w.Code != 401 {
		t.Fatalf("unauthorized project creation: %d", w.Code)
	}
	if event := rec.lastEvent(t); event.Result != audit.ResultDenied || event.ObjectType != "project" {
		t.Fatal(event)
	}
	if page := call("GET", projectsURL, nil, 200); len(page["items"].([]any)) != 0 || page["next_after"] != "" {
		t.Fatal(page)
	}
	for _, bad := range []dataFields{
		{"name": "ok", "slug": "-no"}, {"name": " ", "slug": "ok"}, {"slug": "ok", "name": "bad\nname"},
		{"slug": "ok", "name": "ok", "secret_ref": "env:PRIVATE_REF"},
		{"name": "ok", "slug": "ok", "source_type": "private-value", "template_id": "private-param"},
	} {
		call("POST", projectsURL, bad, 422)
	}
	call("GET", projectsURL+"?after=a&after=b", nil, 400)
	call("GET", projectsURL+"?unknown=1", nil, 400)
	call("DELETE", projectsURL, nil, 405)
	project := call("POST", projectsURL, entry, 201)
	id := project["id"].(string)
	if event := rec.lastEvent(t); event.Action != audit.ActionConfigChanged || event.ObjectID != id || event.ObjectType != "project" {
		t.Fatal(event)
	}
	call("POST", projectsURL, entry, 409)
	another := call("POST", projectsURL, dataFields{"slug": "another", "name": "其他项目"}, 201)
	path := projectsURL + "/" + id
	nameChange := dataFields{"name": "新名字", "expected_updated_at": project["updated_at"]}
	changed := call("PUT", path, nameChange, 200)
	if changed["id"] != id || changed["slug"] != "checkout" || changed["name"] != "新名字" || changed["updated_at"] == project["updated_at"] {
		t.Fatal(changed)
	}
	call("PUT", path, nameChange, 409)
	call("PUT", path, dataFields{"name": "new name"}, 422)
	call("PUT", path, dataFields{"name": "new name", "slug": "reassigned", "expected_updated_at": changed["updated_at"]}, 422)
	services := path + "/services"
	other := projectsURL + "/" + another["id"].(string) + "/services"
	if w := adminRequest(h, "POST", services, "invalid", entry); w.Code != 401 || rec.lastEvent(t).ObjectType != "service" {
		t.Fatal(w.Code)
	}
	service := call("POST", services, entry, 201)
	sid := service["id"].(string)
	if service["project_id"] != id || rec.lastEvent(t).ObjectID != sid {
		t.Fatal(service)
	}
	call("POST", services, entry, 409)
	if page := call("GET", other, nil, 200); len(page["items"].([]any)) != 0 {
		t.Fatal(page)
	}
	if event := rec.lastEvent(t); event.Action != audit.ActionToolCalled || event.ObjectType != "service" {
		t.Fatal(event)
	}
	call("POST", other, entry, 201)
	edit := dataFields{"name": "并发更新", "expected_updated_at": service["updated_at"]}
	call("PUT", other+"/"+sid, edit, 409)
	codes := make(chan int, 2)
	for range 2 {
		go func() { codes <- adminRequest(h, "PUT", services+"/"+sid, catalogToken, edit).Code }()
	}
	a, b := <-codes, <-codes
	if !(a == 200 && b == 409 || b == 200 && a == 409) {
		t.Fatalf("concurrent rename codes %d, %d", a, b)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO services(project_id,slug,name,description)
        SELECT $1,'item-'||lpad(i::text,3,'0'),'Name','private-info' FROM generate_series(1,100) i`, id); err != nil {
		t.Fatal(err)
	}
	page := call("GET", services, nil, 200)
	if len(page["items"].([]any)) != 100 || page["next_after"] != "item-099" {
		t.Fatal("incorrect first page")
	}
	rest := call("GET", services+"?after=item-099", nil, 200)
	if len(rest["items"].([]any)) != 1 || rest["next_after"] != "" {
		t.Fatal(rest)
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE projects SET deleted_at=now() WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	call("POST", services, dataFields{"slug": "other", "name": "Other"}, 404)
	call("PUT", services+"/"+sid, edit, 409)
	if page := call("GET", services, nil, 200); len(page["items"].([]any)) != 0 {
		t.Fatal("retired project still visible")
	}
	rec.err = fmt.Errorf("private-unavailable")
	if w := adminRequest(h, "GET", projectsURL, catalogToken, nil); w.Code != 500 || strings.Contains(w.Body.String(), "another") {
		t.Fatal("audit failure disclosed catalog")
	}
}

func TestPublicMappingConfiguration(t *testing.T) {
	db := openDiagnosisTestDB(t)
	repo := store.NewPostgres(db)
	rec := &capturingAuditRecorder{}
	tester := &fakeConnectionTester{result: health.Result{Connectivity: health.ConnectivityConnected, Permission: health.PermissionGranted}}
	deps := Dependencies{Catalog: repo, Mappings: repo, AuditRecorder: rec, AdminAuthenticator: mustAuthenticator(t, catalogToken), ConnectionTester: tester}
	h := NewHandlerWithDependencies(deps, discardLogger())
	call := checkedAdminRequest(t, h, rec)
	_, sid := insertDiagnosisFixture(t, db)
	var pid string
	if err := db.QueryRowContext(t.Context(), "SELECT project_id::text FROM services WHERE id=$1", sid).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	settings := dataFields{"endpoint": "https://metrics.test"}
	mapping := dataFields{"public_only": true, "project_id": pid, "service_id": sid, "source_type": "PROMETHEUS", "environment": "prod", "public_settings": settings, "template_ids": []string{"prometheus.service.latency.v1"}}
	query := mappingsURL + "?project_id=" + pid + "&service_id=" + sid + "&environment=prod&limit=6&for_configuration=true"
	if w := adminRequest(h, "POST", mappingsURL, "", mapping); w.Code != 401 || rec.lastEvent(t).Result != audit.ResultDenied {
		t.Fatal("unprotected mapping")
	}
	created := call("POST", mappingsURL, mapping, 201)
	call("POST", mappingsURL, mapping, 409)
	id := created["id"].(string)
	path := mappingsURL + "/" + id
	call("GET", query+"&service_id="+sid, nil, 400)
	page := call("GET", query, nil, 200)
	cfg := page["configuration"].(map[string]any)
	if cfg["project_id"] != pid || cfg["service_id"] != sid || cfg["environment"] != "prod" || cfg["project"] != "diagnosis" || cfg["service"] != "checkout-api" || len(cfg["templates"].(map[string]any)) != 5 {
		t.Fatal("missing scoped template choices")
	}
	mapping["expected_version"] = 1
	mapping["secret_ref"] = "env:PRIVATE_REF"
	call("PUT", path, mapping, 422)
	// Existing API clients can still provision references outside the workbench.
	delete(mapping, "public_only")
	call("PUT", path, mapping, 200)
	delete(mapping, "secret_ref")
	mapping["public_only"] = true
	call("PUT", path, mapping, 409)
	mapping["expected_version"] = 2
	settings["endpoint"] = "https://other.test"
	call("PUT", path, mapping, 409)
	settings["endpoint"] = "https://metrics.test"
	mapping["environment"] = "other"
	call("PUT", path, mapping, 409)
	mapping["environment"] = "prod"
	mapping["template_ids"] = []string{"prometheus.service.request_rate.v1"}
	changed := call("PUT", path, mapping, 200)
	if changed["version"] != float64(3) || changed["secret_status"] != "configured" {
		t.Fatal("lost credential or incorrect version")
	}
	row, err := repo.GetDataSourceMapping(t.Context(), id)
	if err != nil || row.SecretRef != "env:PRIVATE_REF" || len(row.Templates) != 1 || row.Templates[0].ID != "prometheus.service.request_rate.v1" {
		t.Fatal("public edit changed private settings")
	}
	call("POST", path+"/connection-test-at-version?expected_version=2", nil, 409)
	if tester.calls != 0 {
		t.Fatal("stale test dispatched")
	}
	call("POST", path+"/connection-test-at-version?expected_version=3", nil, 200)
	if tester.calls != 1 || tester.target.SecretReference == nil {
		t.Fatal("expected one stored-target probe")
	}
	call("DELETE", path+"?expected_version=2", nil, 409)
	call("DELETE", path+"?expected_version=3", nil, 204)

	delete(mapping, "expected_version")
	mapping["template_ids"] = []string{"private-template"}
	call("POST", mappingsURL, mapping, 422)
	mapping["source_type"] = "RUNTIME"
	mapping["runtime_type"] = "docker-compose"
	mapping["template_ids"] = []string{"runtime.host.v1", "runtime.containers.v1", "runtime.events.v1"}
	labels := dataFields{"project": "diagnosis", "service": "checkout-api", "env": "prod", "host_id": "node-1", "container_id": "app-1"}
	settings["runtime_labels"] = labels
	for key, value := range (dataFields{"project": "other", "service": "other", "env": "dev", "host_id": "", "container_id": "bad value", "extra": "no"}) {
		old, ok := labels[key]
		labels[key] = value
		call("POST", mappingsURL, mapping, 422)
		if ok {
			labels[key] = old
		} else {
			delete(labels, key)
		}
	}
	mapping["template_ids"] = []string{"runtime.host.v1"}
	call("POST", mappingsURL, mapping, 422)
	mapping["template_ids"] = []string{"runtime.host.v1", "runtime.containers.v1", "runtime.events.v1"}
	settings["container_mappings"] = []dataFields{{"host_id": "node-1", "cgroup_id": "/app-1"}}
	call("POST", mappingsURL, mapping, 422)
	delete(mapping, "public_only")
	runtime := call("POST", mappingsURL, mapping, 201)
	delete(settings, "container_mappings")
	labels["container_id"] = "new-id"
	mapping["public_only"] = true
	mapping["expected_version"] = 1
	runtimeID := runtime["id"].(string)
	call("PUT", mappingsURL+"/"+runtimeID, mapping, 200)
	row, err = repo.GetDataSourceMapping(t.Context(), runtimeID)
	if err != nil || len(row.PublicSettings.ContainerMappings) != 1 || row.PublicSettings.RuntimeLabels["container_id"] != "new-id" {
		t.Fatal("runtime bindings were lost")
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE services SET deleted_at=now() WHERE id=$1", sid); err != nil {
		t.Fatal(err)
	}
	call("GET", query, nil, 404)
	mapping["expected_version"] = 2
	call("PUT", mappingsURL+"/"+runtimeID, mapping, 404)
}
