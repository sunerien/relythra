package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/security/audit"
	"github.com/Weiki886/relythra/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestServiceTopology(t *testing.T) {
	db := openDiagnosisTestDB(t)
	id, root := insertDiagnosisFixture(t, db)
	recorder := &capturingAuditRecorder{}
	h := NewHandlerWithDependencies(Dependencies{Reader: store.NewPostgres(db), AuditRecorder: recorder,
		AdminAuthenticator: mustAuthenticator(t, "topology-test-token")}, discardLogger())
	const base = "/api/v1/investigations/"
	path := base + id + "/service-topology"
	read := func(method, url, token string, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, url, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		body := w.Body.String()
		if w.Header().Get("Cache-Control") != "no-store" || w.Code != code || strings.Contains(body, "topology-test-token") || strings.Contains(body, "private") ||
			(code != 200 && strings.Contains(body, "checkout-api")) {
			t.Fatalf("unexpected topology %d %s", w.Code, body)
		}
		return body
	}
	const token = "topology-test-token"
	read(http.MethodGet, path, "", 401)
	read(http.MethodGet, path, "wrong", 401)
	checkAudit := func(want audit.Result) {
		t.Helper()
		e := recorder.lastEvent(t)
		if e.ObjectType != "service_topology" || e.ObjectID != id || e.Action != audit.ActionToolCalled || e.Result != want {
			t.Fatalf("audit %+v", e)
		}
	}
	checkAudit(audit.ResultDenied)
	read(http.MethodPost, path, token, 405)
	read(http.MethodGet, path+"?project_id="+root, token, 400)
	read(http.MethodGet, base+"other/service-topology", token, 400)
	read(http.MethodGet, base+root+"/service-topology", token, 404)
	type node struct {
		ID       string   `json:"id"`
		Slug     string   `json:"slug"`
		Complete bool     `json:"complete"`
		Callees  []string `json:"callee_ids"`
	}
	var project string
	if err := db.QueryRowContext(t.Context(), "SELECT project_id::text FROM services WHERE id=$1", root).Scan(&project); err != nil {
		t.Fatal(err)
	}
	graph := func() map[string]node {
		t.Helper()
		data := read(http.MethodGet, path, token, 200)
		var envelope struct {
			Data struct {
				ID          string `json:"investigation_id"`
				Project     string `json:"project_id"`
				Service     string `json:"service_id"`
				Environment string `json:"environment"`
				Services    []node `json:"services"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(data), &envelope); err != nil {
			t.Fatal(err)
		}
		r := envelope.Data
		if r.ID != id || r.Project != project || r.Service != root || r.Environment != "prod" {
			t.Fatalf("wrong scope %+v", r)
		}
		out := map[string]node{}
		last := ""
		for _, n := range r.Services {
			if n.Callees == nil || n.Slug <= last {
				t.Fatalf("bad node %+v", n)
			}
			last = n.Slug
			out[n.Slug] = n
		}
		checkAudit(audit.ResultSucceeded)
		return out
	}
	if rows := graph(); len(rows) != 1 || rows["checkout-api"].ID != root || rows["checkout-api"].Complete {
		t.Fatalf("a missing registration must stay unknown: %+v", rows)
	}
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(slug, project string) string {
		t.Helper()
		var key string
		if err := db.QueryRowContext(t.Context(), `INSERT INTO services (project_id,slug,name) VALUES ($1,$2,'private description') RETURNING id::text`, project, slug).Scan(&key); err != nil {
			t.Fatal(err)
		}
		return key
	}
	var foreign string
	if err := db.QueryRowContext(t.Context(), `INSERT INTO projects(slug,name) VALUES('other','Other') RETURNING id::text`).Scan(&foreign); err != nil {
		t.Fatal(err)
	}
	orders, inventory := insert("orders", project), insert("inventory", project)
	isolated, unknown := insert("isolated", project), insert("unknown", project)
	other, dev := insert("private-target", foreign), insert("private-dev", project)
	set := `INSERT INTO service_dependency_sets (project_id,environment,caller_id) VALUES ($1,$2,$3)`
	for _, svc := range []string{root, orders, inventory, isolated} {
		exec(set, project, "prod", svc)
	}
	exec(set, foreign, "prod", other)
	exec(set, project, "dev", dev)
	edge := `INSERT INTO service_dependencies (project_id,environment,caller_id,callee_id) VALUES ($1,$2,$3,$4)`
	exec(edge, project, "dev", dev, inventory)
	exec(edge, project, "prod", root, orders)
	exec(edge, project, "prod", orders, inventory)
	exec(edge, project, "prod", inventory, orders)
	exec(edge, project, "prod", inventory, unknown)
	for _, pair := range [][2]string{{orders, other}, {other, orders}, {unknown, orders}} {
		_, err := db.ExecContext(t.Context(), edge, project, "prod", pair[0], pair[1])
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23503" {
			t.Fatalf("invalid scoped dependency: %v", err)
		}
	}
	rows := graph()
	if len(rows) != 5 || !rows["isolated"].Complete || len(rows["isolated"].Callees) != 0 ||
		rows["unknown"].Complete || rows["unknown"].ID != unknown ||
		len(rows["orders"].Callees) != 1 || rows["orders"].Callees[0] != inventory ||
		len(rows["inventory"].Callees) != 2 || rows["inventory"].Callees[0] != orders ||
		rows["inventory"].Callees[1] != unknown {
		t.Fatal(rows)
	}
	exec("UPDATE services SET deleted_at=now() WHERE id=$1", unknown)
	if rows := graph(); len(rows) != 4 || rows["inventory"].Complete || len(rows["inventory"].Callees) != 1 || rows["inventory"].Callees[0] != orders {
		t.Fatal(rows)
	}
	recorder.err = errors.New("private write error")
	read(http.MethodGet, path, token, 500)
	recorder.err = nil
	// Reject an oversized set of calls even when the node count is safe.
	exec(`WITH extra AS (INSERT INTO services(project_id,slug,name)
        SELECT $1,'dense-'||n,'private' FROM generate_series(1,23) n RETURNING id)
        INSERT INTO service_dependency_sets (project_id,environment,caller_id) SELECT $1,'prod',id FROM extra`, project)
	exec(`INSERT INTO service_dependencies (project_id,environment,caller_id,callee_id)
        SELECT $1,'prod',s.id,t.id FROM services s CROSS JOIN services t
        WHERE s.project_id=$1 AND t.project_id=$1 AND s.slug LIKE 'dense-%' AND t.slug LIKE 'dense-%'`, project)
	read(http.MethodGet, path, token, 422)
	exec("UPDATE services SET deleted_at=now() WHERE project_id=$1 AND slug LIKE 'dense-%'", project)
	if rows := graph(); len(rows) != 4 {
		t.Fatal(rows)
	}
	exec(`WITH extra AS (INSERT INTO services(project_id,slug,name)
        SELECT $1,'svc-'||n,'private' FROM generate_series(1,97) n RETURNING id)
        INSERT INTO service_dependency_sets (project_id,environment,caller_id) SELECT $1,'prod',id FROM extra`, project)
	read(http.MethodGet, path, token, 422)
	exec("UPDATE incidents SET environment='dev' WHERE service_id=$1", root)
	read(http.MethodGet, path, token, 404)
}
