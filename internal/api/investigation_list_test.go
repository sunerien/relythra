package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const listURL = "/api/v1/investigations"

func TestInvestigationListRejectsInvalidQueriesBeforeRead(t *testing.T) {
	reader := &fakeReader{}
	handler := NewHandler(reader, discardLogger())
	for _, query := range []string{"limit=0", "limit=51", "limit=1.5", "before=no", "status=OPEN", "severity=HIGH", "service=bad%20value", "service=", "status=FAILED&status=FAILED", "offset=1", "service=%ff", "service=%zz"} {
		response := serve(handler, http.MethodGet, listURL+"?"+query)
		assertErrorResponse(t, response, http.StatusBadRequest, "invalid_request")
	}
	if got := serve(handler, http.MethodPost, listURL).Code; got != http.StatusMethodNotAllowed || reader.calls != 0 {
		t.Fatalf("POST status=%d, reads=%d", got, reader.calls)
	}
}

func TestInvestigationList(t *testing.T) {
	db := openDiagnosisTestDB(t)
	first, _ := insertDiagnosisFixture(t, db)
	var second string
	if err := db.QueryRowContext(t.Context(), `INSERT INTO investigations (incident_id,service_id,environment,attempt,started_at)
 SELECT incident_id,service_id,environment,2,started_at FROM investigations WHERE id=$1 RETURNING id::text`, first).Scan(&second); err != nil {
		t.Fatal(err)
	}
	if first < second {
		first, second = second, first
	}
	handler := NewHandler(store.NewPostgres(db), discardLogger())
	type page struct {
		Items []map[string]any `json:"items"`
		Next  string           `json:"next_before"`
		Limit int              `json:"limit"`
	}
	read := func(query string) page {
		t.Helper()
		response := serve(handler, http.MethodGet, listURL+query)
		var envelope struct {
			Data page `json:"data"`
		}
		body := response.Body.String()
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &envelope) != nil || envelope.Data.Items == nil || strings.Contains(body, "Checkout latency") || strings.Contains(body, "private-summary") {
			t.Fatalf("unexpected list response %d %s", response.Code, body)
		}
		return envelope.Data
	}
	filter := "?limit=1&service=checkout-api&severity=ERROR&status=RECEIVED"
	p := read(filter)
	if p.Limit != 1 || len(p.Items) != 1 || p.Next != first || p.Items[0]["investigation_id"] != first ||
		p.Items[0]["report_confidence"] != nil || p.Items[0]["service_slug"] != "checkout-api" || p.Items[0]["deployment_candidate_count"] != float64(0) {
		t.Fatalf("first page: %+v", p)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO investigations (incident_id,service_id,environment,attempt,started_at)
 SELECT incident_id,service_id,environment,3,started_at + interval '1 second' FROM investigations WHERE id=$1`, first); err != nil {
		t.Fatal(err)
	}
	if p = read(filter + "&before=" + first); len(p.Items) != 1 || p.Next != "" || p.Items[0]["investigation_id"] != second {
		t.Fatalf("next page: %+v", p)
	}
	for _, query := range []string{"?severity=INFO", "?service=other", "?status=FAILED"} {
		if p = read(query); p.Limit != 20 || len(p.Items) != 0 || p.Next != "" {
			t.Fatalf("empty page: %+v", p)
		}
	}
	for _, stmt := range []string{
		`UPDATE investigations SET status='FAILED',version=version+1,completed_at=started_at+interval '2 seconds' WHERE id=$1`,
		`INSERT INTO reports(investigation_id,result_status,confidence,summary) VALUES($1,'FAILED','INCONCLUSIVE','private-summary')`,
		`UPDATE incidents SET service_id=NULL,environment=NULL WHERE id=(SELECT incident_id FROM investigations WHERE id=$1)`,
	} {
		if _, err := db.ExecContext(t.Context(), stmt, first); err != nil {
			t.Fatal(err)
		}
	}
	if p = read("?status=FAILED"); len(p.Items) != 1 || p.Items[0]["report_confidence"] != "INCONCLUSIVE" || p.Items[0]["duration_ms"] != float64(2000) ||
		p.Items[0]["service_slug"] != nil || p.Items[0]["environment"] != nil {
		t.Fatalf("conflicting mapping: %+v", p)
	}
	if p = read("?service=checkout-api"); len(p.Items) != 0 {
		t.Fatalf("matched conflicting service: %+v", p)
	}
}

func TestInvestigationListLatestDeployment(t *testing.T) {
	db := openDiagnosisTestDB(t)
	id, service := insertDiagnosisFixture(t, db)
	filter, err := redact.NewFilter("restricted-build")
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(store.NewPostgres(db), discardLogger(), filter)
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	add := func(version, svc, env, start, end, status, consistency, match string) string {
		t.Helper()
		var deployment string
		if err := db.QueryRowContext(t.Context(), `
            WITH rel AS (
              INSERT INTO releases(project_id,service_id,version,commit_sha)
              SELECT project_id,id,$1,repeat('a',40) FROM services WHERE id=$2
              RETURNING *
            ), event AS (
              INSERT INTO deployment_events(project_id,service_id,release_id,environment,source_system,idempotency_key,status,
                  started_at,finished_at,version,commit_sha,source_consistency,source_reference)
              SELECT project_id,service_id,id,$3,'test',id::text,$6,
                $4::timestamptz,NULLIF($5,'')::timestamptz,version,commit_sha,$7,'private-source'
              FROM rel RETURNING *
            )
            INSERT INTO deployment_candidates(project_id,incident_id,deployment_event_id,match_status,match_reason)
            SELECT event.project_id,i.incident_id,event.id,$8,'private-reason'
            FROM event,investigations i WHERE i.id=$9 RETURNING deployment_event_id::text`,
			version, svc, env, start, end, status, consistency, match, id).Scan(&deployment); err != nil {
			t.Fatal(err)
		}
		return deployment
	}
	read := func(count int, want map[string]any) {
		t.Helper()
		res := serve(handler, http.MethodGet, listURL)
		var page struct {
			Data struct {
				Items []struct {
					Count  int            `json:"deployment_candidate_count"`
					Latest map[string]any `json:"latest_deployment"`
				} `json:"items"`
			} `json:"data"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &page) != nil || len(page.Data.Items) != 1 {
			t.Fatalf("list response %d %s", res.Code, res.Body)
		}
		row := page.Data.Items[0]
		if row.Count != count || !reflect.DeepEqual(row.Latest, want) {
			t.Fatalf("got count=%d latest=%v, want %d %v", row.Count, row.Latest, count, want)
		}
		for _, s := range []string{"private-", "other-env", "other-service", "restricted-build", "unsafe="} {
			if strings.Contains(res.Body.String(), s) {
				t.Fatal("list leaked unscoped or private data")
			}
		}
	}
	state := func(name string) map[string]any { return map[string]any{"state": name} }
	confirmed := func(version, at string) map[string]any {
		return map[string]any{"state": "confirmed", "finished_at": at, "version": version}
	}
	const start = "2026-11-18T01:30:00Z"
	const earlier = "2026-11-18T01:45:00Z"
	const latest = "2026-11-18T01:56:00Z"
	const last = "2026-11-18T01:59:00Z"
	read(0, state("missing"))
	// A release record or failed/unverified deployment cannot supply the version.
	add("v-failed", service, "prod", start, last, "FAILED", "MATCHED", "MATCHED")
	add("v-conflict", service, "prod", start, last, "SUCCEEDED", "SOURCE_CONFLICT", "MATCHED")
	add("v-unverified", service, "prod", start, last, "SUCCEEDED", "UNVERIFIED", "MATCHED")
	add("v-unfinished", service, "prod", start, "", "SUCCEEDED", "MATCHED", "MATCHED")
	add("v-unmatched", service, "prod", start, last, "SUCCEEDED", "MATCHED", "PENDING")
	add("other-env", service, "dev", start, last, "SUCCEEDED", "MATCHED", "MATCHED")
	var other string
	if err := db.QueryRowContext(t.Context(), `INSERT INTO services(project_id,slug,name)
        SELECT project_id,'another','Another' FROM services WHERE id=$1 RETURNING id::text`, service).Scan(&other); err != nil {
		t.Fatal(err)
	}
	add("other-service", other, "prod", start, last, "SUCCEEDED", "MATCHED", "MATCHED")
	conflict := add("also-conflicted", service, "prod", start, last, "SUCCEEDED", "MATCHED", "MATCHED")
	exec(`UPDATE deployment_events SET source_conflicts='["version"]' WHERE id=$1`, conflict)
	add("rolled-back", service, "prod", start, last, "ROLLED_BACK", "MATCHED", "MATCHED")
	add("future", service, "prod", start, "9999-11-18T01:00:00Z", "SUCCEEDED", "MATCHED", "MATCHED")
	read(10, state("unconfirmed"))
	chosen := add("v2.1+linux", service, "prod", start, latest, "SUCCEEDED", "MATCHED", "AMBIGUOUS")
	// Start order differs from completion order.
	prior := add("v1", service, "prod", "2026-11-18T01:40:00Z", earlier, "SUCCEEDED", "MATCHED", "AMBIGUOUS")
	read(12, confirmed("v2.1+linux", latest))
	add("v3", service, "prod", earlier, "2026-11-18T09:56:00+08:00", "SUCCEEDED", "MATCHED", "AMBIGUOUS")
	read(13, map[string]any{"state": "tied", "finished_at": latest})
	add("unsafe=version", service, "prod", start, last, "SUCCEEDED", "MATCHED", "AMBIGUOUS")
	read(14, map[string]any{"state": "confirmed", "finished_at": last})
	add("restricted-build", service, "prod", start, "2026-11-18T02:00:00Z", "SUCCEEDED", "MATCHED", "AMBIGUOUS")
	read(15, confirmed("[REDACTED]", "2026-11-18T02:00:00Z"))
	add("UNKNOWN", service, "prod", start, "2026-11-18T02:01:00Z", "SUCCEEDED", "MATCHED", "MATCHED")
	read(16, map[string]any{"state": "confirmed", "finished_at": "2026-11-18T02:01:00Z"})
	// The response filter can replace a syntactically valid version with a typed marker.
	add("ghp_"+strings.Repeat("a", 24), service, "prod", start, "2026-11-18T02:02:00Z", "SUCCEEDED", "MATCHED", "AMBIGUOUS")
	read(17, confirmed("[REDACTED GITHUB TOKEN]", "2026-11-18T02:02:00Z"))
	// Saved selections supersede historical incident links, including the empty set.
	exec(`INSERT INTO investigation_deployment_matches(investigation_id,window_start,window_end,match_total,selected_ids)
        VALUES ($1,$2,$3,1,ARRAY[$4::uuid])`, id, start, last, prior)
	read(1, confirmed("v1", earlier))
	exec(`UPDATE investigation_deployment_matches SET match_total=0,selected_ids='{}' WHERE investigation_id=$1`, id)
	read(0, state("missing"))
	exec(`UPDATE investigation_deployment_matches SET match_total=1,selected_ids=ARRAY[$2::uuid] WHERE investigation_id=$1`, id, chosen)
	exec(`UPDATE incidents SET environment='test' WHERE id=(SELECT incident_id FROM investigations WHERE id=$1)`, id)
	read(1, state("unconfirmed"))
}

type listQueryCounter struct{ queries atomic.Int32 }

func (c *listQueryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.queries.Add(1)
	return ctx
}
func (*listQueryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestInvestigationListQueryBound(t *testing.T) {
	db := openDiagnosisTestDB(t)
	id, _ := insertDiagnosisFixture(t, db)
	if _, err := db.ExecContext(t.Context(), `INSERT INTO investigations(incident_id,service_id,environment,attempt,started_at)
        SELECT incident_id,service_id,environment,n,started_at+ n*interval '1 second' FROM investigations, generate_series(2,51) AS n WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `
    WITH release AS (
        INSERT INTO releases(project_id,service_id,version,commit_sha)
        SELECT project_id,service_id,'v1',repeat('b',40) FROM incidents RETURNING *
    ), event AS (
        INSERT INTO deployment_events(project_id,service_id,release_id,environment,source_system,idempotency_key,status,
            started_at,finished_at,version,commit_sha,source_consistency)
        SELECT project_id,service_id,id,'prod','test','v1','SUCCEEDED',now()-interval '5 minutes',now(),version,commit_sha,'MATCHED'
        FROM release RETURNING *
    )
    INSERT INTO deployment_candidates(project_id,incident_id,deployment_event_id,match_status,match_reason)
    SELECT e.project_id,i.id,e.id,'MATCHED','fixture' FROM event e JOIN incidents i ON i.service_id=e.service_id`); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := db.QueryRowContext(t.Context(), "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(os.Getenv("RELYTHRA_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
	var trace listQueryCounter
	config.Tracer = &trace
	traced := stdlib.OpenDB(*config)
	defer traced.Close()
	handler := NewHandler(store.NewPostgres(traced), discardLogger())
	seen := map[string]bool{}
	var cursor string
	for _, limit := range []string{"1", "50"} {
		path := listURL + "?limit=" + limit
		if cursor != "" {
			path += "&before=" + cursor
		}
		res := serve(handler, http.MethodGet, path)
		var page struct {
			Data store.InvestigationPage `json:"data"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &page) != nil || len(page.Data.Items) != page.Data.Limit ||
			(page.Data.NextBefore != "") != (limit == "1") || trace.queries.Swap(0) != 1 {
			t.Fatalf("expected one query and full page for %s, status=%d", path, res.Code)
		}
		cursor = page.Data.NextBefore
		for _, item := range page.Data.Items {
			if item.LatestDeployment.State != "confirmed" || item.LatestDeployment.Version != "v1" {
				t.Fatalf("deployment missing on %v", item.InvestigationID)
			}
			if seen[item.InvestigationID] {
				t.Fatal("repeated investigation")
			}
			seen[item.InvestigationID] = true
		}
	}
	if len(seen) != 51 {
		t.Fatal("missing investigations")
	}
}
