package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/store"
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
