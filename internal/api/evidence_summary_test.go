package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/store"
)

func TestEvidenceSummaryRequestBoundary(t *testing.T) {
	reader := &fakeReader{err: errors.New("private storage detail")}
	h := NewHandler(reader, discardLogger())
	path := "/api/v1/investigations/" + reportID + "/evidence-summary"
	for _, bad := range []string{path + "?", path + "?source_type=LOKI", path + "?offset=50", strings.Replace(path, reportID, "invalid", 1)} {
		assertErrorResponse(t, serve(h, http.MethodGet, bad), http.StatusBadRequest, "invalid_request")
	}
	assertErrorResponse(t, serve(h, http.MethodPost, path), http.StatusMethodNotAllowed, "method_not_allowed")
	if reader.calls != 0 {
		t.Fatalf("invalid request read storage %d times", reader.calls)
	}
	response := serve(h, http.MethodGet, path)
	assertErrorResponse(t, response, http.StatusInternalServerError, "internal_error")
	if strings.Contains(response.Body.String(), "private storage detail") {
		t.Fatal("leaked store error")
	}
}

func TestEvidenceSummaryCountsWholeInvestigation(t *testing.T) {
	db := openDiagnosisTestDB(t)
	id, _ := insertDiagnosisFixture(t, db)
	h := NewHandler(store.NewPostgres(db), discardLogger())
	get := func(owner string) string { return "/api/v1/investigations/" + owner + "/evidence-summary" }
	assertErrorResponse(t, serve(h, http.MethodGet, get(reportID)), http.StatusNotFound, "not_found")
	check := func(want string) {
		t.Helper()
		res := serve(h, http.MethodGet, get(id))
		var got struct {
			Data map[string]any `json:"data"`
		}
		var sources []any
		if err := json.Unmarshal([]byte(want), &sources); err != nil {
			t.Fatal(err)
		}
		expected := map[string]any{"investigation_id": id, "sources": sources}
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got.Data, expected) {
			t.Fatalf("unexpected summary: %d %s", res.Code, res.Body.String())
		}
	}
	check("[]")
	var other string
	if err := db.QueryRowContext(t.Context(), `
		INSERT INTO investigations (incident_id,service_id,environment,attempt)
		SELECT incident_id,service_id,environment,2 FROM investigations WHERE id=$1 RETURNING id::text`, id).Scan(&other); err != nil {
		t.Fatal(err)
	}
	// One source spans more than two timeline pages. One MISSING row
	// represents an empty query, the other a collection failure.
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO evidence(investigation_id,source_type,entity_type,observed_start,observed_end,
		  query_text,raw_reference,value_summary,completeness,independence_group,content_hash)
		SELECT CASE WHEN n=107 THEN $2::uuid ELSE $1::uuid END,
		  CASE WHEN n=106 THEN 'GRAFANA' ELSE 'LOKI' END,'SERVICE',now(),now(),
		  'private query','private reference',
		  CASE WHEN n=104 THEN '{"kind":"collection_gap","reason_code":"timeout"}'::jsonb
		       WHEN n=103 THEN '{"empty":true}'::jsonb ELSE '{}'::jsonb END,
		  CASE WHEN n=102 THEN 'PARTIAL' WHEN n IN (103,104) THEN 'MISSING'
		       WHEN n=105 THEN 'EXPIRED' ELSE 'COMPLETE' END,
		  'private group',lpad(n::text,64,'0') FROM generate_series(1,107) AS n`, id, other); err != nil {
		t.Fatal(err)
	}
	check(`[
 {"source_type":"GRAFANA","complete":1,"partial":0,"missing":0,"expired":0,"collection_gaps":0},
 {"source_type":"LOKI","complete":101,"partial":1,"missing":2,"expired":1,"collection_gaps":1}
 ]`)
}
