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

func TestNotificationStatusBoundary(t *testing.T) {
	reader := &fakeReader{err: errors.New("private notification error")}
	h := NewHandler(reader, discardLogger())
	path := "/api/v1/investigations/" + reportID + "/notification-status"
	for _, bad := range []string{path + "?", path + "?channel=FEISHU", strings.Replace(path, reportID, "bad", 1)} {
		assertErrorResponse(t, serve(h, http.MethodGet, bad), http.StatusBadRequest, "invalid_request")
	}
	assertErrorResponse(t, serve(h, http.MethodPost, path), http.StatusMethodNotAllowed, "method_not_allowed")
	if reader.calls != 0 {
		t.Fatal("invalid request reached storage")
	}
	res := serve(h, http.MethodGet, path)
	assertErrorResponse(t, res, http.StatusInternalServerError, "internal_error")
	if strings.Contains(res.Body.String(), "private notification error") {
		t.Fatal("leaked storage error")
	}
}

func TestNotificationStatusByInvestigation(t *testing.T) {
	db := openDiagnosisTestDB(t)
	id, _ := insertDiagnosisFixture(t, db)
	h := NewHandler(store.NewPostgres(db), discardLogger())
	path := func(owner string) string { return "/api/v1/investigations/" + owner + "/notification-status" }
	assertErrorResponse(t, serve(h, http.MethodGet, path(reportID)), http.StatusNotFound, "not_found")
	check := func(matched bool, channels ...any) {
		t.Helper()
		if channels == nil {
			channels = []any{}
		}
		want := map[string]any{"investigation_id": id, "has_matching_report": matched, "channels": channels}
		res := serve(h, http.MethodGet, path(id))
		var got struct{ Data map[string]any }
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got.Data, want) {
			t.Fatalf("notification status = %d %s, want %v", res.Code, res.Body.String(), want)
		}
	}
	exec := func(stmt string) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), stmt, id); err != nil {
			t.Fatal(err)
		}
	}
	check(false)
	exec(`INSERT INTO investigations (incident_id,service_id,environment,attempt)
        SELECT incident_id,service_id,environment,2 FROM investigations WHERE id=$1`)
	exec(`INSERT INTO reports (investigation_id,result_status,confidence,summary)
        SELECT id,'FAILED','INCONCLUSIVE','private report' FROM investigations
        WHERE incident_id=(SELECT incident_id FROM investigations WHERE id=$1)`)
	exec(`INSERT INTO notifications(report_id,channel,target_ref,idempotency_key,summary,status)
        SELECT id,'FEISHU','private','other','private','SENDING' FROM reports WHERE investigation_id<>$1`)
	check(false) // Persisted report disagrees with the current investigation.
	exec(`UPDATE investigations SET status='FAILED',version=version+1,completed_at=started_at+interval '1 second' WHERE id=$1`)
	check(true)
	exec(`INSERT INTO notifications(report_id,channel,target_ref,idempotency_key,summary,error_message,error_code,
                message_version,attempt,status,updated_at,sent_at)
        SELECT r.id,channel,'private target',key,'private message','private detail','private code',
               version,attempt,status,'2026-01-02T08:00:00+08',CASE WHEN status='SENT' THEN now() END
        FROM reports r CROSS JOIN (VALUES
            ('FEISHU','new',2,2,'FAILED'), ('FEISHU','first',2,1,'PENDING'),
            ('FEISHU','old',1,9,'SENT'), ('WECHAT_WORK','other-channel',1,1,'SENT')
        ) AS n(channel,key,version,attempt,status) WHERE r.investigation_id=$1`)
	check(true,
		map[string]any{"channel": "FEISHU", "message_version": float64(2), "attempt": float64(2), "status": "FAILED", "updated_at": "2026-01-02T00:00:00Z"},
		map[string]any{"channel": "WECHAT_WORK", "message_version": float64(1), "attempt": float64(1), "status": "SENT", "updated_at": "2026-01-02T00:00:00Z"},
	)
}
