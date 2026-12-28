package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/store"
)

// The diagnosis fixtures have one incident and no alert. Give that incident
// a matching active alert so only the final report distinguishes eligibility.
func controlHandlerWithAlert(t *testing.T, db *sql.DB) http.Handler {
	t.Helper()
	_, err := db.Exec(`WITH active AS (
 INSERT INTO alerts(project_id,service_id,environment,fingerprint,idempotency_key,status,severity,summary,starts_at)
 SELECT project_id,service_id,environment,'restart','retry','FIRING',severity,summary,started_at FROM incidents
 RETURNING id)
 UPDATE incidents SET alert_id=active.id FROM active`)
	if err != nil {
		t.Fatal(err)
	}
	repo := store.NewPostgres(db)
	return NewHandlerWithDependencies(Dependencies{
		Reader: repo, Controls: repo, ManagementActor: "operator", AuditRecorder: &capturingAuditRecorder{},
		AdminAuthenticator: mustAuthenticator(t, "management-token-canary"),
	}, discardLogger())
}

func completedActivity(t *testing.T, h http.Handler, id string) store.InvestigationActivity {
	t.Helper()
	w := serve(h, http.MethodGet, "/api/v1/investigations/"+id+"/agent-activity")
	var response struct{ Data store.InvestigationActivity }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Data.Status != "COMPLETED" || response.Data.Version < 2 {
		t.Fatalf("unexpected activity: %d %s", w.Code, w.Body)
	}
	return response.Data
}

func retryRequest(h http.Handler, id string, version int64, auth bool) *httptest.ResponseRecorder {
	req := authenticatedJSONRequest(http.MethodPost, "/api/v1/investigations/"+id+"/control", fmt.Sprintf(`{"action":"retry","version":%d}`, version))
	if !auth {
		req.Header.Del("Authorization")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestCompletedWithoutFinalReportCannotRetry(t *testing.T) {
	db := openDiagnosisTestDB(t)
	id, _ := insertDiagnosisFixture(t, db)
	h := controlHandlerWithAlert(t, db)
	repo := store.NewPostgres(db)
	reg, job := prepareDiagnosisJob(t, db, repo, id)
	if _, err := repo.TransitionInvestigation(t.Context(), id, reg.Version, domain.InvestigationCompleted); err != nil {
		t.Fatal(err)
	}
	if ok, err := repo.CompleteInvestigationCollectionJob(t.Context(), job.ID, job.LeaseToken); err != nil || !ok {
		t.Fatalf("complete legacy job: %v", err)
	}
	a := completedActivity(t, h, id)
	if a.Control != "" || retryRequest(h, id, a.Version, true).Code != http.StatusConflict {
		t.Fatal("absence of a sealed report does not establish an inconclusive outcome")
	}
}

func TestRetryInconclusiveReport(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"resolved alert", "UPDATE alerts SET status='RESOLVED',ends_at=now()"},
		{"closed incident", "UPDATE incidents SET status='CLOSED',ended_at=now()"},
		{"remapped environment", "UPDATE alerts SET environment='stage'; UPDATE incidents SET environment='stage'"},
		{"retired project", "UPDATE projects SET deleted_at=now()"},
		{"retired service", "UPDATE services SET deleted_at=now()"},
		{"concurrent requests", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openDiagnosisTestDB(t)
			repo := store.NewPostgres(db)
			signal := persistRestartSignal(t, db)
			h := controlHandlerWithAlert(t, db)
			sealDiagnosisFixture(t, db, repo, signal)
			id := signal.InvestigationID
			ctx := t.Context()
			before, err := repo.GetCollectionDiagnosis(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			report, err := diagnosissnapshot.ReplayReport(ctx, id, before)
			if err != nil || report.AnalysisStatus != diagnosis.StatusCandidatesFound || report.Status != diagnosis.StatusInconclusive || len(report.Candidates) != 0 {
				t.Fatalf("expected only an unsupported restart signal: %v", err)
			}
			a := completedActivity(t, h, id)
			if a.Control != "retry" {
				t.Fatalf("completed attempt with inconclusive report offered %q", a.Control)
			}
			if tc.change != "" {
				if _, err := db.Exec(tc.change); err != nil {
					t.Fatal(err)
				}
				if completedActivity(t, h, id).Control != "" || retryRequest(h, id, a.Version, true).Code != http.StatusConflict {
					t.Fatal("accepted retry after ownership or lifecycle change")
				}
			} else {
				checkConcurrentRetry(t, db, h, id, a.Version)
			}
			want := 1
			if tc.change == "" {
				want = 2
			}
			var attempts, jobs int
			if err := db.QueryRow("SELECT count(*),(SELECT count(*) FROM investigation_collection_jobs) FROM investigations").Scan(&attempts, &jobs); err != nil || attempts != want || jobs != want {
				t.Fatalf("attempts=%d jobs=%d err=%v", attempts, jobs, err)
			}
			after, err := repo.GetCollectionDiagnosis(ctx, id)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("sealed report or inputs changed: %v", err)
			}
		})
	}
}

func checkConcurrentRetry(t *testing.T, db *sql.DB, h http.Handler, id string, version int64) {
	t.Helper()
	if retryRequest(h, id, version, false).Code != http.StatusUnauthorized || retryRequest(h, id, version-1, true).Code != http.StatusConflict {
		t.Fatal("authorization or stale version check failed")
	}
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { results <- retryRequest(h, id, version, true) }()
	}
	ok, duplicate := <-results, <-results
	if ok.Code == http.StatusConflict {
		ok, duplicate = duplicate, ok
	}
	var response struct {
		Data struct {
			ID string `json:"investigation_id"`
		}
	}
	if ok.Code != http.StatusAccepted || duplicate.Code != http.StatusConflict {
		t.Fatalf("concurrent retry: %d %d", ok.Code, duplicate.Code)
	}
	if json.Unmarshal(ok.Body.Bytes(), &response) != nil || !domain.IsID(response.Data.ID) || response.Data.ID == id {
		t.Fatal("retry did not return a new investigation ID")
	}
	if completedActivity(t, h, id).Control != "" || retryRequest(h, id, version, true).Code != http.StatusConflict {
		t.Fatal("prior attempt remained eligible")
	}
	var created bool
	err := db.QueryRow(`SELECT i.attempt=2 AND i.status='RECEIVED' AND j.status='PENDING'
 AND (SELECT count(*) FROM audit_events WHERE object_type='investigation_retry' AND object_id=i.id::text
 AND parameters->>'source_investigation'=$2 AND actor='operator')=1
 FROM investigations i JOIN investigation_collection_jobs j ON j.investigation_id=i.id WHERE i.id=$1`, response.Data.ID, id).Scan(&created)
	if err != nil || !created {
		t.Fatalf("missing new attempt, job or audit: %v", err)
	}
}
