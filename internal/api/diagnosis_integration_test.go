package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
	"github.com/Weiki886/relythra/migrations"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func TestDiagnosisFromPersistedConnectorEvidence(t *testing.T) {
	const observed = `{"msg":"slow query observed","operation":"SELECT","duration_ms":250,"success":true,"detail":"private_slow_query_log"}`
	for _, tc := range []struct {
		name, content string
		stale         bool
		gap           string
	}{
		{"observed", observed, false, ""},
		{"expired", observed, true, "database_latency_sample_in_window"},
		{"ordinary request", `{"msg":"request completed","duration_ms":500,"detail":"private_slow_query_log"}`, false, "slow_query_log_in_window"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stale := tc.stale
			db := openDiagnosisTestDB(t)
			ctx := context.Background()
			investigationID, serviceID := insertDiagnosisFixture(t, db)
			repository := store.NewPostgres(db)
			filter, err := redact.NewFilter()
			if err != nil {
				t.Fatal(err)
			}
			start := time.Date(2026, 11, 18, 2, 0, 0, 0, time.UTC)
			metric := prometheus.Result{
				TemplateID: "prometheus.database.query_latency.v1", TemplateVersion: 1,
				QueryType: "range", Query: "private_latency_query", Unit: "seconds",
				Start: start, End: start.Add(5 * time.Minute), Step: time.Minute,
				Stale: stale, SourceReference: "https://prometheus.example.test/graph",
				Series: []prometheus.Series{{Labels: map[string]string{"operation": "SELECT"}, Samples: []prometheus.Sample{{Timestamp: start.Add(time.Minute), Value: 0.25}}}},
			}
			metricContext := evidence.PrometheusEvidenceContext{
				SourceMappingVersion: 13,
				InvestigationID:      investigationID, EntityType: "SERVICE", EntityID: serviceID,
				CollectedAt: start.Add(6 * time.Minute),
			}
			metricEvidence, created, err := repository.PersistPrometheusEvidence(ctx, metric, metricContext, filter)
			if err != nil || !created {
				t.Fatalf("persist metric: created=%v err=%v", created, err)
			}
			if stale && metricEvidence.Completeness != evidence.CompletenessExpired {
				t.Fatalf("stale metric completeness = %q", metricEvidence.Completeness)
			}
			logs := loki.Result{
				TemplateID: "loki.service.slow_queries.v1", TemplateVersion: 1,
				Query: `{service="checkout-api"} |= "slow"`, Direction: "backward", Limit: 100,
				Start: start, End: metric.End, SourceReference: "https://loki.example.test/loki/api/v1/query_range",
				Entries: []loki.Entry{{Timestamp: start.Add(2 * time.Minute), Line: redact.UntrustedData{
					Trust: "untrusted_data", Source: "loki", Content: tc.content, OriginalBytes: len(tc.content),
				}}},
			}
			logEvidence, created, err := repository.PersistLokiEvidence(ctx, logs, evidence.LokiEvidenceContext{
				SourceMappingVersion: 4,
				InvestigationID:      investigationID, EntityType: "SERVICE", EntityID: serviceID,
				CollectedAt: metricContext.CollectedAt,
			}, filter)
			if err != nil || !created {
				t.Fatalf("persist logs: created=%v err=%v", created, err)
			}

			readDiagnosis := func(suffix string) investigationDiagnosis {
				t.Helper()
				response := serve(NewHandler(repository, discardLogger()), http.MethodGet,
					"/api/v1/investigations/"+investigationID+"/diagnosis"+suffix)
				if response.Code != http.StatusOK {
					t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
				}
				var envelope struct {
					Data investigationDiagnosis `json:"data"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
					t.Fatal(err)
				}
				for _, private := range []string{metric.Query, "private_slow_query_log", metric.SourceReference, logs.SourceReference} {
					if strings.Contains(response.Body.String(), private) {
						t.Fatalf("diagnosis leaked %q", private)
					}
				}
				return envelope.Data
			}
			result := readDiagnosis("")
			if result.InvestigationID != investigationID || result.EvidenceTotal != 2 || result.EvidenceLimit != 100 || result.EvidenceTruncated {
				t.Fatalf("snapshot metadata = %+v", result)
			}
			if tc.gap != "" {
				if result.Status != diagnosis.StatusInconclusive || len(result.Candidates) != 0 ||
					!slices.Contains(result.MissingRequirements, tc.gap) {
					t.Fatalf("insufficient persisted evidence result = %+v", result)
				}
				return
			}
			if result.Status != diagnosis.StatusCandidatesFound || len(result.Candidates) != 1 {
				t.Fatalf("persisted evidence result = %+v", result)
			}
			wantIDs := []string{metricEvidence.ID, logEvidence.ID}
			slices.Sort(wantIDs)
			candidate := result.Candidates[0]
			if candidate.EntityID != serviceID || candidate.Confidence != diagnosis.ConfidenceMedium ||
				!reflect.DeepEqual(candidate.SupportEvidenceIDs, wantIDs) {
				t.Fatalf("persisted evidence candidate = %+v", candidate)
			}

			original := result
			sealDiagnosisFixture(t, db, repository, original)

			// Non-rule Evidence still counts toward the complete-snapshot cap.
			metric.TemplateID = "prometheus.service.http_latency"
			for index := 0; index < 99; index++ {
				metric.Query = fmt.Sprintf("unrelated_metric_%d", index)
				if _, created, err := repository.PersistPrometheusEvidence(ctx, metric, metricContext, filter); err != nil || !created {
					t.Fatalf("persist extra metric %d: created=%v err=%v", index, created, err)
				}
				if index == 97 {
					result = readDiagnosis("")
					if result.EvidenceTotal != 100 || result.EvidenceTruncated || result.Status != diagnosis.StatusCandidatesFound ||
						len(result.Candidates) != 1 || !reflect.DeepEqual(result.Candidates[0].SupportEvidenceIDs, wantIDs) {
						t.Fatalf("exactly 100 records = %+v", result)
					}
				}
			}
			result = readDiagnosis("")
			if result.EvidenceTotal != 101 || !result.EvidenceTruncated || result.Status != diagnosis.StatusInconclusive ||
				len(result.Candidates) != 0 || !reflect.DeepEqual(result.MissingRequirements, []string{"complete_evidence_snapshot"}) {
				t.Fatalf("101 records = %+v", result)
			}
			// The live page is now truncated. Replay must use only the two
			// original references and the registration saved at completion.
			if _, err := db.ExecContext(ctx, `UPDATE services SET slug='renamed' WHERE id=$1`, serviceID); err != nil {
				t.Fatal(err)
			}
			if replay := readDiagnosis("/replay"); !reflect.DeepEqual(replay, original) {
				t.Fatalf("replayed diagnosis changed after late evidence: %+v", replay)
			}
			response := serve(NewHandler(repository, discardLogger()), http.MethodGet,
				"/api/v1/investigations/"+investigationID+"/diagnosis/report")
			if response.Code != http.StatusOK {
				t.Fatalf("report status=%d body=%s", response.Code, response.Body)
			}
			var report struct {
				RequestID string                   `json:"request_id"`
				Data      diagnosissnapshot.Report `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			var reportID string
			if err := db.QueryRowContext(ctx, "SELECT id FROM reports WHERE investigation_id=$1", investigationID).Scan(&reportID); err != nil {
				t.Fatal(err)
			}
			formal, err := repository.GetReport(ctx, reportID)
			if err != nil || len(formal.Evidence) != 2 || !reflect.DeepEqual(formal.RuleReport, &report.Data) || !strings.Contains(response.Body.String(), reportID) {
				t.Fatalf("formal report changed after late evidence: %v, count=%d", err, len(formal.Evidence))
			}
			data := report.Data
			if len(data.Candidates) != 1 || data.Candidates[0].Hypothesis == nil || data.Candidates[0].Hypothesis.AffectedScope != "unknown" || data.Candidates[0].Hypothesis.TriggerChange != "unknown" {
				t.Fatal("missing explicit unknowns in sealed candidate")
			}
			if !slices.Equal(data.RecoveryGaps, []string{"no_deployment"}) || !strings.Contains(data.Summary, "Check the deployment history") || len(data.Candidates) != 1 || data.Candidates[0].TriggerChange != "" {
				t.Fatalf("slow SQL without a release: gaps=%v summary=%q", data.RecoveryGaps, data.Summary)
			}
			if report.RequestID == "" || report.RequestID != response.Header().Get("X-Request-ID") ||
				data.InvestigationID != investigationID || data.ReportVersion != "v1" || data.Summary == "" ||
				data.Status != diagnosis.StatusCandidatesFound || data.EligibleTotal != 1 || len(data.Candidates) != 1 ||
				data.Candidates[0].Confidence != diagnosis.ConfidenceMedium || !reflect.DeepEqual(data.Candidates[0].Proof, candidate.Proof) ||
				data.RuleSetVersion != original.RuleSetVersion || data.ProofPolicyVersion != original.ProofPolicyVersion ||
				data.ThresholdVersion != original.ThresholdVersion || !slices.Equal(data.InputEvidence, original.InputEvidence) ||
				data.EvidenceTotal != 2 || data.EvidenceTruncated || len(data.Timeline) != 2 {
				t.Fatalf("report did not preserve the sealed proof and inputs: %s", response.Body)
			}
			for i, want := range []store.Evidence{logEvidence, metricEvidence} {
				got := data.Timeline[i]
				if got.EvidenceID != want.ID || got.SourceType != want.SourceType || got.Completeness != want.Completeness ||
					!got.ObservedStart.Equal(want.ObservedStart) || !got.ObservedEnd.Equal(want.ObservedEnd) {
					t.Fatalf("report timeline[%d]=%+v, want %s", i, got, want.ID)
				}
			}
			for _, private := range []string{"private_slow_query_log", metric.Query, metric.SourceReference, "query_parameters", "value_summary", "raw_reference", "project_slug", "service_slug", "lease_token"} {
				if strings.Contains(response.Body.String(), private) {
					t.Fatalf("report exposed %s", private)
				}
			}
			t.Run("definitive report rejects retry", func(t *testing.T) {
				h := controlHandlerWithAlert(t, db)
				a := completedActivity(t, h, investigationID)
				if a.Control != "" || retryRequest(h, investigationID, a.Version, true).Code != http.StatusConflict {
					t.Fatal("a supported slow SQL hypothesis must not permit retry")
				}
			})
		})
	}
}

func prepareDiagnosisJob(t *testing.T, db *sql.DB, repository *store.Postgres, id string) (store.InvestigationContext, store.InvestigationCollectionJob) {
	t.Helper()
	ctx := context.Background()
	reg, err := repository.GetInvestigationContext(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO investigation_collection_jobs (investigation_id) VALUES ($1)`, id); err != nil {
		t.Fatal(err)
	}
	jobs, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, time.Minute)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim job: %v", err)
	}
	for _, status := range []domain.InvestigationStatus{domain.InvestigationMatched, domain.InvestigationCollecting, domain.InvestigationHypothesizing, domain.InvestigationVerifying} {
		updated, err := repository.TransitionInvestigation(ctx, id, reg.Version, status)
		if err != nil {
			t.Fatal(err)
		}
		reg.Status, reg.Version = updated.Status, updated.Version
	}
	return reg, jobs[0]
}

func sealDiagnosisFixture(t *testing.T, db *sql.DB, repository *store.Postgres, result investigationDiagnosis) {
	t.Helper()
	reg, job := prepareDiagnosisJob(t, db, repository, result.InvestigationID)
	snapshot := &store.CollectionDiagnosis{
		InvestigationID: result.InvestigationID, ProjectID: reg.Project.ID, ProjectSlug: reg.Project.Slug,
		ServiceID: reg.Service.ID, ServiceSlug: reg.Service.Slug, Environment: *reg.Environment,
		RuleSetVersion: result.RuleSetVersion, ThresholdVersion: result.ThresholdVersion, ProofPolicyVersion: result.ProofPolicyVersion,
		Status: result.Status, InputEvidence: result.InputEvidence, EvidenceTotal: result.EvidenceTotal, EvidenceTruncated: result.EvidenceTruncated,
	}
	page, err := repository.GetInvestigationTimeline(context.Background(), result.InvestigationID, store.InvestigationTimelineFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	report := diagnosissnapshot.BuildReport(result, page.Items)
	snapshot.Report = &report
	terminal := domain.InvestigationInsufficientEvidence
	if result.Status == diagnosis.StatusCandidatesFound {
		terminal = domain.InvestigationCompleted
	}
	if ok, err := repository.FinishInvestigationCollectionJob(context.Background(), job.ID, job.LeaseToken, reg.Version, terminal, snapshot); err != nil || !ok {
		t.Fatalf("finish diagnosis=%v err=%v", ok, err)
	}
}

// Each fixture independently verifies the HIGH witness before we seal it.
// Re-read both the original and the regenerated report after later evidence.
func verifyHighReport(t *testing.T, db *sql.DB, repo *store.Postgres, id, fault string) {
	t.Helper()
	ctx := context.Background()
	current, err := repo.GetCollectionDiagnosis(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	report, err := diagnosissnapshot.ReplayReport(ctx, id, current)
	if err != nil {
		t.Fatal(err)
	}
	original, err := repo.GetReport(ctx, current.ReportID)
	if err != nil || original.Confidence != diagnosis.ConfidenceHigh || !reflect.DeepEqual(original.RuleReport, &report) {
		t.Fatalf("persisted report differs from replay for %s: %v", fault, err)
	}
	// Reconstruct the old envelope without changing any persisted record.
	legacy := report
	legacy.HypothesisVersion = ""
	legacy.Candidates = slices.Clone(report.Candidates)
	for i := range legacy.Candidates {
		legacy.Candidates[i].Hypothesis = nil
	}
	current.Snapshot.Report = &legacy
	if _, err := diagnosissnapshot.ReplayReport(ctx, id, current); err == nil {
		t.Fatal("accepted a downgraded report under a versioned manifest")
	}
	current.Snapshot.HypothesisVersion = ""
	if replay, err := diagnosissnapshot.ReplayReport(ctx, id, current); err != nil || !reflect.DeepEqual(replay, legacy) {
		t.Fatalf("legacy report changed during replay: %v", err)
	}
	for _, c := range report.Candidates {
		if c.FaultType != fault {
			continue
		}
		if c.Hypothesis == nil || report.HypothesisVersion != diagnosis.HypothesisVersion || len(c.Hypothesis.MechanismEvidenceIDs) == 0 || len(c.Hypothesis.EntityEvidenceIDs) == 0 {
			t.Fatal("missing hypothesis evidence")
		}
		wantScope, wantTrigger := "unknown", "unknown"
		switch fault {
		case diagnosis.ProofFaultSlowSQL:
			wantScope, wantTrigger = "service_wide", "sql_change_associated"
		case diagnosis.ProofFaultConfiguration:
			wantTrigger = "configuration_change_associated"
		case diagnosis.ProofFaultRuntimeResource, diagnosis.ProofFaultMemoryLeak:
			wantScope = "single_container"
		}
		if c.Hypothesis.AffectedScope != wantScope || c.Hypothesis.TriggerChange != wantTrigger {
			t.Fatalf("unexpected %s assessment: %+v", fault, c.Hypothesis)
		}
		if c.Mechanism == "" || c.EntityType == "" || c.EntityID == "" {
			t.Fatalf("missing mechanism or scope for %s", fault)
		}
		if c.Confidence != diagnosis.ConfidenceHigh || c.Proof == nil || c.Proof.IndependentSourceGroupCount < 2 || len(c.Proof.ContradictEvidenceIDs) != 0 || c.TriggerChange != "" {
			t.Fatalf("unexpected proof for %s: %+v", fault, c.Proof)
		}
		for _, check := range c.Proof.Assessments {
			if check.Status != diagnosis.ProofStatusSatisfied || len(check.EvidenceIDs) == 0 {
				t.Fatalf("missing check: %+v", check)
			}
			for _, ref := range check.EvidenceIDs {
				if !slices.Contains(c.Proof.SupportEvidenceIDs, ref) {
					t.Fatalf("missing support for %s", check.ObligationID)
				}
			}
		}
		return
	}
	t.Fatalf("missing historical %s candidate", fault)
}

func sealHighReport(t *testing.T, db *sql.DB, repo *store.Postgres, id, fault string) func() {
	t.Helper()
	response := serve(NewHandler(repo, discardLogger()), http.MethodGet, "/api/v1/investigations/"+id+"/diagnosis")
	var envelope struct {
		Data investigationDiagnosis `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil {
		t.Fatal("cannot read live analysis")
	}
	sealDiagnosisFixture(t, db, repo, envelope.Data)
	return func() { verifyHighReport(t, db, repo, id, fault) }
}

func TestDiagnosisReplayHistoricalAvailability(t *testing.T) {
	for _, tc := range []struct {
		name   string
		field  string
		value  any
		status int
		code   string
	}{
		{"legacy", "", nil, 404, "not_found"},
		{"previous rules", "evidence_total", 0, 200, ""},
		{"old rules", "rule_set_version", "v0.1.0", 409, "diagnosis_version_unavailable"},
		{"old thresholds", "threshold_version", "v0.1.0", 409, "diagnosis_version_unavailable"},
		{"old proof policy", "proof_policy_version", "v0.1.0", 409, "diagnosis_version_unavailable"},
		{"null count", "evidence_total", nil, 500, "internal_error"},
		{"null truncation", "evidence_truncated", nil, 500, "internal_error"},
		{"empty", "evidence_total", 0, 200, ""},
		{"truncated", "evidence_total", 101, 200, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openDiagnosisTestDB(t)
			ctx := context.Background()
			id, _ := insertDiagnosisFixture(t, db)
			repo := store.NewPostgres(db)
			path := "/api/v1/investigations/" + id + "/diagnosis/"
			handler := NewHandler(repo, discardLogger())
			for _, view := range []string{"replay", "report"} {
				assertErrorResponse(t, serve(handler, http.MethodGet, path+view), http.StatusNotFound, "not_found")
			}
			reg, _ := prepareDiagnosisJob(t, db, repo, id)
			if _, err := repo.TransitionInvestigation(ctx, id, reg.Version, domain.InvestigationInsufficientEvidence); err != nil {
				t.Fatal(err)
			}
			// Historical writers can have versions the current Worker cannot emit.
			var err error
			var raw []byte
			if tc.field != "" {
				saved := map[string]any{
					"investigation_id": id, "project_id": reg.Project.ID, "project_slug": reg.Project.Slug,
					"service_id": reg.Service.ID, "service_slug": reg.Service.Slug, "environment": *reg.Environment,
					"rule_set_version": diagnosis.RuleSetVersion, "threshold_version": diagnosis.RuleSetVersion, "proof_policy_version": diagnosis.ProofPolicyVersion,
					"status": diagnosis.StatusInconclusive, "input_evidence": []any{}, "evidence_total": 0, "evidence_truncated": tc.value == 101,
				}
				if tc.name == "previous rules" {
					saved["rule_set_version"], saved["threshold_version"] = "v0.54.0", "v0.54.0"
					saved["proof_policy_version"] = "v1.16.0"
				}
				saved[tc.field] = tc.value
				raw, err = json.Marshal(saved)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := db.ExecContext(ctx, `UPDATE investigation_collection_jobs SET status='COMPLETED',lease_token=NULL,
				locked_until=NULL, diagnosis_snapshot=$2::jsonb WHERE investigation_id=$1`, id, raw); err != nil {
				t.Fatal(err)
			}
			if tc.name == "empty" {
				if err := goose.DownToContext(ctx, db, ".", 14); err != nil {
					t.Fatal(err)
				}
				if err := goose.DownContext(ctx, db, "."); err != nil {
					t.Fatal(err)
				}
				if err := goose.DownContext(ctx, db, "."); err == nil || !strings.Contains(err.Error(), "immutable collection diagnosis") {
					t.Fatalf("lost legacy manifest guard: %v", err)
				}
				if err := goose.UpContext(ctx, db, "."); err != nil {
					t.Fatal(err)
				}
			}
			for _, view := range []string{"replay", "report"} {
				response := serve(handler, http.MethodGet, path+view)
				if tc.status != http.StatusOK {
					assertErrorResponse(t, response, tc.status, tc.code)
					continue
				}
				var envelope struct {
					Data investigationDiagnosis `json:"data"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
					t.Fatal(err)
				}
				got := envelope.Data
				if response.Code != http.StatusOK || got.Status != diagnosis.StatusInconclusive || got.EvidenceTotal != tc.value ||
					got.InputEvidence == nil || len(got.InputEvidence) != 0 || got.EvidenceTruncated != (tc.value == 101) ||
					slices.Contains(got.MissingRequirements, "complete_evidence_snapshot") != got.EvidenceTruncated {
					t.Fatalf("invalid historical result: %s", response.Body)
				}
			}
		})
	}
}

func TestDiagnosisFromPersistedContainerMemoryEvidence(t *testing.T) {
	db := openDiagnosisTestDB(t)
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 19, 2, 0, 0, 0, time.UTC)
	metric := prometheus.Result{
		TemplateID: "prometheus.container.memory.v1", TemplateVersion: 1,
		QueryType: "range", Query: "private_container_memory_query", Unit: "bytes",
		Start: start, End: start.Add(4 * time.Minute), Step: time.Minute,
		SourceReference: "https://prometheus.example.test/graph",
		Series: []prometheus.Series{{Labels: map[string]string{"container": "checkout-api-1"}, Samples: []prometheus.Sample{
			{Timestamp: start.Add(time.Minute), Value: 100},
			{Timestamp: start.Add(2 * time.Minute), Value: 120},
			{Timestamp: start.Add(3 * time.Minute), Value: 140},
		}}},
	}
	metricEvidence, created, err := repository.PersistPrometheusEvidence(ctx, metric, evidence.PrometheusEvidenceContext{
		InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID,
		CollectedAt: start.Add(5 * time.Minute),
	}, filter)
	if err != nil || !created {
		t.Fatalf("persist container memory metric: created=%v err=%v", created, err)
	}
	response := serve(NewHandler(repository, discardLogger()), http.MethodGet,
		"/api/v1/investigations/"+investigationID+"/diagnosis")
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data investigationDiagnosis `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	result := envelope.Data
	if result.RuleSetVersion != diagnosis.RuleSetVersion || result.Status != diagnosis.StatusCandidatesFound || len(result.Candidates) != 1 {
		t.Fatalf("persisted memory Evidence result = %+v", result)
	}
	candidate := result.Candidates[0]
	if candidate.RuleID != diagnosis.RuleContainerMemoryGrowth || candidate.FaultType != "CONTAINER_MEMORY_GROWTH_SIGNAL" ||
		candidate.EntityID != serviceID || candidate.Confidence != diagnosis.ConfidenceLow ||
		!reflect.DeepEqual(candidate.SupportEvidenceIDs, []string{metricEvidence.ID}) || len(candidate.ContradictEvidenceIDs) != 0 ||
		candidate.TriggerChange != "" || !slices.Contains(candidate.MissingRequirements, "memory_leak_causality_unproven") {
		t.Fatalf("persisted memory Evidence candidate exceeded its evidence: %+v", candidate)
	}
	for _, private := range []string{metric.Query, metric.SourceReference, "checkout-api-1"} {
		if strings.Contains(response.Body.String(), private) {
			t.Fatalf("diagnosis leaked %q", private)
		}
	}
}

func TestDiagnosisFromPersistedConfigurationErrorEvidence(t *testing.T) {
	db := openDiagnosisTestDB(t)
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 19, 3, 0, 0, 0, time.UTC)
	logs := loki.Result{
		TemplateID: "loki.service.config_errors.v1", TemplateVersion: 1,
		Query:     `{service="checkout-api"} |~ "(?i)(invalid config|configuration error|unknown field|config[^\\n]*(invalid|error))"`,
		Direction: "backward", Limit: 100, Start: start, End: start.Add(5 * time.Minute),
		SourceReference: "https://loki.example.test/loki/api/v1/query_range",
		Entries: []loki.Entry{{Timestamp: start.Add(2 * time.Minute), Line: redact.UntrustedData{
			Trust: "untrusted_data", Source: "loki", Content: "private_configuration_error_log",
		}}},
	}
	logEvidence, created, err := repository.PersistLokiEvidence(ctx, logs, evidence.LokiEvidenceContext{
		InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID,
		CollectedAt: start.Add(6 * time.Minute),
	}, filter)
	if err != nil || !created {
		t.Fatalf("persist configuration error log: created=%v err=%v", created, err)
	}
	response := serve(NewHandler(repository, discardLogger()), http.MethodGet,
		"/api/v1/investigations/"+investigationID+"/diagnosis")
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data investigationDiagnosis `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	result := envelope.Data
	if result.RuleSetVersion != diagnosis.RuleSetVersion || result.Status != diagnosis.StatusCandidatesFound || len(result.Candidates) != 1 {
		t.Fatalf("persisted configuration error Evidence result = %+v", result)
	}
	candidate := result.Candidates[0]
	if candidate.RuleID != diagnosis.RuleConfigurationErrorSignal || candidate.FaultType != "CONFIGURATION_ERROR_LOG_SIGNAL" ||
		candidate.EntityID != serviceID || candidate.Confidence != diagnosis.ConfidenceLow ||
		!reflect.DeepEqual(candidate.SupportEvidenceIDs, []string{logEvidence.ID}) || len(candidate.ContradictEvidenceIDs) != 0 ||
		candidate.TriggerChange != "" || !slices.Contains(candidate.MissingRequirements, "configuration_error_causality_unproven") {
		t.Fatalf("persisted configuration error Evidence candidate exceeded its evidence: %+v", candidate)
	}
	for _, private := range []string{logs.Query, logs.SourceReference, "private_configuration_error_log"} {
		if strings.Contains(response.Body.String(), private) {
			t.Fatalf("diagnosis leaked %q", private)
		}
	}
}

func TestDiagnosisFromPersistedHostResourceEvidence(t *testing.T) {
	t.Run("aligned", func(t *testing.T) { checkPersistedHostPressure(t, true) })
	t.Run("disjoint trends", func(t *testing.T) { checkPersistedHostPressure(t, false) })
}

func checkPersistedHostPressure(t *testing.T, aligned bool) {
	db := openDiagnosisTestDB(t)
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 19, 4, 0, 0, 0, time.UTC)
	measurement := func(values []float64) runtimeconnector.Measurement {
		samples := make([]prometheus.Sample, 0, len(values))
		for index, value := range values {
			samples = append(samples, prometheus.Sample{Timestamp: start.Add(time.Duration(index+1) * time.Minute), Value: value})
		}
		return runtimeconnector.Measurement{Samples: samples, SourceReference: "https://prometheus.example.test/private-host-resource-query"}
	}
	runtimeResult := runtimeconnector.Result{
		Runtime: datasource.RuntimeDockerCompose, Service: "checkout", Environment: "test", HostID: "host-1", MappingVersion: 7,
		Start: start, End: start.Add(5 * time.Minute), Duration: time.Second,
		Hosts: []runtimeconnector.Host{{HostID: "host-1", Instance: "node:9100",
			CPU:             measurement([]float64{0.4, 0.7, 0.95}),
			MemoryAvailable: measurement([]float64{1024, 900, 700}),
			Load:            measurement([]float64{1, 2, 4}),
		}},
		Containers: []runtimeconnector.Container{}, Events: []runtimeconnector.Event{}, Gaps: []string{}, Failures: []runtimeconnector.CollectionFailure{},
	}
	runtimeResult.Step = time.Minute
	if !aligned {
		for i := range runtimeResult.Hosts[0].Load.Samples {
			runtimeResult.Hosts[0].Load.Samples[i].Timestamp = start.Add(time.Duration(i+3) * time.Minute)
		}
	}
	_, normalizeErr := evidence.FromRuntimeResult(ctx, runtimeResult, evidence.RuntimeEvidenceContext{InvestigationID: investigationID, CollectedAt: start.Add(11 * time.Minute)}, filter)
	if normalizeErr != nil {
		t.Fatalf("normalize runtime test result: %v", normalizeErr)
	}
	persisted, _, err := repository.PersistRuntimeEvidence(ctx, runtimeResult, store.RuntimeEvidencePersistenceContext{
		InvestigationID: investigationID, ServiceID: serviceID, CollectedAt: start.Add(6 * time.Minute),
	}, filter)
	if err != nil {
		t.Fatalf("persist runtime evidence: %v", err)
	}
	response := serve(NewHandler(repository, discardLogger()), http.MethodGet,
		"/api/v1/investigations/"+investigationID+"/diagnosis")
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data investigationDiagnosis `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	result := envelope.Data
	var wantInputs []diagnosis.InputEvidence
	for _, item := range persisted {
		wantInputs = append(wantInputs, diagnosis.InputEvidence{EvidenceID: item.ID, RuntimeMappingVersion: 7})
	}
	slices.SortFunc(wantInputs, func(a, b diagnosis.InputEvidence) int { return strings.Compare(a.EvidenceID, b.EvidenceID) })
	if result.EvidenceTotal != len(wantInputs) || !slices.Equal(result.InputEvidence, wantInputs) {
		t.Fatalf("persisted inputs: %+v, want %+v", result.InputEvidence, wantInputs)
	}
	if !aligned {
		if result.Status != diagnosis.StatusInconclusive || len(result.Candidates) != 0 || !slices.Contains(result.MissingRequirements, "aligned_host_resource_samples") {
			t.Fatalf("misaligned trends generated host pressure: %+v", result)
		}
		return
	}
	if result.RuleSetVersion != diagnosis.RuleSetVersion || result.Status != diagnosis.StatusCandidatesFound || len(result.Candidates) != 1 {
		t.Fatalf("persisted host resource Evidence result = %+v", result)
	}
	candidate := result.Candidates[0]
	if candidate.RuleID != diagnosis.RuleHostResourcePressure || candidate.FaultType != "HOST_RESOURCE_PRESSURE_SIGNAL" ||
		candidate.EntityID != "host-1" || candidate.Confidence != diagnosis.ConfidenceLow || len(candidate.SupportEvidenceIDs) != 3 ||
		len(candidate.ContradictEvidenceIDs) != 0 || !slices.Contains(candidate.MissingRequirements, "host_pressure_causality_unproven") {
		t.Fatalf("persisted host resource candidate exceeded its evidence: %+v", candidate)
	}
	var expectedIDs []string
	for _, item := range persisted[:3] {
		expectedIDs = append(expectedIDs, item.ID)
	}
	slices.Sort(expectedIDs)
	if !reflect.DeepEqual(candidate.SupportEvidenceIDs, expectedIDs) {
		t.Fatalf("support Evidence IDs = %v, want %v", candidate.SupportEvidenceIDs, expectedIDs)
	}
	window := candidate.HostPressureWindow
	if window == nil || !window.Start.Equal(start.Add(time.Minute)) || !window.Middle.Equal(start.Add(2*time.Minute)) || !window.End.Equal(start.Add(3*time.Minute)) {
		t.Fatalf("unexpected persisted host window %+v", window)
	}
	for _, private := range []string{"private-host-resource-query", "node:9100", "prometheus.runtime.host.cpu.v1"} {
		if strings.Contains(response.Body.String(), private) {
			t.Fatalf("diagnosis leaked %q", private)
		}
	}
}

func openDiagnosisTestDB(t *testing.T) *sql.DB {
	t.Helper()
	databaseURL := strings.TrimSpace(os.Getenv("RELYTHRA_TEST_DATABASE_URL"))
	if databaseURL == "" {
		t.Skip("RELYTHRA_TEST_DATABASE_URL is not set")
	}
	testURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatalf("parse test database URL: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminDB, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("relythra_diagnosis_test_%d", time.Now().UnixNano())
	if _, err := adminDB.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		_ = adminDB.Close()
		t.Fatalf("create isolated schema: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if _, err := adminDB.ExecContext(cleanupCtx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("clean isolated schema: %v", err)
		}
		_ = adminDB.Close()
	})
	query := testURL.Query()
	query.Set("search_path", schema)
	testURL.RawQuery = query.Encode()
	db, err := sql.Open("pgx", testURL.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	goose.SetBaseFS(migrations.Files)
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpContext(ctx, db, "."); err != nil {
		t.Fatalf("migrate isolated schema: %v", err)
	}
	return db
}

func insertDiagnosisFixture(t *testing.T, db *sql.DB) (investigationID, serviceID string) {
	t.Helper()
	ctx := context.Background()
	var projectID, incidentID string
	if err := db.QueryRowContext(ctx, `INSERT INTO projects (slug, name) VALUES ('diagnosis', 'Diagnosis') RETURNING id::text`).Scan(&projectID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO services (project_id, slug, name) VALUES ($1, 'checkout-api', 'Checkout API') RETURNING id::text`, projectID).Scan(&serviceID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO incidents (project_id, service_id, status, severity, summary, environment, started_at)
		VALUES ($1, $2, 'OPEN', 'ERROR', 'Checkout latency', 'prod', $3) RETURNING id::text`, projectID, serviceID,
		time.Date(2026, 11, 18, 2, 0, 0, 0, time.UTC)).Scan(&incidentID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO investigations (incident_id, service_id, environment)
		VALUES ($1, $2, 'prod') RETURNING id::text`, incidentID, serviceID).Scan(&investigationID); err != nil {
		t.Fatal(err)
	}
	return investigationID, serviceID
}

func TestDiagnosisFromPersistedContainerRestartEvidence(t *testing.T) {
	persistRestartSignal(t, openDiagnosisTestDB(t))
}

func persistRestartSignal(t *testing.T, db *sql.DB) investigationDiagnosis {
	t.Helper()
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 23, 3, 0, 0, 0, time.UTC)
	oldStart := start.Add(-time.Hour)
	newStart := start.Add(2 * time.Minute)
	end := start.Add(4 * time.Minute)
	const hostID, cgroup = "host-restart-1", "/system.slice/docker-checkout-api.scope"
	const prometheusReference = "https://prometheus.example.test/api/v1/query_range"
	const lokiReference = "https://loki.example.test/loki/api/v1/query_range"
	collector, err := runtimeconnector.NewCollector(
		diagnosisRuntimeMetrics(func(query datasource.NormalizedQuery) prometheus.Result {
			result := prometheus.Result{SourceReference: prometheusReference}
			samples := []prometheus.Sample{{Timestamp: end, Value: 1}}
			switch query.TemplateID {
			case "prometheus.runtime.container.start_time.v1":
				samples = []prometheus.Sample{{Timestamp: start.Add(time.Minute), Value: float64(oldStart.Unix())}, {Timestamp: end, Value: float64(newStart.Unix())}}
			case "prometheus.runtime.container.cpu.v1", "prometheus.runtime.container.memory.v1", "prometheus.runtime.container.oom_events.v1":
			default:
				result.Empty = true
				return result
			}
			result.Series = []prometheus.Series{{Labels: map[string]string{"id": cgroup, "host_id": hostID}, Samples: samples}}
			return result
		}), diagnosisRuntimeLogClient{result: loki.Result{SourceReference: lokiReference, Entries: []loki.Entry{{
			Timestamp: start.Add(2*time.Minute + 30*time.Second),
			Labels:    map[string]string{"cgroup_id": cgroup, "host_id": hostID, "service": "checkout-api", "env": "prod"},
			Line:      redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: "container restarted", OriginalBytes: len("container restarted")},
		}}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	runtimeResult, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
		Runtime: datasource.RuntimeDockerCompose, Service: "checkout-api", Environment: "prod", HostID: hostID,
		MappingVersion: 4, Start: start, End: end, ContainerMappings: []datasource.RuntimeContainerMapping{{HostID: hostID, CgroupID: cgroup}},
	})
	if err != nil {
		t.Fatalf("collect runtime evidence: %v", err)
	}
	if len(runtimeResult.Containers) != 1 || len(runtimeResult.Events) != 1 || !slices.Contains(runtimeResult.Gaps, "container_incarnation_ambiguous") {
		t.Fatalf("collector did not preserve the ambiguous incarnation and log: %+v", runtimeResult)
	}
	container := runtimeResult.Containers[0]
	if container.StartTime != nil || container.InstanceID != "" || container.ID == cgroup || runtimeResult.Events[0].ContainerID != container.ID {
		t.Fatalf("collector returned unexpected identities: %+v", runtimeResult)
	}
	persisted, _, err := repository.PersistRuntimeEvidence(ctx, runtimeResult, store.RuntimeEvidencePersistenceContext{
		InvestigationID: investigationID, ServiceID: serviceID, CollectedAt: start.Add(11 * time.Minute),
	}, filter)
	if err != nil {
		t.Fatalf("persist runtime evidence: %v", err)
	}
	response := serve(NewHandler(repository, discardLogger()), http.MethodGet,
		"/api/v1/investigations/"+investigationID+"/diagnosis")
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data investigationDiagnosis `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	result := envelope.Data
	if result.RuleSetVersion != diagnosis.RuleSetVersion || result.Status != diagnosis.StatusCandidatesFound || len(result.Candidates) != 1 {
		t.Fatalf("persisted container restart Evidence result = %+v", result)
	}
	candidate := result.Candidates[0]
	if candidate.RuleID != diagnosis.RuleContainerRestartSignal || candidate.EntityType != "CONTAINER" ||
		candidate.EntityID != container.ID || candidate.Confidence != diagnosis.ConfidenceLow ||
		!slices.Contains(candidate.MissingRequirements, "restart_causality_unproven") ||
		!slices.Contains(candidate.MissingRequirements, "lifecycle_log_unverified") {
		t.Fatalf("restart candidate overstates persisted evidence: %+v", candidate)
	}
	var expectedIDs []string
	for _, item := range persisted {
		if item.QueryParameters != nil && (strings.Contains(string(item.QueryParameters), "container.start_time") || strings.Contains(string(item.QueryParameters), "container.restarts")) {
			expectedIDs = append(expectedIDs, item.ID)
		}
	}
	slices.Sort(expectedIDs)
	if len(expectedIDs) != 2 || !reflect.DeepEqual(candidate.SupportEvidenceIDs, expectedIDs) {
		t.Fatalf("restart support Evidence IDs = %v, want %v", candidate.SupportEvidenceIDs, expectedIDs)
	}
	for _, private := range []string{prometheusReference, lokiReference, cgroup} {
		if strings.Contains(response.Body.String(), private) {
			t.Fatalf("diagnosis leaked %q", private)
		}
	}
	return result
}

func TestDiagnosisFromPersistedRuntimeMemoryPeerEvidence(t *testing.T) {
	db := openDiagnosisTestDB(t)
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 11, 24, 3, 0, 0, 0, time.UTC)
	const hostID = "host-memory-peer-1"
	const targetCgroup = "/system.slice/docker-checkout-target.scope"
	const peerCgroup = "/system.slice/docker-checkout-peer.scope"
	const prometheusReference = "https://prometheus.example.test/api/v1/query_range"
	mappings := []datasource.RuntimeContainerMapping{
		{HostID: hostID, CgroupID: targetCgroup},
		{HostID: hostID, CgroupID: peerCgroup},
	}
	var targetContainerID, peerContainerID string
	var persistedMemoryEvidenceIDs []string
	for index, snapshot := range []struct {
		start  time.Time
		target []float64
		peer   []float64
	}{
		{start: base, target: []float64{100, 100, 120, 140, 140}, peer: []float64{200, 200, 200, 200, 200}},
		{start: base.Add(10 * time.Minute), target: []float64{150, 150, 170, 190, 190}, peer: []float64{210, 210, 230, 250, 250}},
		{start: base.Add(20 * time.Minute), target: []float64{150, 150, 170, 190, 190}, peer: []float64{210, 210, 210, 210}},
	} {
		start, end := snapshot.start, snapshot.start.Add(4*time.Minute)
		collector, err := runtimeconnector.NewCollector(
			diagnosisRuntimeMetrics(func(query datasource.NormalizedQuery) prometheus.Result {
				result := prometheus.Result{SourceReference: prometheusReference}
				if query.TemplateID != "prometheus.runtime.container.memory.v1" && query.TemplateID != "prometheus.runtime.container.cpu.v1" {
					result.Empty = true
					return result
				}
				makeSamples := func(values []float64) []prometheus.Sample {
					samples := make([]prometheus.Sample, len(values))
					for sampleIndex, value := range values {
						samples[sampleIndex] = prometheus.Sample{Timestamp: start.Add(time.Duration(sampleIndex) * time.Minute), Value: value}
					}
					return samples
				}
				targetValues, peerValues := snapshot.target, snapshot.peer
				if query.TemplateID == "prometheus.runtime.container.cpu.v1" {
					targetValues, peerValues = []float64{0.2, 0.2, 0.2}, []float64{0.3, 0.3, 0.3}
				}
				result.Series = []prometheus.Series{
					{Labels: map[string]string{"id": targetCgroup, "host_id": hostID}, Samples: makeSamples(targetValues)},
					{Labels: map[string]string{"id": peerCgroup, "host_id": hostID}, Samples: makeSamples(peerValues)},
				}
				return result
			}), diagnosisRuntimeLogClient{result: loki.Result{SourceReference: "https://loki.example.test/loki/api/v1/query_range"}},
		)
		if err != nil {
			t.Fatal(err)
		}
		runtimeResult, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
			Runtime: datasource.RuntimeDockerCompose, Service: "checkout-api", Environment: "prod", HostID: hostID,
			MappingVersion: 9, Start: start, End: end, Step: time.Minute, ContainerMappings: mappings,
		})
		if err != nil {
			t.Fatalf("collect Runtime memory snapshot %d: %v", index, err)
		}
		if len(runtimeResult.Containers) != 2 || len(runtimeResult.Containers[0].PeerContainerIDs) != 1 || len(runtimeResult.Containers[1].PeerContainerIDs) != 1 {
			t.Fatalf("snapshot %d did not produce two mapped peer containers: %+v", index, runtimeResult.Containers)
		}
		for _, container := range runtimeResult.Containers {
			if container.Service != "checkout-api" || container.MappingVersion != 9 || container.MappingStatus != "explicit_mapping" {
				t.Fatalf("snapshot %d lost explicit mapping: %+v", index, container)
			}
			if strings.Contains(container.ID, targetCgroup) || strings.Contains(container.ID, peerCgroup) {
				t.Fatalf("snapshot %d exposed raw cgroup identity: %+v", index, container)
			}
		}
		// The opaque IDs are stable but do not encode the cgroup names. Resolve
		// roles from the measurements returned by the controlled fixture.
		for _, container := range runtimeResult.Containers {
			if len(container.Memory.Samples) == 0 {
				t.Fatalf("snapshot %d has no memory samples: %+v", index, container)
			}
			if container.Memory.Samples[0].Value == snapshot.target[0] {
				targetContainerID = container.ID
			} else if container.Memory.Samples[0].Value == snapshot.peer[0] {
				peerContainerID = container.ID
			}
		}
		persisted, _, err := repository.PersistRuntimeEvidence(ctx, runtimeResult, store.RuntimeEvidencePersistenceContext{
			InvestigationID: investigationID, ServiceID: serviceID, CollectedAt: end.Add(time.Minute),
		}, filter)
		if err != nil {
			t.Fatalf("persist Runtime memory snapshot %d: %v", index, err)
		}
		for _, item := range persisted {
			if strings.Contains(string(item.QueryParameters), "prometheus.runtime.container.memory.v1") {
				persistedMemoryEvidenceIDs = append(persistedMemoryEvidenceIDs, item.ID)
			}
		}
	}
	if targetContainerID == "" || peerContainerID == "" || targetContainerID == peerContainerID || len(persistedMemoryEvidenceIDs) != 3 {
		t.Fatalf("fixture identities/evidence target=%q peer=%q memory evidence=%v", targetContainerID, peerContainerID, persistedMemoryEvidenceIDs)
	}

	response := serve(NewHandler(repository, discardLogger()), http.MethodGet,
		"/api/v1/investigations/"+investigationID+"/diagnosis")
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data investigationDiagnosis `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	var target *diagnosis.Candidate
	for index := range envelope.Data.Candidates {
		if envelope.Data.Candidates[index].EntityID == targetContainerID {
			target = &envelope.Data.Candidates[index]
			break
		}
	}
	if target == nil || target.RuleID != diagnosis.RuleContainerMemoryGrowth || target.Confidence != diagnosis.ConfidenceLow ||
		len(target.SupportEvidenceIDs) != 3 || target.PeerComparison == nil || len(target.PeerComparison.Snapshots) != 3 {
		t.Fatalf("API did not return the persisted target container peer diagnosis: %+v", envelope.Data)
	}
	expectedSupportIDs := append([]string(nil), persistedMemoryEvidenceIDs...)
	slices.Sort(expectedSupportIDs)
	if !reflect.DeepEqual(target.SupportEvidenceIDs, expectedSupportIDs) {
		t.Fatalf("support evidence = %v, want persisted memory evidence %v", target.SupportEvidenceIDs, expectedSupportIDs)
	}
	first, second := target.PeerComparison.Snapshots[0], target.PeerComparison.Snapshots[1]
	if first.EvidenceID != persistedMemoryEvidenceIDs[0] || second.EvidenceID != persistedMemoryEvidenceIDs[1] {
		t.Fatalf("peer snapshots are not aligned to persisted collection windows: got %s/%s want %s/%s", first.EvidenceID, second.EvidenceID, persistedMemoryEvidenceIDs[0], persistedMemoryEvidenceIDs[1])
	}
	if first.ObservedStart.Equal(second.ObservedStart) || !first.ObservedEnd.Before(second.ObservedStart) {
		t.Fatalf("peer snapshots lost their distinct observation windows: %+v", target.PeerComparison.Snapshots)
	}
	third := target.PeerComparison.Snapshots[2]
	if first.ConcurrentGrowth == nil || len(first.ConcurrentGrowth) != 0 ||
		third.ConcurrentGrowth == nil || len(third.ConcurrentGrowth) != 0 ||
		len(second.ConcurrentGrowth) != 1 || second.ConcurrentGrowth[0].ContainerID != peerContainerID ||
		!second.ConcurrentGrowth[0].Start.Equal(base.Add(11*time.Minute)) ||
		!second.ConcurrentGrowth[0].End.Equal(base.Add(13*time.Minute)) {
		t.Fatalf("incorrect concurrent growth across persisted windows: %+v", target.PeerComparison.Snapshots)
	}
	if third.EvidenceID != persistedMemoryEvidenceIDs[2] || !slices.Equal(third.UnavailableContainerIDs, []string{peerContainerID}) ||
		len(third.ObservedContainerIDs)+len(third.IncreasingContainerIDs)+len(third.NoIncreasingTrendContainerIDs) != 0 ||
		!slices.Contains(target.MissingRequirements, "healthy_peer_evidence_unavailable") {
		t.Fatalf("incomplete peer was compared or lost its snapshot: %+v", third)
	}
	for _, snapshot := range target.PeerComparison.Snapshots[:2] {
		if !slices.Contains(persistedMemoryEvidenceIDs, snapshot.EvidenceID) ||
			!slices.Contains(snapshot.ObservedContainerIDs, peerContainerID) ||
			strings.Contains(response.Body.String(), targetCgroup) || strings.Contains(response.Body.String(), peerCgroup) {
			t.Fatalf("API peer snapshot lost evidence linkage or leaked identity: %+v body=%s", snapshot, response.Body.String())
		}
	}
	if !slices.Contains(first.NoIncreasingTrendContainerIDs, peerContainerID) ||
		!slices.Contains(second.IncreasingContainerIDs, peerContainerID) {
		t.Fatalf("API merged distinct peer trends instead of preserving snapshot scope: %+v", target.PeerComparison.Snapshots)
	}
	sealDiagnosisFixture(t, db, repository, envelope.Data)
	inputs, err := repository.GetCollectionDiagnosis(ctx, investigationID)
	if err != nil {
		t.Fatal(err)
	}
	report, err := diagnosissnapshot.ReplayReport(ctx, investigationID, inputs)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range report.Candidates {
		if c.EntityID == targetContainerID && c.Hypothesis != nil && c.Hypothesis.AffectedScope == "multi_instance" && slices.Equal(c.Hypothesis.ScopeEvidenceIDs, []string{second.EvidenceID}) {
			return
		}
	}
	t.Fatal("concurrent growth lost its scoped citation")
}

type diagnosisRuntimeMetrics func(datasource.NormalizedQuery) prometheus.Result

func (metrics diagnosisRuntimeMetrics) Query(_ context.Context, _ prometheus.Target, query datasource.NormalizedQuery) (prometheus.Result, error) {
	return metrics(query), nil
}

type diagnosisRuntimeLogClient struct{ result loki.Result }

func (logs diagnosisRuntimeLogClient) Query(context.Context, loki.Target, datasource.NormalizedQuery) (loki.Result, error) {
	return logs.result, nil
}

func TestDiagnosisPersistedRuntimeGrowthBeforeDeployment(t *testing.T) {
	db := openDiagnosisTestDB(t)
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	registration, err := repository.GetInvestigationContext(ctx, investigationID)
	if err != nil {
		t.Fatal(err)
	}
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 18, 2, 0, 0, 0, time.UTC)
	end := start.Add(7 * time.Minute)
	const hostID, cgroup = "host-1", "/system.slice/docker-checkout.scope"
	collector, err := runtimeconnector.NewCollector(diagnosisRuntimeMetrics(func(query datasource.NormalizedQuery) prometheus.Result {
		labels := map[string]string{"host_id": hostID, "instance": "node:9100"}
		if strings.HasPrefix(query.TemplateID, "prometheus.runtime.container.") {
			labels = map[string]string{"host_id": hostID, "id": cgroup}
		}
		samples := make([]prometheus.Sample, 8)
		for i := range samples {
			value := 0.0
			switch query.TemplateID {
			case "prometheus.runtime.container.memory.v1":
				value = float64(100 + i)
			case "prometheus.runtime.container.start_time.v1":
				value = float64(start.Add(-time.Hour).Unix())
			case "prometheus.runtime.container.oom_events.v1":
				if i == 7 {
					value = 0.75
				}
			case "prometheus.runtime.host.memory_available.v1":
				value = 1024
			}
			samples[i] = prometheus.Sample{Timestamp: start.Add(time.Duration(i) * time.Minute), Value: value}
		}
		return prometheus.Result{SourceReference: "https://metrics.example.test/api/v1/query_range", Series: []prometheus.Series{{Labels: labels, Samples: samples}}}
	}), diagnosisRuntimeLogClient{result: loki.Result{Empty: true, SourceReference: "https://logs.example.test/loki/api/v1/query_range"}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
		Runtime: datasource.RuntimeDockerCompose, HostID: hostID, Service: registration.Service.Slug, Environment: "prod",
		Start: start, End: end, Step: time.Minute, MappingVersion: 1, ContainerMappings: []datasource.RuntimeContainerMapping{{HostID: hostID, CgroupID: cgroup}},
	})
	if err != nil {
		t.Fatal(err)
	}
	items, _, err := repository.PersistRuntimeEvidence(ctx, result, store.RuntimeEvidencePersistenceContext{InvestigationID: investigationID, ServiceID: serviceID, CollectedAt: end}, filter)
	if err != nil {
		t.Fatal(err)
	}
	partialID := func(group string) string {
		t.Helper()
		for _, item := range items {
			if item.IndependenceGroup == group && item.Completeness == "PARTIAL" {
				return item.ID
			}
		}
		t.Fatalf("expected partial runtime evidence for %s", group)
		return ""
	}
	memoryID := partialID("prometheus:prometheus.runtime.container.memory.v1:v1")
	startID := partialID("prometheus:prometheus.runtime.container.start_time.v1:v1")
	oomID := partialID("prometheus:prometheus.runtime.container.oom_events.v1:v1")
	readCandidate := func() diagnosis.Candidate {
		t.Helper()
		response := serve(NewHandler(repository, discardLogger()), http.MethodGet, "/api/v1/investigations/"+investigationID+"/diagnosis")
		var envelope struct {
			Data investigationDiagnosis `json:"data"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil || len(envelope.Data.Candidates) != 1 {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		return envelope.Data.Candidates[0]

	}
	// Without a deployment, the complete five-minute OOM range follows three
	// rising samples. All three records still originate from Prometheus.
	before := readCandidate()
	support := []string{memoryID, startID, oomID}
	slices.Sort(support)
	if before.Confidence != diagnosis.ConfidenceLow || before.Proof == nil || before.Proof.IndependentSourceGroupCount != 1 || !slices.Equal(before.SupportEvidenceIDs, support) {
		t.Fatalf("lost persisted OOM evidence: %+v", before.Proof)
	}
	// The same start record cannot be both support and release counterevidence.
	finished := start.Add(4 * time.Minute)
	record, err := store.DeploymentEvidence(ctx, store.DeploymentEvent{
		ID: deploymentID, ProjectID: registration.Project.ID, ServiceID: serviceID, ReleaseID: reportID, Environment: "prod",
		SourceSystem: "ci", SourceReference: "https://deploy.example.test/releases/fixture", SourceConsistency: "MATCHED", SourceConflicts: json.RawMessage(`[]`),
		Status: "SUCCEEDED", EventVersion: 1, StartedAt: start.Add(3 * time.Minute), FinishedAt: &finished,
	}, store.DeploymentEvidenceContext{InvestigationID: investigationID, CollectedAt: end}, filter)
	if err != nil {
		t.Fatal(err)
	}
	release, _, err := repository.PersistEvidence(ctx, record)
	if err != nil {
		t.Fatal(err)
	}
	c := readCandidate()
	want := []string{startID, release.ID}
	slices.Sort(want)
	if c.Confidence != diagnosis.ConfidenceLow || !slices.Equal(c.SupportEvidenceIDs, []string{memoryID}) ||
		!slices.Equal(c.ContradictEvidenceIDs, want) || c.Proof == nil || !slices.Contains(c.Proof.Reasons, "memory_growth_predates_deployment") {
		t.Fatalf("lost timing counterevidence: gaps=%v, proof=%+v", result.Gaps, c.Proof)
	}
}
