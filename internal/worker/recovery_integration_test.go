package worker_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/store"
	"github.com/Weiki886/relythra/internal/worker"
)

func TestRecoveryAfterRepeatedTimeout(t *testing.T) {
	f := newAgentFixture(t)
	ctx := t.Context()
	now := time.Now().UTC()
	_, _, err := f.repo.CreateDataSourceMapping(ctx, store.CreateDataSourceMappingInput{
		ProjectID: f.mapping.ProjectID, ServiceID: f.mapping.ServiceID, Environment: "prod", SourceType: datasource.SourceLoki,
		PublicSettings: datasource.PublicSettings{Endpoint: "https://logs.example.test"}, TemplateIDs: []string{"loki.service.slow_queries.v1"}})
	if err != nil {
		t.Fatal(err)
	}
	result := validCollectionLokiResult(t)
	result.Entries[0].Timestamp = now.Add(-time.Second)
	logs := &collectionLokiFake{result: result}
	metrics := &collectionPrometheusFake{err: &prometheus.QueryError{Category: prometheus.ErrorTimeout, Cause: errors.New("private-canary")}}
	p, err := worker.NewCollectionProcessor(f.repo, metrics, collectionSecretResolverFake{}, f.filter, worker.CollectionOptions{LokiConnector: logs, Now: func() time.Time { return now }, RetryDelay: func(int) time.Duration { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	job := f.job
	for i := 1; i <= 5; i++ {
		err = p.Process(ctx, job)
		if i == 5 {
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		if err == nil {
			t.Fatal("no bounded retry")
		}
		jobs, e := f.repo.ClaimInvestigationCollectionJobs(ctx, 1, time.Minute)
		if e != nil || len(jobs) != 1 {
			t.Fatal("reclaim", e)
		}
		job = jobs[0]
	}
	inputs, err := f.repo.GetCollectionDiagnosis(ctx, job.InvestigationID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = diagnosissnapshot.ReplayReport(ctx, job.InvestigationID, inputs); err != nil {
		t.Fatal(err)
	}
	if inputs.Snapshot.GapVersion != "v2" {
		t.Fatalf("gap projection version %q", inputs.Snapshot.GapVersion)
	}
	inputs.Snapshot.GapVersion = "unknown"
	if _, err = diagnosissnapshot.ReplayReport(ctx, job.InvestigationID, inputs); err == nil {
		t.Fatal("accepted an unknown recovery gap version")
	}
	inputs.Snapshot.GapVersion = "v2"
	report := inputs.Snapshot.Report
	const legacySummary = "No signal met the minimum proof requirements. The cause remains unresolved."
	original := report.Summary
	report.Summary = legacySummary
	if _, err = diagnosissnapshot.ReplayReport(ctx, job.InvestigationID, inputs); err == nil {
		t.Fatal("accepted removed deployment guidance")
	}
	report.Summary = original
	report.RecoveryGaps = slices.DeleteFunc(report.RecoveryGaps, func(code string) bool { return code == "no_deployment" })
	if _, err = diagnosissnapshot.ReplayReport(ctx, job.InvestigationID, inputs); err == nil {
		t.Fatal("accepted removed deployment gap")
	}
	report.Summary = legacySummary
	inputs.Snapshot.GapVersion = "v1"
	if _, err = diagnosissnapshot.ReplayReport(ctx, job.InvestigationID, inputs); err != nil {
		t.Fatal("v1 gap replay", err)
	}
	// Simulate a v1 report sealed before recovery gaps were added.
	inputs.Snapshot.Report.RecoveryGaps = nil
	if _, err = diagnosissnapshot.ReplayReport(ctx, job.InvestigationID, inputs); err == nil {
		t.Fatal("accepted removed recovery gaps")
	}
	inputs.Snapshot.GapVersion = ""
	if _, err = diagnosissnapshot.ReplayReport(ctx, job.InvestigationID, inputs); err != nil {
		t.Fatal("legacy replay", err)
	}
	var ok bool
	err = f.db.QueryRow(`SELECT confidence='INCONCLUSIVE' AND result_status='INSUFFICIENT_EVIDENCE'
 AND data_gaps ? 'no_deployment' AND data_gaps ? 'prometheus_missing' AND rule_report::text NOT LIKE '%private-canary%'
 AND (SELECT count(*) FROM evidence WHERE source_type='LOKI' AND completeness='COMPLETE')=1
 AND (SELECT count(*) FROM tool_calls WHERE status='FAILED' AND error_code='prometheus_timeout')=5
 AND (SELECT count(*) FROM evidence WHERE source_type='PROMETHEUS' AND completeness='MISSING')=1
 FROM reports WHERE investigation_id=$1`, job.InvestigationID).Scan(&ok)
	if err != nil || !ok || len(logs.calls) != 1 || len(metrics.calls) != 5 {
		t.Fatalf("partial report=%v err=%v logs=%d metrics=%d", ok, err, len(logs.calls), len(metrics.calls))
	}
}

func TestRecoveryRematchesNewDeployments(t *testing.T) {
	f := newAgentFixture(t)
	ctx := t.Context()
	id := f.job.InvestigationID
	if err := f.repo.FailCollection(ctx, f.job, "diagnosis_failed"); err != nil {
		t.Fatal(err)
	}
	// Two overlapping releases registered after initial alert ingestion.
	if _, err := f.db.Exec(`WITH versions AS (
 INSERT INTO releases(project_id,service_id,version,commit_sha)
 SELECT project_id,id,v,repeat('a',40) FROM services CROSS JOIN (VALUES ('v1'),('v2')) r(v)
 RETURNING *)
 INSERT INTO deployment_events(project_id,service_id,release_id,environment,source_system,idempotency_key,status,started_at,version,commit_sha)
 SELECT project_id,service_id,id,'prod','manual',version,'SUCCEEDED',now()-interval '2 minutes',version,commit_sha FROM versions`); err != nil {
		t.Fatal(err)
	}
	activity, err := f.repo.GetInvestigationActivity(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := f.repo.ControlInvestigation(ctx, id, store.InvestigationControl{Action: "retry", Version: activity.Version}, "operator", "retry-deployments", f.filter)
	if err != nil {
		t.Fatal(err)
	}
	var n, old, ambiguous int
	if err := f.db.QueryRow(`SELECT count(*) FILTER(WHERE investigation_id=$1),count(*) FILTER(WHERE investigation_id=$2),
 (SELECT count(*) FROM deployment_candidates WHERE match_status='AMBIGUOUS')
 FROM evidence WHERE source_type='DEPLOYMENT'`, fresh, id).Scan(&n, &old, &ambiguous); err != nil || n != 2 || old != 0 || ambiguous != 2 {
		t.Fatalf("deployments=%d historical=%d ambiguous=%d err=%v", n, old, ambiguous, err)
	}
	a, err := f.repo.GetInvestigationActivity(ctx, fresh)
	if err != nil || a.Control != "cancel" || a.Attempts != 0 || a.EvidenceTotal != 3 {
		t.Fatal(a, err)
	}
	if _, err := f.repo.ControlInvestigation(ctx, fresh, store.InvestigationControl{Action: "cancel", Version: a.Version}, "operator", "cancel-pending", f.filter); err != nil {
		t.Fatal(err)
	}
	if jobs, err := f.repo.ClaimInvestigationCollectionJobs(ctx, 1, time.Minute); err != nil || len(jobs) != 0 {
		t.Fatal("cancelled pending job claimed", err)
	}
}

func TestRecoveryControl(t *testing.T) {
	f := newAgentFixture(t)
	ctx := t.Context()
	old := store.WithAgentClaim(ctx, f.job)
	id := f.job.InvestigationID
	version, args, call, gap := f.startTool(t, old)
	if _, _, err := f.repo.PersistEvidence(store.WithAgentTool(old, call), gap); err != nil {
		t.Fatal(err)
	}
	control := func(action string, v int64) (string, error) {
		return f.repo.ControlInvestigation(ctx, id, store.InvestigationControl{Action: action, Version: v}, "operator", "control-test", f.filter)
	}
	if _, err := control("cancel", version-1); !errors.Is(err, store.ErrConflict) {
		t.Fatal("stale version", err)
	}
	if got, err := control("cancel", version); err != nil || got != id {
		t.Fatal(got, err)
	}
	if _, err := f.repo.StartAgentTool(old, "query_metric_template", args); !errors.Is(err, store.ErrConflict) {
		t.Fatal("stale start", err)
	}
	if err := f.repo.EndAgentTool(old, call, ""); !errors.Is(err, store.ErrConflict) {
		t.Fatal("stale result", err)
	}
	a, err := f.repo.GetInvestigationActivity(ctx, id)
	if err != nil || a.Failure != "agent_cancelled" || a.Control != "retry" || len(a.Calls) != 1 || a.Calls[0].Failure != "agent_cancelled" || len(a.Calls[0].Observations) != 1 {
		t.Fatal(a, err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, e := control("retry", version+1); results <- e }()
	}
	x, y := <-results, <-results
	if !(x == nil && errors.Is(y, store.ErrConflict) || y == nil && errors.Is(x, store.ErrConflict)) {
		t.Fatal("retry collision", x, y)
	}
	jobs, err := f.repo.ClaimInvestigationCollectionJobs(ctx, 2, time.Minute)
	if err != nil || len(jobs) != 1 || jobs[0].InvestigationID == id || jobs[0].AttemptCount != 1 {
		t.Fatal("wrong job", err)
	}
	a, err = f.repo.GetInvestigationActivity(ctx, id)
	if err != nil || a.Control != "" {
		t.Fatal("old attempt still actionable", err)
	}
	var ok bool
	err = f.db.QueryRow(`SELECT attempt=2 AND status='RECEIVED'
 AND (SELECT count(*) FROM audit_events WHERE object_type IN ('investigation_cancel','investigation_retry') AND actor='operator')=2
 AND (SELECT count(*) FROM evidence WHERE investigation_id=$1)=1
 AND (SELECT count(*) FROM evidence WHERE investigation_id=$2)=2
 FROM investigations WHERE id=$1`, jobs[0].InvestigationID, id).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("history or audit lost", err)
	}
}

func TestRecoveryRejectsResolvedAlertAndRollsBack(t *testing.T) {
	f := newAgentFixture(t)
	ctx := t.Context()
	id := f.job.InvestigationID
	a, err := f.repo.GetInvestigationActivity(ctx, id)
	if err != nil || a.Control != "cancel" {
		t.Fatal(a, err)
	}
	cancel := store.InvestigationControl{Action: "cancel", Version: a.Version}
	if _, err := f.repo.ControlInvestigation(ctx, id, cancel, "operator", "invalid request", f.filter); err == nil {
		t.Fatal("invalid audit accepted")
	}
	// An invalid audit actor fails the final INSERT, after the updates.
	if _, err := f.repo.ControlInvestigation(ctx, id, cancel, "", "cancel", f.filter); err == nil {
		t.Fatal("missing audit accepted")
	}
	if _, err := f.repo.RenewCollection(ctx, f.job, time.Minute); err != nil {
		t.Fatal("claim revoked on rejected request", err)
	}
	if _, err := f.repo.ControlInvestigation(ctx, id, cancel, "operator", "cancel", f.filter); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec("UPDATE alerts SET status='RESOLVED',ends_at=now()"); err != nil {
		t.Fatal(err)
	}
	a, err = f.repo.GetInvestigationActivity(ctx, id)
	if err != nil || a.Control != "" {
		t.Fatal(a, err)
	}
	if _, err := f.repo.ControlInvestigation(ctx, id, store.InvestigationControl{Action: "retry", Version: a.Version}, "operator", "retry", f.filter); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
}
