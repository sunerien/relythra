package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/domain"
)

func TestCollectionJobsClaimLeaseRetryAndCompletion(t *testing.T) {
	db := openStoreTestDB(t)
	ctx := context.Background()
	fixture := insertStoreFixture(t, ctx, db, "collection-lease")
	repository := NewPostgres(db)
	filter := mustGrafanaEvidenceFilter(t)
	investigationIDs := make([]string, 0, 2)
	for _, fingerprint := range []string{"collection-lease-a", "collection-lease-b"} {
		input := fixtureAlertInput(fixture, fingerprint)
		input.ProjectSlug = "collection-lease"
		result, err := repository.IngestGrafanaAlerts(ctx, []GrafanaAlertInput{input}, fingerprint+"-request", filter)
		if err != nil {
			t.Fatalf("create queued investigation %s: %v", fingerprint, err)
		}
		investigationIDs = append(investigationIDs, result[0].InvestigationID)
	}

	first, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, 30*time.Second)
	if err != nil || len(first) != 1 {
		t.Fatalf("first claim jobs=%+v err=%v, want one job", first, err)
	}
	second, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, 30*time.Second)
	if err != nil || len(second) != 1 {
		t.Fatalf("second claim jobs=%+v err=%v, want one job", second, err)
	}
	if first[0].ID == second[0].ID || first[0].InvestigationID == second[0].InvestigationID {
		t.Fatalf("sequential consumers claimed same job: first=%+v second=%+v", first[0], second[0])
	}

	if _, err := db.ExecContext(ctx, `UPDATE investigation_collection_jobs SET locked_until=now()-interval '1 second' WHERE id=$1`, first[0].ID); err != nil {
		t.Fatalf("expire first lease: %v", err)
	}
	reclaimed, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, 30*time.Second)
	if err != nil || len(reclaimed) != 1 {
		t.Fatalf("reclaim expired job=%+v err=%v, want one job", reclaimed, err)
	}
	if reclaimed[0].ID != first[0].ID || reclaimed[0].AttemptCount != 2 || reclaimed[0].LeaseToken == first[0].LeaseToken {
		t.Fatalf("reclaimed job=%+v, want same job, attempt 2 and a fresh lease token", reclaimed[0])
	}
	if completed, err := repository.CompleteInvestigationCollectionJob(ctx, first[0].ID, first[0].LeaseToken); completed || err != nil {
		t.Fatalf("complete with stale lease token completed=%v err=%v, want no-op", completed, err)
	}

	done, err := repository.CompleteInvestigationCollectionJob(ctx, reclaimed[0].ID, reclaimed[0].LeaseToken)
	if err != nil || !done {
		t.Fatalf("complete reclaimed job done=%v err=%v", done, err)
	}
	if done, err := repository.CompleteInvestigationCollectionJob(ctx, reclaimed[0].ID, reclaimed[0].LeaseToken); err != nil || done {
		t.Fatalf("complete terminal job done=%v err=%v, want idempotent false", done, err)
	}

	retried, err := repository.RetryInvestigationCollectionJob(ctx, second[0].ID, second[0].LeaseToken, "source_timeout", 2*time.Hour)
	if err != nil || retried {
		t.Fatalf("retry job terminal=%v err=%v, want scheduled retry", retried, err)
	}
	var status, errorCode string
	var attempt int
	var availableAt, lockedUntil *time.Time
	if err := db.QueryRowContext(ctx, `
		SELECT status, attempt_count, last_error_code, available_at, locked_until
		FROM investigation_collection_jobs WHERE id=$1
	`, second[0].ID).Scan(&status, &attempt, &errorCode, &availableAt, &lockedUntil); err != nil {
		t.Fatalf("read retried job: %v", err)
	}
	if status != "PENDING" || attempt != 1 || errorCode != "source_timeout" || availableAt == nil || availableAt.Before(time.Now().UTC().Add(119*time.Minute)) || lockedUntil != nil {
		t.Fatalf("retried job status=%s attempt=%d error=%s available=%v locked=%v", status, attempt, errorCode, availableAt, lockedUntil)
	}
	if jobs, err := repository.ClaimInvestigationCollectionJobs(ctx, 10, 30*time.Second); err != nil || len(jobs) != 0 {
		t.Fatalf("claim before retry time jobs=%+v err=%v, want no jobs", jobs, err)
	}
}

func TestCollectionJobsConcurrentClaimsAndRetryExhaustion(t *testing.T) {
	db := openStoreTestDB(t)
	ctx := context.Background()
	fixture := insertStoreFixture(t, ctx, db, "collection-concurrent")
	repository := NewPostgres(db)
	filter := mustGrafanaEvidenceFilter(t)
	for index := range 6 {
		input := fixtureAlertInput(fixture, fmt.Sprintf("collection-concurrent-%d", index))
		input.ProjectSlug = "collection-concurrent"
		if _, err := repository.IngestGrafanaAlerts(ctx, []GrafanaAlertInput{input}, fmt.Sprintf("collection-concurrent-request-%d", index), filter); err != nil {
			t.Fatalf("create queued investigation %d: %v", index, err)
		}
	}

	const consumers = 6
	results := make(chan []InvestigationCollectionJob, consumers)
	errorsChannel := make(chan error, consumers)
	for range consumers {
		go func() {
			jobs, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, 30*time.Second)
			if err != nil {
				errorsChannel <- err
				return
			}
			results <- jobs
		}()
	}
	claimedIDs := map[string]struct{}{}
	for range consumers {
		select {
		case err := <-errorsChannel:
			t.Fatalf("concurrent claim: %v", err)
		case jobs := <-results:
			if len(jobs) != 1 {
				t.Fatalf("concurrent claim returned %d jobs, want 1", len(jobs))
			}
			if _, exists := claimedIDs[jobs[0].ID]; exists {
				t.Fatalf("job %s was claimed more than once", jobs[0].ID)
			}
			claimedIDs[jobs[0].ID] = struct{}{}
		}
	}

	var retryable InvestigationCollectionJob
	for id := range claimedIDs {
		var investigationID string
		var attempt int
		var leaseToken string
		if err := db.QueryRowContext(ctx, `SELECT investigation_id::text, attempt_count, lease_token::text FROM investigation_collection_jobs WHERE id=$1`, id).Scan(&investigationID, &attempt, &leaseToken); err != nil {
			t.Fatalf("read job claim: %v", err)
		}
		if attempt == 1 {
			retryable = InvestigationCollectionJob{ID: id, InvestigationID: investigationID, AttemptCount: attempt, LeaseToken: leaseToken}
			break
		}
	}
	for attempt := 1; attempt < CollectionJobMaxAttempts; attempt++ {
		if retryable.ID == "" {
			t.Fatal("could not find initial claim for retry exhaustion")
		}
		terminal, err := repository.RetryInvestigationCollectionJob(ctx, retryable.ID, retryable.LeaseToken, "source_unavailable", time.Microsecond)
		if err != nil || terminal {
			t.Fatalf("retry attempt %d terminal=%v err=%v, want retry", attempt, terminal, err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE investigation_collection_jobs SET available_at=now()-interval '1 second' WHERE id=$1`, retryable.ID); err != nil {
			t.Fatalf("make retry available: %v", err)
		}
		jobs, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, time.Second)
		if err != nil || len(jobs) != 1 || jobs[0].ID != retryable.ID || jobs[0].AttemptCount != attempt+1 {
			t.Fatalf("claim attempt %d jobs=%+v err=%v", attempt+1, jobs, err)
		}
		retryable = jobs[0]
	}
	terminal, err := repository.RetryInvestigationCollectionJob(ctx, retryable.ID, retryable.LeaseToken, "source_unavailable", 0)
	if err != nil || !terminal {
		t.Fatalf("exhaust retries terminal=%v err=%v, want terminal", terminal, err)
	}
	var status string
	var token *string
	if err := db.QueryRowContext(ctx, `SELECT status, lease_token::text FROM investigation_collection_jobs WHERE id=$1`, retryable.ID).Scan(&status, &token); err != nil {
		t.Fatalf("read exhausted job: %v", err)
	}
	if status != "FAILED" || token != nil {
		t.Fatalf("exhausted job status=%q lease_token=%v, want FAILED and no token", status, token)
	}
	failedContext, err := repository.GetInvestigationContext(ctx, retryable.InvestigationID)
	if err != nil || failedContext.Status != "FAILED" || failedContext.CompletedAt == nil {
		t.Fatalf("exhausted Investigation=%+v err=%v, want terminal FAILED", failedContext, err)
	}

	crashed := fixtureAlertInput(fixture, "collection-concurrent-crashed")
	crashed.ProjectSlug = "collection-concurrent"
	created, err := repository.IngestGrafanaAlerts(ctx, []GrafanaAlertInput{crashed}, "collection-concurrent-crashed-request", filter)
	if err != nil {
		t.Fatalf("create investigation for crashed-worker lease: %v", err)
	}
	var crashedJobID string
	if err := db.QueryRowContext(ctx, `SELECT id::text FROM investigation_collection_jobs WHERE investigation_id=$1`, created[0].InvestigationID).Scan(&crashedJobID); err != nil {
		t.Fatalf("read crashed-worker job: %v", err)
	}
	for attempt := 1; attempt <= CollectionJobMaxAttempts; attempt++ {
		jobs, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, time.Second)
		if err != nil || len(jobs) != 1 || jobs[0].ID != crashedJobID || jobs[0].AttemptCount != attempt {
			t.Fatalf("claim crashed-worker attempt %d jobs=%+v err=%v", attempt, jobs, err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE investigation_collection_jobs SET locked_until=now()-interval '1 second' WHERE id=$1`, crashedJobID); err != nil {
			t.Fatalf("expire crashed-worker attempt %d lease: %v", attempt, err)
		}
	}
	if jobs, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, time.Second); err != nil || len(jobs) != 0 {
		t.Fatalf("claim after crash retry exhaustion jobs=%+v err=%v, want no jobs", jobs, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT status, lease_token::text FROM investigation_collection_jobs WHERE id=$1`, crashedJobID).Scan(&status, &token); err != nil {
		t.Fatalf("read crashed-worker exhausted job: %v", err)
	}
	if status != "FAILED" || token != nil {
		t.Fatalf("crashed-worker exhausted job status=%q lease_token=%v, want FAILED and no token", status, token)
	}
	crashedContext, err := repository.GetInvestigationContext(ctx, created[0].InvestigationID)
	if err != nil || crashedContext.Status != domain.InvestigationFailed || crashedContext.CompletedAt == nil {
		t.Fatalf("crashed-worker exhausted Investigation=%+v err=%v, want terminal FAILED", crashedContext, err)
	}
}

func TestFinishInvestigationCollectionJobAtomicallySetsTerminalStatus(t *testing.T) {
	db := openStoreTestDB(t)
	ctx := context.Background()
	fixture := insertStoreFixture(t, ctx, db, "collection-terminal")
	repository := NewPostgres(db)
	input := fixtureAlertInput(fixture, "collection-terminal-alert")
	input.ProjectSlug = "collection-terminal"
	filter := mustGrafanaEvidenceFilter(t)
	created, err := repository.IngestGrafanaAlerts(ctx, []GrafanaAlertInput{input}, "collection-terminal-request", filter)
	if err != nil || len(created) != 1 {
		t.Fatalf("create investigation=%+v err=%v", created, err)
	}
	investigation, err := repository.GetInvestigationContext(ctx, created[0].InvestigationID)
	if err != nil {
		t.Fatalf("read investigation: %v", err)
	}
	for _, status := range []domain.InvestigationStatus{
		domain.InvestigationMatched,
		domain.InvestigationCollecting,
		domain.InvestigationHypothesizing,
		domain.InvestigationVerifying,
	} {
		updated, err := repository.TransitionInvestigation(ctx, investigation.InvestigationID, investigation.Version, status)
		if err != nil {
			t.Fatalf("transition to %s: %v", status, err)
		}
		investigation.Status, investigation.Version = updated.Status, updated.Version
	}
	jobs, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, 30*time.Second)
	if err != nil || len(jobs) != 1 || jobs[0].InvestigationID != investigation.InvestigationID {
		t.Fatalf("claim collection job=%+v err=%v", jobs, err)
	}
	job := jobs[0]
	snapshot := testCollectionDiagnosis(t, repository, investigation)
	finish := func(token string, version int64, input *CollectionDiagnosis) (bool, error) {
		return repository.FinishInvestigationCollectionJob(ctx, job.ID, token, version, domain.InvestigationCompleted, input)
	}
	if ok, err := finish(job.ID, investigation.Version, snapshot); err != nil || ok {
		t.Fatalf("stale lease=%v err=%v", ok, err)
	}
	if ok, err := finish(job.LeaseToken, investigation.Version-1, snapshot); !errors.Is(err, ErrConflict) || ok {
		t.Fatalf("stale version=%v err=%v", ok, err)
	}
	if ok, err := finish(job.LeaseToken, investigation.Version, nil); !errors.Is(err, ErrInvalidInput) || ok {
		t.Fatalf("nil snapshot=%v err=%v", ok, err)
	}
	if len(snapshot.InputEvidence) == 0 {
		t.Fatal("expected immutable Grafana evidence")
	}
	foreign := fixtureAlertInput(fixture, "other-terminal-alert")
	foreign.ProjectSlug = input.ProjectSlug
	other, err := repository.IngestGrafanaAlerts(ctx, []GrafanaAlertInput{foreign}, "other-terminal-request", filter)
	if err != nil || len(other) != 1 || other[0].InvestigationID == investigation.InvestigationID {
		t.Fatalf("second investigation: %v", err)
	}
	var foreignID string
	if err := db.QueryRowContext(ctx, `SELECT id::text FROM evidence WHERE investigation_id=$1 LIMIT 1`, other[0].InvestigationID).Scan(&foreignID); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*CollectionDiagnosis){
		"wrong source mapping": func(d *CollectionDiagnosis) {
			d.InputEvidence[0].SourceMappingType = "PROMETHEUS"
			d.InputEvidence[0].SourceMappingVersion = 1
		},
		"wrong service":    func(d *CollectionDiagnosis) { d.ServiceSlug = "other-service" },
		"wrong mapping":    func(d *CollectionDiagnosis) { d.InputEvidence[0].RuntimeMappingVersion = 7 },
		"foreign evidence": func(d *CollectionDiagnosis) { d.InputEvidence[0].EvidenceID = foreignID },
	} {
		bad := *snapshot
		copyReport := *snapshot.Report
		bad.Report = &copyReport
		bad.InputEvidence = slices.Clone(snapshot.InputEvidence)
		mutate(&bad)
		bad.Report.InputEvidence = bad.InputEvidence
		if ok, err := finish(job.LeaseToken, investigation.Version, &bad); err == nil || ok {
			t.Fatalf("%s accepted", name)
		}
		current, err := repository.GetInvestigationContext(ctx, investigation.InvestigationID)
		if err != nil || current.Status != domain.InvestigationVerifying || current.Version != investigation.Version || current.CompletedAt != nil {
			t.Fatalf("%s left partial terminal state: %+v err=%v", name, current, err)
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM reports WHERE investigation_id=$1", investigation.InvestigationID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("orphan report: %d, %v", count, err)
	}
	incomplete := *snapshot
	incomplete.Report = nil
	if ok, err := finish(job.LeaseToken, investigation.Version, &incomplete); ok || !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("accepted a new completion without report: %v", err)
	}
	// A later append must not silently enter the already analyzed manifest.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO evidence (investigation_id,source_type,entity_type,observed_start,observed_end,
			completeness,independence_group,content_hash)
		VALUES ($1,'SYSTEM','SERVICE',now(),now(),'MISSING','late',repeat('b',64))`, investigation.InvestigationID); err != nil {
		t.Fatal(err)
	}
	completed, err := finish(job.LeaseToken, investigation.Version, snapshot)
	if err != nil || !completed {
		t.Fatalf("finish collection completed=%v err=%v", completed, err)
	}
	result, err := repository.GetInvestigationContext(ctx, investigation.InvestigationID)
	if err != nil || result.Status != domain.InvestigationCompleted || result.CompletedAt == nil {
		t.Fatalf("terminal Investigation=%+v err=%v", result, err)
	}
	var status string
	var raw []byte
	if err := db.QueryRowContext(ctx, `SELECT status,diagnosis_snapshot FROM investigation_collection_jobs WHERE id=$1`, job.ID).Scan(&status, &raw); err != nil || status != "COMPLETED" {
		t.Fatalf("job status=%s err=%v", status, err)
	}
	var got CollectionDiagnosis
	manifest := *snapshot
	manifest.Report = nil
	manifest.GapVersion = "v2"
	if err := json.Unmarshal(raw, &got); err != nil || !reflect.DeepEqual(&got, &manifest) {
		t.Fatalf("snapshot=%s err=%v", raw, err)
	}
	if ok, err := finish(job.LeaseToken, investigation.Version, snapshot); err != nil || ok {
		t.Fatalf("duplicate finish=%v err=%v", ok, err)
	}
	for _, query := range []string{
		`UPDATE investigation_collection_jobs SET diagnosis_snapshot=NULL WHERE id=$1`,
		`DELETE FROM investigation_collection_jobs WHERE id=$1`,
	} {
		if _, err := db.ExecContext(ctx, query, job.ID); err == nil || !strings.Contains(err.Error(), "immutable") {
			t.Fatalf("history guard=%v", err)
		}
	}
	if err := goose.DownToContext(ctx, db, ".", 16); err == nil || !strings.Contains(err.Error(), "cannot discard recorded deployment matching windows") {
		t.Fatalf("deployment match downgrade protection: %v", err)
	}
	// Remove only this fixture's projections to exercise the older report guard.
	if _, err := db.ExecContext(ctx, `DELETE FROM investigation_deployment_matches WHERE investigation_id IN ($1,$2)`, investigation.InvestigationID, other[0].InvestigationID); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, db, ".", 14); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownContext(ctx, db, "."); err == nil || !strings.Contains(err.Error(), "immutable rule reports") {
		t.Fatalf("downgrade guard=%v", err)
	}
}

func TestCollectionDiagnosisRejectsPartialInputLists(t *testing.T) {
	d := &CollectionDiagnosis{
		Status: diagnosis.StatusInconclusive, RuleSetVersion: diagnosis.RuleSetVersion,
		ThresholdVersion: diagnosis.RuleSetVersion, ProofPolicyVersion: diagnosis.ProofPolicyVersion,
		InputEvidence: []diagnosis.InputEvidence{},
	}
	valid := func() bool { return d.validFor(domain.InvestigationInsufficientEvidence) }
	if !valid() || d.validFor(domain.InvestigationCompleted) {
		t.Fatal("empty input requires inconclusive status")
	}
	previous := *d
	previous.RuleSetVersion, previous.ThresholdVersion = "v0.54.0", "v0.54.0"
	previous.ProofPolicyVersion = "v1.16.0"
	if previous.validFor(domain.InvestigationInsufficientEvidence) {
		t.Fatal("new jobs must not seal an older ruleset")
	}
	d.EvidenceTotal = 101
	if valid() {
		t.Fatal("accepted incomplete list")
	}
	d.EvidenceTruncated = true
	if !valid() {
		t.Fatal("rejected skipped analysis")
	}
	ref := diagnosis.InputEvidence{EvidenceID: "543210ab-1234-4567-8123-123456789012"}
	d.InputEvidence = []diagnosis.InputEvidence{ref}
	if valid() {
		t.Fatal("accepted truncated page as input")
	}
	d.EvidenceTruncated = false
	d.EvidenceTotal = 2
	d.InputEvidence = append(d.InputEvidence, ref)
	if valid() {
		t.Fatal("accepted duplicate input")
	}
}

func testCollectionDiagnosis(t *testing.T, repository *Postgres, inv InvestigationContext) *CollectionDiagnosis {
	t.Helper()
	timeline, err := repository.GetInvestigationTimeline(context.Background(), inv.InvestigationID, InvestigationTimelineFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	refs := make([]diagnosis.InputEvidence, len(timeline.Items))
	for i, item := range timeline.Items {
		refs[i].EvidenceID = item.ID
	}
	slices.SortFunc(refs, func(a, b diagnosis.InputEvidence) int { return strings.Compare(a.EvidenceID, b.EvidenceID) })
	report := &diagnosis.Report{
		ReportVersion: "v1", InvestigationID: inv.InvestigationID,
		RuleSetVersion: diagnosis.RuleSetVersion, ThresholdVersion: diagnosis.RuleSetVersion, ProofPolicyVersion: diagnosis.ProofPolicyVersion,
		AnalysisStatus: diagnosis.StatusCandidatesFound, Status: diagnosis.StatusInconclusive, SignalTotal: 1, Summary: "Unrated fixture signal",
		EvidenceLimit: CollectionDiagnosisEvidenceLimit, EvidenceTotal: timeline.Total, InputEvidence: refs,
	}
	for _, item := range timeline.Items {
		report.Timeline = append(report.Timeline, diagnosis.ReportObservation{EvidenceID: item.ID, SourceType: item.SourceType, ObservedStart: item.ObservedStart.UTC(), ObservedEnd: item.ObservedEnd.UTC(), Completeness: item.Completeness})
	}
	return &CollectionDiagnosis{
		Report:          report,
		InvestigationID: inv.InvestigationID, ProjectID: inv.Project.ID, ProjectSlug: inv.Project.Slug,
		ServiceID: inv.Service.ID, ServiceSlug: inv.Service.Slug, Environment: *inv.Environment,
		RuleSetVersion: diagnosis.RuleSetVersion, ThresholdVersion: diagnosis.RuleSetVersion, ProofPolicyVersion: diagnosis.ProofPolicyVersion,
		Status: diagnosis.StatusCandidatesFound, EvidenceTotal: timeline.Total, InputEvidence: refs,
	}
}
