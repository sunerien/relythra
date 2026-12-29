package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/model"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

type overconfidentAdvisor struct{}

func (overconfidentAdvisor) Suggest(_ context.Context, req model.Request) ([]byte, error) {
	var input struct{ Options []diagnosis.Proposal }
	if err := json.Unmarshal(req.Input, &input); err != nil || len(input.Options) != 1 {
		return nil, fmt.Errorf("expected one option")
	}
	p := input.Options[0]
	p.Score, p.Confidence = 99, diagnosis.ConfidenceHigh
	return json.Marshal(map[string]any{"candidates": []diagnosis.Proposal{p}})
}

func TestPersistedQueryFailureCeiling(t *testing.T) {
	testConfigurationDependency(t, true)
}

func TestPersistedConfigurationDependencyChecks(t *testing.T) {
	testConfigurationDependency(t, false)
}

func testConfigurationDependency(t *testing.T, withTimeout bool) {
	db := openDiagnosisTestDB(t)
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	scope, err := repository.GetInvestigationContext(ctx, investigationID)
	if err != nil {
		t.Fatal(err)
	}
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 18, 2, 0, 0, 345600000, time.UTC)
	end := start.Add(10 * time.Minute)
	collected := end.Add(time.Minute)
	finished := start.Add(-time.Minute)
	event := store.DeploymentEvent{
		ID: "99999999-9999-4999-8999-999999999999", ProjectID: scope.Project.ID, ServiceID: serviceID, ReleaseID: "11111111-1111-4111-8111-111111111112",
		Environment: "prod", SourceSystem: "fixture", Status: "SUCCEEDED", StartedAt: finished.Add(-time.Minute), FinishedAt: &finished, Version: "v1",
		CommitSHA: "0123456789abcdef0123456789abcdef01234567", InstanceCount: 1, SourceReference: "https://deploy.example.test/release/1", SourceTimezone: "UTC", SourceTimeText: finished.Format(time.RFC3339Nano),
		EventVersion: 1, SourceConsistency: "MATCHED", SourceConflicts: json.RawMessage(`[]`)}
	persist := func(record evidence.Record, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		item, created, err := repository.PersistEvidence(ctx, record)
		if err != nil || !created {
			t.Fatalf("persist %s: created=%v err=%v", record.SourceType, created, err)
		}
		return item.ID
	}
	deployID := persist(store.DeploymentEvidence(ctx, event, store.DeploymentEvidenceContext{InvestigationID: investigationID, CollectedAt: collected}, filter))
	raw := "diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n"
	diff, err := filter.Untrusted(ctx, "github", raw, 65536)
	if err != nil {
		t.Fatal(err)
	}
	title := redact.UntrustedData{Trust: "untrusted_data", Source: "github", Content: "configuration update", OriginalBytes: 20}
	changeID := persist(evidence.FromGitHubResult(ctx, github.Result{
		CommitSHA: event.CommitSHA, DeploymentEventID: event.ID, AuthorDate: start.Add(-time.Hour), SourceReference: "https://github.com/example/service/commit/" + event.CommitSHA,
		Message: title, ResponseSHA256: strings.Repeat("b", 64), DiffSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), Diff: &diff,
		ChangedFiles: []github.ChangedFile{{Filename: ".env", Status: "modified", Patch: &diff}}, PullRequests: []github.PullRequest{{Number: 1, Title: title, State: "closed"}},
	}, evidence.GitHubEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: collected}, filter))

	const message = `configuration error: missing key "DB_HOST"`
	entry := loki.Entry{Labels: map[string]string{"project": "diagnosis", "env": "prod", "service": "checkout-api", "host": "private-node", "container": "private-app", "runtime_type": "docker-compose", "release": "v1"},
		Line: redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: message, OriginalBytes: len(message)}}
	logs := loki.Result{TemplateVersion: 1, Direction: "backward", Limit: 20, FirstPage: true, Start: start, End: end, SourceReference: "https://loki.example.test/loki/api/v1/query_range", Entries: []loki.Entry{entry, entry}}
	logs.Entries[0].Timestamp = start.Add(3 * time.Minute)
	logs.Entries[1].Timestamp = start.Add(time.Minute)
	ids := []string{deployID, changeID}
	for _, template := range []string{"loki.service.config_errors.v1", "loki.service.errors.v1"} {
		logs.TemplateID, logs.Query = template, "private_query_"+template
		item, created, err := repository.PersistLokiEvidence(ctx, logs, evidence.LokiEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: collected}, filter)
		if err != nil || !created {
			t.Fatalf("persist %s: created=%v err=%v", template, created, err)
		}
		ids = append(ids, item.ID)
	}
	probe := prometheus.Result{ReadinessScrapesChecked: true, TemplateID: "prometheus.service.readiness.v1", TemplateVersion: 1, Service: "checkout-api", Environment: "prod", QueryType: "range", Query: "private_probe", Unit: "boolean",
		Start: start.Round(time.Millisecond), End: end.Round(time.Millisecond), Step: 2 * time.Minute, SourceReference: "https://prometheus.example.test/graph",
		Series: []prometheus.Series{{Labels: map[string]string{"project": "diagnosis", "env": "prod", "service": "checkout-api", "host_id": "private-node", "container": "private-app", "runtime_type": "docker-compose", "release": "v1"}}}}
	for ts := probe.Start; !ts.After(probe.End); ts = ts.Add(probe.Step) {
		probe.Series[0].Samples = append(probe.Series[0].Samples, prometheus.Sample{Timestamp: ts, Value: 1})
	}
	saveProbe := func() string {
		t.Helper()
		item, created, err := repository.PersistPrometheusEvidence(ctx, probe, evidence.PrometheusEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: collected}, filter)
		if err != nil || !created {
			t.Fatalf("persist probe: created=%v err=%v", created, err)
		}
		return item.ID
	}
	ids = append(ids, saveProbe())
	slices.Sort(ids)
	withRuntime := false
	read := func(rule string) diagnosis.Candidate {
		t.Helper()
		response := serve(NewHandler(repository, discardLogger()), http.MethodGet, "/api/v1/investigations/"+investigationID+"/diagnosis")
		var envelope struct {
			Data investigationDiagnosis `json:"data"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil || envelope.Data.RuleSetVersion != diagnosis.RuleSetVersion {
			t.Fatalf("diagnosis %d: %s", response.Code, response.Body.String())
		}
		if !withRuntime && (len(envelope.Data.Candidates) != 1 || strings.Contains(response.Body.String(), "private-node")) {
			t.Fatal("unexpected configuration-only response")
		}
		// The registered host ID is public on Runtime candidates. It must
		// not leak into configuration details or the code conflict.
		for _, candidate := range envelope.Data.Candidates {
			if candidate.RuleID != diagnosis.RuleConfigurationErrorSignal && candidate.HostCodeConflict == nil {
				continue
			}
			var details any = candidate.HostCodeConflict
			if candidate.RuleID == diagnosis.RuleConfigurationErrorSignal {
				details = candidate
			}
			raw, err := json.Marshal(details)
			if err != nil || strings.Contains(string(raw), "private-node") {
				t.Fatal("configuration leaked host label")
			}
		}
		body := response.Body.String()
		for _, private := range []string{"private_", "docker-private.scope", "node:9100", "private-app", "DB_HOST", event.CommitSHA, "diff --git"} {
			if strings.Contains(body, private) {
				t.Fatalf("diagnosis leaked %q", private)
			}
		}
		for _, candidate := range envelope.Data.Candidates {
			if candidate.RuleID == rule {
				return candidate
			}
		}
		t.Fatalf("missing %s", rule)
		return diagnosis.Candidate{}
	}
	candidate := read(diagnosis.RuleConfigurationErrorSignal)
	if candidate.Confidence != diagnosis.ConfidenceHigh || candidate.TriggerChange != "" || !slices.Equal(candidate.SupportEvidenceIDs, ids) || candidate.Proof.IndependentSourceGroupCount != 3 {
		t.Fatalf("configuration proof: %+v", candidate.Proof)
	}
	if withTimeout {
		gap, err := evidence.FromCollectionFailure(ctx, evidence.CollectionGapInput{
			InvestigationID: investigationID, SourceType: "LOKI", EntityType: "SERVICE", EntityID: serviceID,
			TemplateID: "loki.service.slow_queries.v1", TemplateVersion: 1,
			ObservedStart: start, ObservedEnd: end, CollectedAt: collected, ReasonCode: evidence.CollectionFailureTimeout,
		}, filter)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := repository.PersistEvidence(ctx, gap); err != nil {
			t.Fatal(err)
		}
		live := read(diagnosis.RuleConfigurationErrorSignal)
		if live.Confidence != diagnosis.ConfidenceMedium || !slices.Equal(live.SupportEvidenceIDs, ids) {
			t.Fatalf("live grade=%s support=%v", live.Confidence, live.SupportEvidenceIDs)
		}
		page, err := repository.GetInvestigationTimeline(ctx, investigationID, store.InvestigationTimelineFilter{}, 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		analysis, err := diagnosissnapshot.Analyze(ctx, investigationID, scope, page)
		if err != nil {
			t.Fatal(err)
		}
		sealDiagnosisFixture(t, db, repository, investigationDiagnosis{
			InvestigationID: investigationID, EvidenceTotal: page.Total, EvidenceLimit: diagnosissnapshot.EvidenceLimit, AnalysisResult: analysis,
		})
		inputs, err := repository.GetCollectionDiagnosis(ctx, investigationID)
		if err != nil {
			t.Fatal(err)
		}
		result, err := diagnosissnapshot.ReplayCollection(ctx, investigationID, inputs)
		if err != nil {
			t.Fatal(err)
		}
		reviewed := diagnosissnapshot.Review(ctx, result, inputs.Items, model.Session{Model: "test-1", Client: overconfidentAdvisor{}}, false)
		if reviewed.ModelReview == nil || !slices.Contains(reviewed.ModelReview.Reasons, "confidence_capped") {
			t.Fatalf("review did not cap HIGH proposal: %+v", reviewed.ModelReview)
		}
		for _, report := range []*diagnosis.Report{inputs.Snapshot.Report, &reviewed} {
			if report == nil || len(report.Candidates) != 1 || report.Candidates[0].Confidence != diagnosis.ConfidenceMedium ||
				!strings.Contains(report.Candidates[0].Proof.Explanation, "loki.service.slow_queries.v1") || !slices.Contains(report.RecoveryGaps, "loki_missing") {
				t.Fatalf("missing capped grade or signal in report: %+v", report)
			}
		}
		// Replay an older manifest over identical inputs. Before the ceiling
		// was introduced the complete configuration proof was graded HIGH.
		inputs.Snapshot.Report, inputs.Snapshot.GapVersion, inputs.Snapshot.HypothesisVersion = nil, "", ""
		inputs.Snapshot.RuleSetVersion, inputs.Snapshot.ThresholdVersion = "v0.54.0", "v0.54.0"
		inputs.Snapshot.ProofPolicyVersion = "v1.16.0"
		old, err := diagnosissnapshot.ReplayReport(ctx, investigationID, inputs)
		if err != nil || len(old.Candidates) != 1 || old.Candidates[0].Confidence != diagnosis.ConfidenceHigh || old.Candidates[0].Hypothesis != nil {
			t.Fatalf("legacy replay lost the original grade: %v", err)
		}
		return
	}
	withRuntime = true
	clockID := persistCompetingHost(t, repository, filter, investigationID, serviceID, probe, 0)
	host := read(diagnosis.RuleHostResourcePressure)
	if host.Confidence != diagnosis.ConfidenceInconclusive || !slices.Equal(host.ContradictEvidenceIDs, []string{changeID}) || len(host.HostOOMWindows) != 1 ||
		host.Proof.IndependentSourceGroupCount != 1 || !slices.Contains(host.Proof.Reasons, "competing_deployed_configuration_change") {
		t.Fatalf("missing persisted code conflict: %+v", host.Proof)
	}
	conflict := host.HostCodeConflict
	if conflict == nil || conflict.ContainerID != host.HostOOMWindows[0].ContainerID || conflict.ServiceID != serviceID ||
		conflict.GitHubEvidenceID != changeID || conflict.ClockEvidenceID != clockID || conflict.RuleID != candidate.RuleID {
		t.Fatalf("unexpected link %+v", conflict)
	}
	if config := read(diagnosis.RuleConfigurationErrorSignal); config.Confidence != diagnosis.ConfidenceHigh || !slices.Equal(config.SupportEvidenceIDs, ids) {
		t.Fatal("configuration proof changed")
	}
	defer sealHighReport(t, db, repository, investigationID, diagnosis.ProofFaultConfiguration)()
	probe.Series[0].Samples[2].Value = 0
	saveProbe()
	if corrected := read(diagnosis.RuleConfigurationErrorSignal); corrected.Confidence != diagnosis.ConfidenceMedium || len(corrected.SupportEvidenceIDs) != 3 {
		t.Fatalf("ambiguous probes: %+v", corrected.Proof)
	}
	if corrected := read(diagnosis.RuleHostResourcePressure); corrected.Confidence != diagnosis.ConfidenceLow || len(corrected.ContradictEvidenceIDs) != 0 {
		t.Fatal("obsolete alternative retained")
	}
}

func persistCompetingHost(t *testing.T, repo *store.Postgres, filter *redact.Filter, id, serviceID string, probe prometheus.Result, pressureOffset int) string {
	t.Helper()
	ctx := context.Background()
	clock := probe
	clock.TemplateID, clock.Unit, clock.Query = "prometheus.service.clock_difference.v1", "seconds", "private_clock"
	clock.ReadinessScrapesChecked = false
	clock.Series = slices.Clone(probe.Series)
	clock.Series[0].Samples = slices.Clone(probe.Series[0].Samples)
	for i := range clock.Series[0].Samples {
		clock.Series[0].Samples[i].Value = 0.125
	}
	record, created, err := repo.PersistPrometheusEvidence(ctx, clock, evidence.PrometheusEvidenceContext{InvestigationID: id, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: probe.End}, filter)
	if err != nil || !created {
		t.Fatalf("persist clock: %v", err)
	}
	const host = "private-node"
	const raw = "/system.slice/docker-private.scope"
	collector, err := runtimeconnector.NewCollector(diagnosisRuntimeMetrics(func(q datasource.NormalizedQuery) prometheus.Result {
		labels := map[string]string{"host_id": host, "id": raw}
		if q.Service == "host" {
			labels = map[string]string{"host_id": host, "instance": "node:9100"}
		}
		points := slices.Clone(probe.Series[0].Samples)
		for i := range points {
			rise := min(max(i-pressureOffset, 0), 2)
			value := float64(rise + 1)
			if q.Service == "host" {
				value = .2 + float64(rise)
			}
			switch q.TemplateID {
			case "prometheus.runtime.host.memory_available.v1":
				value = float64(3-rise) * (1 << 30)
			case "prometheus.runtime.container.start_time.v1":
				value = float64(probe.Start.Add(-90 * time.Second).Unix())
			case "prometheus.runtime.container.oom_events.v1":
				value = 0
				if i == len(points)-1 {
					value = 1
				}
			}
			points[i].Value = value
		}
		return prometheus.Result{TemplateID: q.TemplateID, TemplateVersion: q.Version, Service: q.Service, Environment: q.Environment,
			QueryType: datasource.QueryTypeRange, Start: q.Start, End: q.End, Step: q.Step, HostScrapesChecked: q.Service == "host", SourceReference: "https://metrics.example.test/private", Series: []prometheus.Series{{Labels: labels, Samples: points}}}
	}), diagnosisRuntimeLogClient{result: loki.Result{SourceReference: "https://logs.example.test/private", Empty: true}})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
		Runtime: datasource.RuntimeDockerCompose, Service: probe.Service, Environment: probe.Environment, HostID: host, Start: probe.Start, End: probe.End, Step: probe.Step, MappingVersion: 1,
		ContainerMappings: []datasource.RuntimeContainerMapping{{HostID: host, CgroupID: raw, ReadinessBinding: &datasource.ReadinessBinding{Container: "private-app", Release: "v1"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.PersistRuntimeEvidence(ctx, batch, store.RuntimeEvidencePersistenceContext{InvestigationID: id, ServiceID: serviceID, CollectedAt: probe.End}, filter); err != nil {
		t.Fatal(err)
	}
	return record.ID
}
