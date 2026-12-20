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
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

func TestPersistedSlowQueryChange(t *testing.T) {
	t.Run("ready", func(t *testing.T) { runPersistedSlowQueryChange(t, true, noHostControls) })
	t.Run("failed", func(t *testing.T) { runPersistedSlowQueryChange(t, false, noHostControls) })
}

func TestPersistedSlowQueryControls(t *testing.T) {
	t.Run("complete", func(t *testing.T) { runPersistedSlowQueryChange(t, true, verifiedHostControls) })
	t.Run("failed probe", func(t *testing.T) { runPersistedSlowQueryChange(t, false, verifiedHostControls) })
	t.Run("runtime gaps", func(t *testing.T) { runPersistedSlowQueryChange(t, true, uncheckedHostControls) })
}

type hostControlScenario int

const (
	noHostControls hostControlScenario = iota
	verifiedHostControls
	uncheckedHostControls
)

func runPersistedSlowQueryChange(t *testing.T, ready bool, controls hostControlScenario) {
	t.Helper()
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
	start := time.Date(2026, 11, 18, 2, 0, 0, 345000000, time.UTC)
	end := start.Add(2 * time.Minute)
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
	saveDeployment := func() string {
		return persist(store.DeploymentEvidence(ctx, event, store.DeploymentEvidenceContext{InvestigationID: investigationID, CollectedAt: end}, filter))
	}
	ids := []string{saveDeployment()}
	const path = "internal/demo/queries/stock.sql"
	const statement = "SELECT quantity FROM demo_stock WHERE sku = 'demo-sku' AND schema_version = 1"
	const patch = "@@ -1 +1 @@\n-SELECT quantity FROM demo_stock WHERE sku = 'demo-sku'\n+" + statement
	raw := fmt.Sprintf("diff --git a/%s b/%s\nindex 0a3b42a..e3e3497 100644\n--- a/%s\n+++ b/%s\n%s\n", path, path, path, path, patch)
	text := func(source, body string) *redact.UntrustedData {
		t.Helper()
		data, err := filter.Untrusted(ctx, source, body, 65536)
		if err != nil {
			t.Fatal(err)
		}
		return &data
	}
	title := *text("github", "private change")
	ids = append(ids, persist(evidence.FromGitHubResult(ctx, github.Result{
		CommitSHA: event.CommitSHA, DeploymentEventID: event.ID, AuthorDate: start.Add(-time.Hour), SourceReference: "https://github.com/example/service/commit/" + event.CommitSHA,
		Message: title, ResponseSHA256: strings.Repeat("b", 64), DiffSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), Diff: text("github", raw),
		ChangedFiles: []github.ChangedFile{{Filename: path, Status: "modified", Patch: text("github", patch), Additions: 1, Deletions: 1, Changes: 2}},
		PullRequests: []github.PullRequest{{Number: 1, Title: title, State: "closed"}},
	}, evidence.GitHubEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter)))

	fingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte(path+"\n"+statement+"\n")))
	line := fmt.Sprintf(`{"msg":"slow query observed","operation":"SELECT","duration_ms":200,"success":true,"release":"v1","host":"private-node","container":"private-app","runtime_type":"docker-compose","query_sha256":"%s"}`, fingerprint)
	logs := loki.Result{TemplateID: "loki.service.slow_queries.v1", TemplateVersion: 1, Query: "private query", Direction: "backward", Limit: 20, FirstPage: true, Start: start, End: end,
		SourceReference: "https://loki.example.test/loki/api/v1/query_range", Entries: []loki.Entry{{Timestamp: start.Add(time.Minute), Labels: map[string]string{
			"project": "diagnosis", "service": "checkout-api", "env": "prod", "release": "v1", "host": "private-node", "container": "private-app", "runtime_type": "docker-compose"}, Line: *text("loki", line)}}}
	ids = append(ids, persist(evidence.FromLokiResult(ctx, logs, evidence.LokiEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter)))
	for template, labels := range map[string]map[string]string{
		"prometheus.database.query_latency.v1": {"operation": "SELECT"},
		"prometheus.service.latency.v1":        {"route": "/stock"},
	} {
		metric := prometheus.Result{TemplateID: template, TemplateVersion: 1, Service: "checkout-api", Environment: "prod", QueryType: "range", Query: "private " + template, Unit: "seconds", Start: start, End: end, Step: time.Minute,
			SourceReference: "https://prometheus.example.test/graph", Series: []prometheus.Series{{Labels: labels, Samples: []prometheus.Sample{{Timestamp: start, Value: .1}, {Timestamp: start.Add(time.Minute), Value: .2}, {Timestamp: end, Value: .3}}}}}
		ids = append(ids, persist(evidence.FromPrometheusResult(ctx, metric, evidence.PrometheusEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter)))
	}
	read := func() diagnosis.Candidate {
		t.Helper()
		response := serve(NewHandler(repository, discardLogger()), http.MethodGet, "/api/v1/investigations/"+investigationID+"/diagnosis")
		var body struct {
			Data investigationDiagnosis `json:"data"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body.Data.Candidates) != 1 {
			t.Fatalf("diagnosis: %d %s", response.Code, response.Body.String())
		}
		for _, private := range []string{fingerprint, path, "demo_stock", event.CommitSHA, "diff --git", "private ", "private-node", "private-app"} {
			if strings.Contains(response.Body.String(), private) {
				t.Fatalf("diagnosis leaked %q", private)
			}
		}
		return body.Data.Candidates[0]
	}
	slices.Sort(ids)
	c := read()
	if c.Proof == nil || c.Confidence != diagnosis.ConfidenceMedium || !slices.Equal(c.SupportEvidenceIDs, ids) || !slices.Equal(c.Proof.IndependentSourceGroups, []string{"deployment", "loki", "prometheus"}) ||
		!slices.Contains(c.Proof.Reasons, "deployed_query_change_matched") || c.TriggerChange != "" {
		t.Fatalf("deployment proof=%+v", c.Proof)
	}
	probe := prometheus.Result{
		TemplateID: "prometheus.service.readiness.v1", TemplateVersion: 1, Service: "checkout-api", Environment: "prod",
		QueryType: "range", Query: "private probes", Unit: "boolean", Start: start, End: end, Step: time.Minute,
		SourceReference: "https://prometheus.example.test/graph", Series: []prometheus.Series{{
			Labels:  map[string]string{"project": "diagnosis", "service": "checkout-api", "env": "prod", "release": "v1", "host_id": "private-node", "container": "private-app", "runtime_type": "docker-compose"},
			Samples: []prometheus.Sample{{Timestamp: start, Value: 1}, {Timestamp: start.Add(time.Minute), Value: 1}, {Timestamp: end, Value: 1}},
		}},
	}
	saveProbe := func() string {
		t.Helper()
		return persist(evidence.FromPrometheusResult(ctx, probe, evidence.PrometheusEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter))
	}
	if !ready {
		probe.Series[0].Samples[1].Value = 0
	}
	probeID := saveProbe()
	checked := read()
	wantSupport := slices.Clone(ids)
	var wantCounter []string
	if ready {
		wantSupport = append(wantSupport, probeID)
		slices.Sort(wantSupport)
	} else {
		wantCounter = []string{probeID}
	}
	if checked.Proof == nil || checked.Proof.PolicyVersion != diagnosis.ProofPolicyVersion || checked.Confidence != diagnosis.ConfidenceMedium ||
		!slices.Equal(checked.SupportEvidenceIDs, wantSupport) || !slices.Equal(checked.ContradictEvidenceIDs, wantCounter) ||
		checked.Proof.IndependentSourceGroupCount != 3 || !slices.Contains(checked.Proof.Reasons, "deployed_query_change_matched") ||
		slices.Contains(checked.Proof.Reasons, "significant_contradiction") == ready {
		t.Fatalf("probe references: %+v", checked.Proof)
	}
	if controls != noHostControls {
		// Run the real Runtime collector against controlled metric and log responses.
		samples := func(v float64) []prometheus.Sample {
			return []prometheus.Sample{{Timestamp: start, Value: v}, {Timestamp: start.Add(time.Minute), Value: v}, {Timestamp: end, Value: v}}
		}
		collector, err := runtimeconnector.NewCollector(diagnosisRuntimeMetrics(func(q datasource.NormalizedQuery) prometheus.Result {
			values := map[string]float64{"prometheus.runtime.host.cpu.v1": .2, "prometheus.runtime.host.load.v1": .3, "prometheus.runtime.host.memory_available.v1": 2 << 30}
			v, ok := values[q.TemplateID]
			if !ok {
				return prometheus.Result{Empty: true}
			}
			return prometheus.Result{TemplateID: q.TemplateID, TemplateVersion: q.Version, Service: q.Service, Environment: q.Environment, QueryType: datasource.QueryTypeRange,
				Start: q.Start, End: q.End, Step: q.Step, HostScrapesChecked: controls == verifiedHostControls, SourceReference: "https://metrics.example.test/graph",
				Series: []prometheus.Series{{Labels: map[string]string{"host_id": "private-node", "instance": "node:9100"}, Samples: samples(v)}}}
		}), diagnosisRuntimeLogClient{result: loki.Result{SourceReference: "https://logs.example.test/query_range"}})
		if err != nil {
			t.Fatal(err)
		}
		batch, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
			Runtime: datasource.RuntimeDockerCompose, Service: "checkout-api", Environment: "prod", HostID: "private-node", MappingVersion: 1, Start: start, End: end, Step: time.Minute,
		})
		if err != nil || !batch.Partial || batch.CompleteHostGrid(end) != (controls == verifiedHostControls) {
			t.Fatalf("unexpected Runtime coverage %v, %v", batch.Gaps, err)
		}
		records, _, err := repository.PersistRuntimeEvidence(ctx, batch, store.RuntimeEvidencePersistenceContext{InvestigationID: investigationID, ServiceID: serviceID, CollectedAt: end}, filter)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range records {
			if strings.HasPrefix(item.IndependenceGroup, "prometheus:prometheus.runtime.host.") {
				wantSupport = append(wantSupport, item.ID)
			}
		}
		save := func(template, unit string, value float64) string {
			t.Helper()
			metric := probe
			metric.TemplateID, metric.Unit, metric.Query = template, unit, "private "+template
			labels := probe.Series[0].Labels
			if unit == "requests_per_second" {
				labels = map[string]string{"route": "/stock"}
			}
			metric.Series = []prometheus.Series{{Labels: labels, Samples: samples(value)}}
			return persist(evidence.FromPrometheusResult(ctx, metric, evidence.PrometheusEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter))
		}
		wantSupport = append(wantSupport, save("prometheus.service.request_rate.v1", "requests_per_second", 12))
		for _, kind := range []string{"pool", "lock", "io"} {
			wantSupport = append(wantSupport, save("prometheus.database."+kind+"_waits.v1", "waits", 2))
		}
		wantSupport = append(wantSupport, save("prometheus.database.cpu_pressure.v1", "percent", .25))
		if before := read(); before.Confidence != diagnosis.ConfidenceMedium || slices.Contains(before.Proof.Reasons, "sampled_slow_query_resource_controls") {
			t.Fatalf("incomplete controls: %+v", before.Proof)
		}
		wantSupport = append(wantSupport, save("prometheus.database.io_pressure.v1", "percent", 0))
		slices.Sort(wantSupport)
		want := diagnosis.ConfidenceMedium
		if ready {
			want = diagnosis.ConfidenceHigh
		}
		full := read()
		if controls == uncheckedHostControls {
			if full.Confidence != diagnosis.ConfidenceMedium || !slices.Equal(full.SupportEvidenceIDs, checked.SupportEvidenceIDs) || slices.Contains(full.Proof.Reasons, "sampled_slow_query_resource_controls") {
				t.Fatalf("partial host controls: %+v", full.Proof)
			}
			return
		}
		if len(wantSupport)+len(wantCounter) != 15 || full.Confidence != want || full.Proof.Confidence != want || !slices.Equal(full.SupportEvidenceIDs, wantSupport) ||
			!slices.Equal(full.Proof.SupportEvidenceIDs, wantSupport) || !slices.Equal(full.ContradictEvidenceIDs, wantCounter) ||
			!slices.Equal(full.Proof.IndependentSourceGroups, []string{"deployment", "loki", "prometheus"}) ||
			!slices.Contains(full.Proof.Reasons, "sampled_slow_query_resource_controls") || full.TriggerChange != "" {
			t.Fatalf("complete controls: %+v", full.Proof)
		}
		save("prometheus.database.io_pressure.v1", "percent", 12)
		if ambiguous := read(); ambiguous.Confidence != diagnosis.ConfidenceMedium || slices.Contains(ambiguous.Proof.Reasons, "sampled_slow_query_resource_controls") ||
			!slices.Equal(ambiguous.SupportEvidenceIDs, checked.SupportEvidenceIDs) {
			t.Fatalf("conflicting pressure snapshot: %+v", ambiguous.Proof)
		}
		return
	}
	// A second snapshot cannot be used to choose a more favorable verdict.
	probe.Series[0].Samples[1].Value = 1 - probe.Series[0].Samples[1].Value
	saveProbe()
	if ambiguous := read(); !slices.Equal(ambiguous.SupportEvidenceIDs, ids) || len(ambiguous.ContradictEvidenceIDs) != 0 {
		t.Fatalf("ambiguous probes: %+v", ambiguous.Proof)
	}
	pool := probe
	pool.TemplateID = "prometheus.database.pool_waits.v1"
	pool.Unit = "waits"
	pool.Query = "private pool waits"
	pool.Series = slices.Clone(probe.Series)
	pool.Series[0].Samples = []prometheus.Sample{{Timestamp: start, Value: 2}, {Timestamp: start.Add(time.Minute), Value: 3}, {Timestamp: end, Value: 5}}
	poolID := persist(evidence.FromPrometheusResult(ctx, pool, evidence.PrometheusEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter))
	if waits := read(); !slices.Equal(waits.SupportEvidenceIDs, ids) || !slices.Equal(waits.ContradictEvidenceIDs, []string{poolID}) ||
		!slices.Contains(waits.Proof.Reasons, "concurrent_database_pool_waits") || waits.Proof.IndependentSourceGroupCount != 3 {
		t.Fatalf("pool contention: %+v", waits.Proof)
	}
	locks := pool
	locks.TemplateID = "prometheus.database.lock_waits.v1"
	locks.Query = "private lock waits"
	lockID := persist(evidence.FromPrometheusResult(ctx, locks, evidence.PrometheusEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter))
	counters := []string{poolID, lockID}
	slices.Sort(counters)
	if both := read(); !slices.Equal(both.SupportEvidenceIDs, ids) || !slices.Equal(both.ContradictEvidenceIDs, counters) ||
		!slices.Contains(both.Proof.Reasons, "concurrent_database_lock_waits") || !slices.Contains(both.Proof.Reasons, "concurrent_database_pool_waits") || both.Proof.IndependentSourceGroupCount != 3 {
		t.Fatalf("concurrent pool and database lock waits: %+v", both.Proof)
	}
	ioWaits := pool
	ioWaits.TemplateID = "prometheus.database.io_waits.v1"
	ioWaits.Query = "private I/O waits"
	saveIO := func() string {
		t.Helper()
		return persist(evidence.FromPrometheusResult(ctx, ioWaits, evidence.PrometheusEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter))
	}
	allIDs := append(slices.Clone(counters), saveIO())
	slices.Sort(allIDs)
	if all := read(); !slices.Equal(all.SupportEvidenceIDs, ids) || !slices.Equal(all.ContradictEvidenceIDs, allIDs) ||
		!slices.Contains(all.Proof.Reasons, "concurrent_database_io_waits") || all.Proof.IndependentSourceGroupCount != 3 {
		t.Fatalf("concurrent waits: %+v", all.Proof)
	}
	// A conflicting I/O snapshot must only withdraw the I/O citation.
	ioWaits.Series = []prometheus.Series{{Labels: pool.Series[0].Labels, Samples: slices.Clone(pool.Series[0].Samples)}}
	ioWaits.Series[0].Samples[1].Value = 2
	saveIO()
	if conflict := read(); !slices.Equal(conflict.ContradictEvidenceIDs, counters) || slices.Contains(conflict.Proof.Reasons, "concurrent_database_io_waits") {
		t.Fatalf("ambiguous I/O waits: %+v", conflict.Proof)
	}
	for _, resource := range []string{"cpu", "io"} {
		pressure := pool
		pressure.TemplateID = "prometheus.database." + resource + "_pressure.v1"
		pressure.Unit = "percent"
		pressure.Query = "private database " + resource + " pressure"
		pressure.Series = []prometheus.Series{{Labels: pool.Series[0].Labels, Samples: []prometheus.Sample{{Timestamp: start, Value: 15.5}, {Timestamp: start.Add(time.Minute), Value: 10}, {Timestamp: end, Value: 25}}}}
		counters = append(counters, persist(evidence.FromPrometheusResult(ctx, pressure, evidence.PrometheusEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter)))
	}
	slices.Sort(counters)
	if pressure := read(); !slices.Equal(pressure.ContradictEvidenceIDs, counters) || !slices.Equal(pressure.SupportEvidenceIDs, ids) ||
		!slices.Contains(pressure.Proof.Reasons, "concurrent_database_cpu_pressure") || !slices.Contains(pressure.Proof.Reasons, "concurrent_database_io_pressure") ||
		pressure.Proof.IndependentSourceGroupCount != 3 || pressure.Confidence != diagnosis.ConfidenceMedium {
		t.Fatalf("concurrent database pressure: %+v", pressure.Proof)
	}
	event.EventVersion++
	event.SourceConsistency = "UNVERIFIED"
	saveDeployment()
	if corrected := read(); len(corrected.SupportEvidenceIDs) != 3 || slices.Contains(corrected.Proof.Reasons, "deployed_query_change_matched") {
		t.Fatalf("ambiguous deployment: %+v", corrected.Proof)
	}
}
