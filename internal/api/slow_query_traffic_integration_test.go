package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

func TestDiagnosisPersistedSlowQueryTraffic(t *testing.T) {
	db := openDiagnosisTestDB(t)
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 18, 2, 0, 0, 123000000, time.UTC)
	end := start.Add(3 * time.Minute)
	persist := func(template, unit, label, key string, values ...float64) string {
		t.Helper()
		var samples []prometheus.Sample
		for i, v := range values {
			samples = append(samples, prometheus.Sample{Timestamp: start.Add(time.Duration(i) * time.Minute), Value: v})
		}
		metric := prometheus.Result{
			TemplateID: template, TemplateVersion: 1, Service: "checkout-api", Environment: "prod",
			QueryType: "range", Query: "private_metric_" + template, Unit: unit,
			Start: start, End: end, Step: time.Minute, SourceReference: "https://prometheus.example.test/graph",
			Series: []prometheus.Series{{Labels: map[string]string{label: key}, Samples: samples}},
		}
		record, created, err := repository.PersistPrometheusEvidence(ctx, metric, evidence.PrometheusEvidenceContext{
			InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end,
		}, filter)
		if err != nil || !created {
			t.Fatalf("persist %s: %v created=%t", template, err, created)
		}
		return record.ID
	}
	const route = "/private_route"
	databaseID := persist("prometheus.database.query_latency.v1", "seconds", "operation", "SELECT", .1, .1, .2, .3)
	serviceLatencyID := persist("prometheus.service.latency.v1", "seconds", "route", route, .1, .1, .2, .3)
	trafficID := persist("prometheus.service.request_rate.v1", "requests_per_second", "route", route, 12, 10, 15, 20)
	const hostID = "checkout-host"
	const message = `{"host":"checkout-host","runtime_type":"docker-compose","msg":"slow query observed","operation":"SELECT","duration_ms":210,"success":true,"detail":"private_log"}`
	logs := loki.Result{
		TemplateID: "loki.service.slow_queries.v1", TemplateVersion: 1, Query: "private_loki_query", Direction: "backward", FirstPage: true, Limit: 100,
		Start: start, End: end, SourceReference: "https://loki.example.test/loki/api/v1/query_range",
		Entries: []loki.Entry{{Timestamp: start.Add(2 * time.Minute), Labels: map[string]string{"service": "checkout-api", "env": "prod", "project": "diagnosis", "host": hostID, "runtime_type": "docker-compose"},
			Line: redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: message, OriginalBytes: len(message)}}},
	}
	log, created, err := repository.PersistLokiEvidence(ctx, logs, evidence.LokiEvidenceContext{
		InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end,
	}, filter)
	if err != nil || !created {
		t.Fatalf("persist log: %v created=%t", err, created)
	}

	read := func() investigationDiagnosis {
		t.Helper()
		response := serve(NewHandler(repository, discardLogger()), http.MethodGet, "/api/v1/investigations/"+investigationID+"/diagnosis")
		var body struct {
			Data investigationDiagnosis `json:"data"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil {
			t.Fatalf("diagnosis = %d %s", response.Code, response.Body.String())
		}
		for _, private := range []string{route, "private_metric_", logs.Query, "private_log", "example.test", "node:9100", "private-cgroup"} {
			if strings.Contains(response.Body.String(), private) {
				t.Fatalf("diagnosis leaked %q", private)
			}
		}
		return body.Data
	}
	data := read()
	if len(data.Candidates) != 1 {
		t.Fatalf("traffic candidates=%+v", data.Candidates)
	}
	c := data.Candidates[0]
	support := []string{databaseID, serviceLatencyID, log.ID}
	slices.Sort(support)
	if data.RuleSetVersion != diagnosis.RuleSetVersion || data.EvidenceTotal != 4 || c.Proof == nil || c.Confidence != diagnosis.ConfidenceMedium ||
		!slices.Equal(c.SupportEvidenceIDs, support) || !slices.Equal(c.ContradictEvidenceIDs, []string{trafficID}) ||
		!slices.Contains(c.Proof.Reasons, "concurrent_route_traffic_surge") || c.Proof.IndependentSourceGroupCount != 2 {
		t.Fatalf("unexpected references: %+v proof=%+v", c, c.Proof)
	}

	// Collect a second, independent alternative on the emitting host. Runtime
	// batches always carry gaps, even when all three host curves are intact.
	const cgroup = "/system.slice/docker-private-cgroup.scope"
	collector, err := runtimeconnector.NewCollector(diagnosisRuntimeMetrics(func(q datasource.NormalizedQuery) prometheus.Result {
		labels := map[string]string{"host_id": hostID, "instance": "node:9100"}
		var values []float64
		switch q.TemplateID {
		case "prometheus.runtime.host.cpu.v1":
			values = []float64{.2, .2, .4, .8}
		case "prometheus.runtime.host.memory_available.v1":
			values = []float64{1024, 1024, 900, 700}
		case "prometheus.runtime.host.load.v1":
			values = []float64{1, 1, 2, 3}
		default:
			labels = map[string]string{"id": cgroup, "host_id": hostID}
			value := 0.0
			switch q.TemplateID {
			case "prometheus.runtime.container.start_time.v1":
				value = float64(start.Add(-time.Hour).Unix())
			case "prometheus.runtime.container.memory.v1":
				value = 1024
			}
			values = []float64{value, value, value, value}
		}
		var samples []prometheus.Sample
		for i, v := range values {
			samples = append(samples, prometheus.Sample{Timestamp: start.Add(time.Duration(i) * time.Minute), Value: v})
		}
		return prometheus.Result{SourceReference: "https://metrics.example.test/api/v1/query_range", Series: []prometheus.Series{{Labels: labels, Samples: samples}}}
	}), diagnosisRuntimeLogClient{result: loki.Result{SourceReference: logs.SourceReference}})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
		Runtime: datasource.RuntimeDockerCompose, Service: "checkout-api", Environment: "prod", HostID: hostID, MappingVersion: 1, Start: start, End: end, Step: time.Minute,
		ContainerMappings: []datasource.RuntimeContainerMapping{{HostID: hostID, CgroupID: cgroup}},
	})
	if err != nil {
		t.Fatal(err)
	}
	persisted, _, err := repository.PersistRuntimeEvidence(ctx, batch, store.RuntimeEvidencePersistenceContext{InvestigationID: investigationID, ServiceID: serviceID, CollectedAt: end.Add(time.Minute)}, filter)
	if err != nil {
		t.Fatal(err)
	}
	counters := []string{trafficID}
	for _, item := range persisted {
		if strings.HasPrefix(item.IndependenceGroup, "prometheus:prometheus.runtime.host.") {
			counters = append(counters, item.ID)
		}
	}
	slices.Sort(counters)
	data = read()
	i := slices.IndexFunc(data.Candidates, func(c diagnosis.Candidate) bool { return c.FaultType == diagnosis.ProofFaultSlowSQL })
	if i < 0 || len(counters) != 4 {
		t.Fatalf("missing SQL candidate or host references: %+v", data)
	}
	c = data.Candidates[i]
	if c.Proof == nil || !slices.Equal(c.SupportEvidenceIDs, support) || !slices.Equal(c.ContradictEvidenceIDs, counters) ||
		!slices.Contains(c.Proof.Reasons, "concurrent_host_resource_pressure") || !slices.Contains(c.Proof.Reasons, "concurrent_route_traffic_surge") ||
		c.Proof.IndependentSourceGroupCount != 2 || c.Confidence != diagnosis.ConfidenceMedium {
		t.Fatalf("host and traffic references: %+v proof=%+v batch gaps=%v", c, c.Proof, batch.Gaps)
	}
}
