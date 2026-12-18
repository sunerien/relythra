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
	const message = `{"msg":"slow query observed","operation":"SELECT","duration_ms":210,"success":true,"detail":"private_log"}`
	logs := loki.Result{
		TemplateID: "loki.service.slow_queries.v1", TemplateVersion: 1, Query: "private_loki_query", Direction: "backward", FirstPage: true, Limit: 100,
		Start: start, End: end, SourceReference: "https://loki.example.test/loki/api/v1/query_range",
		Entries: []loki.Entry{{Timestamp: start.Add(2 * time.Minute), Labels: map[string]string{"service": "checkout-api", "env": "prod"},
			Line: redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: message, OriginalBytes: len(message)}}},
	}
	log, created, err := repository.PersistLokiEvidence(ctx, logs, evidence.LokiEvidenceContext{
		InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end,
	}, filter)
	if err != nil || !created {
		t.Fatalf("persist log: %v created=%t", err, created)
	}

	response := serve(NewHandler(repository, discardLogger()), http.MethodGet, "/api/v1/investigations/"+investigationID+"/diagnosis")
	var body struct {
		Data investigationDiagnosis `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body.Data.Candidates) != 1 {
		t.Fatalf("diagnosis = %d %s", response.Code, response.Body.String())
	}
	c := body.Data.Candidates[0]
	support := []string{databaseID, serviceLatencyID, log.ID}
	slices.Sort(support)
	if body.Data.RuleSetVersion != diagnosis.RuleSetVersion || body.Data.EvidenceTotal != 4 || c.Proof == nil || c.Confidence != diagnosis.ConfidenceMedium ||
		!slices.Equal(c.SupportEvidenceIDs, support) || !slices.Equal(c.ContradictEvidenceIDs, []string{trafficID}) ||
		!slices.Contains(c.Proof.Reasons, "concurrent_route_traffic_surge") || c.Proof.IndependentSourceGroupCount != 2 {
		t.Fatalf("unexpected references: %+v proof=%+v", c, c.Proof)
	}
	for _, private := range []string{route, "private_metric_", logs.Query, "private_log", "example.test"} {
		if strings.Contains(response.Body.String(), private) {
			t.Fatalf("diagnosis leaked %q", private)
		}
	}
}
