package diagnosis

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

const slowTrafficID = "99999999-9999-4999-8999-999999999999"

func slowQuerySamples(start time.Time, values ...float64) []prometheus.Sample {
	var points []prometheus.Sample
	for i, v := range values {
		points = append(points, prometheus.Sample{Timestamp: start.Add(time.Duration(i) * time.Minute), Value: v})
	}
	return points
}

func slowQueryAlternativeFixture(t *testing.T, start time.Time) AnalysisInput {
	t.Helper()
	end := start.Add(3 * time.Minute)
	samples := func(values ...float64) []prometheus.Sample { return slowQuerySamples(start, values...) }
	route := func(values ...float64) []byte { return mustPrometheusSummary(t, samples(values...), "route", "/stock") }
	scope := &ServiceScope{InvestigationID: ruleTestInvestigationID, ProjectID: memoryDeploymentProjectID, ProjectSlug: "shop", ServiceID: ruleTestServiceID, ServiceSlug: "checkout-api", Environment: "prod"}
	metric := func(id, template, unit string, summary []byte) Evidence {
		item := ruleLatencyEvidence(t, id, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start)
		item.QueryParameters = marshalMemoryRestart(t, serviceMetricParameters{TemplateID: template, TemplateVersion: 1, Service: scope.ServiceSlug, Environment: scope.Environment, QueryType: "range", Unit: unit, Step: "1m"})
		item.IndependenceGroup = "prometheus:" + template + ":v1"
		item.ValueSummary = summary
		return item
	}
	log := ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start.Add(time.Minute))
	log.ValueSummary = marshalMemoryRestart(t, lokiSummary{Entries: []loki.Entry{{Timestamp: start.Add(time.Minute), Labels: map[string]string{"service": "checkout-api", "env": "prod"}, Line: slowQueryLine(slowQueryMessage)}}})
	input := AnalysisInput{Scope: scope, InvestigationID: scope.InvestigationID, Evidence: []Evidence{
		metric(latencyEvidenceID, latencyTemplateID, "seconds", mustPrometheusSummary(t, samples(.1, .2, .3, .3), "operation", "SELECT")),
		log, metric(serviceLatencyEvidenceID, serviceLatencyTemplateID, "seconds", route(.1, .2, .3, .3)),
		metric(slowTrafficID, serviceRequestRateTemplateID, "requests_per_second", route(10, 15, 20, 20)),
	}}
	return input
}

func TestSlowQueryTrafficAlternative(t *testing.T) {
	start := time.Date(2026, 11, 18, 2, 0, 0, 0, time.UTC)
	end := start.Add(3 * time.Minute)
	samples := func(values ...float64) []prometheus.Sample { return slowQuerySamples(start, values...) }
	route := func(values ...float64) []byte { return mustPrometheusSummary(t, samples(values...), "route", "/stock") }
	for _, tc := range []struct {
		name   string
		change func(*AnalysisInput)
		want   bool
	}{
		{"doubled on same route", func(*AnalysisInput) {}, true},
		{"no trusted registration", func(in *AnalysisInput) { in.Scope = nil }, false},
		{"unscoped log", func(in *AnalysisInput) {
			in.Evidence[1] = ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start.Add(time.Minute))
		}, false},
		{"partial database", func(in *AnalysisInput) { in.Evidence[0].Completeness = "PARTIAL" }, false},
		{"partial log", func(in *AnalysisInput) { in.Evidence[1].Completeness = "PARTIAL" }, false},
		{"partial service", func(in *AnalysisInput) { in.Evidence[2].Completeness = "PARTIAL" }, false},
		{"expired rate", func(in *AnalysisInput) { in.Evidence[3].Completeness = "EXPIRED" }, false},
		{"other environment", func(in *AnalysisInput) {
			editMemoryTrafficMetadata(t, in, func(q map[string]any) { q["environment"] = "stage" })
		}, false},
		{"wrong unit", func(in *AnalysisInput) {
			editMemoryTrafficMetadata(t, in, func(q map[string]any) { q["unit"] = "seconds" })
		}, false},
		{"unapproved group", func(in *AnalysisInput) { in.Evidence[3].IndependenceGroup = "prometheus:unknown" }, false},
		{"other route", func(in *AnalysisInput) {
			in.Evidence[3].ValueSummary = mustPrometheusSummary(t, samples(10, 15, 20, 20), "route", "/orders")
		}, false},
		{"distinct route trends cannot be combined", func(in *AnalysisInput) {
			in.Evidence[2].ValueSummary = marshalMemoryRestart(t, prometheusSummary{Series: []prometheus.Series{
				{Labels: map[string]string{"route": "/stock"}, Samples: samples(.1, .1, .1, .1)},
				{Labels: map[string]string{"route": "/orders"}, Samples: samples(.1, .2, .3, .3)},
			}})
		}, false},
		{"shifted rate grid", func(in *AnalysisInput) {
			item := &in.Evidence[3]
			item.ObservedStart = start.Add(time.Second)
			item.ObservedEnd = end.Add(time.Second)
			points := samples(10, 15, 20, 20)
			for i := range points {
				points[i].Timestamp = points[i].Timestamp.Add(time.Second)
			}
			item.ValueSummary = mustPrometheusSummary(t, points, "route", "/stock")
		}, false},
		{"ambiguous latency", func(in *AnalysisInput) {
			duplicate := in.Evidence[2]
			duplicate.ID = secondMemoryEvidenceID
			duplicate.ValueSummary = route(.1, .1, .1, .1)
			in.Evidence = append(in.Evidence, duplicate)
		}, false},
		{"unrelated rise", func(in *AnalysisInput) { in.Evidence[3].ValueSummary = route(10, 10, 15, 20) }, false},
		{"shifted service", func(in *AnalysisInput) { in.Evidence[2].ValueSummary = route(.1, .1, .2, .3) }, false},
		{"stable", func(in *AnalysisInput) { in.Evidence[3].ValueSummary = route(10, 10, 10, 10) }, false},
		{"below double", func(in *AnalysisInput) { in.Evidence[3].ValueSummary = route(10, 15, 19.99, 20) }, false},
		{"zero baseline", func(in *AnalysisInput) { in.Evidence[3].ValueSummary = route(0, 15, 20, 20) }, false},
		{"missing last", func(in *AnalysisInput) { in.Evidence[3].ValueSummary = route(10, 15, 20) }, false},
		{"duplicate timestamp", func(in *AnalysisInput) {
			points := samples(10, 15, 20, 20)
			points[1].Timestamp = start
			in.Evidence[3].ValueSummary = mustPrometheusSummary(t, points, "route", "/stock")
		}, false},
		{"ambiguous rate", func(in *AnalysisInput) {
			duplicate := in.Evidence[3]
			duplicate.ID = secondMemoryEvidenceID
			duplicate.ValueSummary = route(10, 10, 10, 10)
			in.Evidence = append(in.Evidence, duplicate)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := slowQueryAlternativeFixture(t, start)
			tc.change(&input)
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("candidate: %+v, %v", result, err)
			}
			c := result.Candidates[0]
			a := memoryRestartAssessment(t, c, "resource_and_traffic_alternatives_checked")
			status := ProofStatusMissing
			var ids []string
			if tc.want {
				status = ProofStatusContradicted
				ids = []string{slowTrafficID}
			}
			if a.Status != status || !slices.Equal(a.EvidenceIDs, ids) || !slices.Equal(c.ContradictEvidenceIDs, ids) || !slices.Equal(c.Proof.ContradictEvidenceIDs, ids) ||
				slices.Contains(c.SupportEvidenceIDs, slowTrafficID) || slices.Contains(c.Proof.SupportEvidenceIDs, slowTrafficID) || c.Proof.IndependentSourceGroupCount != 2 ||
				slices.Contains(c.Proof.Reasons, "concurrent_route_traffic_surge") != tc.want || tc.want && (c.Confidence != ConfidenceMedium || !slices.Contains(c.Proof.Reasons, "significant_contradiction")) {
				t.Fatalf("traffic assessment=%+v proof=%+v", a, c.Proof)
			}
			slices.Reverse(input.Evidence)
			again, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(again, result) {
				t.Fatalf("order changed diagnosis: %+v, %v", again, err)
			}
		})
	}
}
