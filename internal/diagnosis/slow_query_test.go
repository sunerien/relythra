package diagnosis

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/security/redact"
)

const slowQueryMessage = `{"msg":"slow query observed","operation":"SELECT","duration_ms":150,"success":true}`

func slowQueryLine(content string) redact.UntrustedData {
	return redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: content, OriginalBytes: len(content)}
}

func TestSlowQueryRequiresMatchingObservations(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	end := start.Add(5 * time.Minute)
	replace := func(old, new string) string { return strings.Replace(slowQueryMessage, old, new, 1) }
	for _, tc := range []struct {
		name, content string
		operation     string
		latency       float64
		want          bool
	}{
		{"boundary", slowQueryMessage, "SELECT", .15, true},
		{"ordinary request", `{"msg":"request completed","duration_ms":950,"route":"/stock"}`, "SELECT", .5, false},
		{"test query", `{"msg":"test query completed","query_id":"demo-fixed-delay","duration_ms":200}`, "SELECT", .5, false},
		{"embedded text", `{"msg":"request completed","note":"slow query observed","operation":"SELECT","duration_ms":900,"success":true}`, "SELECT", .5, false},
		{"arbitrary text", "slow query observed", "SELECT", .5, false},
		{"failure", replace("true", "false"), "SELECT", .5, false},
		{"below threshold", replace("150", "149.99"), "SELECT", .5, false},
		{"missing duration", replace(`"duration_ms":150,`, ""), "SELECT", .5, false},
		{"quoted duration", replace("150", `"150"`), "SELECT", .5, false},
		{"null duration", replace("150", "null"), "SELECT", .5, false},
		{"overflow", replace("150", "1e500"), "SELECT", .5, false},
		{"duplicate msg", replace(`"msg":`, `"msg":"request completed","m\u0073g":`), "SELECT", .5, false},
		{"trailing object", slowQueryMessage + " {}", "SELECT", .5, false},
		{"another operation", slowQueryMessage, "UPDATE", .5, false},
		{"missing operation", slowQueryMessage, "", .5, false},
		{"not a database operation", replace("SELECT", "HTTP"), "HTTP", .5, false},
		{"fast metric", slowQueryMessage, "SELECT", .149, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metric := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start)
			metric.ValueSummary = marshalMemoryRestart(t, prometheusSummary{Series: []prometheus.Series{{Labels: map[string]string{"operation": tc.operation}, Samples: []prometheus.Sample{{Timestamp: start.Add(time.Minute), Value: tc.latency}}}}})
			log := ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start)
			log.ValueSummary = marshalMemoryRestart(t, lokiSummary{Entries: []loki.Entry{{Timestamp: start.Add(time.Minute), Line: slowQueryLine(tc.content)}}})
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{metric, log}})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want {
				if len(result.Candidates) != 1 || result.Candidates[0].Confidence != ConfidenceMedium {
					t.Fatalf("valid pair rejected: %+v", result)
				}
			} else if result.Status != StatusInconclusive || len(result.Candidates) != 0 || (!slices.Contains(result.MissingRequirements, "slow_query_log_in_window") && !slices.Contains(result.MissingRequirements, "slow_query_observation_pair")) {
				t.Fatalf("unproven slow query: %+v", result)
			}
		})
	}
}

func TestSlowQueryTrendsUseOnlyTheQualifyingEventAndOperation(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	end := start.Add(5 * time.Minute)
	samples := []prometheus.Sample{{Timestamp: start, Value: .1}, {Timestamp: start.Add(time.Minute), Value: .2}, {Timestamp: start.Add(2 * time.Minute), Value: .3}}
	db := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start)
	service := ruleServiceLatencyEvidence(t, serviceLatencyEvidenceID, ruleTestServiceID, "COMPLETE", start, end, samples)
	log := ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start)
	for _, tc := range []struct {
		name      string
		edit      func(*loki.Entry)
		operation string
	}{
		{"ordinary request", func(e *loki.Entry) { e.Line = slowQueryLine(`{"msg":"request completed","duration_ms":300}`) }, "SELECT"},
		{"other series", func(e *loki.Entry) {}, "DELETE"},
		{"truncated", func(e *loki.Entry) { e.Line.Truncated = true }, "SELECT"},
		{"unverified", func(e *loki.Entry) { e.Line.Trust = "" }, "SELECT"},
		{"wrong source", func(e *loki.Entry) { e.Line.Source = "github" }, "SELECT"},
		{"outside window", func(e *loki.Entry) { e.OutsideTimeWindow = true }, "SELECT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			early := loki.Entry{Timestamp: start.Add(time.Minute), Line: slowQueryLine(slowQueryMessage)}
			tc.edit(&early)
			late := loki.Entry{Timestamp: end, Line: slowQueryLine(slowQueryMessage)}
			log.ValueSummary = marshalMemoryRestart(t, lokiSummary{Entries: []loki.Entry{late, early}})
			db.ValueSummary = marshalMemoryRestart(t, prometheusSummary{Series: []prometheus.Series{
				{Labels: map[string]string{"operation": tc.operation}, Samples: samples},
				{Labels: map[string]string{"operation": "SELECT"}, Samples: []prometheus.Sample{{Timestamp: end, Value: .25}}},
			}})
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{db, log, service}})
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("pair lost: %+v, %v", result, err)
			}
			candidate := result.Candidates[0]
			for _, id := range []string{"database_query_latency_increased", "service_and_query_latency_rise_correlated"} {
				if !proofAssessmentHasStatus(candidate.Proof.Assessments, id, ProofStatusMissing) || slices.Contains(candidate.SupportEvidenceIDs, service.ID) {
					t.Fatalf("unrelated rise cited: %+v", candidate.Proof)
				}
			}
		})
	}
}

func TestSlowQueryRejectsConflictingScopeAndUnits(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	scope := &ServiceScope{InvestigationID: ruleTestInvestigationID, ProjectSlug: "shop", ServiceID: ruleTestServiceID, ServiceSlug: "checkout-api", Environment: "prod"}
	for _, tc := range []struct {
		name               string
		unit, service, env string
		labels             map[string]string
		content            string
		want               int
	}{
		{"aligned", "seconds", "checkout-api", "prod", map[string]string{"project": "shop", "service": "checkout-api", "env": "prod"}, slowQueryMessage, 1},
		{"milliseconds", "milliseconds", "checkout-api", "prod", nil, slowQueryMessage, 0},
		{"other service", "seconds", "other", "prod", nil, slowQueryMessage, 0},
		{"other environment", "seconds", "checkout-api", "dev", nil, slowQueryMessage, 0},
		{"other project", "seconds", "checkout-api", "prod", map[string]string{"project": "other"}, slowQueryMessage, 0},
		{"other stream", "seconds", "checkout-api", "prod", map[string]string{"service": "other"}, slowQueryMessage, 0},
		{"other payload", "seconds", "checkout-api", "prod", nil, strings.Replace(slowQueryMessage, "{", `{"env":"dev",`, 1), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			end := start.Add(time.Minute)
			db := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start)
			db.QueryParameters = marshalMemoryRestart(t, serviceMetricParameters{TemplateID: latencyTemplateID, TemplateVersion: 1, Service: tc.service, Environment: tc.env, Unit: tc.unit, QueryType: "range"})
			log := ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, end)
			log.ValueSummary = marshalMemoryRestart(t, lokiSummary{Entries: []loki.Entry{{Timestamp: end, Labels: tc.labels, Line: slowQueryLine(tc.content)}}})
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Scope: scope, Evidence: []Evidence{db, log}})
			if err != nil || len(result.Candidates) != tc.want {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestSlowQueryNullCannotStartARise(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	end := start.Add(3 * time.Minute)
	db := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start)
	db.ValueSummary = []byte(`{"series":[{"labels":{"operation":"SELECT"},"samples":[
 {"timestamp":"2026-11-17T02:00:00Z","value":null},
 {"timestamp":"2026-11-17T02:01:00Z","value":0.2},
 {"timestamp":"2026-11-17T02:02:00Z","value":0.3}]}]}`)
	log := ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start.Add(time.Minute))
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{db, log}})
	if err != nil || len(result.Candidates) != 1 || !proofAssessmentHasStatus(result.Candidates[0].Proof.Assessments, "database_query_latency_increased", ProofStatusMissing) {
		t.Fatalf("null supplied a zero baseline: %+v %v", result, err)
	}
}
