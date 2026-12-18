package diagnosis

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	lokiconnector "github.com/Weiki886/relythra/internal/connector/loki"
	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/security/redact"
)

const (
	ruleTestInvestigationID  = "11111111-1111-4111-8111-111111111111"
	ruleTestServiceID        = "22222222-2222-4222-8222-222222222222"
	ruleTestHostID           = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	latencyEvidenceID        = "33333333-3333-4333-8333-333333333333"
	slowQueryEvidenceID      = "44444444-4444-4444-8444-444444444444"
	serviceLatencyEvidenceID = "88888888-8888-4888-8888-888888888888"
	memoryEvidenceID         = "55555555-5555-4555-8555-555555555555"
	secondMemoryEvidenceID   = "66666666-6666-4666-8666-666666666666"
	configErrorEvidenceID    = "77777777-7777-4777-8777-777777777777"
)

func TestAnalyzeSlowQueryLatencyCorrelation(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	input := AnalysisInput{
		InvestigationID: ruleTestInvestigationID,
		Evidence: []Evidence{
			ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute)),
			ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(3*time.Minute)),
		},
	}

	result, err := Analyze(context.Background(), input)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if result.RuleSetVersion != RuleSetVersion || result.Status != StatusCandidatesFound || len(result.Candidates) != 1 {
		t.Fatalf("analysis result = %+v", result)
	}
	candidate := result.Candidates[0]
	if candidate.RuleID != RuleSlowQueryLatency || candidate.Confidence != ConfidenceMedium ||
		candidate.EntityID != ruleTestServiceID || candidate.FaultType != "DATABASE_PERFORMANCE" {
		t.Fatalf("candidate = %+v", candidate)
	}
	if len(candidate.SupportEvidenceIDs) != 2 || candidate.SupportEvidenceIDs[0] != latencyEvidenceID || candidate.SupportEvidenceIDs[1] != slowQueryEvidenceID {
		t.Fatalf("support Evidence IDs = %v", candidate.SupportEvidenceIDs)
	}
	if len(candidate.ContradictEvidenceIDs) != 0 || candidate.TriggerChange != "" {
		t.Fatalf("rule asserted unsupported contradiction or deployment cause: %+v", candidate)
	}
	if candidate.Proof == nil || candidate.Proof.PolicyVersion != ProofPolicyVersion ||
		candidate.Proof.Confidence != candidate.Confidence || candidate.Proof.IndependentSourceGroupCount != 2 ||
		!proofAssessmentHasStatus(candidate.Proof.Assessments, "service_latency_observed", ProofStatusSatisfied) ||
		!proofAssessmentHasStatus(candidate.Proof.Assessments, "slow_query_log_correlated", ProofStatusSatisfied) ||
		!proofAssessmentHasStatus(candidate.Proof.Assessments, "relevant_deployment_change", ProofStatusMissing) {
		t.Fatalf("slow SQL candidate proof assessment = %+v", candidate.Proof)
	}
	if proofAssessmentHasStatus(candidate.Proof.Assessments, "database_query_latency_increased", ProofStatusSatisfied) {
		t.Fatalf("one latency sample was reported as an increase: %+v", candidate.Proof.Assessments)
	}
}

func TestAnalyzeSlowQueryRequiresCorrelatedServiceAndDatabaseLatency(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	serviceSamples := []float64{0.1, 0.2, 0.3}
	databaseSamples := []float64{0.2, 0.4, 0.8}
	makeSamples := func(values []float64) []prometheusconnector.Sample {
		samples := make([]prometheusconnector.Sample, len(values))
		for index, value := range values {
			samples[index] = prometheusconnector.Sample{Timestamp: start.Add(time.Duration(index) * time.Minute), Value: value}
		}
		return samples
	}
	serviceLatency := ruleServiceLatencyEvidence(t, serviceLatencyEvidenceID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), makeSamples(serviceSamples))
	databaseLatency := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start)
	databaseLatency.ValueSummary = mustPrometheusSummary(t, makeSamples(databaseSamples), "operation", "SELECT")
	slowQuery := ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute))

	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{databaseLatency, slowQuery, serviceLatency}})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(result.Candidates) != 1 {
		t.Fatalf("analysis = %+v", result)
	}
	candidate := result.Candidates[0]
	if !proofAssessmentHasStatus(candidate.Proof.Assessments, "service_and_query_latency_rise_correlated", ProofStatusSatisfied) {
		t.Fatalf("three-way latency correlation was not proven: %+v", candidate.Proof.Assessments)
	}
	for _, id := range []string{serviceLatencyEvidenceID, latencyEvidenceID, slowQueryEvidenceID} {
		if !contains(candidate.SupportEvidenceIDs, id) {
			t.Fatalf("candidate does not cite all three correlated Evidence records: %+v", candidate.SupportEvidenceIDs)
		}
	}
	if candidate.Confidence != ConfidenceMedium || candidate.Proof.IndependentSourceGroupCount != 2 {
		t.Fatalf("unexpected three-way confidence or independence: %+v", candidate.Proof)
	}
	reordered, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{serviceLatency, slowQuery, databaseLatency}})
	if err != nil || !reflect.DeepEqual(result, reordered) {
		t.Fatalf("input order changed analysis: %+v, %v", reordered, err)
	}
	wantIDs := []string{latencyEvidenceID, slowQueryEvidenceID, serviceLatencyEvidenceID}
	for _, assessment := range candidate.Proof.Assessments {
		if assessment.ObligationID == "service_and_query_latency_rise_correlated" && !reflect.DeepEqual(assessment.EvidenceIDs, wantIDs) {
			t.Fatalf("three-way proof IDs = %v, want %v", assessment.EvidenceIDs, wantIDs)
		}
	}
}

func TestAnalyzeSlowQueryThreeWayCorrelationRejectsUnmatchedEvidence(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	makeSamples := func(offset time.Duration, values ...float64) []prometheusconnector.Sample {
		samples := make([]prometheusconnector.Sample, len(values))
		for index, value := range values {
			samples[index] = prometheusconnector.Sample{Timestamp: start.Add(offset + time.Duration(index)*time.Minute), Value: value}
		}
		return samples
	}
	cases := []struct {
		name           string
		serviceID      string
		serviceStart   time.Time
		serviceEnd     time.Time
		serviceSamples []prometheusconnector.Sample
		logs           []time.Time
		wantStatus     string
	}{
		{name: "missing business latency", logs: []time.Time{start.Add(time.Minute)}, wantStatus: ProofStatusMissing},
		{name: "different service", serviceID: "99999999-9999-4999-8999-999999999999", serviceStart: start, serviceEnd: start.Add(5 * time.Minute), serviceSamples: makeSamples(0, .1, .2, .3), logs: []time.Time{start.Add(2 * time.Minute)}, wantStatus: ProofStatusMissing},
		{name: "non-overlapping observation window", serviceID: ruleTestServiceID, serviceStart: start.Add(6 * time.Minute), serviceEnd: start.Add(10 * time.Minute), serviceSamples: makeSamples(6*time.Minute, .1, .2, .3), logs: []time.Time{start.Add(2 * time.Minute)}, wantStatus: ProofStatusMissing},
		{name: "flat business latency", serviceID: ruleTestServiceID, serviceStart: start, serviceEnd: start.Add(5 * time.Minute), serviceSamples: makeSamples(0, .2, .2, .2), logs: []time.Time{start.Add(2 * time.Minute)}, wantStatus: ProofStatusMissing},
		{name: "single business latency sample", serviceID: ruleTestServiceID, serviceStart: start, serviceEnd: start.Add(5 * time.Minute), serviceSamples: makeSamples(0, .3), logs: []time.Time{start.Add(1 * time.Minute)}, wantStatus: ProofStatusMissing},
		{name: "database and service trends cross different logs", serviceID: ruleTestServiceID, serviceStart: start, serviceEnd: start.Add(5 * time.Minute), serviceSamples: makeSamples(0, .1, .2, .3), logs: []time.Time{start.Add(1 * time.Minute), start.Add(3 * time.Minute)}, wantStatus: ProofStatusMissing},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			databaseSamples := makeSamples(0, .1, .2, .3)
			logs := test.logs
			if test.name == "database and service trends cross different logs" {
				databaseSamples = makeSamples(2*time.Minute, .1, .2, .3)
				logs = []time.Time{start.Add(1 * time.Minute), start.Add(4 * time.Minute)}
			}
			database := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(6*time.Minute), start)
			database.ValueSummary = mustPrometheusSummary(t, databaseSamples, "operation", "SELECT")
			logEvidence := ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(6*time.Minute), logs[0])
			if len(logs) > 1 {
				logEvidence.ValueSummary = mustLogSummary(t, logs)
			}
			evidence := []Evidence{database, logEvidence}
			if len(test.serviceSamples) > 0 {
				serviceID := test.serviceID
				if serviceID == "" {
					serviceID = ruleTestServiceID
				}
				evidence = append(evidence, ruleServiceLatencyEvidence(t, serviceLatencyEvidenceID, serviceID, "COMPLETE", test.serviceStart, test.serviceEnd, test.serviceSamples))
			}
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: evidence})
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if len(result.Candidates) != 1 || !proofAssessmentHasStatus(result.Candidates[0].Proof.Assessments, "service_and_query_latency_rise_correlated", test.wantStatus) {
				t.Fatalf("three-way proof = %+v, want %s", result, test.wantStatus)
			}
		})
	}
}

func TestAnalyzeSlowQueryProofOnlySatisfiesLatencyIncreaseForRisingSamples(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	tests := []struct {
		name       string
		values     []float64
		logOffset  time.Duration
		wantStatus string
	}{
		{name: "flat latency", values: []float64{0.2, 0.2, 0.2}, logOffset: 2 * time.Minute, wantStatus: ProofStatusMissing},
		{name: "rising latency", values: []float64{0.1, 0.2, 0.3}, logOffset: 2 * time.Minute, wantStatus: ProofStatusSatisfied},
		{name: "one sample is not a trend", values: []float64{0.3}, logOffset: 2 * time.Minute, wantStatus: ProofStatusMissing},
		{name: "rise before the slow query", values: []float64{0.1, 0.2, 0.3}, logOffset: 4 * time.Minute, wantStatus: ProofStatusMissing},
		{name: "rise after the slow query", values: []float64{0.1, 0.2, 0.3}, logOffset: 0, wantStatus: ProofStatusMissing},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			latency := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start)
			samples := make([]prometheusconnector.Sample, len(test.values))
			for index, value := range test.values {
				samples[index] = prometheusconnector.Sample{Timestamp: start.Add(time.Duration(index) * time.Minute), Value: value}
			}
			var err error
			latency.ValueSummary, err = json.Marshal(prometheusSummary{Series: []prometheusconnector.Series{{
				Labels: map[string]string{"operation": "SELECT"}, Samples: samples,
			}}})
			if err != nil {
				t.Fatal(err)
			}
			result, err := Analyze(context.Background(), AnalysisInput{
				InvestigationID: ruleTestInvestigationID,
				Evidence: []Evidence{
					latency,
					ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(test.logOffset)),
				},
			})
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if len(result.Candidates) != 1 || result.Candidates[0].Proof == nil {
				t.Fatalf("analysis = %+v", result)
			}
			candidate := result.Candidates[0]
			if !proofAssessmentHasStatus(candidate.Proof.Assessments, "database_query_latency_increased", test.wantStatus) {
				t.Fatalf("latency increase assessment = %+v, want %s", candidate.Proof.Assessments, test.wantStatus)
			}
			if test.wantStatus == ProofStatusMissing && candidate.Proof.Confidence == ConfidenceHigh {
				t.Fatalf("flat or insufficient latency samples were upgraded: %+v", candidate.Proof)
			}
		})
	}
}

func TestAnalyzeSlowQueryRequiresSameServiceAndInWindowObservations(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		mutate  func([]Evidence) []Evidence
		missing []string
	}{
		{
			name: "different services",
			mutate: func(items []Evidence) []Evidence {
				items[1].EntityID = stringPointer("55555555-5555-4555-8555-555555555555")
				return items
			},
			missing: []string{"same_service"},
		},
		{
			name: "unapproved independence group",
			mutate: func(items []Evidence) []Evidence {
				items[0].IndependenceGroup = "shared:unknown"
				return items
			},
			missing: []string{"approved_independence_groups"},
		},
		{
			name: "no timestamp correlation",
			mutate: func(items []Evidence) []Evidence {
				items[1] = ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start.Add(6*time.Minute), start.Add(10*time.Minute), start.Add(7*time.Minute))
				return items
			},
			missing: []string{"overlapping_observation"},
		},
		{
			name: "log entry outside overlap",
			mutate: func(items []Evidence) []Evidence {
				items[1] = ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(6*time.Minute))
				return items
			},
			missing: []string{"slow_query_log_in_window"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			items := []Evidence{
				ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute)),
				ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(3*time.Minute)),
			}
			result, err := Analyze(context.Background(), AnalysisInput{
				InvestigationID: ruleTestInvestigationID,
				Evidence:        test.mutate(items),
			})
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if result.Status != StatusInconclusive || len(result.Candidates) != 0 {
				t.Fatalf("analysis result = %+v, want inconclusive", result)
			}
			for _, requirement := range test.missing {
				if !contains(result.MissingRequirements, requirement) {
					t.Errorf("missing requirements %v do not include %q", result.MissingRequirements, requirement)
				}
			}
		})
	}
}

func TestAnalyzeSlowQueryReportsPartialEvidenceWithLowerConfidence(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	result, err := Analyze(context.Background(), AnalysisInput{
		InvestigationID: ruleTestInvestigationID,
		Evidence: []Evidence{
			ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "PARTIAL", start, start.Add(5*time.Minute), start.Add(2*time.Minute)),
			ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(3*time.Minute)),
		},
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].Confidence != ConfidenceLow || len(result.Candidates[0].MissingRequirements) == 0 {
		t.Fatalf("partial analysis result = %+v", result)
	}
}

func TestAnalyzeSlowQueryCompletePairIsNotDowngradedByAdditionalPartialEvidence(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	partialID := "55555555-5555-4555-8555-555555555555"
	latencySamples := []prometheusconnector.Sample{
		{Timestamp: start.Add(time.Minute), Value: 0.1},
		{Timestamp: start.Add(2 * time.Minute), Value: 0.2},
		{Timestamp: start.Add(3 * time.Minute), Value: 0.3},
	}
	completeLatency := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute))
	partialLatency := ruleLatencyEvidence(t, partialID, ruleTestInvestigationID, ruleTestServiceID, "PARTIAL", start, start.Add(5*time.Minute), start.Add(2*time.Minute))
	for _, latency := range []*Evidence{&completeLatency, &partialLatency} {
		valueSummary, err := json.Marshal(prometheusSummary{Series: []prometheusconnector.Series{{
			Labels: map[string]string{"operation": "SELECT"}, Samples: latencySamples,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		latency.ValueSummary = valueSummary
	}
	result, err := Analyze(context.Background(), AnalysisInput{
		InvestigationID: ruleTestInvestigationID,
		Evidence: []Evidence{
			completeLatency,
			ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(3*time.Minute)),
			partialLatency,
		},
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].Confidence != ConfidenceMedium {
		t.Fatalf("complete pair was downgraded: %+v", result)
	}
	foundLatencyIncrease := false
	for _, assessment := range result.Candidates[0].Proof.Assessments {
		if assessment.ObligationID == "database_query_latency_increased" &&
			assessment.Status == ProofStatusSatisfied {
			foundLatencyIncrease = true
			if len(assessment.EvidenceIDs) != 1 || assessment.EvidenceIDs[0] != latencyEvidenceID {
				t.Fatalf("latency-increase obligation should cite only complete rising evidence: %+v", assessment)
			}
		}
	}
	if !foundLatencyIncrease {
		t.Fatalf("latency-increase obligation was not satisfied: %+v", result.Candidates[0].Proof.Assessments)
	}
}

func TestAnalyzeSlowQueryProofPreservesCorrelatedPartialEvidencePairs(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	latencyPartialID := "55555555-5555-4555-8555-555555555555"
	slowQueryPartialID := "66666666-6666-4666-8666-666666666666"
	result, err := Analyze(context.Background(), AnalysisInput{
		InvestigationID: ruleTestInvestigationID,
		Evidence: []Evidence{
			// Each complete source overlaps only a partial counterpart. There is
			// no complete correlated pair, so proof selection must retain the
			// pairs instead of combining complete Evidence from disjoint windows.
			ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute)),
			ruleSlowQueryEvidence(t, slowQueryPartialID, ruleTestInvestigationID, ruleTestServiceID, "PARTIAL", start, start.Add(5*time.Minute), start.Add(3*time.Minute)),
			ruleLatencyEvidence(t, latencyPartialID, ruleTestInvestigationID, ruleTestServiceID, "PARTIAL", start.Add(10*time.Minute), start.Add(15*time.Minute), start.Add(12*time.Minute)),
			ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start.Add(10*time.Minute), start.Add(15*time.Minute), start.Add(13*time.Minute)),
		},
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(result.Candidates) != 1 {
		t.Fatalf("candidate count = %d, want 1", len(result.Candidates))
	}
	candidate := result.Candidates[0]
	if candidate.Confidence != ConfidenceLow || candidate.Proof == nil || candidate.Proof.Confidence != ConfidenceLow {
		t.Fatalf("uncorrelated complete Evidence raised confidence: %+v", candidate)
	}
	if !proofAssessmentHasStatus(candidate.Proof.Assessments, "service_latency_observed", ProofStatusSatisfied) ||
		!proofAssessmentHasStatus(candidate.Proof.Assessments, "slow_query_log_correlated", ProofStatusSatisfied) {
		t.Fatalf("correlated partial proof assessments = %+v", candidate.Proof.Assessments)
	}
	if !contains(candidate.Proof.SupportEvidenceIDs, latencyPartialID) || !contains(candidate.Proof.SupportEvidenceIDs, slowQueryPartialID) {
		t.Fatalf("proof dropped the partial Evidence needed to represent each correlated pair: %v", candidate.Proof.SupportEvidenceIDs)
	}
}

func TestAnalyzeSlowQueryDoesNotSatisfyProofWithoutUsableLatencyAndLogSamples(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		latency   Evidence
		slowQuery Evidence
	}{
		{
			name: "empty latency series",
			latency: func() Evidence {
				item := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute))
				item.ValueSummary = json.RawMessage(`{"series":[]}`)
				return item
			}(),
			slowQuery: ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(3*time.Minute)),
		},
		{
			name:      "log entry outside observation",
			latency:   ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute)),
			slowQuery: ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(6*time.Minute)),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := Analyze(context.Background(), AnalysisInput{
				InvestigationID: ruleTestInvestigationID,
				Evidence:        []Evidence{test.latency, test.slowQuery},
			})
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if result.Status != StatusInconclusive || len(result.Candidates) != 0 {
				t.Fatalf("empty/non-correlated samples produced a candidate: %+v", result)
			}
		})
	}
}

func TestAnalyzeSlowQueryReturnsInconclusiveWhenEvidenceIsMissing(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	result, err := Analyze(context.Background(), AnalysisInput{
		InvestigationID: ruleTestInvestigationID,
		Evidence: []Evidence{
			ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute)),
		},
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if result.Status != StatusInconclusive || len(result.Candidates) != 0 || !contains(result.MissingRequirements, "slow_query_log") {
		t.Fatalf("missing evidence result = %+v", result)
	}
}

func TestAnalyzeRejectsEvidenceFromAnotherInvestigation(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	_, err := Analyze(context.Background(), AnalysisInput{
		InvestigationID: ruleTestInvestigationID,
		Evidence: []Evidence{
			ruleLatencyEvidence(t, latencyEvidenceID, "66666666-6666-4666-8666-666666666666", ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute)),
		},
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cross-Investigation evidence error = %v, want ErrInvalidInput", err)
	}
}

func TestAnalyzeUnavailableEvidenceCannotSupportCandidates(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	for _, state := range []string{"MISSING", "EXPIRED"} {
		for _, source := range []string{"PROMETHEUS", "LOKI"} {
			t.Run(source+"/"+state, func(t *testing.T) {
				items := []Evidence{
					ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(2*time.Minute)),
					ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(3*time.Minute)),
				}
				for i := range items {
					if items[i].SourceType == source {
						items[i].Completeness = state
					}
				}
				result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
				if err != nil {
					t.Fatal(err)
				}
				if result.Status != StatusInconclusive || len(result.Candidates) != 0 || len(result.MissingRequirements) == 0 {
					t.Fatalf("unavailable observations supported a candidate: %+v", result)
				}
			})
		}
	}
}

func TestAnalyzeRejectsUnknownCompleteness(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	item := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "UNKNOWN", start, start.Add(time.Minute), start)
	_, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{item}})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown completeness error = %v, want ErrInvalidInput", err)
	}
}

func TestAnalyzeContainerMemoryGrowthNeedsThreeIncreasingSamplesFromOneSeries(t *testing.T) {
	start := time.Date(2026, 11, 19, 2, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		series  []prometheusconnector.Series
		want    bool
		missing string
	}{
		{
			name: "one series rises across three samples",
			series: []prometheusconnector.Series{memorySeries(start,
				[]float64{100, 120, 140}, []string{"container-a"})},
			want: true,
		},
		{
			name: "two samples are insufficient",
			series: []prometheusconnector.Series{memorySeries(start,
				[]float64{100, 140}, []string{"container-a"})},
			missing: "container_memory_growth_trend",
		},
		{
			name: "flat series does not show growth",
			series: []prometheusconnector.Series{memorySeries(start,
				[]float64{100, 100, 100}, []string{"container-a"})},
			missing: "container_memory_growth_trend",
		},
		{
			name: "samples from two series cannot be combined",
			series: []prometheusconnector.Series{
				memorySeries(start, []float64{100, 120}, []string{"container-a"}),
				memorySeries(start, []float64{200, 240}, []string{"container-b"}),
			},
			missing: "container_memory_growth_trend",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			item := ruleContainerMemoryEvidence(t, memoryEvidenceID, "COMPLETE", start, start.Add(3*time.Minute), test.series)
			result, err := Analyze(context.Background(), AnalysisInput{
				InvestigationID: ruleTestInvestigationID,
				Evidence:        []Evidence{item},
			})
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if !test.want {
				if result.Status != StatusInconclusive || len(result.Candidates) != 0 || !contains(result.MissingRequirements, test.missing) {
					t.Fatalf("analysis = %+v, want no candidate and missing %q", result, test.missing)
				}
				return
			}
			if result.RuleSetVersion != RuleSetVersion || result.Status != StatusCandidatesFound || len(result.Candidates) != 1 {
				t.Fatalf("analysis = %+v, want one versioned candidate", result)
			}
			candidate := result.Candidates[0]
			if candidate.RuleID != "container-memory-growth-trend.v1" || candidate.FaultType != "CONTAINER_MEMORY_GROWTH_SIGNAL" ||
				candidate.EntityID != ruleTestServiceID || candidate.Confidence != ConfidenceLow ||
				len(candidate.SupportEvidenceIDs) != 1 || candidate.SupportEvidenceIDs[0] != memoryEvidenceID ||
				len(candidate.ContradictEvidenceIDs) != 0 || candidate.TriggerChange != "" ||
				!contains(candidate.MissingRequirements, "independent_memory_corroboration") ||
				!contains(candidate.MissingRequirements, "memory_leak_causality_unproven") {
				t.Fatalf("memory trend candidate exceeded its evidence: %+v", candidate)
			}
			if candidate.Proof == nil || candidate.Proof.IndependentSourceGroupCount != 1 ||
				!proofAssessmentHasStatus(candidate.Proof.Assessments, "same_container_memory_growth", ProofStatusSatisfied) ||
				!proofAssessmentHasStatus(candidate.Proof.Assessments, "oom_or_restart_after_growth", ProofStatusMissing) {
				t.Fatalf("memory growth proof assessment = %+v", candidate.Proof)
			}
		})
	}
}

func TestAnalyzeRuntimeMemoryGrowthIsPerExplicitlyMappedContainer(t *testing.T) {
	start := time.Date(2026, 11, 19, 2, 0, 0, 0, time.UTC)
	peerIDs := []string{"fedcba9876543210"}
	makeObservation := func(id string, values []float64, peers []string, mapping string) map[string]any {
		samples := make([]map[string]any, 0, len(values))
		for index, value := range values {
			samples = append(samples, map[string]any{"timestamp": start.Add(time.Duration(index) * time.Minute), "value": value})
		}
		return map[string]any{
			"entity_type": "CONTAINER", "entity_id": id, "host_id": "host-a", "service": "checkout-api",
			"mapping_status": mapping, "mapping_version": 3, "state": "observed", "stale": false,
			"clock_skew": false, "peer_container_ids": peers,
			"measurement": map[string]any{"samples": samples, "source_reference": "https://prometheus.example.test/query"},
		}
	}
	summary, err := json.Marshal(map[string]any{"measurements": []any{
		makeObservation("0123456789abcdef", []float64{100, 120, 140}, peerIDs, "explicit_mapping"),
		makeObservation("fedcba9876543210", []float64{200, 200, 200}, []string{"0123456789abcdef"}, "explicit_mapping"),
		makeObservation("0011223344556677", []float64{10, 20, 30}, []string{}, "raw_cgroup_only"),
	}, "events": []any{}, "gaps": []string{}, "partial": false})
	if err != nil {
		t.Fatal(err)
	}
	query, err := json.Marshal(map[string]any{"template_id": "prometheus.runtime.container.memory.v1", "template_version": 1,
		"runtime": "docker-compose", "service": "checkout-api", "environment": "prod", "host_id": "host-a",
		"mapping_version": 3, "underlying_source": "PROMETHEUS", "step": "1m"})
	if err != nil {
		t.Fatal(err)
	}
	item := Evidence{ID: memoryEvidenceID, InvestigationID: ruleTestInvestigationID, SourceType: "RUNTIME", EntityType: "HOST",
		EntityID: stringPointer("host-a"), ObservedStart: start, ObservedEnd: start.Add(2 * time.Minute),
		QueryParameters: query, ValueSummary: summary, Completeness: "COMPLETE",
		IndependenceGroup: "prometheus:prometheus.runtime.container.memory.v1:v1"}
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{item}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 {
		t.Fatalf("runtime memory candidates = %+v", result.Candidates)
	}
	candidate := result.Candidates[0]
	if candidate.EntityType != "CONTAINER" || candidate.EntityID != "0123456789abcdef" || candidate.RuleID != RuleContainerMemoryGrowth ||
		candidate.Confidence != ConfidenceLow || len(candidate.SupportEvidenceIDs) != 1 || candidate.SupportEvidenceIDs[0] != memoryEvidenceID ||
		!contains(candidate.MissingRequirements, "memory_leak_causality_unproven") ||
		!contains(candidate.MissingRequirements, "peer_health_not_established") {
		t.Fatalf("runtime memory candidate overstates evidence: %+v", candidate)
	}
	if candidate.PeerComparison == nil || len(candidate.PeerComparison.Snapshots) != 1 ||
		candidate.PeerComparison.Snapshots[0].EvidenceID != memoryEvidenceID ||
		!candidate.PeerComparison.Snapshots[0].ObservedStart.Equal(item.ObservedStart) ||
		!candidate.PeerComparison.Snapshots[0].ObservedEnd.Equal(item.ObservedEnd) ||
		len(candidate.PeerComparison.Snapshots[0].ObservedContainerIDs) != 1 ||
		candidate.PeerComparison.Snapshots[0].ObservedContainerIDs[0] != "fedcba9876543210" ||
		len(candidate.PeerComparison.Snapshots[0].NoIncreasingTrendContainerIDs) != 1 ||
		candidate.PeerComparison.Snapshots[0].NoIncreasingTrendContainerIDs[0] != "fedcba9876543210" ||
		len(candidate.PeerComparison.Snapshots[0].IncreasingContainerIDs) != 0 || len(candidate.PeerComparison.Snapshots[0].UnavailableContainerIDs) != 0 {
		t.Fatalf("peer memory contrast = %+v", candidate.PeerComparison)
	}
	secondSnapshot := item
	secondSnapshot.ID = secondMemoryEvidenceID
	secondSnapshot.ObservedStart = start.Add(9 * time.Minute)
	secondSnapshot.ObservedEnd = start.Add(11 * time.Minute)
	var secondSummary runtimeSummary
	if err := json.Unmarshal(item.ValueSummary, &secondSummary); err != nil {
		t.Fatal(err)
	}
	for index := range secondSummary.Measurements {
		for sampleIndex := range secondSummary.Measurements[index].Measurement.Samples {
			sample := &secondSummary.Measurements[index].Measurement.Samples[sampleIndex]
			sample.Timestamp = secondSnapshot.ObservedStart.Add(time.Duration(sampleIndex) * time.Minute)
			if secondSummary.Measurements[index].EntityID == "fedcba9876543210" {
				sample.Value = float64(200 + (sampleIndex * 20))
			}
		}
	}
	secondSnapshot.ValueSummary, err = json.Marshal(secondSummary)
	if err != nil {
		t.Fatal(err)
	}
	result, err = Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{item, secondSnapshot}})
	if err != nil {
		t.Fatal(err)
	}
	var targetCandidate *Candidate
	for index := range result.Candidates {
		if result.Candidates[index].EntityID == "0123456789abcdef" {
			targetCandidate = &result.Candidates[index]
		}
	}
	if targetCandidate == nil || len(targetCandidate.SupportEvidenceIDs) != 2 {
		t.Fatalf("same container snapshots were not coalesced: %+v", result.Candidates)
	}
	snapshots := targetCandidate.PeerComparison.Snapshots
	if len(snapshots) != 2 || snapshots[0].EvidenceID != memoryEvidenceID || snapshots[1].EvidenceID != secondMemoryEvidenceID ||
		len(snapshots[0].NoIncreasingTrendContainerIDs) != 1 || len(snapshots[0].IncreasingContainerIDs) != 0 ||
		len(snapshots[1].IncreasingContainerIDs) != 1 || len(snapshots[1].NoIncreasingTrendContainerIDs) != 0 ||
		!snapshots[1].ObservedStart.Equal(secondSnapshot.ObservedStart) {
		t.Fatalf("peer trend categories lost Evidence/window scope: %+v", snapshots)
	}
}

func TestAnalyzeRuntimeMemoryGrowthIgnoresUnmappedOrStaleContainers(t *testing.T) {
	start := time.Date(2026, 11, 19, 2, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name    string
		mapping string
		stale   bool
	}{
		{name: "unmapped", mapping: "raw_cgroup_only"},
		{name: "stale", mapping: "explicit_mapping", stale: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			summary, err := json.Marshal(map[string]any{"measurements": []any{map[string]any{
				"entity_type": "CONTAINER", "entity_id": "0123456789abcdef", "host_id": "host-a", "service": "checkout-api",
				"mapping_status": test.mapping, "mapping_version": 3, "state": "stale", "stale": test.stale, "clock_skew": false,
				"measurement": map[string]any{"samples": []any{
					map[string]any{"timestamp": start.Add(time.Minute), "value": 100},
					map[string]any{"timestamp": start.Add(2 * time.Minute), "value": 120},
					map[string]any{"timestamp": start.Add(3 * time.Minute), "value": 140},
				}},
			}}, "events": []any{}, "gaps": []string{}, "partial": false})
			if err != nil {
				t.Fatal(err)
			}
			query, err := json.Marshal(map[string]any{"template_id": "prometheus.runtime.container.memory.v1", "template_version": 1,
				"runtime": "docker-compose", "service": "checkout-api", "environment": "prod", "host_id": "host-a",
				"mapping_version": 3, "underlying_source": "PROMETHEUS"})
			if err != nil {
				t.Fatal(err)
			}
			item := Evidence{ID: memoryEvidenceID, InvestigationID: ruleTestInvestigationID, SourceType: "RUNTIME", EntityType: "HOST",
				EntityID: stringPointer("host-a"), ObservedStart: start, ObservedEnd: start.Add(4 * time.Minute), QueryParameters: query,
				ValueSummary: summary, Completeness: "COMPLETE", IndependenceGroup: "prometheus:prometheus.runtime.container.memory.v1:v1"}
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{item}})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 0 {
				t.Fatalf("ineligible Runtime Evidence created candidate: %+v", result.Candidates)
			}
		})
	}
}

func TestAnalyzeContainerMemoryGrowthKeepsPartialAndRejectsUnavailableEvidence(t *testing.T) {
	start := time.Date(2026, 11, 19, 2, 0, 0, 0, time.UTC)
	series := []prometheusconnector.Series{memorySeries(start, []float64{100, 120, 140}, []string{"container-a"})}
	partial := ruleContainerMemoryEvidence(t, memoryEvidenceID, "PARTIAL", start, start.Add(3*time.Minute), series)
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{partial}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].Confidence != ConfidenceLow ||
		!contains(result.Candidates[0].MissingRequirements, "complete_memory_source_evidence") {
		t.Fatalf("partial trend candidate = %+v", result)
	}

	for _, completeness := range []string{"MISSING", "EXPIRED"} {
		t.Run(completeness, func(t *testing.T) {
			item := ruleContainerMemoryEvidence(t, memoryEvidenceID, completeness, start, start.Add(3*time.Minute), series)
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{item}})
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != StatusInconclusive || len(result.Candidates) != 0 ||
				!contains(result.MissingRequirements, "container_memory_metric_unavailable") {
				t.Fatalf("unavailable Evidence supported candidate: %+v", result)
			}
		})
	}
}

func TestAnalyzeContainerMemoryGrowthSortsEvidenceIDsAcrossSnapshots(t *testing.T) {
	start := time.Date(2026, 11, 19, 2, 0, 0, 0, time.UTC)
	first := ruleContainerMemoryEvidence(t, memoryEvidenceID, "COMPLETE", start, start.Add(3*time.Minute),
		[]prometheusconnector.Series{memorySeries(start, []float64{100, 120, 140}, []string{"container-a"})})
	second := ruleContainerMemoryEvidence(t, secondMemoryEvidenceID, "COMPLETE", start, start.Add(3*time.Minute),
		[]prometheusconnector.Series{memorySeries(start, []float64{200, 240, 280}, []string{"container-b"})})
	result, err := Analyze(context.Background(), AnalysisInput{
		InvestigationID: ruleTestInvestigationID,
		Evidence:        []Evidence{second, first},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 || len(result.Candidates[0].SupportEvidenceIDs) != 2 ||
		result.Candidates[0].SupportEvidenceIDs[0] != memoryEvidenceID || result.Candidates[0].SupportEvidenceIDs[1] != secondMemoryEvidenceID {
		t.Fatalf("memory candidate order = %+v", result.Candidates)
	}
}

func TestAnalyzeContainerMemoryGrowthRequiresApprovedGroupAndValidSamples(t *testing.T) {
	start := time.Date(2026, 11, 19, 2, 0, 0, 0, time.UTC)
	valid := ruleContainerMemoryEvidence(t, memoryEvidenceID, "COMPLETE", start, start.Add(3*time.Minute),
		[]prometheusconnector.Series{memorySeries(start, []float64{100, 120, 140}, []string{"container-a"})})
	valid.IndependenceGroup = "shared:unknown"
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{valid}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 0 || !contains(result.MissingRequirements, "approved_independence_groups") {
		t.Fatalf("unapproved Evidence supported candidate: %+v", result)
	}

	invalidSeries := []struct {
		name   string
		series prometheusconnector.Series
	}{
		{
			name: "negative value",
			series: prometheusconnector.Series{
				Labels: map[string]string{"container": "container-a"},
				Samples: []prometheusconnector.Sample{
					{Timestamp: start, Value: -1},
				},
			},
		},
		{
			name: "outside observation window",
			series: prometheusconnector.Series{
				Labels: map[string]string{"container": "container-a"},
				Samples: []prometheusconnector.Sample{
					{Timestamp: start.Add(-time.Minute), Value: 1},
				},
			},
		},
	}
	for _, test := range invalidSeries {
		t.Run(test.name, func(t *testing.T) {
			item := ruleContainerMemoryEvidence(t, memoryEvidenceID, "COMPLETE", start, start.Add(3*time.Minute), []prometheusconnector.Series{test.series})
			_, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{item}})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("invalid memory sample error = %v, want ErrInvalidInput", err)
			}
		})
	}
	malformed := ruleContainerMemoryEvidence(t, memoryEvidenceID, "COMPLETE", start, start.Add(3*time.Minute), nil)
	malformed.ValueSummary = []byte(`{"series":[{"labels":{},"samples":[{"timestamp":"invalid","value":1}]}]}`)
	if _, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{malformed}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("malformed summary error = %v, want ErrInvalidInput", err)
	}
}

func TestAnalyzeConfigurationErrorLogSignal(t *testing.T) {
	start := time.Date(2026, 11, 19, 3, 0, 0, 0, time.UTC)
	for _, completeness := range []string{"COMPLETE", "PARTIAL"} {
		t.Run(completeness, func(t *testing.T) {
			item := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, completeness, start, start.Add(5*time.Minute), true)
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{item}})
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if result.RuleSetVersion != RuleSetVersion || result.Status != StatusCandidatesFound || len(result.Candidates) != 1 {
				t.Fatalf("analysis result = %+v", result)
			}
			candidate := result.Candidates[0]
			if candidate.RuleID != "configuration-error-log-signal.v1" || candidate.FaultType != "CONFIGURATION_ERROR_LOG_SIGNAL" ||
				candidate.EntityID != ruleTestServiceID || candidate.Confidence != ConfidenceLow ||
				len(candidate.SupportEvidenceIDs) != 1 || candidate.SupportEvidenceIDs[0] != configErrorEvidenceID ||
				len(candidate.ContradictEvidenceIDs) != 0 || candidate.TriggerChange != "" ||
				!contains(candidate.MissingRequirements, "independent_configuration_corroboration") ||
				!contains(candidate.MissingRequirements, "configuration_error_causality_unproven") {
				t.Fatalf("configuration signal exceeded its evidence: %+v", candidate)
			}
			if candidate.Proof == nil || candidate.Proof.IndependentSourceGroupCount != 1 ||
				!proofAssessmentHasStatus(candidate.Proof.Assessments, "configuration_error_log", ProofStatusSatisfied) ||
				!proofAssessmentHasStatus(candidate.Proof.Assessments, "matching_configuration_change", ProofStatusMissing) {
				t.Fatalf("configuration proof assessment = %+v", candidate.Proof)
			}
			if completeness == "PARTIAL" && !contains(candidate.MissingRequirements, "complete_configuration_log_evidence") {
				t.Fatalf("partial evidence gap missing: %+v", candidate)
			}
		})
	}
}

func TestAnalyzeConfigurationErrorRequiresWindowEvidenceAndApprovedGroup(t *testing.T) {
	start := time.Date(2026, 11, 19, 3, 0, 0, 0, time.UTC)
	tests := []struct {
		name         string
		completeness string
		inWindow     bool
		group        string
		mutate       func(*Evidence)
		missing      string
	}{
		{name: "missing", completeness: "MISSING", inWindow: true, missing: "configuration_error_log_unavailable"},
		{name: "expired", completeness: "EXPIRED", inWindow: true, missing: "configuration_error_log_unavailable"},
		{name: "empty", completeness: "COMPLETE", inWindow: false, missing: "configuration_error_log_in_window"},
		{name: "outside window", completeness: "COMPLETE", inWindow: true, missing: "configuration_error_log_in_window", mutate: func(item *Evidence) {
			item.ValueSummary = []byte(`{"entries":[{"timestamp":"2026-11-19T03:06:00Z","outside_time_window":true}]}`)
		}},
		{name: "unapproved group", completeness: "COMPLETE", inWindow: true, group: "shared:unknown", missing: "approved_independence_groups"},
		{name: "unknown template version", completeness: "COMPLETE", inWindow: true, mutate: func(item *Evidence) {
			item.QueryParameters = []byte(`{"template_id":"loki.service.config_errors.v1","template_version":2}`)
		}},
		{name: "wrong entity type", completeness: "COMPLETE", inWindow: true, mutate: func(item *Evidence) { item.EntityType = "HOST" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			item := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, test.completeness, start, start.Add(5*time.Minute), test.inWindow)
			if test.group != "" {
				item.IndependenceGroup = test.group
			}
			if test.mutate != nil {
				test.mutate(&item)
			}
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{item}})
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if len(result.Candidates) != 0 || result.Status != StatusInconclusive || (test.missing != "" && !contains(result.MissingRequirements, test.missing)) {
				t.Fatalf("analysis = %+v, want no candidate and missing %q", result, test.missing)
			}
		})
	}
}

func TestAnalyzeConfigurationErrorSupportEvidenceIsSorted(t *testing.T) {
	start := time.Date(2026, 11, 19, 3, 0, 0, 0, time.UTC)
	first := ruleConfigurationErrorEvidence(t, secondMemoryEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
	second := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
	result, err := Analyze(context.Background(), AnalysisInput{
		InvestigationID: ruleTestInvestigationID,
		Evidence:        []Evidence{first, second},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 || len(result.Candidates[0].SupportEvidenceIDs) != 2 ||
		result.Candidates[0].SupportEvidenceIDs[0] != secondMemoryEvidenceID || result.Candidates[0].SupportEvidenceIDs[1] != configErrorEvidenceID {
		t.Fatalf("configuration signal support order = %+v", result.Candidates)
	}
}

func TestAnalyzeConfigurationErrorRejectsMalformedSummaryAndForeignInvestigation(t *testing.T) {
	start := time.Date(2026, 11, 19, 3, 0, 0, 0, time.UTC)
	malformed := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
	malformed.ValueSummary = []byte(`{"entries":[`)
	if _, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{malformed}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("malformed summary error = %v, want ErrInvalidInput", err)
	}
	foreign := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
	foreign.InvestigationID = "88888888-8888-4888-8888-888888888888"
	if _, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{foreign}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("foreign Evidence error = %v, want ErrInvalidInput", err)
	}
}

func TestAnalyzeHostResourcePressureSignal(t *testing.T) {
	start := time.Date(2026, 11, 19, 4, 0, 0, 0, time.UTC)
	items := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(5*time.Minute), map[string][]float64{
		"prometheus.runtime.host.cpu.v1":              {0.4, 0.7, 0.95},
		"prometheus.runtime.host.memory_available.v1": {1024, 900, 700},
		"prometheus.runtime.host.load.v1":             {1, 2, 4},
	})
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
	if err != nil {
		t.Fatal(err)
	}
	if result.RuleSetVersion != RuleSetVersion || result.Status != StatusCandidatesFound || len(result.Candidates) != 1 {
		t.Fatalf("analysis = %+v", result)
	}
	candidate := result.Candidates[0]
	if candidate.RuleID != RuleHostResourcePressure || candidate.FaultType != "HOST_RESOURCE_PRESSURE_SIGNAL" ||
		candidate.EntityID != ruleTestHostID || candidate.Confidence != ConfidenceLow ||
		len(candidate.SupportEvidenceIDs) != 3 || candidate.ContradictEvidenceIDs == nil || candidate.TriggerChange != "" ||
		!contains(candidate.MissingRequirements, "independent_resource_corroboration") ||
		!contains(candidate.MissingRequirements, "host_pressure_causality_unproven") {
		t.Fatalf("host resource signal exceeded its evidence: %+v", candidate)
	}
	if candidate.Proof == nil || candidate.Proof.IndependentSourceGroupCount != 1 || candidate.Proof.Confidence != ConfidenceLow {
		t.Fatalf("host Prometheus metrics were counted as independent sources: %+v", candidate.Proof)
	}
}

func proofAssessmentHasStatus(assessments []ProofAssessment, obligationID, status string) bool {
	for _, assessment := range assessments {
		if assessment.ObligationID == obligationID && assessment.Status == status {
			return true
		}
	}
	return false
}

func TestAnalyzeHostResourcePressureIgnoresSamplesOutsideCommonWindow(t *testing.T) {
	start := time.Date(2026, 11, 19, 4, 0, 0, 0, time.UTC)
	items := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(4*time.Minute), map[string][]float64{
		"prometheus.runtime.host.cpu.v1":              {0.4, 0.7, 0.95},
		"prometheus.runtime.host.memory_available.v1": {1024, 900, 700},
		"prometheus.runtime.host.load.v1":             {1, 2, 4},
	})

	for index := range items {
		var metadata queryMetadata
		if err := json.Unmarshal(items[index].QueryParameters, &metadata); err != nil {
			t.Fatal(err)
		}
		var summary runtimeSummary
		if err := json.Unmarshal(items[index].ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		measurement := &summary.Measurements[0].Measurement
		samples := measurement.Samples
		if metadata.TemplateID == hostCPUtemplateID {
			samples = append(samples, prometheusconnector.Sample{Timestamp: start.Add(3 * time.Minute), Value: 1.1})
		} else {
			items[index].ObservedStart = start.Add(time.Minute)
			lastValue := samples[2].Value + 1
			if metadata.TemplateID == hostMemoryTemplateID {
				lastValue = samples[2].Value - 100
			}
			samples = append(samples[1:], prometheusconnector.Sample{
				Timestamp: start.Add(3 * time.Minute), Value: lastValue,
			})
		}
		measurement.Samples = samples
		valueSummary, err := json.Marshal(summary)
		if err != nil {
			t.Fatal(err)
		}
		items[index].ValueSummary = valueSummary
	}

	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
	if err != nil {
		t.Fatalf("Analyze with valid samples outside the common window: %v", err)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].RuleID != RuleHostResourcePressure {
		t.Fatalf("common-window host pressure signal = %+v", result)
	}
}

func TestAnalyzeHostResourcePressureRequiresAllTrendsAndApprovedGroups(t *testing.T) {
	start := time.Date(2026, 11, 19, 4, 0, 0, 0, time.UTC)
	missing := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(5*time.Minute), map[string][]float64{
		"prometheus.runtime.host.cpu.v1":              {0.4, 0.7, 0.95},
		"prometheus.runtime.host.memory_available.v1": {1024, 900, 700},
	})
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: missing})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 0 || !contains(result.MissingRequirements, "host_load_metric") {
		t.Fatalf("incomplete host pressure evidence = %+v", result)
	}

	invalid := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(5*time.Minute), map[string][]float64{
		"prometheus.runtime.host.cpu.v1":              {0.4, 0.7, 0.95},
		"prometheus.runtime.host.memory_available.v1": {1024, 900, 700},
		"prometheus.runtime.host.load.v1":             {1, 1, 4},
	})
	result, err = Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: invalid})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 0 || !contains(result.MissingRequirements, "host_load_metric_trend") {
		t.Fatalf("non-monotonic host pressure evidence = %+v", result)
	}

	unapproved := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(5*time.Minute), map[string][]float64{
		"prometheus.runtime.host.cpu.v1":              {0.4, 0.7, 0.95},
		"prometheus.runtime.host.memory_available.v1": {1024, 900, 700},
		"prometheus.runtime.host.load.v1":             {1, 2, 4},
	})
	unapproved[0].IndependenceGroup = "shared:unknown"
	result, err = Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: unapproved})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 0 || !contains(result.MissingRequirements, "approved_independence_groups") {
		t.Fatalf("unapproved host evidence = %+v", result)
	}
}

func TestAnalyzeHostResourcePressureReportsMissingCommonWindow(t *testing.T) {
	start := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
	items := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(2*time.Minute), map[string][]float64{
		hostCPUtemplateID: {0.4, 0.7, 0.95}, hostMemoryTemplateID: {1024, 900, 700}, hostLoadTemplateID: {1, 2, 4},
	})
	for index := range items {
		items[index].ObservedStart = start.Add(time.Duration(index*3) * time.Minute)
		items[index].ObservedEnd = items[index].ObservedStart.Add(2 * time.Minute)
		var summary runtimeSummary
		if err := json.Unmarshal(items[index].ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		for sampleIndex := range summary.Measurements[0].Measurement.Samples {
			summary.Measurements[0].Measurement.Samples[sampleIndex].Timestamp = items[index].ObservedStart.Add(time.Duration(sampleIndex) * time.Minute)
		}
		items[index].ValueSummary, _ = json.Marshal(summary)
	}

	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 0 || !contains(result.MissingRequirements, "host_resource_observation_overlap") {
		t.Fatalf("missing common host window was not reported: %+v", result)
	}
}

func TestAnalyzeHostResourcePressureReportsTrendsMissingInCommonWindow(t *testing.T) {
	start := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name       string
		templateID string
		missing    string
		values     []float64
	}{
		{"cpu", hostCPUtemplateID, "host_cpu_metric_trend_in_overlap", []float64{0.4, 0.7, 0.8, 0.6, 0.5}},
		{"memory", hostMemoryTemplateID, "host_memory_available_metric_trend_in_overlap", []float64{1024, 900, 700, 800, 850}},
		{"load", hostLoadTemplateID, "host_load_metric_trend_in_overlap", []float64{1, 2, 4, 3, 2}},
		{"all_trends_in_overlap", hostCPUtemplateID, "", []float64{0.4, 0.5, 0.6, 0.7, 0.8}},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := map[string][]float64{
				hostCPUtemplateID:    {0.4, 0.5, 0.6, 0.7, 0.8},
				hostMemoryTemplateID: {1024, 900, 700, 600, 500},
				hostLoadTemplateID:   {1, 2, 4, 5, 6},
			}
			values[test.templateID] = test.values
			items := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(4*time.Minute), values)
			for index := range items {
				var metadata queryMetadata
				if err := json.Unmarshal(items[index].QueryParameters, &metadata); err != nil {
					t.Fatal(err)
				}
				items[index].ObservedStart = start.Add(2 * time.Minute)
				if metadata.TemplateID == test.templateID {
					items[index].ObservedStart = start
				}
				items[index].ObservedEnd = items[index].ObservedStart.Add(4 * time.Minute)
				var summary runtimeSummary
				if err := json.Unmarshal(items[index].ValueSummary, &summary); err != nil {
					t.Fatal(err)
				}
				for sampleIndex := range summary.Measurements[0].Measurement.Samples {
					summary.Measurements[0].Measurement.Samples[sampleIndex].Timestamp = items[index].ObservedStart.Add(time.Duration(sampleIndex) * time.Minute)
				}
				items[index].ValueSummary = marshalMemoryRestart(t, summary)
			}

			var firstResult AnalysisResult
			for index, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
				input := []Evidence{items[order[0]], items[order[1]], items[order[2]]}
				result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: input})
				if err != nil {
					t.Fatal(err)
				}
				if test.missing != "" {
					if result.Status != StatusInconclusive || len(result.Candidates) != 0 || !contains(result.MissingRequirements, test.missing) {
						t.Fatalf("order %v: missing common-window trend was not reported: %+v", order, result)
					}
				} else if result.Status != StatusCandidatesFound || len(result.Candidates) != 1 || result.Candidates[0].RuleID != RuleHostResourcePressure {
					t.Fatalf("order %v: valid common-window host trend was lost: %+v", order, result)
				}
				if index == 0 {
					firstResult = result
				} else if !reflect.DeepEqual(firstResult, result) {
					t.Fatalf("order %v changed analysis: first=%+v result=%+v", order, firstResult, result)
				}
			}
		})
	}
}

func TestAnalyzeHostResourceProofPreservesPartialMetricEvidence(t *testing.T) {
	start := time.Date(2026, 11, 19, 4, 0, 0, 0, time.UTC)
	items := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(5*time.Minute), map[string][]float64{
		"prometheus.runtime.host.cpu.v1":              {0.4, 0.7, 0.95},
		"prometheus.runtime.host.memory_available.v1": {1024, 900, 700},
		"prometheus.runtime.host.load.v1":             {1, 2, 4},
	})
	items[1].Completeness = "PARTIAL"
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 {
		t.Fatalf("analysis = %+v", result)
	}
	candidate := result.Candidates[0]
	if candidate.RuleID != RuleHostResourcePressure || candidate.Proof == nil || candidate.Proof.Confidence != ConfidenceLow {
		t.Fatalf("partial host evidence was upgraded: %+v", candidate)
	}
	if len(candidate.Proof.SupportEvidenceIDs) != 3 || !contains(candidate.Proof.SupportEvidenceIDs, items[1].ID) {
		t.Fatalf("proof dropped the partial host metric: %+v", candidate.Proof)
	}
}

func TestAnalyzeHostResourcePressureDoesNotMixScopes(t *testing.T) {
	for _, mismatch := range []string{"runtime", "service", "environment", "mapping_version", "underlying_source"} {
		t.Run(mismatch, func(t *testing.T) {
			start := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
			items := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(5*time.Minute), map[string][]float64{
				hostCPUtemplateID: {0.4, 0.7, 0.95}, hostMemoryTemplateID: {1024, 900, 700}, hostLoadTemplateID: {1, 2, 4},
			})
			for index := range items {
				setHostResourceScope(t, &items[index], "docker-compose", "checkout", "demo", 3, "prometheus-primary")
			}
			setHostResourceScopeField(t, &items[1], mismatch)
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 0 {
				t.Fatalf("cross-scope host evidence was combined: %+v", result)
			}
		})
	}
}

func TestAnalyzeHostResourcePressureSelectsCoherentCompleteWitnessDeterministically(t *testing.T) {
	start := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
	base := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(5*time.Minute), map[string][]float64{
		hostCPUtemplateID: {0.4, 0.7, 0.95}, hostMemoryTemplateID: {1024, 900, 700}, hostLoadTemplateID: {1, 2, 4},
	})
	for index := range base {
		setHostResourceScope(t, &base[index], "docker-compose", "checkout", "demo", 3, "prometheus-primary")
	}
	partial := make([]Evidence, 0, len(base))
	for index, item := range base {
		copy := item
		copy.ID = []string{
			"11111111-1111-4111-8111-111111111111",
			"22222222-2222-4222-8222-222222222222",
			"33333333-3333-4333-8333-333333333333",
		}[index]
		copy.Completeness = "PARTIAL"
		partial = append(partial, copy)
	}
	items := append(append([]Evidence{}, partial...), base...)
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 {
		t.Fatalf("coherent host witness was not selected: %+v", result)
	}
	wantIDs := []string{idForHostTemplate(hostCPUtemplateID), idForHostTemplate(hostMemoryTemplateID), idForHostTemplate(hostLoadTemplateID)}
	if got := result.Candidates[0].SupportEvidenceIDs; !reflect.DeepEqual(got, uniqueSorted(wantIDs)) {
		t.Fatalf("selected support IDs = %v, want complete witness %v", got, uniqueSorted(wantIDs))
	}
	reversed := append([]Evidence{}, items...)
	slices.Reverse(reversed)
	reversedResult, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: reversed})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result.Candidates, reversedResult.Candidates) {
		t.Fatalf("host result depends on input order: first=%+v reversed=%+v", result.Candidates, reversedResult.Candidates)
	}
}

func TestAnalyzeHostResourcePressureSelectsCompleteWitnessAcrossScopes(t *testing.T) {
	start := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
	partial := ruleHostResourceEvidence(t, "PARTIAL", start, start.Add(5*time.Minute), map[string][]float64{
		hostCPUtemplateID: {0.4, 0.7, 0.95}, hostMemoryTemplateID: {1024, 900, 700}, hostLoadTemplateID: {1, 2, 4},
	})
	complete := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(5*time.Minute), map[string][]float64{
		hostCPUtemplateID: {0.4, 0.7, 0.95}, hostMemoryTemplateID: {1024, 900, 700}, hostLoadTemplateID: {1, 2, 4},
	})
	for index := range partial {
		setHostResourceScope(t, &partial[index], "", "checkout", "demo", 3, "prometheus-primary")
		partial[index].ID = []string{
			"44444444-4444-4444-8444-444444444444",
			"55555555-5555-4555-8555-555555555555",
			"66666666-6666-4666-8666-666666666666",
		}[index]
	}
	for index := range complete {
		setHostResourceScope(t, &complete[index], "docker-compose", "checkout", "demo", 4, "prometheus-primary")
	}

	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: append(partial, complete...)})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 {
		t.Fatalf("cross-scope host witness was not selected: %+v", result)
	}
	wantIDs := []string{idForHostTemplate(hostCPUtemplateID), idForHostTemplate(hostMemoryTemplateID), idForHostTemplate(hostLoadTemplateID)}
	if got := result.Candidates[0].SupportEvidenceIDs; !reflect.DeepEqual(got, uniqueSorted(wantIDs)) {
		t.Fatalf("selected support IDs = %v, want complete witness %v", got, uniqueSorted(wantIDs))
	}
	if contains(result.Candidates[0].MissingRequirements, "complete_host_resource_evidence") {
		t.Fatalf("complete cross-scope witness retained partial requirement: %+v", result.Candidates[0])
	}
}

func setHostResourceScope(t *testing.T, item *Evidence, runtime, service, environment string, mappingVersion int, underlyingSource string) {
	t.Helper()
	var metadata queryMetadata
	if err := json.Unmarshal(item.QueryParameters, &metadata); err != nil {
		t.Fatal(err)
	}
	metadata.Runtime = runtime
	metadata.Service = service
	metadata.Environment = environment
	metadata.HostID = ruleTestHostID
	metadata.MappingVersion = mappingVersion
	metadata.UnderlyingSource = underlyingSource
	item.QueryParameters, _ = json.Marshal(metadata)
}

func setHostResourceScopeField(t *testing.T, item *Evidence, field string) {
	t.Helper()
	var metadata queryMetadata
	if err := json.Unmarshal(item.QueryParameters, &metadata); err != nil {
		t.Fatal(err)
	}
	switch field {
	case "runtime":
		metadata.Runtime = "podman"
	case "service":
		metadata.Service = "payments"
	case "environment":
		metadata.Environment = "staging"
	case "mapping_version":
		metadata.MappingVersion = 4
	case "underlying_source":
		metadata.UnderlyingSource = "loki"
	default:
		t.Fatalf("unknown scope field %q", field)
	}
	item.QueryParameters, _ = json.Marshal(metadata)
}

func ruleLatencyEvidence(t *testing.T, id, investigationID, serviceID, completeness string, start, end, sampleAt time.Time) Evidence {
	t.Helper()
	queryParameters, err := json.Marshal(map[string]any{"template_id": "prometheus.database.query_latency.v1", "template_version": 1})
	if err != nil {
		t.Fatal(err)
	}
	valueSummary, err := json.Marshal(map[string]any{"series": []prometheusconnector.Series{{
		Labels:  map[string]string{"operation": "SELECT"},
		Samples: []prometheusconnector.Sample{{Timestamp: sampleAt, Value: 0.25}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return Evidence{
		ID: id, InvestigationID: investigationID, SourceType: "PROMETHEUS", EntityType: "SERVICE",
		EntityID: stringPointer(serviceID), ObservedStart: start, ObservedEnd: end,
		QueryParameters: queryParameters, ValueSummary: valueSummary, Completeness: completeness,
		IndependenceGroup: "prometheus:prometheus.database.query_latency.v1:v1",
	}
}

func ruleSlowQueryEvidence(t *testing.T, id, investigationID, serviceID, completeness string, start, end, entryAt time.Time) Evidence {
	t.Helper()
	queryParameters, err := json.Marshal(map[string]any{"template_id": "loki.service.slow_queries.v1", "template_version": 1})
	if err != nil {
		t.Fatal(err)
	}
	valueSummary, err := json.Marshal(map[string]any{"entries": []lokiconnector.Entry{{
		Timestamp: entryAt,
		Line:      slowQueryLine(slowQueryMessage),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return Evidence{
		ID: id, InvestigationID: investigationID, SourceType: "LOKI", EntityType: "SERVICE",
		EntityID: stringPointer(serviceID), ObservedStart: start, ObservedEnd: end,
		QueryParameters: queryParameters, ValueSummary: valueSummary, Completeness: completeness,
		IndependenceGroup: "loki:loki.service.slow_queries.v1:v1",
	}
}

func ruleContainerMemoryEvidence(
	t *testing.T,
	id, completeness string,
	start, end time.Time,
	series []prometheusconnector.Series,
) Evidence {
	t.Helper()
	queryParameters, err := json.Marshal(map[string]any{
		"template_id":      "prometheus.container.memory.v1",
		"template_version": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	valueSummary, err := json.Marshal(map[string]any{"series": series})
	if err != nil {
		t.Fatal(err)
	}
	return Evidence{
		ID: id, InvestigationID: ruleTestInvestigationID, SourceType: "PROMETHEUS", EntityType: "SERVICE",
		EntityID: stringPointer(ruleTestServiceID), ObservedStart: start, ObservedEnd: end,
		QueryParameters: queryParameters, ValueSummary: valueSummary, Completeness: completeness,
		IndependenceGroup: "prometheus:prometheus.container.memory.v1:v1",
	}
}

func ruleConfigurationErrorEvidence(t *testing.T, id, completeness string, start, end time.Time, inWindow bool) Evidence {
	t.Helper()
	queryParameters, err := json.Marshal(map[string]any{
		"template_id":      "loki.service.config_errors.v1",
		"template_version": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	entries := []lokiconnector.Entry{}
	if inWindow {
		entries = append(entries, lokiconnector.Entry{
			Timestamp: start.Add(time.Minute),
			Line:      redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: "private configuration error log", OriginalBytes: len("private configuration error log")},
		})
	}
	valueSummary, err := json.Marshal(map[string]any{"entries": entries})
	if err != nil {
		t.Fatal(err)
	}
	return Evidence{
		ID: id, InvestigationID: ruleTestInvestigationID, SourceType: "LOKI", EntityType: "SERVICE",
		EntityID: stringPointer(ruleTestServiceID), ObservedStart: start, ObservedEnd: end,
		QueryParameters: queryParameters, ValueSummary: valueSummary, Completeness: completeness,
		IndependenceGroup: "loki:loki.service.config_errors.v1:v1",
	}
}

func ruleHostResourceEvidence(t *testing.T, completeness string, start, end time.Time, values map[string][]float64) []Evidence {
	t.Helper()
	items := make([]Evidence, 0, len(values))
	for templateID, samples := range values {
		queryParameters, err := json.Marshal(map[string]any{"template_id": templateID, "template_version": 1})
		if err != nil {
			t.Fatal(err)
		}
		metricSamples := make([]prometheusconnector.Sample, 0, len(samples))
		for index, value := range samples {
			metricSamples = append(metricSamples, prometheusconnector.Sample{Timestamp: start.Add(time.Duration(index) * time.Minute), Value: value})
		}
		valueSummary, err := json.Marshal(map[string]any{
			"measurements": []map[string]any{{
				"entity_type": "HOST",
				"entity_id":   ruleTestHostID,
				"host_id":     ruleTestHostID,
				"measurement": runtimeconnector.Measurement{Samples: metricSamples},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, Evidence{
			ID: idForHostTemplate(templateID), InvestigationID: ruleTestInvestigationID, SourceType: "RUNTIME", EntityType: "HOST",
			EntityID: stringPointer(ruleTestHostID), ObservedStart: start, ObservedEnd: end,
			QueryParameters: queryParameters, ValueSummary: valueSummary, Completeness: completeness,
			IndependenceGroup: "prometheus:" + templateID + ":v1",
		})
	}
	return items
}

func idForHostTemplate(templateID string) string {
	switch templateID {
	case "prometheus.runtime.host.cpu.v1":
		return "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	case "prometheus.runtime.host.memory_available.v1":
		return "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	case "prometheus.runtime.host.load.v1":
		return "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	default:
		return "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	}
}

func memorySeries(start time.Time, values []float64, labels []string) prometheusconnector.Series {
	label := "container-a"
	if len(labels) > 0 {
		label = labels[0]
	}
	samples := make([]prometheusconnector.Sample, len(values))
	for index, value := range values {
		samples[index] = prometheusconnector.Sample{Timestamp: start.Add(time.Duration(index) * time.Minute), Value: value}
	}
	return prometheusconnector.Series{Labels: map[string]string{"container": label}, Samples: samples}
}

func stringPointer(value string) *string {
	return &value
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func TestAnalyzeContainerRestartRequiresMappedMetricAndLifecycleEvidence(t *testing.T) {
	start := time.Date(2026, 11, 23, 3, 0, 0, 0, time.UTC)
	containerID := "0123456789abcdef"
	hostID := ruleTestHostID
	service := "checkout-api"
	metricEvidenceID := "88888888-8888-4888-8888-888888888888"
	lifecycleEvidenceID := "99999999-9999-4999-8999-999999999999"

	makeEvidence := func(metricSamples [][2]any, eventContainer string, eventAt time.Time, mappingStatus string) []Evidence {
		t.Helper()
		observations := make([]map[string]any, 0, len(metricSamples))
		for _, sample := range metricSamples {
			observations = append(observations, map[string]any{
				"timestamp": sample[0], "value": sample[1],
			})
		}
		metricSummary, err := json.Marshal(map[string]any{
			"measurements": []any{map[string]any{
				"entity_type": "CONTAINER", "entity_id": containerID, "host_id": hostID,
				"service":        service,
				"mapping_status": mappingStatus, "mapping_version": 1,
				"last_observed_at": start.Add(3 * time.Minute),
				"state":            "observed", "stale": false, "clock_skew": false,
				"measurement": map[string]any{
					"samples": observations, "source_reference": "https://prometheus.example.test/query",
				},
			}}, "events": []any{}, "gaps": []string{}, "partial": false,
		})
		if err != nil {
			t.Fatal(err)
		}
		lifecycleSummary, err := json.Marshal(map[string]any{
			"measurements": []any{},
			"events": []any{map[string]any{
				"timestamp": eventAt, "container_id": eventContainer, "mapping_version": 1,
				"classification": "unverified_log_match", "outside_time_window": false,
				"source_reference": "https://loki.example.test/query",
				"line":             map[string]any{"trust": "untrusted_data", "source": "loki", "content": "container restarted"},
			}}, "gaps": []string{"container_lifecycle_events_unverified"}, "partial": true,
		})
		if err != nil {
			t.Fatal(err)
		}
		queryParameters := func(template string) json.RawMessage {
			underlyingSource := "PROMETHEUS"
			if template == "loki.container.restarts.v1" {
				underlyingSource = "LOKI"
			}
			value, marshalErr := json.Marshal(map[string]any{
				"template_id": template, "template_version": 1, "runtime": "docker-compose",
				"service": service, "environment": "prod", "host_id": hostID,
				"mapping_version": 1, "underlying_source": underlyingSource,
			})
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			return value
		}
		return []Evidence{
			{ID: metricEvidenceID, InvestigationID: ruleTestInvestigationID, SourceType: "RUNTIME", EntityType: "HOST", EntityID: stringPointer(hostID),
				ObservedStart: start, ObservedEnd: start.Add(2 * time.Hour), QueryParameters: queryParameters("prometheus.runtime.container.start_time.v1"),
				ValueSummary: metricSummary, Completeness: "COMPLETE", IndependenceGroup: "prometheus:prometheus.runtime.container.start_time.v1:v1"},
			{ID: lifecycleEvidenceID, InvestigationID: ruleTestInvestigationID, SourceType: "RUNTIME", EntityType: "HOST", EntityID: stringPointer(hostID),
				ObservedStart: start, ObservedEnd: start.Add(2 * time.Hour), QueryParameters: queryParameters("loki.container.restarts.v1"),
				ValueSummary: lifecycleSummary, Completeness: "PARTIAL", IndependenceGroup: "loki:loki.container.restarts.v1:v1"},
		}
	}
	oldStart := start.Add(-time.Hour).Unix()
	newStart := start.Add(2 * time.Minute).Unix()
	samples := [][2]any{
		{start.Add(time.Minute), float64(oldStart)},
		{start.Add(3 * time.Minute), float64(newStart)},
	}

	t.Run("corroborated signal", func(t *testing.T) {
		result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID,
			Evidence: makeEvidence(samples, containerID, start.Add(2*time.Minute+30*time.Second), "explicit_mapping")})
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if result.Status != StatusCandidatesFound || len(result.Candidates) != 1 {
			t.Fatalf("result = %+v", result)
		}
		candidate := result.Candidates[0]
		if candidate.RuleID != RuleContainerRestartSignal || candidate.FaultType != "CONTAINER_RESTART_SIGNAL" ||
			candidate.EntityType != "CONTAINER" || candidate.EntityID != containerID || candidate.Confidence != ConfidenceLow {
			t.Fatalf("candidate = %+v", candidate)
		}
		if !contains(candidate.SupportEvidenceIDs, metricEvidenceID) || !contains(candidate.SupportEvidenceIDs, lifecycleEvidenceID) ||
			!contains(candidate.MissingRequirements, "restart_causality_unproven") || !contains(candidate.MissingRequirements, "lifecycle_log_unverified") {
			t.Fatalf("candidate evidence or uncertainty = %+v", candidate)
		}
	})

	for _, test := range []struct {
		name           string
		samples        [][2]any
		eventContainer string
		mapping        string
		eventAt        time.Time
		lifecycleStart time.Time
	}{
		{name: "unchanged start time", samples: [][2]any{{start.Add(time.Minute), float64(oldStart)}, {start.Add(3 * time.Minute), float64(oldStart)}}, eventContainer: containerID, mapping: "explicit_mapping"},
		{name: "unmapped container", samples: samples, eventContainer: containerID, mapping: "raw_cgroup_only"},
		{name: "different container event", samples: samples, eventContainer: "fedcba9876543210", mapping: "explicit_mapping"},
		{name: "outside correlation window", samples: samples, eventContainer: containerID, mapping: "explicit_mapping", eventAt: start.Add(12 * time.Minute)},
		{name: "evaluation near log but reported start too early", samples: [][2]any{{start.Add(time.Minute), float64(oldStart)}, {start.Add(15 * time.Minute), float64(newStart)}}, eventContainer: containerID, mapping: "explicit_mapping", eventAt: start.Add(15 * time.Minute)},
		{name: "reported start predates common window", samples: samples, eventContainer: containerID, mapping: "explicit_mapping", eventAt: start.Add(4 * time.Minute), lifecycleStart: start.Add(3 * time.Minute)},
		{name: "disjoint evidence windows", samples: samples, eventContainer: containerID, mapping: "explicit_mapping", eventAt: start.Add(4 * time.Minute), lifecycleStart: start.Add(4 * time.Minute)},
		{name: "contradictory start-time regression", samples: append(append([][2]any{}, samples...), [2]any{start.Add(4 * time.Minute), float64(oldStart)}), eventContainer: containerID, mapping: "explicit_mapping"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.eventAt.IsZero() {
				test.eventAt = start.Add(2*time.Minute + 30*time.Second)
			}
			items := makeEvidence(test.samples, test.eventContainer, test.eventAt, test.mapping)
			if !test.lifecycleStart.IsZero() {
				items[1].ObservedStart = test.lifecycleStart
			}
			if test.name == "disjoint evidence windows" {
				items[0].ObservedEnd = start.Add(3 * time.Minute)
			}
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if len(result.Candidates) != 0 {
				t.Fatalf("unverified restart produced candidate: %+v", result.Candidates)
			}
		})
	}
}

func mustPrometheusSummary(t *testing.T, samples []prometheusconnector.Sample, label, value string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(prometheusSummary{Series: []prometheusconnector.Series{{Labels: map[string]string{label: value}, Samples: samples}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustLogSummary(t *testing.T, times []time.Time) json.RawMessage {
	t.Helper()
	entries := make([]lokiconnector.Entry, len(times))
	for index, at := range times {
		entries[index] = lokiconnector.Entry{Timestamp: at, Line: slowQueryLine(slowQueryMessage)}
	}
	raw, err := json.Marshal(lokiSummary{Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func ruleServiceLatencyEvidence(t *testing.T, id, serviceID, completeness string, start, end time.Time, samples []prometheusconnector.Sample) Evidence {
	t.Helper()
	item := ruleLatencyEvidence(t, id, ruleTestInvestigationID, serviceID, completeness, start, end, start)
	item.QueryParameters = []byte("{\"template_id\":\"prometheus.service.latency.v1\",\"template_version\":1}")
	item.IndependenceGroup = "prometheus:prometheus.service.latency.v1:v1"
	item.ValueSummary = mustPrometheusSummary(t, samples, "route", "/stock")
	return item
}

func TestAnalyzeSlowQueryThreeWayEvidenceAvailabilityAndCompleteness(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	samples := []prometheusconnector.Sample{{Timestamp: start, Value: .1}, {Timestamp: start.Add(time.Minute), Value: .2}, {Timestamp: start.Add(2 * time.Minute), Value: .3}}
	tests := []struct {
		name       string
		mutate     func(*Evidence)
		want       string
		confidence string
		duplicate  bool
	}{
		{name: "complete", want: ProofStatusSatisfied, confidence: ConfidenceMedium},
		{name: "partial service", mutate: func(e *Evidence) { e.Completeness = "PARTIAL" }, want: ProofStatusSatisfied, confidence: ConfidenceLow},
		{name: "missing service", mutate: func(e *Evidence) { e.Completeness = "MISSING" }, want: ProofStatusMissing, confidence: ConfidenceMedium},
		{name: "expired service", mutate: func(e *Evidence) { e.Completeness = "EXPIRED" }, want: ProofStatusMissing, confidence: ConfidenceMedium},
		{name: "unapproved independence group", mutate: func(e *Evidence) { e.IndependenceGroup = "prometheus:unapproved" }, want: ProofStatusMissing, confidence: ConfidenceMedium},
		{name: "wrong entity type", mutate: func(e *Evidence) { e.EntityType = "HOST" }, want: ProofStatusMissing, confidence: ConfidenceMedium},
		{name: "unknown version", mutate: func(e *Evidence) {
			e.QueryParameters = []byte("{\"template_id\":\"prometheus.service.latency.v1\",\"template_version\":2}")
		}, want: ProofStatusMissing, confidence: ConfidenceMedium},
		{name: "additional partial service does not downgrade complete witness", duplicate: true, want: ProofStatusSatisfied, confidence: ConfidenceMedium},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			database := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start)
			database.ValueSummary = mustPrometheusSummary(t, samples, "operation", "SELECT")
			log := ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(time.Minute))
			service := ruleServiceLatencyEvidence(t, serviceLatencyEvidenceID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), samples)
			if test.mutate != nil {
				test.mutate(&service)
			}
			evidence := []Evidence{database, log, service}
			if test.duplicate {
				partial := service
				partial.ID = secondMemoryEvidenceID
				partial.Completeness = "PARTIAL"
				evidence = append(evidence, partial)
			}
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: evidence})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 1 {
				t.Fatalf("candidates = %+v", result)
			}
			candidate := result.Candidates[0]
			if candidate.Confidence != test.confidence || !proofAssessmentHasStatus(candidate.Proof.Assessments, "service_and_query_latency_rise_correlated", test.want) {
				t.Fatalf("three-way proof = %+v, want %s/%s", candidate.Proof, test.want, test.confidence)
			}
			for _, assessment := range candidate.Proof.Assessments {
				if assessment.ObligationID == "service_and_query_latency_rise_correlated" && contains(assessment.EvidenceIDs, secondMemoryEvidenceID) {
					t.Fatalf("partial duplicate selected over complete set: %+v", assessment)
				}
			}
			if test.want == ProofStatusMissing && contains(candidate.SupportEvidenceIDs, serviceLatencyEvidenceID) {
				t.Fatalf("unmatched service cited: %+v", candidate)
			}
		})
	}
	for _, partialIndex := range []int{0, 1} {
		database := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start)
		database.ValueSummary = mustPrometheusSummary(t, samples, "operation", "SELECT")
		log := ruleSlowQueryEvidence(t, slowQueryEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), start.Add(time.Minute))
		service := ruleServiceLatencyEvidence(t, serviceLatencyEvidenceID, ruleTestServiceID, "COMPLETE", start, start.Add(5*time.Minute), samples)
		evidence := []Evidence{database, log, service}
		evidence[partialIndex].Completeness = "PARTIAL"
		result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: evidence})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Candidates) != 1 || result.Candidates[0].Confidence != ConfidenceLow || !proofAssessmentHasStatus(result.Candidates[0].Proof.Assessments, "service_and_query_latency_rise_correlated", ProofStatusSatisfied) {
			t.Fatalf("partial required witness was hidden: %+v", result)
		}
	}
}
