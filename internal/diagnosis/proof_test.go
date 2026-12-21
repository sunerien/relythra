package diagnosis

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

const proofTestInvestigationID = "11111111-1111-4111-8111-111111111111"

func TestProofPolicyCatalogHasFourVersionedFaultTypes(t *testing.T) {
	if ProofPolicyVersion == "" {
		t.Fatal("ProofPolicyVersion must be versioned")
	}
	for _, faultType := range []string{
		ProofFaultSlowSQL,
		ProofFaultMemoryLeak,
		ProofFaultConfiguration,
		ProofFaultRuntimeResource,
	} {
		policy, ok := LookupProofPolicy(faultType)
		if !ok || policy.FaultType != faultType || len(policy.MinimumObligationIDs) == 0 || len(policy.HighConfidenceObligationIDs) == 0 {
			t.Errorf("LookupProofPolicy(%q) = %+v, %t", faultType, policy, ok)
		}
	}
	policy, _ := LookupProofPolicy(ProofFaultSlowSQL)
	policy.MinimumObligationIDs[0] = "mutated"
	policy.ExpectedSourceFamilies["service_latency_observed"][0] = "mutated"
	again, _ := LookupProofPolicy(ProofFaultSlowSQL)
	if again.MinimumObligationIDs[0] == "mutated" || again.ExpectedSourceFamilies["service_latency_observed"][0] == "mutated" {
		t.Fatal("mutating returned policy changed the registered catalog")
	}
}

func TestProofEvaluationCanReadHistoricalVersionedJSON(t *testing.T) {
	const historical = `{"policy_version":"v1.0.0","fault_type":"DATABASE_PERFORMANCE","confidence":"MEDIUM","assessments":[{"obligation_id":"service_latency_increased","status":"satisfied","evidence_ids":["10000000-0000-4000-8000-000000000001"]}],"support_evidence_ids":["10000000-0000-4000-8000-000000000001"],"contradict_evidence_ids":[],"independent_source_groups":["prometheus"],"independent_source_group_count":1,"reasons":["insufficient_independent_evidence"],"explanation":"historical explanation"}`
	var result ProofEvaluation
	if err := json.Unmarshal([]byte(historical), &result); err != nil {
		t.Fatalf("decode historical proof evaluation: %v", err)
	}
	if result.PolicyVersion != "v1.0.0" || result.Confidence != ConfidenceMedium || len(result.Assessments) != 1 ||
		result.Assessments[0].ObligationID != "service_latency_increased" {
		t.Fatalf("historical proof evaluation changed during decode: %+v", result)
	}
}

func TestEvaluateProofsDoesNotInferMemoryOnsetFromStatusAlone(t *testing.T) {
	const memory = "10000000-0000-4000-8000-000000000001"
	const release = "10000000-0000-4000-8000-000000000002"
	result, err := EvaluateProofs(ProofEvaluationInput{
		InvestigationID: proofTestInvestigationID, FaultType: ProofFaultMemoryLeak,
		Assessments: []ProofAssessment{
			proofSatisfied("same_container_memory_growth", memory),
			proofContradicted("growth_started_after_deployment", release),
		},
		Evidence: []ProofEvidence{
			proofEvidence(memory, "prometheus:memory", "COMPLETE"),
			proofEvidence(release, "deployment:release", "COMPLETE"),
		},
	})
	if err != nil || contains(result.Reasons, "memory_growth_predates_deployment") {
		t.Fatalf("generic assessment without a sampled timeline: %+v, %v", result, err)
	}
}

func TestEvaluateProofsConfidenceLevels(t *testing.T) {
	tests := []struct {
		name       string
		faultType  string
		assess     []ProofAssessment
		evidence   []ProofEvidence
		temporal   bool
		scope      bool
		want       string
		wantReason string
	}{
		{
			name: "all obligations and independent complete evidence",
			assess: []ProofAssessment{
				proofSatisfied("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
				proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
				proofSatisfied("relevant_deployment_change", "10000000-0000-4000-8000-000000000003"),
				proofSatisfied("resource_and_traffic_alternatives_checked", "10000000-0000-4000-8000-000000000004"),
				proofSatisfied("database_query_latency_increased", "10000000-0000-4000-8000-000000000001"),
				proofSatisfied("service_and_query_latency_rise_correlated", "10000000-0000-4000-8000-000000000001"),
				proofSatisfied("dependency_probes_ready", "10000000-0000-4000-8000-000000000005"),
			},
			evidence: []ProofEvidence{
				proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000003", "github:diff", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000004", "prometheus:resource-check", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000005", "prometheus:readiness", "COMPLETE"),
			},
			temporal: true, scope: true, want: ConfidenceHigh,
		},
		{
			name: "minimum evidence from independent sources with open high obligations",
			assess: []ProofAssessment{
				proofSatisfied("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
				proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
			},
			evidence: []ProofEvidence{
				proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
			},
			temporal: true, scope: true, want: ConfidenceMedium,
			wantReason: "high_confidence_obligations_missing",
		},
		{
			name:      "derived metrics from one source count once",
			faultType: ProofFaultRuntimeResource,
			assess: []ProofAssessment{
				proofSatisfied("host_or_container_resource_pressure", "10000000-0000-4000-8000-000000000001"),
				proofSatisfied("matching_runtime_event", "10000000-0000-4000-8000-000000000002"),
			},
			evidence: []ProofEvidence{
				proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:host-cpu", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000002", "prometheus:container-memory", "COMPLETE"),
			},
			temporal: true, scope: true, want: ConfidenceLow,
			wantReason: "insufficient_independent_evidence",
		},
		{
			name: "missing minimum proof is inconclusive",
			assess: []ProofAssessment{
				proofSatisfied("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
			},
			evidence: []ProofEvidence{proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "COMPLETE")},
			temporal: true, scope: true, want: ConfidenceInconclusive,
			wantReason: "minimum_proof_obligation_missing",
		},
		{
			name: "minimum contradiction is inconclusive",
			assess: []ProofAssessment{
				proofContradicted("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
				proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
			},
			evidence: []ProofEvidence{
				proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
			},
			temporal: true, scope: true, want: ConfidenceInconclusive,
			wantReason: "minimum_proof_obligation_contradicted",
		},
		{
			name: "partial evidence caps at low",
			assess: []ProofAssessment{
				proofSatisfied("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
				proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
			},
			evidence: []ProofEvidence{
				proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "PARTIAL"),
				proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
			},
			temporal: true, scope: true, want: ConfidenceLow,
			wantReason: "partial_evidence",
		},
		{
			name: "time or scope mismatch prevents high confidence",
			assess: []ProofAssessment{
				proofSatisfied("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
				proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
				proofSatisfied("relevant_deployment_change", "10000000-0000-4000-8000-000000000003"),
				proofSatisfied("resource_and_traffic_alternatives_checked", "10000000-0000-4000-8000-000000000004"),
			},
			evidence: []ProofEvidence{
				proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000003", "github:diff", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000004", "prometheus:resource-check", "COMPLETE"),
			},
			temporal: false, scope: true, want: ConfidenceMedium,
			wantReason: "temporal_alignment_not_proven",
		},
		{
			name: "significant nonminimum contradiction blocks high",
			assess: []ProofAssessment{
				proofSatisfied("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
				proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
				proofSatisfied("relevant_deployment_change", "10000000-0000-4000-8000-000000000003"),
				proofContradicted("resource_and_traffic_alternatives_checked", "10000000-0000-4000-8000-000000000004"),
			},
			evidence: []ProofEvidence{
				proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000003", "github:diff", "COMPLETE"),
				proofEvidence("10000000-0000-4000-8000-000000000004", "prometheus:resource-check", "COMPLETE"),
			},
			temporal: true, scope: true, want: ConfidenceMedium,
			wantReason: "significant_contradiction",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			faultType := test.faultType
			if faultType == "" {
				faultType = ProofFaultSlowSQL
			}
			result, err := EvaluateProofs(ProofEvaluationInput{
				InvestigationID: proofTestInvestigationID,
				FaultType:       faultType,
				Assessments:     test.assess,
				Evidence:        test.evidence,
				TemporalAligned: test.temporal,
				ScopeAligned:    test.scope,
			})
			if err != nil {
				t.Fatalf("EvaluateProofs: %v", err)
			}
			if result.Confidence != test.want {
				t.Fatalf("confidence = %q, want %q; reasons=%v", result.Confidence, test.want, result.Reasons)
			}
			if result.Explanation == "" {
				t.Error("evaluation explanation is empty")
			}
			if test.wantReason != "" && !contains(result.Reasons, test.wantReason) {
				t.Errorf("reasons %v do not include %q", result.Reasons, test.wantReason)
			}
		})
	}
}

func TestEvaluateProofsExpiredRequiredEvidenceIsInconclusive(t *testing.T) {
	result, err := EvaluateProofs(ProofEvaluationInput{
		InvestigationID: proofTestInvestigationID,
		FaultType:       ProofFaultSlowSQL,
		Assessments: []ProofAssessment{
			{ObligationID: "service_latency_observed", Status: ProofStatusMissing},
			proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
		},
		Evidence: []ProofEvidence{
			proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "EXPIRED"),
			proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
		},
		TemporalAligned: true,
		ScopeAligned:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Confidence != ConfidenceInconclusive || !contains(result.Reasons, "minimum_proof_obligation_missing") {
		t.Fatalf("expired required evidence result = %+v", result)
	}
}

func TestHostCodeAlternativeRequiresGitHubRecord(t *testing.T) {
	const id = "10000000-0000-4000-8000-000000000001"
	item := proofEvidence(id, "deployment:release", "COMPLETE")
	input := ProofEvaluationInput{InvestigationID: proofTestInvestigationID, FaultType: ProofFaultRuntimeResource, Evidence: []ProofEvidence{item}, Assessments: []ProofAssessment{proofContradicted("stronger_code_alternatives_checked", id)}}
	if _, err := EvaluateProofs(input); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("deployment alone cannot establish a code change")
	}
	input.Evidence[0].SourceType = "GITHUB"
	if _, err := EvaluateProofs(input); err != nil {
		t.Fatalf("deployed GitHub evidence rejected: %v", err)
	}
}

func TestHostClockSupportStillRequiresCodeAlternativesCheck(t *testing.T) {
	input := ProofEvaluationInput{InvestigationID: proofTestInvestigationID, FaultType: ProofFaultRuntimeResource, TemporalAligned: true, ScopeAligned: true}
	for i, obligation := range []string{"host_or_container_resource_pressure", "matching_runtime_event", "affected_scope_confirmed", "healthy_peer_comparison", "clock_skew_checked"} {
		id := fmt.Sprintf("10000000-0000-4000-8000-%012d", i+1)
		group := "prometheus:" + obligation
		if obligation == "matching_runtime_event" {
			group = "loki:heap"
		}
		input.Evidence = append(input.Evidence, proofEvidence(id, group, "COMPLETE"))
		input.Assessments = append(input.Assessments, proofSatisfied(obligation, id))
	}
	result, err := EvaluateProofs(input)
	if err != nil || result.Confidence != ConfidenceMedium || !contains(result.Reasons, "high_confidence_obligations_missing") {
		t.Fatalf("missing alternative check: %s %v", result.Confidence, err)
	}
	input.Assessments = append(input.Assessments, proofSatisfied("stronger_code_alternatives_checked", input.Evidence[0].ID))
	if _, err := EvaluateProofs(input); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("resource signal cannot exclude code changes")
	}
}

func TestEvaluateProofsCanReachHighOnlyWithCompletePolicyForEachFaultType(t *testing.T) {
	faultTypes := []string{
		ProofFaultSlowSQL,
		ProofFaultMemoryLeak,
		ProofFaultConfiguration,
		ProofFaultRuntimeResource,
	}
	for _, faultType := range faultTypes {
		t.Run(faultType, func(t *testing.T) {
			policy, ok := LookupProofPolicy(faultType)
			if !ok {
				t.Fatalf("missing policy for %q", faultType)
			}
			obligationIDs := append(append([]string(nil), policy.MinimumObligationIDs...), policy.HighConfidenceObligationIDs...)
			input := ProofEvaluationInput{
				InvestigationID: proofTestInvestigationID,
				FaultType:       faultType,
				TemporalAligned: true,
				ScopeAligned:    true,
			}
			for i, obligationID := range obligationIDs {
				evidenceID := fmt.Sprintf("10000000-0000-4000-8000-%012d", i+10)
				input.Assessments = append(input.Assessments, proofSatisfied(obligationID, evidenceID))
				families := policy.ExpectedSourceFamilies[obligationID]
				if len(families) == 0 {
					t.Fatalf("obligation %q has no expected source family", obligationID)
				}
				family := families[i%len(families)]
				if obligationID == "matching_configuration_change" {
					// A complete configuration proof includes release evidence as well as logs.
					family = "github"
				}
				input.Evidence = append(input.Evidence, proofEvidence(evidenceID, family+":"+obligationID, "COMPLETE"))
			}
			result, err := EvaluateProofs(input)
			if err != nil {
				t.Fatalf("EvaluateProofs: %v", err)
			}
			if result.Confidence != ConfidenceHigh {
				t.Fatalf("confidence = %q, want %q; result=%+v", result.Confidence, ConfidenceHigh, result)
			}
			if faultType == ProofFaultSlowSQL {
				for i := range input.Assessments {
					a := &input.Assessments[i]
					if a.ObligationID != "dependency_probes_ready" {
						continue
					}
					a.Status = ProofStatusContradicted
					result, err = EvaluateProofs(input)
					if err != nil || result.Confidence != ConfidenceMedium || !contains(result.Reasons, "significant_contradiction") {
						t.Fatalf("failed probe must block high: %+v, %v", result, err)
					}
					a.Status, a.EvidenceIDs = ProofStatusMissing, nil
					result, err = EvaluateProofs(input)
					if err != nil || result.Confidence != ConfidenceMedium || !contains(result.Reasons, "high_confidence_obligations_missing") {
						t.Fatalf("missing probe must block high: %+v, %v", result, err)
					}
				}
			}
			if faultType == ProofFaultMemoryLeak {
				for i := range input.Assessments {
					if input.Assessments[i].ObligationID == "growth_isolated_to_one_release_label" {
						input.Assessments[i].Status = ProofStatusContradicted
					}
				}
				result, err := EvaluateProofs(input)
				if err != nil || result.Confidence != ConfidenceMedium || !contains(result.Reasons, "significant_contradiction") {
					t.Fatalf("release counterevidence must cap confidence: %+v, %v", result, err)
				}
			}
		})
	}
}

func TestEvaluateProofsConflictingCandidatesAreInconclusive(t *testing.T) {
	input := ProofEvaluationInput{
		InvestigationID: proofTestInvestigationID,
		FaultType:       ProofFaultSlowSQL,
		Assessments: []ProofAssessment{
			proofSatisfied("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
			proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
		},
		Evidence: []ProofEvidence{
			proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "COMPLETE"),
			proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
		},
		TemporalAligned:       true,
		ScopeAligned:          true,
		ConflictingCandidates: true,
	}
	result, err := EvaluateProofs(input)
	if err != nil {
		t.Fatal(err)
	}
	if result.Confidence != ConfidenceInconclusive || !contains(result.Reasons, "conflicting_candidates") {
		t.Fatalf("conflicting proof result = %+v", result)
	}
}

func TestEvaluateProofsRejectsInvalidEvidenceAndObligations(t *testing.T) {
	base := ProofEvaluationInput{
		InvestigationID: proofTestInvestigationID,
		FaultType:       ProofFaultSlowSQL,
		Assessments: []ProofAssessment{
			proofSatisfied("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
			proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
		},
		Evidence: []ProofEvidence{
			proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "COMPLETE"),
			proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
		},
		TemporalAligned: true,
		ScopeAligned:    true,
	}
	tests := []struct {
		name   string
		mutate func(*ProofEvaluationInput)
	}{
		{name: "unknown fault type", mutate: func(in *ProofEvaluationInput) { in.FaultType = "UNKNOWN" }},
		{name: "foreign investigation evidence", mutate: func(in *ProofEvaluationInput) {
			in.Evidence[0].InvestigationID = "22222222-2222-4222-8222-222222222222"
		}},
		{name: "unknown Evidence reference", mutate: func(in *ProofEvaluationInput) {
			in.Assessments[0].EvidenceIDs[0] = "10000000-0000-4000-8000-000000000099"
		}},
		{name: "duplicate Evidence ID", mutate: func(in *ProofEvaluationInput) { in.Evidence = append(in.Evidence, in.Evidence[0]) }},
		{name: "missing independence group", mutate: func(in *ProofEvaluationInput) { in.Evidence[0].IndependenceGroup = " " }},
		{name: "source type and independence group disagree", mutate: func(in *ProofEvaluationInput) { in.Evidence[0].SourceType = "LOKI" }},
		{name: "unrecognized independence family", mutate: func(in *ProofEvaluationInput) { in.Evidence[0].IndependenceGroup = "prometheus-alt:latency" }},
		{name: "wrong Evidence source for obligation", mutate: func(in *ProofEvaluationInput) {
			in.Evidence[0].SourceType = "LOKI"
			in.Evidence[0].IndependenceGroup = "loki:latency"
		}},
		{name: "expired Evidence cannot be cited", mutate: func(in *ProofEvaluationInput) { in.Evidence[0].Completeness = "EXPIRED" }},
		{name: "unknown obligation", mutate: func(in *ProofEvaluationInput) {
			in.Assessments = append(in.Assessments, proofSatisfied("invented", "10000000-0000-4000-8000-000000000001"))
		}},
		{name: "duplicate obligation", mutate: func(in *ProofEvaluationInput) { in.Assessments = append(in.Assessments, in.Assessments[0]) }},
		{name: "invalid status", mutate: func(in *ProofEvaluationInput) { in.Assessments[0].Status = "maybe" }},
		{name: "satisfied proof without evidence", mutate: func(in *ProofEvaluationInput) { in.Assessments[0].EvidenceIDs = nil }},
		{name: "same Evidence cannot support and contradict", mutate: func(in *ProofEvaluationInput) {
			in.Assessments = append(in.Assessments, ProofAssessment{
				ObligationID: "resource_and_traffic_alternatives_checked",
				Status:       ProofStatusContradicted,
				EvidenceIDs:  []string{"10000000-0000-4000-8000-000000000001"},
			})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := cloneProofInput(base)
			test.mutate(&input)
			if _, err := EvaluateProofs(input); err == nil {
				t.Fatal("EvaluateProofs error = nil, want ErrInvalidInput")
			} else if !isInvalidDiagnosisInput(err) {
				t.Fatalf("EvaluateProofs error = %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestEvaluateProofsOutputIsDeterministicAndSorted(t *testing.T) {
	input := ProofEvaluationInput{
		InvestigationID: proofTestInvestigationID,
		FaultType:       ProofFaultSlowSQL,
		Assessments: []ProofAssessment{
			proofSatisfied("slow_query_log_correlated", "10000000-0000-4000-8000-000000000002"),
			proofSatisfied("service_latency_observed", "10000000-0000-4000-8000-000000000001"),
		},
		Evidence: []ProofEvidence{
			proofEvidence("10000000-0000-4000-8000-000000000002", "loki:slow-query", "COMPLETE"),
			proofEvidence("10000000-0000-4000-8000-000000000001", "prometheus:latency", "COMPLETE"),
		},
		TemporalAligned: true,
		ScopeAligned:    true,
	}
	first, err := EvaluateProofs(input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := EvaluateProofs(input)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("same input produced different outputs:\nfirst=%+v\nsecond=%+v", first, second)
	}
	if !reflect.DeepEqual(first.SupportEvidenceIDs, []string{
		"10000000-0000-4000-8000-000000000001",
		"10000000-0000-4000-8000-000000000002",
	}) {
		t.Fatalf("support IDs are not sorted: %v", first.SupportEvidenceIDs)
	}
	if !reflect.DeepEqual(first.IndependentSourceGroups, []string{"loki", "prometheus"}) {
		t.Fatalf("source groups are not sorted/deduplicated: %v", first.IndependentSourceGroups)
	}
}

func proofSatisfied(obligationID, evidenceID string) ProofAssessment {
	return ProofAssessment{ObligationID: obligationID, Status: ProofStatusSatisfied, EvidenceIDs: []string{evidenceID}}
}

func proofContradicted(obligationID, evidenceID string) ProofAssessment {
	return ProofAssessment{ObligationID: obligationID, Status: ProofStatusContradicted, EvidenceIDs: []string{evidenceID}}
}

func proofEvidence(id, independenceGroup, completeness string) ProofEvidence {
	family := independenceFamily(independenceGroup)
	sourceType := map[string]string{
		"prometheus": "PROMETHEUS",
		"loki":       "LOKI",
		"github":     "GITHUB",
		"deployment": "DEPLOYMENT",
		"grafana":    "GRAFANA",
		"runtime":    "RUNTIME",
	}[family]
	return ProofEvidence{ID: id, InvestigationID: proofTestInvestigationID, SourceType: sourceType, IndependenceGroup: independenceGroup, Completeness: completeness}
}

func cloneProofInput(input ProofEvaluationInput) ProofEvaluationInput {
	input.Assessments = append([]ProofAssessment(nil), input.Assessments...)
	for i := range input.Assessments {
		input.Assessments[i].EvidenceIDs = append([]string(nil), input.Assessments[i].EvidenceIDs...)
	}
	input.Evidence = append([]ProofEvidence(nil), input.Evidence...)
	return input
}

func isInvalidDiagnosisInput(err error) bool {
	return errors.Is(err, ErrInvalidInput)
}
