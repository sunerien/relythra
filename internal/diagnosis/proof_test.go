package diagnosis

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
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

func TestChangeProofRequiresDiffEvenWithinDeploymentFamily(t *testing.T) {
	const deployed, diff = "10000000-0000-4000-8000-000000000001", "10000000-0000-4000-8000-000000000002"
	for fault, obligation := range map[string]string{
		ProofFaultConfiguration: "matching_configuration_change",
		ProofFaultSlowSQL:       "relevant_deployment_change",
	} {
		t.Run(fault, func(t *testing.T) {
			input := ProofEvaluationInput{
				InvestigationID: proofTestInvestigationID, FaultType: fault,
				Evidence:    []ProofEvidence{proofEvidence(deployed, "deployment:release", "COMPLETE"), proofEvidence(diff, "deployment:release", "COMPLETE")},
				Assessments: []ProofAssessment{proofSatisfied(obligation, deployed)},
			}
			input.Evidence[1].SourceType = "GITHUB"
			if _, err := EvaluateProofs(input); !errors.Is(err, ErrInvalidInput) {
				t.Error("uncited GitHub evidence allowed deployment alone to establish a change")
			}
			input.Assessments[0].EvidenceIDs = []string{deployed, diff}
			if _, err := EvaluateProofs(input); err != nil {
				t.Fatal(err)
			}
		})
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

// Pin the obligations independently of LookupProofPolicy. Each row has its
// own evidence so removing a single check never changes another one's role.
// The resource HIGH case tests the evaluator with a supplied code check.
// Analyze cannot yet establish that positive check from collected evidence.
func TestEvaluateProofsConfidenceMatrix(t *testing.T) {
	type witness struct{ obligation, source, group string }
	for _, tc := range []struct {
		fault   string
		minimum int // leading obligations required to retain the candidate
		rows    []witness
	}{
		{ProofFaultSlowSQL, 2, []witness{
			{"service_latency_observed", "PROMETHEUS", "prometheus:latency"},
			{"slow_query_log_correlated", "LOKI", "loki:query"},
			{"database_query_latency_increased", "PROMETHEUS", "prometheus:database"},
			{"service_and_query_latency_rise_correlated", "PROMETHEUS", "prometheus:latency"},
			{"relevant_deployment_change", "GITHUB", "deployment:release"},
			{"resource_and_traffic_alternatives_checked", "PROMETHEUS", "prometheus:traffic"},
			{"dependency_probes_ready", "PROMETHEUS", "prometheus:readiness"},
		}},
		{ProofFaultMemoryLeak, 1, []witness{
			{"same_container_memory_growth", "RUNTIME", "prometheus:memory"},
			{"growth_started_after_deployment", "DEPLOYMENT", "deployment:release"},
			{"growth_isolated_to_one_release_label", "PROMETHEUS", "prometheus:readiness"},
			{"oom_or_restart_after_growth", "RUNTIME", "loki:restart"},
			{"healthy_peer_or_host_comparison", "RUNTIME", "prometheus:host"},
			{"traffic_spike_checked", "PROMETHEUS", "prometheus:traffic"},
		}},
		{ProofFaultConfiguration, 1, []witness{
			{"configuration_error_log", "LOKI", "loki:configuration"},
			{"configuration_key_identified", "LOKI", "loki:configuration"},
			{"matching_configuration_change", "GITHUB", "deployment:release"},
			{"dependency_network_alternatives_checked", "PROMETHEUS", "prometheus:readiness"},
		}},
		{ProofFaultRuntimeResource, 1, []witness{
			{"host_or_container_resource_pressure", "RUNTIME", "prometheus:host"},
			{"matching_runtime_event", "RUNTIME", "loki:heap"},
			{"affected_scope_confirmed", "PROMETHEUS", "prometheus:readiness"},
			{"healthy_peer_comparison", "RUNTIME", "prometheus:memory"},
			{"clock_skew_checked", "PROMETHEUS", "prometheus:clock"},
			{"stronger_code_alternatives_checked", "GITHUB", "deployment:release"},
		}},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			base := ProofEvaluationInput{InvestigationID: proofTestInvestigationID, FaultType: tc.fault, TemporalAligned: true, ScopeAligned: true}
			var ids []string
			for i, row := range tc.rows {
				id := fmt.Sprintf("10000000-0000-4000-8000-%012d", i+1)
				ids = append(ids, id)
				base.Evidence = append(base.Evidence, ProofEvidence{
					ID: id, InvestigationID: base.InvestigationID, SourceType: row.source, IndependenceGroup: row.group, Completeness: "COMPLETE",
				})
				base.Assessments = append(base.Assessments, proofSatisfied(row.obligation, id))
			}
			check := func(t *testing.T, in ProofEvaluationInput, confidence, reason string) ProofEvaluation {
				t.Helper()
				got, err := EvaluateProofs(in)
				if err != nil {
					t.Fatal(err)
				}
				var reasons []string
				if reason != "" {
					reasons = []string{reason}
				}
				if got.Confidence != confidence || !slices.Equal(got.Reasons, reasons) || got.FaultType != tc.fault || got.Explanation == "" {
					t.Fatalf("want %s %v, got %+v", confidence, reasons, got)
				}
				return got
			}
			t.Run("complete", func(t *testing.T) {
				in := cloneProofInput(base)
				slices.Reverse(in.Assessments)
				slices.Reverse(in.Evidence)
				got := check(t, in, "HIGH", "")
				if !reflect.DeepEqual(got.Assessments, base.Assessments) || !slices.Equal(got.SupportEvidenceIDs, ids) || len(got.ContradictEvidenceIDs) != 0 ||
					got.IndependentSourceGroupCount != 3 || !slices.Equal(got.IndependentSourceGroups, []string{"deployment", "loki", "prometheus"}) {
					t.Fatalf("unexpected complete proof: %+v", got)
				}
			})
			for i, row := range tc.rows {
				remaining := slices.Delete(slices.Clone(ids), i, i+1)
				t.Run(row.obligation+"/wrong source", func(t *testing.T) {
					in := cloneProofInput(base)
					// A valid record of an unrelated type must still be rejected.
					source, group := "GRAFANA", "grafana:alert"
					if row.obligation == "resource_and_traffic_alternatives_checked" || row.obligation == "traffic_spike_checked" {
						source, group = "LOKI", "loki:query"
					}
					in.Evidence[i].SourceType, in.Evidence[i].IndependenceGroup = source, group
					if _, err := EvaluateProofs(in); !errors.Is(err, ErrInvalidInput) {
						t.Fatalf("incorrect source %s: got %v, want ErrInvalidInput", source, err)
					}
				})
				t.Run(row.obligation+"/missing", func(t *testing.T) {
					in := cloneProofInput(base)
					in.Assessments = slices.Delete(in.Assessments, i, i+1)
					in.Evidence[i].Completeness = "EXPIRED"
					confidence, reason := "MEDIUM", "high_confidence_obligations_missing"
					if i < tc.minimum {
						confidence, reason = "INCONCLUSIVE", "minimum_proof_obligation_missing"
					}
					got := check(t, in, confidence, reason)
					want := ProofAssessment{ObligationID: row.obligation, Status: "missing", EvidenceIDs: []string{}}
					if len(got.Assessments) != len(tc.rows) || !reflect.DeepEqual(got.Assessments[i], want) ||
						!slices.Equal(got.SupportEvidenceIDs, remaining) || len(got.ContradictEvidenceIDs) != 0 {
						t.Fatalf("missing obligation or expired reference mishandled: %+v", got)
					}
				})
				t.Run(row.obligation+"/contradicted", func(t *testing.T) {
					in := cloneProofInput(base)
					in.Assessments[i].Status = "contradicted"
					confidence, reason := "MEDIUM", "significant_contradiction"
					if i < tc.minimum {
						confidence, reason = "INCONCLUSIVE", "minimum_proof_obligation_contradicted"
					}
					got := check(t, in, confidence, reason)
					if !reflect.DeepEqual(got.Assessments, in.Assessments) || !slices.Equal(got.SupportEvidenceIDs, remaining) ||
						!slices.Equal(got.ContradictEvidenceIDs, []string{ids[i]}) {
						t.Fatalf("incorrect evidence roles: %+v", got)
					}
				})
			}
			t.Run("partial", func(t *testing.T) {
				in := cloneProofInput(base)
				in.Evidence[0].Completeness = "PARTIAL"
				check(t, in, "LOW", "partial_evidence")
			})
			t.Run("time", func(t *testing.T) {
				in := base
				in.TemporalAligned = false
				check(t, in, "MEDIUM", "temporal_alignment_not_proven")
			})
			t.Run("scope", func(t *testing.T) {
				in := base
				in.ScopeAligned = false
				check(t, in, "MEDIUM", "scope_alignment_not_proven")
			})
			t.Run("competing candidate", func(t *testing.T) {
				in := base
				in.ConflictingCandidates = true
				check(t, in, "INCONCLUSIVE", "conflicting_candidates")
			})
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
