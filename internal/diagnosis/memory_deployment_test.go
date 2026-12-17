package diagnosis

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
)

const memoryDeploymentID = "d1111111-1111-4111-8111-111111111111"
const memoryDeploymentEventID = "d2222222-2222-4222-8222-222222222222"
const memoryDeploymentProjectID = "d3333333-3333-4333-8333-333333333333"

func setRuntimeStep(t *testing.T, item *Evidence, step string) {
	t.Helper()
	var query map[string]any
	if err := json.Unmarshal(item.QueryParameters, &query); err != nil {
		t.Fatal(err)
	}
	if step == "" {
		delete(query, "step")
	} else {
		query["step"] = step
	}
	item.QueryParameters = marshalMemoryRestart(t, query)
}

func memoryDeploymentFixture(t *testing.T) AnalysisInput {
	t.Helper()
	items := memoryRestartFixture(t)[:2]
	start := items[0].ObservedStart
	for i := range items {
		items[i].ObservedEnd = start.Add(7 * time.Minute)
		setRuntimeStep(t, &items[i], "1m0s")
	}
	editMemoryRestartSummary(t, &items[0], func(s *runtimeSummary) {
		s.Measurements[0].Measurement.Samples = []prometheusconnector.Sample{
			{Timestamp: start, Value: 100}, {Timestamp: start.Add(time.Minute), Value: 100},
			{Timestamp: start.Add(2 * time.Minute), Value: 100}, {Timestamp: start.Add(3 * time.Minute), Value: 100},
			{Timestamp: start.Add(4 * time.Minute), Value: 100}, {Timestamp: start.Add(5 * time.Minute), Value: 100},
			{Timestamp: start.Add(6 * time.Minute), Value: 120}, {Timestamp: start.Add(7 * time.Minute), Value: 140},
		}
	})
	var memory runtimeSummary
	if err := json.Unmarshal(items[0].ValueSummary, &memory); err != nil {
		t.Fatal(err)
	}
	editMemoryRestartSummary(t, &items[1], func(s *runtimeSummary) {
		s.Measurements[0].Measurement.Samples = append([]prometheusconnector.Sample(nil), memory.Measurements[0].Measurement.Samples...)
		for i := range s.Measurements[0].Measurement.Samples {
			s.Measurements[0].Measurement.Samples[i].Value = float64(start.Add(-time.Hour).Unix())
		}
	})
	items = append(items, Evidence{ID: memoryDeploymentID, InvestigationID: ruleTestInvestigationID,
		SourceType: "DEPLOYMENT", EntityType: "SERVICE", EntityID: stringPointer(ruleTestServiceID),
		ObservedStart: start.Add(3 * time.Minute), ObservedEnd: start.Add(4 * time.Minute), Completeness: "COMPLETE",
		IndependenceGroup: "deployment:" + memoryDeploymentEventID,
		QueryParameters:   marshalMemoryRestart(t, map[string]any{"deployment_event_id": memoryDeploymentEventID}),
		ValueSummary: marshalMemoryRestart(t, map[string]any{"project_id": memoryDeploymentProjectID, "environment": "prod",
			"status": "SUCCEEDED", "finished": true, "source_consistency": "MATCHED", "source_conflicts": []string{}}),
	})
	return AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items, Scope: &ServiceScope{
		InvestigationID: ruleTestInvestigationID, ProjectID: memoryDeploymentProjectID, ServiceID: ruleTestServiceID,
		ServiceSlug: "checkout-api", Environment: "prod",
	}}
}

func TestAnalyzeMemoryDeploymentWitness(t *testing.T) {
	input := memoryDeploymentFixture(t)
	result, err := Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 {
		t.Fatalf("candidates = %+v", result.Candidates)
	}
	candidate := result.Candidates[0]
	assessment := memoryRestartAssessment(t, candidate, "growth_started_after_deployment")
	want := uniqueSorted([]string{memoryEvidenceID, memoryRestartStartID, memoryDeploymentID})
	if assessment.Status != ProofStatusSatisfied || !reflect.DeepEqual(assessment.EvidenceIDs, want) ||
		!reflect.DeepEqual(candidate.SupportEvidenceIDs, want) || candidate.Confidence != ConfidenceMedium {
		t.Fatalf("candidate = %+v, assessment = %+v", candidate, assessment)
	}
	for _, missing := range []string{"healthy_peer_or_host_comparison", "traffic_spike_checked", "oom_or_restart_after_growth"} {
		if memoryRestartAssessment(t, candidate, missing).Status != ProofStatusMissing {
			t.Fatalf("unexpected proof %s", missing)
		}
	}
	slices.Reverse(input.Evidence)
	reordered, err := Analyze(context.Background(), input)
	if err != nil || !reflect.DeepEqual(result, reordered) {
		t.Fatalf("unstable result: %+v, %v", reordered, err)
	}
}

func TestAnalyzeMemoryDeploymentCounterevidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *AnalysisInput)
		want string
	}{
		{"continuous growth", nil, ProofStatusContradicted},
		{"earlier flat baseline", func(t *testing.T, input *AnalysisInput) {
			input.Evidence[2].ObservedStart = input.Evidence[2].ObservedStart.Add(30 * time.Second)
			editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
				points := s.Measurements[0].Measurement.Samples
				points[0].Value = points[1].Value
			})
		}, ProofStatusContradicted},
		{"third point at deployment start", func(_ *testing.T, input *AnalysisInput) {
			input.Evidence[2].ObservedStart = input.Evidence[2].ObservedStart.Add(-time.Minute)
		}, ProofStatusMissing},
		{"third from last at deployment end", func(_ *testing.T, input *AnalysisInput) {
			input.Evidence[2].ObservedEnd = input.Evidence[2].ObservedEnd.Add(time.Minute)
		}, ProofStatusMissing},
		{"plateau during release", func(t *testing.T, input *AnalysisInput) {
			editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
				points := s.Measurements[0].Measurement.Samples
				points[4].Value = points[3].Value
			})
		}, ProofStatusMissing},
		{"drop after release", func(t *testing.T, input *AnalysisInput) {
			editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
				s.Measurements[0].Measurement.Samples[7].Value = 1
			})
		}, ProofStatusMissing},
		{"shared sampling gap", func(t *testing.T, input *AnalysisInput) {
			for i := range 2 {
				editMemoryRestartSummary(t, &input.Evidence[i], func(s *runtimeSummary) {
					m := &s.Measurements[0].Measurement
					m.Samples = slices.Delete(m.Samples, 3, 5)
				})
			}
		}, ProofStatusMissing},
		{"container restart", func(t *testing.T, input *AnalysisInput) {
			editMemoryRestartSummary(t, &input.Evidence[1], func(s *runtimeSummary) {
				points := s.Measurements[0].Measurement.Samples
				for i := 4; i < len(points); i++ {
					points[i].Value = float64(points[4].Timestamp.Unix())
				}
			})
		}, ProofStatusMissing},
		{"ambiguous deployment", func(_ *testing.T, input *AnalysisInput) {
			other := input.Evidence[2]
			other.ID = memoryRestartLogID
			input.Evidence = append(input.Evidence, other)
		}, ProofStatusMissing},
		{"foreign environment", func(_ *testing.T, input *AnalysisInput) {
			input.Scope.Environment = "other"
		}, ProofStatusMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := memoryTrafficFixture(t)
			editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
				points := s.Measurements[0].Measurement.Samples
				for i := range points {
					points[i].Value = float64(100 + i)
				}
			})
			if tc.edit != nil {
				tc.edit(t, &input)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("growth signal = %+v, %v", result.Candidates, err)
			}
			candidate := result.Candidates[0]
			assessment := memoryRestartAssessment(t, candidate, "growth_started_after_deployment")
			var wantIDs []string
			if tc.want == ProofStatusContradicted {
				wantIDs = []string{memoryRestartStartID, memoryDeploymentID}
			}
			proof := candidate.Proof
			if assessment.Status != tc.want || !slices.Equal(assessment.EvidenceIDs, wantIDs) ||
				!slices.Equal(candidate.ContradictEvidenceIDs, wantIDs) || !slices.Equal(proof.ContradictEvidenceIDs, wantIDs) {
				t.Fatalf("deployment assessment = %+v, candidate and proof counterevidence = %v %v, want %s %v",
					assessment, candidate.ContradictEvidenceIDs, proof.ContradictEvidenceIDs, tc.want, wantIDs)
			}
			if candidate.Confidence != ConfidenceLow || !slices.Equal(proof.IndependentSourceGroups, []string{"prometheus"}) ||
				!slices.Equal(candidate.SupportEvidenceIDs, []string{memoryEvidenceID}) || !slices.Equal(proof.SupportEvidenceIDs, candidate.SupportEvidenceIDs) ||
				memoryRestartAssessment(t, candidate, "traffic_spike_checked").Status != ProofStatusMissing {
				t.Fatalf("unexpected memory proof = %+v", proof)
			}
			contradicted := tc.want == ProofStatusContradicted
			if slices.Contains(proof.Reasons, "memory_growth_predates_deployment") != contradicted ||
				strings.Contains(proof.Explanation, "before deployment") != contradicted {
				t.Fatalf("reasons = %v, explanation = %s", proof.Reasons, proof.Explanation)
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("unstable result: %+v, %v", reversed, err)
			}
		})
	}
}

func editMemoryDeployment(t *testing.T, input *AnalysisInput, edit func(map[string]any)) {
	t.Helper()
	var summary map[string]any
	if err := json.Unmarshal(input.Evidence[2].ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	edit(summary)
	input.Evidence[2].ValueSummary = marshalMemoryRestart(t, summary)
}

func TestAnalyzeMemoryDeploymentRequiresWholeUnambiguousWitness(t *testing.T) {
	type proofCase struct {
		name string
		edit func(*testing.T, *AnalysisInput)
	}
	tests := []proofCase{
		{"no trusted scope", func(_ *testing.T, i *AnalysisInput) { i.Scope = nil }},
		{"wrong investigation", func(_ *testing.T, i *AnalysisInput) { i.Scope.InvestigationID = memoryDeploymentID }},
		{"wrong project", func(_ *testing.T, i *AnalysisInput) { i.Scope.ProjectID = memoryDeploymentID }},
		{"wrong service UUID", func(_ *testing.T, i *AnalysisInput) { i.Scope.ServiceID = memoryDeploymentID }},
		{"wrong service slug", func(_ *testing.T, i *AnalysisInput) { i.Scope.ServiceSlug = "other" }},
		{"wrong environment", func(_ *testing.T, i *AnalysisInput) { i.Scope.Environment = "stage" }},
		{"missing project", func(_ *testing.T, i *AnalysisInput) { i.Scope.ProjectID = "" }},
		{"missing deployment", func(_ *testing.T, i *AnalysisInput) { i.Evidence = i.Evidence[:2] }},
		{"missing start metric", func(_ *testing.T, i *AnalysisInput) { i.Evidence = append(i.Evidence[:1], i.Evidence[2]) }},
		{"missing baseline", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) {
				s.Measurements[0].Measurement.Samples = s.Measurements[0].Measurement.Samples[3:]
			})
		}},
		{"preexisting growth", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) {
				s.Measurements[0].Measurement.Samples[0].Value = 80
				s.Measurements[0].Measurement.Samples[1].Value = 90
			})
		}},
		{"growth during deployment", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) {
				s.Measurements[0].Measurement.Samples[3].Value = 110
			})
		}},
		{"no postdeployment baseline", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) { s.Measurements[0].Measurement.Samples[5].Value = 110 })
		}},
		{"duplicate timestamps", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) {
				s.Measurements[0].Measurement.Samples[1].Timestamp = s.Measurements[0].Measurement.Samples[0].Timestamp
			})
		}},
		{"unknown runtime on both metrics", func(t *testing.T, i *AnalysisInput) {
			for index := 0; index < 2; index++ {
				editMemoryRestartMetadata(t, &i.Evidence[index], func(m *queryMetadata) { m.Runtime = "kubernetes" })
			}
		}},
		{"zero start time", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[1], func(s *runtimeSummary) {
				for index := range s.Measurements[0].Measurement.Samples {
					s.Measurements[0].Measurement.Samples[index].Value = 0
				}
			})
		}},
		{"container restarted", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[1], func(s *runtimeSummary) { s.Measurements[0].Measurement.Samples[4].Value += 60 })
		}},
		{"start metric coverage gap", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[1], func(s *runtimeSummary) {
				s.Measurements[0].Measurement.Samples = s.Measurements[0].Measurement.Samples[1:]
			})
		}},
		{"different runtime", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartMetadata(t, &i.Evidence[1], func(m *queryMetadata) { m.Runtime = "kubernetes" })
		}},
		{"different mapping", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartMetadata(t, &i.Evidence[1], func(m *queryMetadata) { m.MappingVersion++ })
		}},
		{"different container", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[1], func(s *runtimeSummary) { s.Measurements[0].EntityID = "fedcba9876543210" })
		}},
		{"duplicate observation", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) { s.Measurements = append(s.Measurements, s.Measurements[0]) })
		}},
		{"unfinished deployment", func(t *testing.T, i *AnalysisInput) {
			editMemoryDeployment(t, i, func(s map[string]any) { s["finished"] = false })
		}},
		{"failed deployment", func(t *testing.T, i *AnalysisInput) {
			editMemoryDeployment(t, i, func(s map[string]any) { s["status"] = "FAILED" })
		}},
		{"source conflict", func(t *testing.T, i *AnalysisInput) {
			editMemoryDeployment(t, i, func(s map[string]any) {
				s["source_consistency"] = "SOURCE_CONFLICT"
				s["source_conflicts"] = []string{"commit_sha"}
			})
		}},
		{"missing deployment environment", func(t *testing.T, i *AnalysisInput) {
			editMemoryDeployment(t, i, func(s map[string]any) { delete(s, "environment") })
		}},
		{"wrong deployment group", func(_ *testing.T, i *AnalysisInput) { i.Evidence[2].IndependenceGroup = "deployment:other" }},
		{"multiple deployments", func(t *testing.T, i *AnalysisInput) {
			other := i.Evidence[2]
			other.ID = "d4444444-4444-4444-8444-444444444444"
			other.QueryParameters = marshalMemoryRestart(t, map[string]any{"deployment_event_id": other.ID})
			other.IndependenceGroup = "deployment:" + other.ID
			i.Evidence = append(i.Evidence, other)
		}},
	}
	tests = append(tests,
		proofCase{"ambiguous memory snapshot", func(t *testing.T, i *AnalysisInput) {
			other := i.Evidence[0]
			other.ID = fmt.Sprintf("%08x-1111-4111-8111-111111111111", 99)
			editMemoryRestartSummary(t, &other, func(s *runtimeSummary) {
				for index := range s.Measurements[0].Measurement.Samples {
					s.Measurements[0].Measurement.Samples[index].Value = 100
				}
			})
			i.Evidence = append(i.Evidence, other)
		}},
		proofCase{"unscoped second deployment", func(t *testing.T, i *AnalysisInput) {
			other := i.Evidence[2]
			other.ID = fmt.Sprintf("%08x-1111-4111-8111-111111111111", 99)
			other.QueryParameters = marshalMemoryRestart(t, map[string]any{"deployment_event_id": other.ID})
			other.ValueSummary = marshalMemoryRestart(t, map[string]any{"status": "SUCCEEDED"})
			i.Evidence = append(i.Evidence, other)
		}},
	)
	for _, completeness := range []string{"PARTIAL", "EXPIRED", "MISSING"} {
		for index := 0; index < 3; index++ {
			tests = append(tests, proofCase{completeness + []string{" memory", " start", " deployment"}[index], func(_ *testing.T, i *AnalysisInput) { i.Evidence[index].Completeness = completeness }})
		}
		tests = append(tests, proofCase{completeness + " corrected snapshot", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[2]
			other.ID = "d5555555-5555-4555-8555-555555555555"
			other.Completeness = completeness
			i.Evidence = append(i.Evidence, other)
		}})
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := memoryDeploymentFixture(t)
			test.edit(t, &input)
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			for _, candidate := range result.Candidates {
				if candidate.RuleID != RuleContainerMemoryGrowth {
					continue
				}
				assessment := memoryRestartAssessment(t, candidate, "growth_started_after_deployment")
				if assessment.Status != ProofStatusMissing || len(assessment.EvidenceIDs) != 0 || slices.Contains(candidate.SupportEvidenceIDs, memoryDeploymentID) {
					t.Fatalf("unproven witness: %+v", candidate)
				}
			}
		})
	}
}

func TestAnalyzeMemoryDeploymentRequiresCompleteRuntimeGrid(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*testing.T, *AnalysisInput)
	}{
		{"both miss deployment", func(t *testing.T, input *AnalysisInput) {
			for i := range 2 {
				editMemoryRestartSummary(t, &input.Evidence[i], func(s *runtimeSummary) {
					m := &s.Measurements[0].Measurement
					m.Samples = slices.Delete(m.Samples, 3, 5)
				})
			}
		}},
		{"memory alone misses deployment", func(t *testing.T, input *AnalysisInput) {
			editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
				m := &s.Measurements[0].Measurement
				m.Samples = slices.Delete(m.Samples, 3, 4)
			})
		}},
		{"both off grid", func(t *testing.T, input *AnalysisInput) {
			for i := range 2 {
				editMemoryRestartSummary(t, &input.Evidence[i], func(s *runtimeSummary) {
					point := &s.Measurements[0].Measurement.Samples[3]
					point.Timestamp = point.Timestamp.Add(time.Millisecond)
				})
			}
		}},
		{"missing first point", func(_ *testing.T, input *AnalysisInput) {
			for i := range 2 {
				input.Evidence[i].ObservedStart = input.Evidence[i].ObservedStart.Add(-time.Minute)
			}
		}},
		{"missing last point", func(_ *testing.T, input *AnalysisInput) {
			for i := range 2 {
				input.Evidence[i].ObservedEnd = input.Evidence[i].ObservedEnd.Add(time.Minute)
			}
		}},
		{"different windows with same points", func(_ *testing.T, input *AnalysisInput) {
			input.Evidence[1].ObservedEnd = input.Evidence[1].ObservedEnd.Add(time.Second)
		}},
		{"legacy memory", func(t *testing.T, input *AnalysisInput) { setRuntimeStep(t, &input.Evidence[0], "") }},
		{"legacy start", func(t *testing.T, input *AnalysisInput) { setRuntimeStep(t, &input.Evidence[1], "") }},
		{"invalid duration", func(t *testing.T, input *AnalysisInput) { setRuntimeStep(t, &input.Evidence[1], "invalid") }},
		{"denser start query", func(t *testing.T, input *AnalysisInput) { setRuntimeStep(t, &input.Evidence[1], "30s") }},
		{"correction at another step", func(t *testing.T, input *AnalysisInput) {
			other := input.Evidence[1]
			other.ID = memoryRestartLogID
			other.Completeness = "PARTIAL"
			setRuntimeStep(t, &other, "30s")
			input.Evidence = append(input.Evidence, other)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := memoryTrafficFixture(t)
			test.edit(t, &input)
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("expected one growth signal, got %+v, %v", result.Candidates, err)
			}
			candidate := result.Candidates[0]
			for _, id := range []string{"growth_started_after_deployment", "traffic_spike_checked"} {
				assessment := memoryRestartAssessment(t, candidate, id)
				if assessment.Status != ProofStatusMissing || len(assessment.EvidenceIDs) != 0 {
					t.Errorf("incomplete observations supplied proof: %+v", assessment)
				}
			}
			if candidate.Confidence != ConfidenceLow || !slices.Equal(candidate.SupportEvidenceIDs, []string{memoryEvidenceID}) {
				t.Fatalf("unexpected confidence or references: %s %v", candidate.Confidence, candidate.SupportEvidenceIDs)
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("unstable result: %+v, %v", reversed, err)
			}
		})
	}
}

func TestAnalyzeMemoryDeploymentAllowsPartialFinalInterval(t *testing.T) {
	input := memoryTrafficFixture(t)
	for i := range 2 {
		item := &input.Evidence[i]
		item.ObservedEnd = item.ObservedEnd.Add(time.Minute - time.Millisecond)
		editMemoryRestartSummary(t, item, func(s *runtimeSummary) {
			slices.Reverse(s.Measurements[0].Measurement.Samples)
		})
	}
	result, err := Analyze(context.Background(), input)
	if err != nil || len(result.Candidates) != 1 {
		t.Fatalf("expected growth signal, got %+v, %v", result.Candidates, err)
	}
	for _, id := range []string{"growth_started_after_deployment", "traffic_spike_checked"} {
		if assessment := memoryRestartAssessment(t, result.Candidates[0], id); assessment.Status != ProofStatusSatisfied {
			t.Fatalf("complete range rejected: %+v", assessment)
		}
	}
}

func TestAnalyzeMemoryDeploymentStepBoundaries(t *testing.T) {
	for _, tc := range []struct {
		step time.Duration
		want string
	}{
		{4 * time.Second, ProofStatusMissing},
		{5 * time.Second, ProofStatusSatisfied},
		{5500 * time.Millisecond, ProofStatusMissing},
		{30 * time.Second, ProofStatusSatisfied},
		{5 * time.Minute, ProofStatusSatisfied},
		{5*time.Minute + time.Second, ProofStatusMissing},
	} {
		t.Run(tc.step.String(), func(t *testing.T) {
			input := memoryDeploymentFixture(t)
			start := input.Evidence[0].ObservedStart
			// Keep the observations perfectly aligned even for a forbidden step.
			for i := range 2 {
				item := &input.Evidence[i]
				setRuntimeStep(t, item, tc.step.String())
				item.ObservedEnd = start.Add(7 * tc.step)
				editMemoryRestartSummary(t, item, func(s *runtimeSummary) {
					points := s.Measurements[0].Measurement.Samples
					for j := range points {
						points[j].Timestamp = start.Add(time.Duration(j) * tc.step)
					}
				})
			}
			input.Evidence[2].ObservedStart = start.Add(3 * tc.step)
			input.Evidence[2].ObservedEnd = start.Add(4 * tc.step)
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("expected growth signal, got %+v, %v", result.Candidates, err)
			}
			assessment := memoryRestartAssessment(t, result.Candidates[0], "growth_started_after_deployment")
			if assessment.Status != tc.want {
				t.Fatalf("got %+v, want %s", assessment, tc.want)
			}
		})
	}
}

func TestAnalyzeMemoryDeploymentWithRuntimeGaps(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*runtimeSummary)
		want string
	}{
		{"batch gaps only", nil, ProofStatusSatisfied},
		{"unknown gap", func(s *runtimeSummary) { s.Gaps = append(s.Gaps, "unknown") }, ProofStatusMissing},
		{"missing explanation", func(s *runtimeSummary) { s.Gaps = nil }, ProofStatusMissing},
		{"inconsistent partial flag", func(s *runtimeSummary) { s.Partial = false }, ProofStatusMissing},
		{"duplicate series", func(s *runtimeSummary) { s.Gaps = append(s.Gaps, "runtime_duplicate_series") }, ProofStatusMissing},
		{"skew", func(s *runtimeSummary) { s.Gaps = append(s.Gaps, "resource_samples_stale_or_skewed") }, ProofStatusMissing},
		{"truncation", func(s *runtimeSummary) { s.Gaps = append(s.Gaps, "runtime_evidence_payload_truncated") }, ProofStatusMissing},
		{"partial series", func(s *runtimeSummary) { s.Measurements[0].Measurement.Partial = true }, ProofStatusMissing},
		{"missing point", func(s *runtimeSummary) {
			m := &s.Measurements[0].Measurement
			m.Samples = m.Samples[1:]
		}, ProofStatusMissing},
		{"restart", func(s *runtimeSummary) { s.Measurements[0].Measurement.Samples[5].Value++ }, ProofStatusMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := memoryTrafficFixture(t)
			for i := range 2 {
				item := &input.Evidence[i]
				item.Completeness = "PARTIAL"
				editMemoryRestartSummary(t, item, func(s *runtimeSummary) {
					s.Partial = true
					s.Gaps = []string{"healthy_peer_evidence_unavailable", "exporter_scrape_freshness_unavailable", "container_lifecycle_events_unverified"}
					if i == 1 && tc.edit != nil {
						tc.edit(s)
					}
				})
			}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("candidate lost: %+v, %v", result, err)
			}
			c := result.Candidates[0]
			if c.Confidence != ConfidenceLow || !slices.Contains(c.MissingRequirements, "complete_memory_source_evidence") ||
				memoryRestartAssessment(t, c, "healthy_peer_or_host_comparison").Status != ProofStatusMissing {
				t.Fatalf("lost gaps: %+v", c)
			}
			for _, id := range []string{"growth_started_after_deployment", "traffic_spike_checked"} {
				a := memoryRestartAssessment(t, c, id)
				if a.Status != tc.want {
					t.Fatalf("%s = %s, want %s", id, a.Status, tc.want)
				}
			}
			if tc.want == ProofStatusSatisfied && (!slices.Contains(c.Proof.Reasons, "partial_evidence") || c.Proof.IndependentSourceGroupCount != 2 ||
				!slices.Equal(c.SupportEvidenceIDs, uniqueSorted([]string{memoryEvidenceID, memoryRestartStartID, memoryDeploymentID, input.Evidence[3].ID}))) {
				t.Fatalf("unexpected support: %+v", c.Proof)
			}
		})
	}
}

func TestAnalyzeMemoryDeploymentRejectsMixedBatchQuality(t *testing.T) {
	for index := range 2 {
		input := memoryDeploymentFixture(t)
		item := &input.Evidence[index]
		item.Completeness = "PARTIAL"
		editMemoryRestartSummary(t, item, func(s *runtimeSummary) {
			s.Partial = true
			s.Gaps = []string{"healthy_peer_evidence_unavailable", "exporter_scrape_freshness_unavailable"}
		})
		result, err := Analyze(context.Background(), input)
		if err != nil || len(result.Candidates) != 1 {
			t.Fatalf("candidate lost: %+v, %v", result, err)
		}
		if a := memoryRestartAssessment(t, result.Candidates[0], "growth_started_after_deployment"); a.Status != ProofStatusMissing {
			t.Fatalf("mixed batch quality should not prove ordering: %+v", a)
		}
	}
}
