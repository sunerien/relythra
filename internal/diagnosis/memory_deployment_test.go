package diagnosis

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
)

const memoryDeploymentID = "d1111111-1111-4111-8111-111111111111"
const memoryDeploymentEventID = "d2222222-2222-4222-8222-222222222222"
const memoryDeploymentProjectID = "d3333333-3333-4333-8333-333333333333"

func memoryDeploymentFixture(t *testing.T) AnalysisInput {
	t.Helper()
	items := memoryRestartFixture(t)[:2]
	start := items[0].ObservedStart
	editMemoryRestartSummary(t, &items[0], func(s *runtimeSummary) {
		s.Measurements[0].Measurement.Samples = []prometheusconnector.Sample{
			{Timestamp: start, Value: 100}, {Timestamp: start.Add(time.Minute), Value: 100},
			{Timestamp: start.Add(2 * time.Minute), Value: 100}, {Timestamp: start.Add(5 * time.Minute), Value: 100},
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
				s.Measurements[0].Measurement.Samples[3].Timestamp = i.Evidence[2].ObservedStart
			})
		}},
		{"no postdeployment baseline", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) { s.Measurements[0].Measurement.Samples[3].Value = 110 })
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
