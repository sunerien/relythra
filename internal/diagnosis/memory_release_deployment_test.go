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
)

func releaseDeploymentFixture(t *testing.T) AnalysisInput {
	t.Helper()
	rising := []float64{1, 2, 3, 4, 5, 6, 7, 8}
	input := releaseGrowthFixture(t, []string{"v1", "v2"}, [][]float64{rising, rising})
	start := input.Evidence[0].ObservedStart
	for i := 1; i <= 2; i++ {
		eventID := fmt.Sprintf("10000000-1111-4111-8111-%012d", i)
		input.Evidence = append(input.Evidence, Evidence{
			ID: fmt.Sprintf("20000000-1111-4111-8111-%012d", i), InvestigationID: input.InvestigationID,
			SourceType: "DEPLOYMENT", EntityType: "SERVICE", EntityID: &input.Scope.ServiceID,
			ObservedStart: start.Add(-time.Duration(4-i) * time.Hour), ObservedEnd: start.Add(-time.Duration(3-i) * time.Hour),
			Completeness: "COMPLETE", IndependenceGroup: "deployment:" + eventID,
			QueryParameters: marshalMemoryRestart(t, map[string]any{"deployment_event_id": eventID}),
			ValueSummary: marshalMemoryRestart(t, map[string]any{
				"project_id": input.Scope.ProjectID, "environment": input.Scope.Environment,
				"release_id": fmt.Sprintf("30000000-1111-4111-8111-%012d", i),
				"version":    fmt.Sprintf("v%d", i), "commit_sha": strings.Repeat(fmt.Sprint(i), 40),
				"image_digest": "sha256:" + strings.Repeat(fmt.Sprint(i), 64),
				"status":       "SUCCEEDED", "finished": true, "source_consistency": "MATCHED", "source_conflicts": []string{},
			}),
		})
	}
	return input
}

func TestMemoryReleaseDeploymentCounterevidence(t *testing.T) {
	input := releaseDeploymentFixture(t)
	result, err := Analyze(context.Background(), input)
	if err != nil || len(result.Candidates) != 2 {
		t.Fatalf("unexpected candidates: %+v, %v", result, err)
	}
	want := uniqueSorted([]string{input.Evidence[1].ID, input.Evidence[2].ID, input.Evidence[3].ID})
	for _, candidate := range result.Candidates {
		cross := candidate.PeerComparison.Snapshots[0].CrossReleaseGrowth
		if !slices.Equal(cross.DeploymentEvidenceIDs, []string{input.Evidence[2].ID, input.Evidence[3].ID}) ||
			!slices.Contains(candidate.Proof.Reasons, "concurrent_growth_across_deployed_releases") {
			t.Fatalf("missing deployment references or explanation: %+v", candidate)
		}
		assessment := memoryRestartAssessment(t, candidate, "growth_isolated_to_one_release_label")
		if assessment.Status != ProofStatusContradicted || !slices.Equal(assessment.EvidenceIDs, want) ||
			!slices.Equal(candidate.ContradictEvidenceIDs, want) || !slices.Equal(candidate.Proof.ContradictEvidenceIDs, want) {
			t.Fatalf("missing release counterevidence: %+v", candidate.Proof)
		}
		if candidate.Confidence != ConfidenceLow || candidate.Proof.IndependentSourceGroupCount != 1 ||
			!slices.Equal(candidate.SupportEvidenceIDs, []string{memoryEvidenceID}) ||
			memoryRestartAssessment(t, candidate, "growth_started_after_deployment").Status != ProofStatusMissing {
			t.Fatalf("deployment records were counted as support: %+v", candidate)
		}
	}
	slices.Reverse(input.Evidence)
	reversed, err := Analyze(context.Background(), input)
	if err != nil || !reflect.DeepEqual(result, reversed) {
		t.Fatalf("order changed result: %v", err)
	}
}

func TestMemoryReleaseDeploymentAmbiguity(t *testing.T) {
	type edit func(*testing.T, *AnalysisInput)
	field := func(k string, v any) edit {
		return func(t *testing.T, i *AnalysisInput) {
			item := &i.Evidence[3]
			var payload map[string]any
			if err := json.Unmarshal(item.ValueSummary, &payload); err != nil {
				t.Fatal(err)
			}
			payload[k] = v
			item.ValueSummary = marshalMemoryRestart(t, payload)
		}
	}
	for _, tc := range []struct {
		name   string
		change edit
	}{
		{"unknown label", field("version", "v3")},
		{"same version", field("version", "v1")},
		{"same release", field("release_id", "30000000-1111-4111-8111-000000000001")},
		{"same commit", field("commit_sha", strings.Repeat("1", 40))},
		{"same digest", field("image_digest", "sha256:"+strings.Repeat("1", 64))},
		{"bad commit", field("commit_sha", strings.Repeat("z", 40))},
		{"missing digest", field("image_digest", "")},
		{"bad digest", field("image_digest", "sha256:"+strings.Repeat("g", 64))},
		{"unverified", field("source_consistency", "UNVERIFIED")},
		{"conflict", field("source_conflicts", []string{"image_digest"})},
		{"failed", field("status", "FAILED")},
		{"unfinished", field("finished", false)},
		{"other project", field("project_id", ruleTestServiceID)},
		{"other environment", field("environment", "staging")},
		{"wrong group", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].IndependenceGroup = "deployment:other" }},
		{"partial", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].Completeness = "PARTIAL" }},
		{"other service", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[3].EntityID = stringPointer(memoryDeploymentProjectID)
		}},
		{"finished after first sample", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[3].ObservedEnd = i.Evidence[0].ObservedStart.Add(time.Millisecond)
		}},
		{"ambiguous incarnation", func(t *testing.T, i *AnalysisInput) {
			i.Evidence[0].Completeness = "PARTIAL"
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) {
				s.Partial = true
				s.Gaps = []string{"container_incarnation_ambiguous"}
			})
		}},
		{"unresolved memory gap", func(t *testing.T, i *AnalysisInput) {
			i.Evidence[0].Completeness = "PARTIAL"
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) {
				s.Partial = true
				s.Gaps = []string{"runtime_query_failed"}
			})
		}},
		{"memory correction", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[0]
			other.ID = memoryDeploymentID
			other.Completeness = "EXPIRED"
			i.Evidence = append(i.Evidence, other)
		}},
		{"correction", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[2]
			other.ID = memoryDeploymentID
			other.Completeness = "EXPIRED"
			i.Evidence = append(i.Evidence, other)
		}},
		{"extra deployment", func(t *testing.T, i *AnalysisInput) {
			other := i.Evidence[2]
			other.ID = memoryDeploymentID
			other.QueryParameters = marshalMemoryRestart(t, map[string]any{"deployment_event_id": memoryDeploymentEventID})
			other.IndependenceGroup = "deployment:" + memoryDeploymentEventID
			i.Evidence = append(i.Evidence, other)
		}},
		{"no simultaneous growth", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) {
				points := s.Measurements[1].Measurement.Samples
				for j := range points {
					points[j].Value = 42
				}
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := releaseDeploymentFixture(t)
			tc.change(t, &input)
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) == 0 {
				t.Fatalf("lost signal: %v", err)
			}
			for _, candidate := range result.Candidates {
				assessment := memoryRestartAssessment(t, candidate, "growth_isolated_to_one_release_label")
				cross := candidate.PeerComparison.Snapshots[0].CrossReleaseGrowth
				if assessment.Status != ProofStatusMissing || len(assessment.EvidenceIDs) != 0 || len(candidate.ContradictEvidenceIDs) != 0 ||
					len(cross.DeploymentEvidenceIDs) != 0 || slices.Contains(candidate.Proof.Reasons, "concurrent_growth_across_deployed_releases") {
					t.Fatalf("promoted ambiguous releases: %+v", candidate)
				}
			}
		})
	}
}
