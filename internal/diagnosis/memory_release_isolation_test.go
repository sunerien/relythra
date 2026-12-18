package diagnosis

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"
)

func isolationFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := releaseDeploymentFixture(t)
	editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
		for j := range s.Measurements[1].Measurement.Samples {
			s.Measurements[1].Measurement.Samples[j].Value = float64(200 - j)
		}
	})
	metrics := peerRuntimeFixture(t)
	input.Evidence = append(input.Evidence, metrics.Evidence[1:3]...)
	return input
}

func TestMemoryReleaseIsolation(t *testing.T) {
	input := isolationFixture(t)
	result, err := Analyze(context.Background(), input)
	if err != nil || len(result.Candidates) != 1 {
		t.Fatalf("unexpected result: %+v, %v", result, err)
	}
	c := result.Candidates[0]
	check := memoryRestartAssessment(t, c, "growth_isolated_to_one_release_label")
	var want []string
	for _, item := range input.Evidence {
		want = append(want, item.ID)
	}
	slices.Sort(want)
	if check.Status != ProofStatusSatisfied || !slices.Equal(check.EvidenceIDs, want) ||
		!slices.Equal(c.SupportEvidenceIDs, want) || !slices.Equal(c.Proof.SupportEvidenceIDs, want) || len(c.ContradictEvidenceIDs) != 0 {
		t.Fatalf("missing isolation support: %+v", check)
	}
	if c.Confidence != ConfidenceMedium || c.Proof.IndependentSourceGroupCount != 2 ||
		!slices.Contains(c.Proof.Reasons, "growth_observed_on_one_release_label") ||
		memoryRestartAssessment(t, c, "healthy_peer_or_host_comparison").Status != ProofStatusMissing ||
		memoryRestartAssessment(t, c, "growth_started_after_deployment").Status != ProofStatusMissing {
		t.Fatalf("overstated isolation: %+v", c.Proof)
	}
	slices.Reverse(input.Evidence)
	reversed, err := Analyze(context.Background(), input)
	if err != nil || !reflect.DeepEqual(reversed, result) {
		t.Fatalf("unstable output: %v", err)
	}
}

// A healthy-looking replica must never hide a second, unsuitable control
// on the same label. Two growing replicas may share the target label.
func TestMemoryReleaseIsolationReplicas(t *testing.T) {
	rising := []float64{1, 2, 3, 4, 5, 6, 7, 8}
	flat := []float64{9, 9, 9, 9, 9, 9, 9, 9}
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *AnalysisInput)
		want   string
	}{
		{"two controls", nil, ProofStatusSatisfied},
		{"second control not ready", func(t *testing.T, i *AnalysisInput) {
			var probes prometheusSummary
			if err := json.Unmarshal(i.Evidence[1].ValueSummary, &probes); err != nil {
				t.Fatal(err)
			}
			probes.Series[3].Samples[1].Value = 0
			i.Evidence[1].ValueSummary = marshalMemoryRestart(t, probes)
		}, ProofStatusMissing},
		{"second control steps up", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) { s.Measurements[3].Measurement.Samples[7].Value = 10 })
		}, ProofStatusMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := isolationFixture(t)
			group := releaseGrowthFixture(t, []string{"v1", "v2", "v1", "v2"}, [][]float64{rising, flat, rising, flat})
			copy(input.Evidence, group.Evidence)
			for _, index := range []int{4, 5} {
				editMemoryRestartSummary(t, &input.Evidence[index], func(s *runtimeSummary) {
					for _, id := range []string{"1234567890abcdef", "234567890abcdef0"} {
						copyOfPeer := s.Measurements[1]
						copyOfPeer.EntityID = id
						s.Measurements = append(s.Measurements, copyOfPeer)
					}
				})
			}
			if tc.change != nil {
				tc.change(t, &input)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 2 {
				t.Fatalf("unexpected candidates: %+v, %v", result, err)
			}
			for _, c := range result.Candidates {
				if got := memoryRestartAssessment(t, c, "growth_isolated_to_one_release_label"); got.Status != tc.want {
					t.Fatalf("isolation = %+v, want %s", got, tc.want)
				}
			}
		})
	}
}

func TestMemoryReleaseIsolationGaps(t *testing.T) {
	type change func(*testing.T, *AnalysisInput)
	sample := func(metric, container, index int, value float64) change {
		return func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[metric], func(s *runtimeSummary) {
				s.Measurements[container].Measurement.Samples[index].Value = value
			})
		}
	}
	for _, tc := range []struct {
		name string
		edit change
	}{
		{"single upward step", sample(0, 1, 6, 200)},
		{"peer OOM", sample(5, 1, 6, 1)},
		{"target replaced", func(t *testing.T, i *AnalysisInput) {
			sample(4, 0, 7, float64(i.Evidence[0].ObservedEnd.Unix()))(t, i)
		}},
		{"control predates its own deployment", func(t *testing.T, i *AnalysisInput) {
			// During this instant the target label was already deployed.
			i.Evidence[3].ObservedStart = i.Evidence[0].ObservedStart.Add(-time.Hour + time.Millisecond)
			i.Evidence[3].ObservedEnd = i.Evidence[0].ObservedStart.Add(-time.Minute)
		}},
		{"expired start", func(_ *testing.T, i *AnalysisInput) { i.Evidence[4].Completeness = "EXPIRED" }},
		{"start window drift", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[4].ObservedEnd = i.Evidence[4].ObservedEnd.Add(time.Millisecond)
		}},
		{"ambiguous OOM", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[5]
			other.ID = memoryDeploymentID
			other.Completeness = "EXPIRED"
			i.Evidence = append(i.Evidence, other)
		}},
		{"missing registration", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].Completeness = "MISSING" }},
		{"target predates rollout", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[4], func(s *runtimeSummary) {
				for j := range s.Measurements[0].Measurement.Samples {
					s.Measurements[0].Measurement.Samples[j].Value = float64(i.Evidence[2].ObservedStart.Add(-time.Second).Unix())
				}
			})
		}},
		{"unknown OOM gap", func(t *testing.T, i *AnalysisInput) {
			i.Evidence[5].Completeness = "PARTIAL"
			editMemoryRestartSummary(t, &i.Evidence[5], func(s *runtimeSummary) {
				s.Partial = true
				s.Gaps = []string{"runtime_query_failed"}
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := isolationFixture(t)
			tc.edit(t, &input)
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("lost signal: %v", err)
			}
			c := result.Candidates[0]
			check := memoryRestartAssessment(t, c, "growth_isolated_to_one_release_label")
			if check.Status != ProofStatusMissing || len(check.EvidenceIDs) != 0 || len(c.ContradictEvidenceIDs) != 0 ||
				!slices.Equal(c.SupportEvidenceIDs, []string{memoryEvidenceID}) || len(c.PeerComparison.Snapshots[0].CrossReleaseGrowth.DeploymentEvidenceIDs) > 0 {
				t.Fatalf("unsupported isolation: %+v", c.Proof)
			}
		})
	}
}
