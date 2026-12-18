package diagnosis

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"
)

func rolloutFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := isolationFixture(t)
	// v1 is the earlier deployment. A "most recent" match would pick v2.
	start := input.Evidence[0].ObservedStart
	editMemoryRestartSummary(t, &input.Evidence[4], func(s *runtimeSummary) {
		for j := range s.Measurements[0].Measurement.Samples {
			s.Measurements[0].Measurement.Samples[j].Value = unixSeconds(start.Add(-150 * time.Minute))
		}
	})
	editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
		for j, v := range []float64{10, 10, 10, 10, 10, 11, 12, 13} {
			s.Measurements[0].Measurement.Samples[j].Value = v
		}
	})
	traffic := memoryTrafficFixture(t)
	input.Evidence = append(input.Evidence, traffic.Evidence[3])
	return input
}

func TestMemoryRolloutTiming(t *testing.T) {
	input := rolloutFixture(t)
	result, err := Analyze(context.Background(), input)
	if err != nil || len(result.Candidates) != 1 {
		t.Fatalf("unexpected candidates: %+v, %v", result, err)
	}
	c := result.Candidates[0]
	timing := memoryRestartAssessment(t, c, "growth_started_after_deployment")
	want := uniqueSorted([]string{input.Evidence[0].ID, input.Evidence[1].ID, input.Evidence[2].ID, input.Evidence[4].ID})
	if c.PeerComparison.Snapshots[0].CrossReleaseGrowth.TargetLabelDeploymentEvidenceID != input.Evidence[2].ID ||
		timing.Status != ProofStatusSatisfied || !slices.Equal(timing.EvidenceIDs, want) ||
		!slices.Contains(c.Proof.Reasons, "growth_after_matched_rollout") {
		t.Fatalf("incorrect target timing: %+v, want %v", timing, want)
	}
	traffic := memoryRestartAssessment(t, c, "traffic_spike_checked")
	if traffic.Status != ProofStatusSatisfied || !slices.Equal(traffic.EvidenceIDs, []string{input.Evidence[6].ID}) ||
		!slices.Contains(c.SupportEvidenceIDs, input.Evidence[6].ID) || !slices.Equal(c.SupportEvidenceIDs, c.Proof.SupportEvidenceIDs) ||
		len(c.ContradictEvidenceIDs) != 0 || c.Proof.IndependentSourceGroupCount != 2 || c.Confidence != ConfidenceMedium ||
		memoryRestartAssessment(t, c, "healthy_peer_or_host_comparison").Status != ProofStatusMissing {
		t.Fatalf("incorrect support or confidence: %+v", c.Proof)
	}
	slices.Reverse(input.Evidence)
	again, err := Analyze(context.Background(), input)
	if err != nil || !reflect.DeepEqual(result, again) {
		t.Fatalf("unstable results: %v", err)
	}
}

func TestMemoryRolloutBoundaries(t *testing.T) {
	type change func(*testing.T, *AnalysisInput)
	curve := func(values ...float64) change {
		return func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) {
				for j, v := range values {
					s.Measurements[0].Measurement.Samples[j].Value = v
				}
			})
		}
	}
	for _, tc := range []struct {
		name            string
		change          change
		timing, traffic bool
	}{
		{"startup at rollout start", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[2].ObservedStart = i.Evidence[0].ObservedStart.Add(-150 * time.Minute)
		}, true, true},
		{"startup after rollout", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[2].ObservedEnd = i.Evidence[0].ObservedStart.Add(-150*time.Minute - time.Millisecond)
		}, false, false},
		{"startup one millisecond before rollout", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[2].ObservedStart = i.Evidence[0].ObservedStart.Add(-150*time.Minute + time.Millisecond)
		}, false, false},
		{"minimum baseline", curve(10, 10, 10, 11, 12, 13, 14, 15), true, true},
		{"completion sample not in baseline", func(t *testing.T, i *AnalysisInput) {
			i.Evidence[2].ObservedEnd = i.Evidence[0].ObservedStart
			curve(10, 10, 10, 11, 12, 13, 14, 15)(t, i)
		}, false, false},
		{"short baseline", curve(10, 10, 11, 12, 13, 14, 15, 16), false, false},
		{"short rise", curve(10, 10, 10, 10, 10, 10, 11, 12), false, false},
		{"initial drop", curve(10, 9, 9, 9, 9, 10, 11, 12), false, false},
		{"interrupted growth", curve(10, 10, 10, 11, 11, 12, 13, 14), false, false},
		{"stopped growing", curve(10, 10, 10, 11, 12, 13, 14, 13), false, false},
		{"ambiguous deployment", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[2]
			other.ID = memoryDeploymentID
			other.Completeness = "EXPIRED"
			i.Evidence = append(i.Evidence, other)
		}, false, false},
		{"control fails", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[5], func(s *runtimeSummary) { s.Measurements[1].Measurement.Samples[6].Value = 1 })
		}, false, false},
		{"start correction", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[4]
			other.ID = memoryDeploymentID
			other.Completeness = "EXPIRED"
			other.ObservedEnd = other.ObservedEnd.Add(time.Minute)
			i.Evidence = append(i.Evidence, other)
		}, false, false},
		{"traffic rises", func(t *testing.T, i *AnalysisInput) {
			var summary prometheusSummary
			if err := json.Unmarshal(i.Evidence[6].ValueSummary, &summary); err != nil {
				t.Fatal(err)
			}
			summary.Series[0].Samples[5].Value = 20
			i.Evidence[6].ValueSummary = marshalMemoryRestart(t, summary)
		}, true, false},
		{"no traffic snapshot", func(_ *testing.T, i *AnalysisInput) { i.Evidence = i.Evidence[:6] }, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := rolloutFixture(t)
			trafficID := input.Evidence[6].ID
			tc.change(t, &input)
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("lost signal: %+v, %v", result, err)
			}
			c := result.Candidates[0]
			for id, ok := range map[string]bool{"growth_started_after_deployment": tc.timing, "traffic_spike_checked": tc.traffic} {
				a := memoryRestartAssessment(t, c, id)
				if ok && a.Status != ProofStatusSatisfied || !ok && (a.Status != ProofStatusMissing || len(a.EvidenceIDs) != 0) {
					t.Fatalf("unexpected assessment: %+v", a)
				}
			}
			if slices.Contains(c.Proof.Reasons, "growth_after_matched_rollout") != tc.timing ||
				slices.Contains(c.SupportEvidenceIDs, trafficID) != tc.traffic {
				t.Fatalf("inconsistent timing or traffic proof: %+v", c.Proof)
			}
		})
	}
}
