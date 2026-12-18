package diagnosis

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
)

const releaseTargetID = "0123456789abcdef"

func releaseGrowthFixture(t *testing.T, labels []string, curves [][]float64) AnalysisInput {
	t.Helper()
	input := peerReadinessFixture(t)
	ids := []string{releaseTargetID, runtimePeerID, "1234567890abcdef", "234567890abcdef0"}[:len(labels)]
	editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
		base := s.Measurements[0]
		s.Measurements = nil
		for i, id := range ids {
			obs := base
			obs.EntityID = id
			obs.PeerContainerIDs = slices.Delete(slices.Clone(ids), i, i+1)
			obs.ReadinessBinding = marshalMemoryRestart(t, datasource.ReadinessBinding{Container: "app-" + id, Release: labels[i]})
			obs.Measurement.Samples = slices.Clone(base.Measurement.Samples)
			for j := range obs.Measurement.Samples {
				obs.Measurement.Samples[j].Value = curves[i][j]
			}
			s.Measurements = append(s.Measurements, obs)
		}
	})
	editMemoryTrafficSummary(t, &input, func(ss *[]prometheus.Series, _ *[]string) {
		base := (*ss)[0]
		*ss = nil
		for i, id := range ids {
			series := base
			series.Labels = maps.Clone(base.Labels)
			series.Labels["container"] = "app-" + id
			series.Labels["release"] = labels[i]
			*ss = append(*ss, series)
		}
	})
	// Release comparisons need only memory and the corroborating probes.
	input.Evidence = []Evidence{input.Evidence[0], input.Evidence[3]}
	return input
}

func TestReleaseGrowthRequiresOneCommonTriple(t *testing.T) {
	input := releaseGrowthFixture(t, []string{"v1", "v2", "v3"}, [][]float64{
		{1, 2, 3, 4, 5, 6, 7, 8},
		{1, 2, 3, 3, 3, 3, 3, 3},
		{1, 1, 1, 1, 1, 1, 2, 3},
	})
	result, err := Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range result.Candidates {
		if c.EntityID != releaseTargetID {
			continue
		}
		snapshot := c.PeerComparison.Snapshots[0]
		if len(snapshot.ConcurrentGrowth) != 2 {
			t.Fatalf("expected two separate overlaps: %+v", snapshot)
		}
		if !bytes.Contains(marshalMemoryRestart(t, snapshot), []byte(`"all_labels_concurrent":false`)) {
			t.Fatal("missing distinction between pairwise and simultaneous growth")
		}
		return
	}
	t.Fatal("lost target")
}

func TestReleaseGrowthFindsCommonWindow(t *testing.T) {
	// The first two pairwise matches differ. All three labels rise later.
	// The fourth container shares a label and rises only in the first triple.
	input := releaseGrowthFixture(t, []string{"v1", "v2", "v3", "v1"}, [][]float64{
		{1, 2, 3, 4, 5, 6, 7, 8},
		{1, 2, 3, 3, 3, 4, 5, 6},
		{1, 1, 2, 3, 4, 5, 6, 7},
		{1, 2, 3, 3, 3, 3, 3, 3},
	})
	result, err := Analyze(context.Background(), input)
	if err != nil || len(result.Candidates) != 4 {
		t.Fatalf("growth candidates: %+v, %v", result, err)
	}
	wantIDs := []string{releaseTargetID, "1234567890abcdef", runtimePeerID}
	start := input.Evidence[0].ObservedStart.Add(4 * time.Minute)
	for _, candidate := range result.Candidates {
		comparison := candidate.PeerComparison.Snapshots[0].CrossReleaseGrowth
		want := slices.Contains(wantIDs, candidate.EntityID)
		if comparison.AllLabelsConcurrent == nil || *comparison.AllLabelsConcurrent != want ||
			comparison.LabelCount != 3 || comparison.Missing != "" || comparison.ReadinessEvidenceID != input.Evidence[1].ID {
			t.Fatalf("wrong comparison for %s: %+v", candidate.EntityID, comparison)
		}
		if want {
			if comparison.Start == nil || !comparison.Start.Equal(start) || comparison.End == nil || !comparison.End.Equal(start.Add(2*time.Minute)) ||
				!slices.Equal(comparison.GrowingContainerIDs, wantIDs) {
				t.Fatalf("wrong earliest common triple: %+v", comparison)
			}
		} else if comparison.Start != nil || comparison.End != nil || len(comparison.GrowingContainerIDs) != 0 {
			t.Fatal("another instance with the same release label stood in for the target")
		}
		if slices.Contains(candidate.Proof.Reasons, "memory_growth_across_release_labels") != want ||
			strings.Contains(candidate.Proof.Explanation, "release labels") != want {
			t.Fatalf("missing or misplaced release warning for %s: %+v", candidate.EntityID, candidate.Proof)
		}
		if candidate.Confidence != ConfidenceLow || candidate.Proof.IndependentSourceGroupCount != 1 ||
			!slices.Equal(candidate.SupportEvidenceIDs, []string{memoryEvidenceID}) || len(candidate.ContradictEvidenceIDs) != 0 ||
			memoryRestartAssessment(t, candidate, "growth_started_after_deployment").Status != ProofStatusMissing {
			t.Fatalf("labels changed causal attribution: %+v", candidate)
		}
	}
	editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
		slices.Reverse(s.Measurements)
		for _, m := range s.Measurements {
			slices.Reverse(m.Measurement.Samples)
		}
	})
	slices.Reverse(input.Evidence)
	reversed, err := Analyze(context.Background(), input)
	if err != nil || !reflect.DeepEqual(result, reversed) {
		t.Fatalf("order changed diagnosis: %v", err)
	}
}

func TestReleaseGrowthIncompleteCoverage(t *testing.T) {
	type edit func(*testing.T, *AnalysisInput)
	memory := func(fn func(*runtimeSummary)) edit {
		return func(t *testing.T, input *AnalysisInput) { editMemoryRestartSummary(t, &input.Evidence[0], fn) }
	}
	for _, tc := range []struct {
		name    string
		change  edit
		missing string
	}{
		{"missing binding", memory(func(s *runtimeSummary) { s.Measurements[2].ReadinessBinding = nil }), "release_coverage_incomplete"},
		{"missing probe", func(_ *testing.T, i *AnalysisInput) { i.Evidence = i.Evidence[:1] }, "release_coverage_incomplete"},
		{"other window", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[1].ObservedEnd = i.Evidence[1].ObservedEnd.Add(time.Millisecond)
		}, "release_coverage_incomplete"},
		{"stale member", memory(func(s *runtimeSummary) { s.Measurements[2].Measurement.Stale = true }), "memory_coverage_incomplete"},
		{"missing source", memory(func(s *runtimeSummary) { s.Measurements[2].Measurement.SourceReference = "" }), "memory_coverage_incomplete"},
		{"missing sample", memory(func(s *runtimeSummary) { m := &s.Measurements[2].Measurement; m.Samples = m.Samples[1:] }), "memory_coverage_incomplete"},
		{"one way peer link", memory(func(s *runtimeSummary) { s.Measurements[1].PeerContainerIDs[1] = releaseTargetID }), "memory_coverage_incomplete"},
		{"truncated group", memory(func(s *runtimeSummary) { s.Gaps = []string{"runtime_entities_truncated"} }), "memory_coverage_incomplete"},
		{"duplicate series", memory(func(s *runtimeSummary) { s.Gaps = []string{"runtime_duplicate_series"} }), "memory_coverage_incomplete"},
		{"unmapped probe", func(t *testing.T, i *AnalysisInput) {
			var summary prometheusSummary
			if err := json.Unmarshal(i.Evidence[1].ValueSummary, &summary); err != nil {
				t.Fatal(err)
			}
			extra := summary.Series[0]
			extra.Labels = maps.Clone(extra.Labels)
			extra.Labels["container"] = "unmapped"
			summary.Series = append(summary.Series, extra)
			i.Evidence[1].ValueSummary = marshalMemoryRestart(t, summary)
		}, "release_coverage_incomplete"},
		{"one label", nil, "distinct_release_labels"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			labels := []string{"v1", "v2", "v3"}
			if tc.change == nil {
				labels = []string{"v1", "v1", "v1"}
			}
			rising := []float64{1, 2, 3, 4, 5, 6, 7, 8}
			input := releaseGrowthFixture(t, labels, [][]float64{rising, rising, rising})
			if tc.change != nil {
				tc.change(t, &input)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) == 0 {
				t.Fatalf("lost signal: %v", err)
			}
			for _, candidate := range result.Candidates {
				comparison := candidate.PeerComparison.Snapshots[0].CrossReleaseGrowth
				if comparison.AllLabelsConcurrent != nil || comparison.Missing != tc.missing ||
					!bytes.Contains(marshalMemoryRestart(t, comparison), []byte(`"all_labels_concurrent":null`)) ||
					slices.Contains(candidate.Proof.Reasons, "memory_growth_across_release_labels") {
					t.Fatalf("unexpected assessment: %+v", comparison)
				}
			}
		})
	}
}
