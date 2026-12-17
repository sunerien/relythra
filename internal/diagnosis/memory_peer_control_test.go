package diagnosis

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
)

func TestAnalyzePeerControl(t *testing.T) {
	type edit func(*testing.T, *AnalysisInput)
	metric := func(index int, change func(*runtimeMeasurementObservation)) edit {
		return func(t *testing.T, input *AnalysisInput) {
			editMemoryRestartSummary(t, &input.Evidence[index], func(s *runtimeSummary) { change(&s.Measurements[1]) })
		}
	}
	missing := func(index int) edit {
		return func(_ *testing.T, input *AnalysisInput) { input.Evidence[index].Completeness = "EXPIRED" }
	}
	growth := metric(0, func(obs *runtimeMeasurementObservation) {
		samples := obs.Measurement.Samples
		samples[2].Value = 210
		samples[3].Value = 220
	})
	restart := metric(1, func(obs *runtimeMeasurementObservation) {
		samples := obs.Measurement.Samples
		samples[len(samples)-1].Value = float64(samples[len(samples)-1].Timestamp.Unix())
	})
	oom := metric(2, func(obs *runtimeMeasurementObservation) { obs.Measurement.Samples[5].Value = 0.5 })
	failure := func(t *testing.T, input *AnalysisInput) {
		editMemoryTrafficSummary(t, input, func(ss *[]prometheus.Series, _ *[]string) {
			(*ss)[0].Samples[1].Value = 0
		})
	}
	for _, tc := range []struct {
		name             string
		edits            []edit
		status           string
		exclusions, gaps []string
	}{
		{"stable samples", nil, "candidate", nil, nil},
		{"no memory source", []edit{metric(0, func(obs *runtimeMeasurementObservation) { obs.Measurement.SourceReference = "" })}, "unknown", nil, []string{"memory_source"}},
		{"no readiness", []edit{missing(3)}, "unknown", nil, []string{"readiness"}},
		{"no OOM window", []edit{missing(2)}, "unknown", nil, []string{"oom_window"}},
		{"no start time", []edit{missing(1)}, "unknown", nil, []string{"start_time"}},
		{"growing peer", []edit{growth}, "excluded", []string{"memory_growth"}, nil},
		{"probe failed", []edit{failure}, "excluded", []string{"not_ready"}, nil},
		{"positive OOM estimate", []edit{oom}, "excluded", []string{"positive_oom_window"}, nil},
		{"start time changed", []edit{restart}, "excluded", []string{"start_time_changed"}, nil},
		{"observed failure and gaps", []edit{failure, missing(1), missing(2)}, "excluded", []string{"not_ready"}, []string{"oom_window", "start_time"}},
		{"all signals", []edit{restart, growth, oom, failure}, "excluded", []string{"memory_growth", "not_ready", "positive_oom_window", "start_time_changed"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := peerReadinessFixture(t)
			for _, change := range tc.edits {
				change(t, &input)
			}
			control := analyzePeerControl(t, input)
			if control.Status != tc.status || !slices.Equal(control.Exclusions, tc.exclusions) || !slices.Equal(control.Missing, tc.gaps) ||
				control.SameReleaseLabel != nil || control.Missing == nil || control.Exclusions == nil {
				t.Fatalf("unexpected control: %s", marshalMemoryRestart(t, control))
			}
		})
	}
}

func TestPeerControlReleaseLabels(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name, release string
		incomplete    bool
		want          *bool
	}{
		{"same", "v1", false, &yes},
		{"different", "v2", false, &no},
		{"binding without matching samples", "v1", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := peerReadinessFixture(t)
			editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
				s.Measurements[0].ReadinessBinding = marshalMemoryRestart(t, datasource.ReadinessBinding{Container: "target", Release: tc.release})
			})
			editMemoryTrafficSummary(t, &input, func(ss *[]prometheus.Series, _ *[]string) {
				target := (*ss)[0]
				target.Labels = maps.Clone(target.Labels)
				target.Labels["container"] = "target"
				target.Labels["release"] = tc.release
				target.Samples = slices.Clone(target.Samples)
				target.Samples[0].Value = 0
				if tc.incomplete {
					target.Samples = target.Samples[1:]
				}
				*ss = append(*ss, target)
			})
			got := analyzePeerControl(t, input)
			if !reflect.DeepEqual(got.SameReleaseLabel, tc.want) || got.Status != "candidate" {
				t.Fatalf("target probe changed peer status or wrong label match: %s", marshalMemoryRestart(t, got))
			}
		})
	}
}

func TestPeerControlDoesNotCombineSnapshots(t *testing.T) {
	first, second := peerReadinessFixture(t), peerReadinessFixture(t)
	// The first window has no probes. The second has probes but no OOM record.
	first.Evidence = first.Evidence[:3]
	second.Evidence = slices.Delete(second.Evidence, 2, 3)
	ids := []string{"10000000-1111-4111-8111-111111111111", "20000000-1111-4111-8111-111111111111", "30000000-1111-4111-8111-111111111111"}
	for j := range second.Evidence {
		item := &second.Evidence[j]
		item.ID = ids[j]
		// Keep all evaluation timestamps identical. Even a one millisecond
		// difference in the window end must prevent joining these records.
		item.ObservedEnd = item.ObservedEnd.Add(time.Millisecond)
	}
	first.Evidence = append(first.Evidence, second.Evidence...)
	result, err := Analyze(context.Background(), first)
	if err != nil || len(result.Candidates) != 1 {
		t.Fatalf("lost growth candidate: %v, %+v", err, result)
	}
	snapshots := result.Candidates[0].PeerComparison.Snapshots
	if len(snapshots) != 2 {
		t.Fatalf("unexpected snapshots: %+v", snapshots)
	}
	for i, want := range []string{"readiness", "oom_window"} {
		if len(snapshots[i].PeerRuntime) != 1 {
			t.Fatalf("lost comparable peer in window %d", i)
		}
		control := snapshots[i].PeerRuntime[0].SampledControl
		if control.Status != "unknown" || !slices.Equal(control.Missing, []string{want}) {
			t.Fatalf("combined evidence across windows: %+v", control)
		}
	}
}

func analyzePeerControl(t *testing.T, input AnalysisInput) PeerControl {
	t.Helper()
	result, err := Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(input.Evidence)
	reversed, err := Analyze(context.Background(), input)
	if err != nil || !reflect.DeepEqual(result, reversed) {
		t.Fatalf("input order changed result: %v", err)
	}
	for _, candidate := range result.Candidates {
		if candidate.EntityID != "0123456789abcdef" {
			continue
		}
		if candidate.Confidence != ConfidenceLow || !slices.Equal(candidate.SupportEvidenceIDs, []string{memoryEvidenceID}) ||
			candidate.Proof.IndependentSourceGroupCount != 1 || !slices.Contains(candidate.MissingRequirements, "peer_health_not_established") ||
			memoryRestartAssessment(t, candidate, "healthy_peer_or_host_comparison").Status != ProofStatusMissing {
			t.Fatalf("sampled control affected proof: %+v", candidate)
		}
		peers := candidate.PeerComparison.Snapshots[0].PeerRuntime
		if len(peers) != 1 || peers[0].ContainerID != runtimePeerID {
			t.Fatalf("wrong peers: %+v", peers)
		}
		return peers[0].SampledControl
	}
	t.Fatal("lost target")
	return PeerControl{}
}
