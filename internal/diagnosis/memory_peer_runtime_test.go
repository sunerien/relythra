package diagnosis

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const runtimePeerID = "fedcba9876543210"

func peerRuntimeFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := memoryOOMFixture(t)
	for i := range input.Evidence {
		editMemoryRestartSummary(t, &input.Evidence[i], func(s *runtimeSummary) {
			target := &s.Measurements[0]
			target.PeerContainerIDs = []string{runtimePeerID}
			target.Measurement.SourceReference = "https://metrics.example.test/api/v1/query_range"
			peer := *target
			peer.EntityID = runtimePeerID
			peer.PeerContainerIDs = []string{target.EntityID}
			peer.Measurement.Samples = slices.Clone(target.Measurement.Samples)
			for j := range peer.Measurement.Samples {
				if i == 0 {
					peer.Measurement.Samples[j].Value = 200
				}
				if i == 2 {
					peer.Measurement.Samples[j].Value = 0
				}
			}
			s.Measurements = append(s.Measurements, peer)
		})
	}
	// Only the peer has complete OOM coverage.
	editMemoryRestartSummary(t, &input.Evidence[2], func(s *runtimeSummary) { s.Measurements[0].Measurement.Partial = true })
	return input
}

func TestAnalyzePeerRuntime(t *testing.T) {
	type edit func(*testing.T, *AnalysisInput)
	metric := func(index int, fn func(*runtimeSummary)) edit {
		return func(t *testing.T, input *AnalysisInput) { editMemoryRestartSummary(t, &input.Evidence[index], fn) }
	}
	yes, no := true, false
	for _, tc := range []struct {
		name              string
		change            edit
		changed, positive *bool
	}{
		{"stable", nil, &no, &no},
		{"start change", metric(1, func(s *runtimeSummary) {
			samples := s.Measurements[1].Measurement.Samples
			for i := 4; i < len(samples); i++ {
				samples[i].Value = float64(samples[4].Timestamp.Unix())
			}
			slices.Reverse(samples)
		}), &yes, &no},
		{"invalid start transition", metric(1, func(s *runtimeSummary) {
			m := s.Measurements[1].Measurement
			m.Samples[7].Value++
		}), nil, &no},
		{"positive estimate at first full window", metric(2, func(s *runtimeSummary) { s.Measurements[1].Measurement.Samples[5].Value = 0.75 }), &no, &yes},
		{"estimate overlaps previous window", metric(2, func(s *runtimeSummary) { s.Measurements[1].Measurement.Samples[4].Value = 1 }), &no, &no},
		{"future start", metric(1, func(s *runtimeSummary) {
			points := s.Measurements[1].Measurement.Samples
			points[7].Value = float64(points[7].Timestamp.Unix()) + 0.5
		}), nil, &no},
		{"partial OOM measurement", metric(2, func(s *runtimeSummary) { s.Measurements[1].Measurement.Partial = true }), &no, nil},
		{"missing point", metric(2, func(s *runtimeSummary) {
			m := &s.Measurements[1].Measurement
			m.Samples = m.Samples[1:]
		}), &no, nil},
		{"duplicate peer", metric(1, func(s *runtimeSummary) { s.Measurements = append(s.Measurements, s.Measurements[1]) }), nil, &no},
		{"stale", metric(2, func(s *runtimeSummary) { s.Measurements[1].Measurement.Stale = true }), &no, nil},
		{"no source", metric(1, func(s *runtimeSummary) { s.Measurements[1].Measurement.SourceReference = "" }), nil, &no},
		{"wrong version", metric(1, func(s *runtimeSummary) { s.Measurements[1].MappingVersion++ }), nil, &no},
		{"duplicate series", metric(2, func(s *runtimeSummary) { s.Gaps = []string{"runtime_duplicate_series"} }), &no, nil},
		{"other environment", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartMetadata(t, &i.Evidence[1], func(m *queryMetadata) { m.Environment = "stage" })
			setRuntimeStep(t, &i.Evidence[1], "1m")
		}, nil, &no},
		{"different step", func(t *testing.T, i *AnalysisInput) { setRuntimeStep(t, &i.Evidence[2], "30s") }, &no, nil},
		{"missing step", func(t *testing.T, i *AnalysisInput) { setRuntimeStep(t, &i.Evidence[1], "") }, nil, &no},
		{"wrong group", func(_ *testing.T, i *AnalysisInput) { i.Evidence[2].IndependenceGroup = "prometheus:other:v1" }, &no, nil},
		{"duplicate snapshot", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[2]
			other.ID = memoryRestartLogID
			other.Completeness = "EXPIRED"
			i.Evidence = append(i.Evidence, other)
		}, &no, nil},
		{"other window", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[1]
			other.ID = memoryRestartLogID
			other.ObservedEnd = other.ObservedEnd.Add(time.Second)
			i.Evidence = append(i.Evidence, other)
		}, &no, &no},
		{"short window", func(t *testing.T, i *AnalysisInput) {
			for j := range i.Evidence {
				item := &i.Evidence[j]
				item.ObservedEnd = item.ObservedStart.Add(4 * time.Minute)
				editMemoryRestartSummary(t, item, func(s *runtimeSummary) {
					for k := range s.Measurements {
						m := &s.Measurements[k].Measurement
						m.Samples = m.Samples[:5]
					}
				})
			}
		}, &no, nil},
		{"neither metric", func(_ *testing.T, i *AnalysisInput) { i.Evidence = i.Evidence[:1] }, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := peerRuntimeFixture(t)
			if tc.change != nil {
				tc.change(t, &input)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("lost growth candidate: %+v, %v", result, err)
			}
			c := result.Candidates[0]
			snapshot := c.PeerComparison.Snapshots[0]
			if c.Confidence != ConfidenceLow || !slices.Equal(c.SupportEvidenceIDs, []string{memoryEvidenceID}) ||
				memoryRestartAssessment(t, c, "healthy_peer_or_host_comparison").Status != ProofStatusMissing ||
				!slices.Equal(snapshot.NoIncreasingTrendContainerIDs, []string{runtimePeerID}) {
				t.Fatalf("changed trend or health: %+v", c)
			}
			if len(snapshot.PeerRuntime) != 1 {
				t.Fatalf("expected one peer: %+v", snapshot)
			}
			peer := snapshot.PeerRuntime[0]
			var startID, oomID string
			if tc.changed != nil {
				startID = memoryRestartStartID
			}
			if tc.positive != nil {
				oomID = oomEvidenceID
			}
			if peer.ContainerID != runtimePeerID || !reflect.DeepEqual(peer.StartTimeChanged, tc.changed) ||
				!reflect.DeepEqual(peer.PositiveOOMWindow, tc.positive) || peer.StartTimeEvidenceID != startID || peer.OOMEvidenceID != oomID {
				t.Fatalf("unexpected peer runtime: %s", marshalMemoryRestart(t, peer))
			}
			if tc.changed == nil && tc.positive == nil {
				body := string(marshalMemoryRestart(t, peer))
				if !strings.Contains(body, `"start_time_changed":null`) || !strings.Contains(body, `"positive_oom_window":null`) || strings.Contains(body, "evidence_id") {
					t.Fatalf("unknown metric must be null without a reference: %s", body)
				}
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("unstable output: %+v, %v", reversed, err)
			}
		})
	}
}
