package diagnosis

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestAnalyzeRuntimeMemoryPeerCoverage(t *testing.T) {
	const targetID = "0123456789abcdef"
	const peerID = "fedcba9876543210"
	const otherID = "1234567890abcdef"
	type observation = runtimeMeasurementObservation
	for _, tc := range []struct {
		name             string
		edit             func([]observation)
		comparable       bool
		legacy           bool
		extra            func([]observation) observation
		extraUnavailable string
	}{
		{name: "aligned", comparable: true},
		{name: "unordered samples", edit: func(m []observation) {
			slices.Reverse(m[1].Measurement.Samples)
		}, comparable: true},
		{name: "disjoint", edit: func(m []observation) {
			m[0].Measurement.Samples = m[0].Measurement.Samples[5:]
			m[1].Measurement.Samples = m[1].Measurement.Samples[:3]
		}},
		{name: "same missing point", edit: func(m []observation) {
			for i := range 2 {
				m[i].Measurement.Samples = slices.Delete(m[i].Measurement.Samples, 3, 4)
			}
		}},
		{name: "target missing first point", edit: func(m []observation) {
			m[0].Measurement.Samples = m[0].Measurement.Samples[1:]
		}},
		{name: "peer missing last point", edit: func(m []observation) {
			m[1].Measurement.Samples = m[1].Measurement.Samples[:7]
		}},
		{name: "peer off grid", edit: func(m []observation) {
			point := &m[1].Measurement.Samples[4]
			point.Timestamp = point.Timestamp.Add(time.Millisecond)
		}},
		{name: "duplicate timestamp", edit: func(m []observation) {
			points := m[1].Measurement.Samples
			points[4].Timestamp = points[3].Timestamp
		}},
		{name: "partial peer", edit: func(m []observation) { m[1].Measurement.Partial = true }},
		{name: "one-way mapping", edit: func(m []observation) { m[1].PeerContainerIDs = nil }},
		{name: "untrusted extra links", edit: func(m []observation) {
			m[0].PeerContainerIDs = []string{targetID, "/raw/cgroup", peerID}
		}, comparable: true},
		{name: "duplicate link", edit: func(m []observation) { m[0].PeerContainerIDs = []string{peerID, peerID} }},
		{name: "duplicate reverse link", edit: func(m []observation) { m[1].PeerContainerIDs = []string{targetID, targetID} }},
		{name: "legacy step", legacy: true},
		{name: "ambiguous peer", extra: func(m []observation) observation {
			duplicate := m[1]
			duplicate.Measurement.Partial = true
			return duplicate
		}},
		{name: "another peer missing a point", comparable: true, extraUnavailable: otherID, extra: func(m []observation) observation {
			other := m[1]
			other.EntityID = otherID
			other.Measurement.Samples = other.Measurement.Samples[1:]
			m[0].PeerContainerIDs = []string{otherID, peerID}
			m[1].PeerContainerIDs = []string{targetID, otherID}
			other.PeerContainerIDs = []string{targetID, peerID}
			return other
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := memoryDeploymentFixture(t).Evidence[0]
			item.ObservedEnd = item.ObservedEnd.Add(30 * time.Second)
			if tc.legacy {
				setRuntimeStep(t, &item, "")
			}
			editMemoryRestartSummary(t, &item, func(s *runtimeSummary) {
				s.Measurements[0].PeerContainerIDs = []string{peerID}
				peer := s.Measurements[0]
				peer.EntityID = peerID
				peer.PeerContainerIDs = []string{targetID}
				peer.Measurement.Samples = slices.Clone(peer.Measurement.Samples)
				for i := range peer.Measurement.Samples {
					peer.Measurement.Samples[i].Value = 200
				}
				s.Measurements = append(s.Measurements, peer)
				if tc.edit != nil {
					tc.edit(s.Measurements)
				}
				if tc.extra != nil {
					s.Measurements = append(s.Measurements, tc.extra(s.Measurements))
				}
			})
			analyze := func() AnalysisResult {
				t.Helper()
				result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: item.InvestigationID, Evidence: []Evidence{item}})
				if err != nil || len(result.Candidates) != 1 || result.Candidates[0].EntityID != targetID {
					t.Fatalf("target signal lost: %+v, %v", result.Candidates, err)
				}
				return result
			}
			result := analyze()
			candidate := result.Candidates[0]
			if candidate.Confidence != ConfidenceLow || !slices.Equal(candidate.SupportEvidenceIDs, []string{item.ID}) ||
				memoryRestartAssessment(t, candidate, "healthy_peer_or_host_comparison").Status != ProofStatusMissing ||
				candidate.PeerComparison == nil || len(candidate.PeerComparison.Snapshots) != 1 {
				t.Fatalf("unexpected target candidate: %+v", candidate)
			}
			var observed, unavailable []string
			if tc.comparable {
				observed = []string{peerID}
			} else {
				unavailable = []string{peerID}
			}
			if tc.extraUnavailable != "" {
				unavailable = append(unavailable, tc.extraUnavailable)
			}
			snapshot := candidate.PeerComparison.Snapshots[0]
			if !slices.Equal(snapshot.ObservedContainerIDs, observed) || !slices.Equal(snapshot.NoIncreasingTrendContainerIDs, observed) ||
				len(snapshot.IncreasingContainerIDs) != 0 || !slices.Equal(snapshot.UnavailableContainerIDs, unavailable) ||
				slices.Contains(candidate.MissingRequirements, "healthy_peer_evidence_unavailable") != (len(unavailable) > 0) {
				t.Errorf("snapshot = %+v, gaps = %v", snapshot, candidate.MissingRequirements)
			}
			editMemoryRestartSummary(t, &item, func(s *runtimeSummary) { slices.Reverse(s.Measurements) })
			if !reflect.DeepEqual(result, analyze()) {
				t.Error("measurement order changed the comparison")
			}
		})
	}
}

func TestAnalyzeRuntimeMemoryDoesNotSelectADuplicateTarget(t *testing.T) {
	input := memoryDeploymentFixture(t)
	editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
		other := s.Measurements[0]
		other.Measurement.Partial = true
		s.Measurements = append(s.Measurements, other)
	})
	result, err := Analyze(context.Background(), input)
	if err != nil || len(result.Candidates) != 0 {
		t.Fatalf("ambiguous target should not select a curve: %+v, %v", result.Candidates, err)
	}
}
