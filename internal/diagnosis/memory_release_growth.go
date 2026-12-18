package diagnosis

import (
	"slices"
	"strings"
	"time"

	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
)

// CrossReleaseGrowth covers the observed labels of one mapped group. It
// neither verifies image versions nor attributes growth to a deployment.
type CrossReleaseGrowth struct {
	AllLabelsConcurrent             *bool      `json:"all_labels_concurrent"`
	Missing                         string     `json:"missing,omitempty"`
	LabelCount                      int        `json:"label_count,omitempty"`
	ReadinessEvidenceID             string     `json:"readiness_evidence_id,omitempty"`
	DeploymentEvidenceIDs           []string   `json:"deployment_evidence_ids,omitempty"`
	TargetLabelDeploymentEvidenceID string     `json:"target_label_deployment_evidence_id,omitempty"`
	ControlMetricEvidenceIDs        []string   `json:"control_metric_evidence_ids,omitempty"`
	Start                           *time.Time `json:"start,omitempty"`
	End                             *time.Time `json:"end,omitempty"`
	GrowingContainerIDs             []string   `json:"growing_container_ids,omitempty"`
}

// Search all triples once per snapshot. Pairwise overlaps may be disjoint.
// A growing replica of the same label cannot stand in for the target.
func releaseGrowthByContainer(observations []runtimeMemoryObservation, summary runtimeSummary, releases matchedReleases) map[string]CrossReleaseGrowth {
	base := releaseGrowthBaseline(observations, summary, releases)
	results := make(map[string]CrossReleaseGrowth)
	for _, obs := range observations {
		if obs.Increasing {
			results[obs.Observation.EntityID] = base
		}
	}
	if base.Missing != "" || len(results) == 0 {
		return results
	}

	labels := make(map[string]bool, base.LabelCount)
	growing := make([]string, 0, len(observations))
	samples := observations[0].Observation.Measurement.Samples
	for end := 2; end < len(samples); end++ {
		clear(labels)
		growing = growing[:0]
		for _, obs := range observations {
			if risingMemoryTriple(obs.Observation.Measurement.Samples, end) {
				id := obs.Observation.EntityID
				labels[releases.byContainer[id]] = true
				growing = append(growing, id)
			}
		}
		if len(labels) != base.LabelCount {
			continue
		}
		for _, id := range growing {
			result := results[id]
			if result.Start != nil {
				continue
			}
			concurrent := true
			result.AllLabelsConcurrent = &concurrent
			start, finish := samples[end-2].Timestamp, samples[end].Timestamp
			result.Start, result.End = &start, &finish
			result.GrowingContainerIDs = slices.Clone(growing)
			results[id] = result
		}
	}
	return results
}

func releaseGrowthBaseline(observations []runtimeMemoryObservation, summary runtimeSummary, releases matchedReleases) CrossReleaseGrowth {
	if !completeReleaseMemoryGroup(observations, summary) {
		return CrossReleaseGrowth{Missing: "memory_coverage_incomplete"}
	}
	if !releases.allSeriesMatched || len(releases.byContainer) != len(observations) {
		return CrossReleaseGrowth{Missing: "release_coverage_incomplete"}
	}
	labels := make(map[string]bool)
	for _, obs := range observations {
		label := releases.byContainer[obs.Observation.EntityID]
		if label == "" {
			return CrossReleaseGrowth{Missing: "release_coverage_incomplete"}
		}
		labels[label] = true
	}
	result := CrossReleaseGrowth{LabelCount: len(labels), ReadinessEvidenceID: releases.evidenceID}
	if len(labels) < 2 {
		result.Missing = "distinct_release_labels"
	} else {
		result.AllLabelsConcurrent = new(bool)
	}
	return result
}

// A missing member could hide another release. Check the original mapped
// population before using the filtered, ID-sorted curves on their common grid.
func completeReleaseMemoryGroup(observations []runtimeMemoryObservation, summary runtimeSummary) bool {
	if len(observations) > runtimeconnector.MaxMappedPeerEntities ||
		slices.Contains(summary.Gaps, "runtime_entities_truncated") || slices.Contains(summary.Gaps, "runtime_duplicate_series") ||
		slices.Contains(summary.Gaps, "runtime_peer_links_truncated") {
		return false
	}
	mapped := 0
	for _, m := range summary.Measurements {
		if m.MappingStatus == "explicit_mapping" {
			mapped++
		}
	}
	if mapped != len(observations) {
		return false
	}
	for _, obs := range observations {
		if !obs.CompleteGrid || strings.TrimSpace(obs.Observation.Measurement.SourceReference) == "" ||
			len(obs.Observation.PeerContainerIDs) != mapped-1 {
			return false
		}
		for _, peer := range observations {
			id := peer.Observation.EntityID
			if id != obs.Observation.EntityID && obs.PeerLinks[id] != 1 {
				return false
			}
		}
	}
	return true
}
