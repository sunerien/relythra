package diagnosis

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
)

// PeerRuntime reports sampled facts for a comparable peer. Nil means unknown.
// Neither a constant start time nor zero OOM estimates establish health.
type PeerRuntime struct {
	ReadyAtAllSamples   *bool  `json:"ready_at_all_samples"`
	ReadinessEvidenceID string `json:"readiness_evidence_id,omitempty"`
	ContainerID         string `json:"container_id"`
	StartTimeChanged    *bool  `json:"start_time_changed"`
	StartTimeEvidenceID string `json:"start_time_evidence_id,omitempty"`
	PositiveOOMWindow   *bool  `json:"positive_oom_window"`
	OOMEvidenceID       string `json:"oom_evidence_id,omitempty"`
}

// Decode each matching metric once per memory snapshot, independently of the
// number or order of peers. Only peers with comparable memory are emitted.
func peerRuntimeByContainer(memory Evidence, metadata queryMetadata, metrics map[queryMetadata][]Evidence) map[string]PeerRuntime {
	checks := make(map[string]PeerRuntime)
	for _, template := range []string{containerStartTimeTemplateID, containerOOMTemplateID} {
		item, ok := alignedRuntimeMetric(memory, metadata, metrics, template)
		if !ok {
			continue
		}
		var summary runtimeSummary
		if json.Unmarshal(item.ValueSummary, &summary) != nil ||
			slices.Contains(summary.Gaps, "runtime_entities_truncated") || slices.Contains(summary.Gaps, "runtime_duplicate_series") {
			continue
		}
		step := runtimeMetricStep(item)
		for _, obs := range mappedContainerMeasurements(summary, metadata) {
			if strings.TrimSpace(obs.Measurement.SourceReference) == "" {
				continue
			}
			samples, ok := orderedMemoryDeploymentSamples(item, obs.Measurement.Samples)
			if !ok || !completeRuntimeGrid(item, step, samples) {
				continue
			}
			check := checks[obs.EntityID]
			switch template {
			case containerStartTimeTemplateID:
				changed, valid := peerStartTimeChanged(samples)
				if !valid {
					continue
				}
				check.StartTimeChanged = &changed
				check.StartTimeEvidenceID = item.ID
			case containerOOMTemplateID:
				// Only evaluate five-minute ranges wholly inside this snapshot.
				first := item.ObservedStart.Add(oomEstimateWindow)
				if samples[len(samples)-1].Timestamp.Before(first) {
					continue
				}
				positive := slices.ContainsFunc(samples, func(s prometheusconnector.Sample) bool {
					return !s.Timestamp.Before(first) && s.Value > 0
				})
				check.PositiveOOMWindow = &positive
				check.OOMEvidenceID = item.ID
			}
			checks[obs.EntityID] = check
		}
	}
	return checks
}

// A replacement start must fall after the previous evaluation and no later
// than the current one. Reject regressions and delayed corrections.
func peerStartTimeChanged(samples []prometheusconnector.Sample) (bool, bool) {
	changed := false
	for i, s := range samples {
		if s.Value <= 0 || s.Value > unixSeconds(s.Timestamp) {
			return false, false
		}
		if i > 0 && s.Value != samples[i-1].Value {
			if s.Value <= unixSeconds(samples[i-1].Timestamp) {
				return false, false
			}
			changed = true
		}
	}
	return changed, true
}

func unixSeconds(t time.Time) float64 {
	return float64(t.Unix()) + float64(t.Nanosecond())/float64(time.Second)
}
