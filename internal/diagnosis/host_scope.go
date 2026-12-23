package diagnosis

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
)

// HostReadinessComparison describes sampled dependency probes, not actual
// request failures. Only opaque Runtime container IDs leave the rule.
type HostReadinessComparison struct {
	SampledAt                    time.Time `json:"sampled_at"`
	NotReadyContainerIDs         []string  `json:"not_ready_container_ids"`
	ReadyContainerIDs            []string  `json:"ready_container_ids"`
	ReadinessEvidenceID          string    `json:"readiness_evidence_id"`
	ScrapeMaxAgeSeconds          int       `json:"scrape_max_age_seconds,omitempty"`
	ContainerScrapeMaxAgeSeconds int       `json:"container_scrape_max_age_seconds,omitempty"`
	SameReleaseLabel             bool      `json:"same_release_label"`
}

func (h hostRuntimeProof) peerRequestFailed() bool {
	return h.requestFailure != nil && h.requestFailure.ContainerID != h.windows[0].ContainerID
}

func (h hostRuntimeProof) assessment(id string) (string, []string) {
	switch {
	case id == "stronger_code_alternatives_checked" && h.codeConflict != nil:
		return ProofStatusContradicted, []string{h.codeConflict.GitHubEvidenceID}
	case id == "stronger_code_alternatives_checked" && h.redeployment != nil:
		return ProofStatusSatisfied, []string{h.redeployment.PreviousGitHubEvidenceID, h.redeployment.CurrentGitHubEvidenceID}
	case id == "clock_skew_checked" && (h.clockConflictID != "" || h.serviceClock != nil):
		var ids []string
		if h.clockConflictID != "" {
			ids = append(ids, h.clockConflictID)
		}
		if h.serviceClock != nil {
			ids = append(ids, h.serviceClock.EvidenceID)
		}
		return ProofStatusContradicted, uniqueSorted(ids)
	case id == "clock_skew_checked" && h.alignment != nil:
		ids := append(slices.Clone(h.eventIDs), h.heap.EvidenceID, h.comparison.ReadinessEvidenceID, h.alignment.EvidenceID)
		if h.requestFailure != nil {
			ids = append(ids, h.requestFailure.EvidenceID)
		}
		return ProofStatusSatisfied, uniqueSorted(ids)
	case id == "matching_runtime_event" && len(h.eventIDs) > 0:
		if h.heap != nil {
			return ProofStatusSatisfied, uniqueSorted(append(slices.Clone(h.eventIDs), h.heap.EvidenceID))
		}
		return ProofStatusSatisfied, h.eventIDs
	case id == "affected_scope_confirmed" && h.comparison != nil && len(h.comparison.ReadyContainerIDs) == 0:
		// The six Runtime records already support the pressure and OOM
		// assessments. Only the probe snapshot is counterevidence.
		return ProofStatusContradicted, []string{h.comparison.ReadinessEvidenceID}
	case id == "healthy_peer_comparison" && h.peerRequestFailed():
		return ProofStatusContradicted, []string{h.requestFailure.EvidenceID}
	case id == "affected_scope_confirmed" && h.comparison != nil, id == "healthy_peer_comparison" && h.peerControl:
		ids := append(slices.Clone(h.eventIDs), h.comparison.ReadinessEvidenceID)
		if id == "affected_scope_confirmed" && h.requestFailure != nil && !h.peerRequestFailed() {
			ids = append(ids, h.requestFailure.EvidenceID)
		}
		return ProofStatusSatisfied, ids
	default:
		return ProofStatusMissing, nil
	}
}

func (h hostRuntimeProof) explain(proof *ProofEvaluation) {
	if h.comparison.ScrapeMaxAgeSeconds > 0 {
		proof.Reasons = append(proof.Reasons, "readiness_scrape_timing_checked")
		proof.Explanation += " Readiness, probe time and instance identity shared a fresh scrape at every evaluation. This does not establish clock synchronization."
	}
	if h.comparison.ContainerScrapeMaxAgeSeconds > 0 {
		proof.Reasons = append(proof.Reasons, "container_scrape_timing_checked")
		proof.Explanation += " Memory, start time and OOM estimates had verified scrape timing for every mapped container."
	}
	if len(h.comparison.ReadyContainerIDs) == 0 {
		proof.Reasons = append(proof.Reasons, "all_mapped_probes_failed")
		proof.Explanation += " All mapped instances failed their dependency probes at the same sample inside the OOM estimate window. This weighs against an isolated impact."
		return
	}
	proof.Reasons = append(proof.Reasons, "isolated_host_probe_failure")
	proof.Explanation += " Only the mapped container with the OOM estimate failed a dependency probe inside its window."
	switch {
	case h.peerRequestFailed():
		proof.Reasons = append(proof.Reasons, "mapped_peer_http_5xx")
		proof.Explanation += " A mapped peer logged an HTTP 5xx response in the same window despite passing its probes. It cannot serve as a healthy control."
	case h.requestFailure != nil:
		proof.Reasons = append(proof.Reasons, "mapped_target_http_5xx")
		proof.Explanation += " The same container logged an HTTP 5xx response in that window. This corroborates request impact. The cause remains unknown."
	default:
		proof.Explanation += " This does not establish request failures or their cause."
	}
	if !h.comparison.SameReleaseLabel {
		proof.Reasons = append(proof.Reasons, "host_peer_release_mismatch")
		proof.Explanation += " Mapped instances carried different release labels, so the ready peers cannot serve as same-release controls."
	}
	if h.comparison.ScrapeMaxAgeSeconds == 0 || h.comparison.ContainerScrapeMaxAgeSeconds == 0 {
		proof.Reasons = append(proof.Reasons, "host_peer_scrape_timing_unverified")
		proof.Explanation += " The probe or container evidence lacks verified timing across the full comparison group."
	}
	if h.peerControl {
		proof.Reasons = append(proof.Reasons, "sampled_host_peer_control")
		proof.Explanation += " All mapped peers shared the target release label and stayed ready with non-increasing memory, stable start times and no positive OOM estimates. This does not establish identical images or continuous health."
	}
}

func compareHostReadiness(windows []HostOOMWindow, memory, starts, estimates *hostContainerSnapshot, q queryMetadata, scope ServiceScope, readiness []Evidence) (*HostReadinessComparison, bool) {
	if scope.ProjectSlug == "" || !completeHostPeers(memory, starts, estimates) {
		return nil, false
	}
	probe, ok := alignedInstanceMetric(memory.item, &scope, readiness, readinessTemplateID, "boolean")
	if !ok {
		return nil, false
	}
	bindings := uniqueReadinessBindings(memory.summary)
	if len(bindings) != len(memory.observations) {
		return nil, false
	}
	series := indexInstanceSeries(probe, runtimeMetricStep(memory.item), scope, q.HostID, func(s instanceSeries, start time.Time, step time.Duration, n int) bool {
		return s.readyAtAllSamples(start, step, n) != nil
	})
	if len(series) != len(bindings) {
		return nil, false
	}
	byID := make(map[string]instanceSeries, len(series))
	release := bindings[windows[0].ContainerID].Release
	sameRelease := true
	for id, binding := range bindings {
		s, ok := series[instanceKey{q.HostID, binding.Container}]
		if !ok || s.Labels["release"] != binding.Release {
			return nil, false
		}
		sameRelease = sameRelease && binding.Release == release
		byID[id] = s
	}
	comparison := compareProbeFailures(windows, byID, probe.ID)
	if comparison == nil {
		return nil, false
	}
	// Legacy records only checked the application timestamp at evaluation.
	// Never infer the scrape check from completeness or the template ID.
	var params struct {
		MaxAge int `json:"readiness_scrape_max_age_seconds"`
	}
	if json.Unmarshal(probe.QueryParameters, &params) == nil && params.MaxAge == prometheus.ReadinessScrapeMaxAgeSeconds {
		comparison.ScrapeMaxAgeSeconds = params.MaxAge
	}
	if verifiedContainerScrapes(memory, starts, estimates) {
		comparison.ContainerScrapeMaxAgeSeconds = prometheus.ContainerScrapeMaxAgeSeconds
	}
	comparison.SameReleaseLabel = sameRelease
	// Keep the sampled impact and HTTP counterevidence even when release
	// differences or unverified timing prevent a positive control.
	if len(comparison.ReadyContainerIDs) == 0 || !comparison.SameReleaseLabel ||
		comparison.ScrapeMaxAgeSeconds == 0 || comparison.ContainerScrapeMaxAgeSeconds == 0 {
		return comparison, false
	}
	for _, id := range comparison.ReadyContainerIDs {
		samples := memory.observations[id].Measurement.Samples
		for i, s := range estimates.observations[id].Measurement.Samples {
			if s.Value > 0 || i > 0 && samples[i].Value > samples[i-1].Value {
				return comparison, false
			}
		}
	}
	return comparison, true
}

func verifiedContainerMetric(item Evidence) bool {
	var params struct {
		MaxAge int `json:"container_scrape_max_age_seconds"`
	}
	return item.Completeness == "COMPLETE" && json.Unmarshal(item.QueryParameters, &params) == nil &&
		params.MaxAge == prometheus.ContainerScrapeMaxAgeSeconds
}

// completeHostPeers has already checked group membership, grid coverage
// and stable start samples. The first OOM estimate looks back beyond that
// grid, so even a stable peer may be too young to cover the full comparison.
func verifiedContainerScrapes(memory, starts, estimates *hostContainerSnapshot) bool {
	for _, snapshot := range []*hostContainerSnapshot{memory, starts, estimates} {
		if !verifiedContainerMetric(snapshot.item) {
			return false
		}
	}
	earliest := estimates.item.ObservedStart.Add(-oomEstimateWindow)
	for _, obs := range starts.observations {
		if obs.StartTime == nil || obs.StartTime.After(earliest) ||
			!obs.StartTime.Equal(time.Unix(0, int64(obs.Measurement.Samples[0].Value*float64(time.Second)))) {
			return false
		}
	}
	return true
}

// Never let a missing, filtered or replaced peer shrink the comparison group.
func completeHostPeers(memory, starts, estimates *hostContainerSnapshot) bool {
	n := len(memory.observations)
	if n < 2 || n > runtimeconnector.MaxMappedPeerEntities {
		return false
	}
	for _, snapshot := range []*hostContainerSnapshot{memory, starts, estimates} {
		if len(snapshot.summary.Measurements) != n || len(snapshot.observations) != n {
			return false
		}
		for id, obs := range snapshot.observations {
			if obs.InstanceID != memory.observations[id].InstanceID || len(obs.PeerContainerIDs) != n-1 {
				return false
			}
			for peer := range memory.observations {
				if peer != id && !slices.Contains(obs.PeerContainerIDs, peer) {
					return false
				}
			}
		}
	}
	for id, obs := range memory.observations {
		if !continuousContainerIncarnation(memory.item, starts.item, obs.Measurement.Samples, starts.observations[id].Measurement.Samples) {
			return false
		}
	}
	return true
}

func compareProbeFailures(windows []HostOOMWindow, probes map[string]instanceSeries, evidenceID string) *HostReadinessComparison {
	// All estimates follow the same selected triple on a common grid.
	window := windows[0]
	ids := make([]string, 0, len(probes))
	for id := range probes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var isolated time.Time
	peerFailed := false
	for i, sample := range probes[window.ContainerID].Samples {
		failed := 0
		for _, id := range ids {
			if *probes[id].Samples[i].Value == 0 {
				failed++
				if id != window.ContainerID {
					peerFailed = true
				}
			}
		}
		if failed == 0 {
			continue
		}
		if !sample.Timestamp.After(window.StartExclusive) {
			return nil
		}
		if sample.Timestamp.After(window.EndInclusive) {
			continue
		}
		// Check the entire window for simultaneous failures before using
		// an earlier isolated sample as evidence of concentrated impact.
		if failed == len(ids) {
			return &HostReadinessComparison{SampledAt: sample.Timestamp.UTC(), NotReadyContainerIDs: ids, ReadyContainerIDs: []string{}, ReadinessEvidenceID: evidenceID}
		}
		if isolated.IsZero() && *sample.Value == 0 {
			isolated = sample.Timestamp.UTC()
		}
	}
	if isolated.IsZero() || peerFailed || len(windows) != 1 {
		return nil
	}
	ready := slices.DeleteFunc(ids, func(id string) bool { return id == window.ContainerID })
	return &HostReadinessComparison{SampledAt: isolated, NotReadyContainerIDs: []string{window.ContainerID}, ReadyContainerIDs: ready, ReadinessEvidenceID: evidenceID}
}
