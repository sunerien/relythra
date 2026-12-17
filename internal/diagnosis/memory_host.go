package diagnosis

import (
	"encoding/json"
	"slices"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
)

// HostMemoryComparison is present only for comparable curves. A nil decline
// means the aligned samples showed no shared three-point trend.
type HostMemoryComparison struct {
	HostID            string             `json:"host_id"`
	EvidenceID        string             `json:"evidence_id"`
	ConcurrentDecline *HostMemoryDecline `json:"concurrent_decline"`
}

type HostMemoryDecline struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type hostMemoryCurve struct {
	hostID, evidenceID string
	samples            []prometheusconnector.Sample
}

// Match the full runtime scope and window before checking quality. Two
// snapshots of that window have no authoritative correction ordering.
func alignedRuntimeMetric(memory Evidence, metadata queryMetadata, metrics map[queryMetadata][]Evidence, template string) (Evidence, bool) {
	if metadata.Environment == "" {
		return Evidence{}, false
	}
	metadata.TemplateID = template
	var match Evidence
	for _, item := range metrics[metadata] {
		if !item.ObservedStart.Equal(memory.ObservedStart) || !item.ObservedEnd.Equal(memory.ObservedEnd) {
			continue
		}
		if match.ID != "" {
			return Evidence{}, false
		}
		match = item
	}
	if match.EntityID == nil || *match.EntityID != metadata.HostID ||
		(match.Completeness != "COMPLETE" && match.Completeness != "PARTIAL") ||
		match.IndependenceGroup != "prometheus:"+template+":v1" {
		return Evidence{}, false
	}
	step := runtimeMetricStep(memory)
	return match, step != 0 && step == runtimeMetricStep(match)
}

func alignedHostMemory(memory Evidence, metadata queryMetadata, metrics map[queryMetadata][]Evidence) *hostMemoryCurve {
	host, ok := alignedRuntimeMetric(memory, metadata, metrics, hostMemoryTemplateID)
	if !ok {
		return nil
	}
	// Runtime always carries batch gaps for exporter freshness and peer health.
	// Require one intact host measurement even when other metrics are missing.
	var summary runtimeSummary
	if json.Unmarshal(host.ValueSummary, &summary) != nil || len(summary.Measurements) != 1 ||
		slices.Contains(summary.Gaps, "runtime_entities_truncated") {
		return nil
	}
	obs := summary.Measurements[0]
	m := obs.Measurement
	if obs.EntityType != "HOST" || obs.EntityID != metadata.HostID || obs.HostID != metadata.HostID ||
		obs.ClockSkew || m.Empty || m.Partial || m.Stale {
		return nil
	}
	samples, ok := orderedMemoryDeploymentSamples(host, m.Samples)
	if !ok || !completeRuntimeGrid(host, runtimeMetricStep(host), samples) {
		return nil
	}
	return &hostMemoryCurve{hostID: metadata.HostID, evidenceID: host.ID, samples: samples}
}

func (host *hostMemoryCurve) compare(target runtimeMemoryObservation) *HostMemoryComparison {
	if host == nil || !target.CompleteGrid {
		return nil
	}
	comparison := &HostMemoryComparison{HostID: host.hostID, EvidenceID: host.evidenceID}
	samples := host.samples
	for i := 2; i < len(samples); i++ {
		if risingMemoryTriple(target.Observation.Measurement.Samples, i) &&
			hostResourceTrend(hostMemoryTemplateID, samples[i-2].Value, samples[i-1].Value, samples[i].Value) {
			comparison.ConcurrentDecline = &HostMemoryDecline{Start: samples[i-2].Timestamp, End: samples[i].Timestamp}
			break
		}
	}
	return comparison
}
