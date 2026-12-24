package diagnosis

import (
	"encoding/json"
	"slices"
	"strings"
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

type hostMetricCurve struct {
	hostID, evidenceID       string
	controlInstance          string
	verifiedForPartialMemory bool
	samples                  []prometheusconnector.Sample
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

func alignedHostMetric(memory Evidence, metadata queryMetadata, metrics map[queryMetadata][]Evidence, template string) *hostMetricCurve {
	host, ok := alignedRuntimeMetric(memory, metadata, metrics, template)
	if !ok {
		return nil
	}
	// Older snapshots can carry gaps for exporter freshness and peer health.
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
	curve := &hostMetricCurve{hostID: metadata.HostID, evidenceID: host.ID, samples: samples}
	// Preserve the descriptive comparison for older snapshots. Formal
	// controls also need an identifiable scrape instance and a unique grid.
	templateIsMemory := metadata.TemplateID == "prometheus.runtime.container.memory.v1"
	metadata.TemplateID = template
	last := samples[len(samples)-1].Timestamp
	if host.Completeness == "COMPLETE" && memory.Completeness == "PARTIAL" && templateIsMemory {
		curve.verifiedForPartialMemory = verifiedHostScrapes(host)
	}
	if len(metrics[metadata]) == 1 && (host.Completeness == memory.Completeness || curve.verifiedForPartialMemory) && allowsMemoryTiming(host.Completeness, summary) &&
		explicitMemorySampleValues(host) &&
		strings.TrimSpace(obs.Instance) != "" && strings.TrimSpace(m.SourceReference) != "" &&
		obs.LastObservedAt != nil && obs.LastObservedAt.Equal(last) && m.Delay == host.ObservedEnd.Sub(last) &&
		(obs.Stale == nil || !*obs.Stale) {
		curve.controlInstance = obs.Instance
	}
	return curve
}

func verifiedHostScrapes(host Evidence) bool {
	var q struct {
		MaxAge int `json:"host_scrape_max_age_seconds"`
	}
	return host.Completeness == "COMPLETE" && json.Unmarshal(host.QueryParameters, &q) == nil && q.MaxAge == prometheusconnector.HostScrapeMaxAgeSeconds
}

func (s PeerMemorySnapshot) hostControlEvidence(hostIDs []string, items map[string]Evidence) (ids []string, unverified bool) {
	if len(hostIDs) != 3 || len(s.CrossReleaseGrowth.ControlMetricEvidenceIDs) != 2 {
		return nil, false
	}
	// Preserve sampled comparisons for partial memory, already capped at LOW.
	if items[s.EvidenceID].Completeness != "PARTIAL" && !s.verifiedControlScrapes(hostIDs, items) {
		return nil, true
	}
	ids = append([]string{s.EvidenceID, s.CrossReleaseGrowth.ReadinessEvidenceID}, s.CrossReleaseGrowth.ControlMetricEvidenceIDs...)
	return uniqueSorted(append(ids, hostIDs...)), false
}

// Only the three host curves, three container curves and readiness
// contribute to this control. A complete evaluation grid alone cannot
// establish the age of the underlying samples.
func (s PeerMemorySnapshot) verifiedControlScrapes(hostIDs []string, items map[string]Evidence) bool {
	memory := items[s.EvidenceID]
	growth := s.CrossReleaseGrowth
	if !verifiedContainerMetric(memory) || !freshHostProbe(items[growth.ReadinessEvidenceID], memory) {
		return false
	}
	for _, id := range growth.ControlMetricEvidenceIDs {
		if !verifiedContainerMetric(items[id]) {
			return false
		}
	}
	for _, id := range hostIDs {
		if !verifiedHostScrapes(items[id]) {
			return false
		}
	}
	return true
}

// A control checks for a competing trend, not absolute spare capacity.
// Require every adjacent pair, including the baseline before growth.
func (available *hostMetricCurve) controlEvidenceIDs(memory Evidence, metadata queryMetadata, metrics map[queryMetadata][]Evidence) []string {
	if available == nil || available.controlInstance == "" {
		return nil
	}
	cpu := alignedHostMetric(memory, metadata, metrics, hostCPUtemplateID)
	load := alignedHostMetric(memory, metadata, metrics, hostLoadTemplateID)
	if cpu == nil || load == nil || cpu.controlInstance != available.controlInstance || load.controlInstance != available.controlInstance ||
		cpu.verifiedForPartialMemory != available.verifiedForPartialMemory || load.verifiedForPartialMemory != available.verifiedForPartialMemory {
		return nil
	}
	for i, point := range available.samples {
		if point.Value <= 0 {
			return nil
		}
		if i > 0 && (point.Value < available.samples[i-1].Value || cpu.samples[i].Value > cpu.samples[i-1].Value ||
			load.samples[i].Value > load.samples[i-1].Value) {
			return nil
		}
	}
	return []string{available.evidenceID, cpu.evidenceID, load.evidenceID}
}

func (host *hostMetricCurve) compare(target runtimeMemoryObservation) *HostMemoryComparison {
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
