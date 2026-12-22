package runtime

import (
	"math"
	"strings"
	"time"
)

// CompleteHostGrid is independent of container mapping and lifecycle gaps.
// Recheck the final batch after Worker clipping, before splitting Evidence.
func (r Result) CompleteHostGrid(collectedAt time.Time) bool {
	if !r.hostScrapesChecked || len(r.Hosts) != 1 || r.MappingVersion < 1 || r.Step <= 0 || r.End.After(collectedAt) {
		return false
	}
	host := r.Hosts[0]
	if host.HostID != r.HostID || strings.TrimSpace(host.Instance) == "" || host.ClockSkew || host.LastObservedAt == nil {
		return false
	}
	// Unknown and batch-wide gaps remain blocking. Only the explicitly
	// container-specific gaps and the now verified scrape gap are separable.
	for _, gap := range r.Gaps {
		switch gap {
		case "healthy_peer_evidence_unavailable", "exporter_scrape_freshness_unavailable",
			"container_exporter_mismatch", "container_service_mapping_unavailable", "container_resource_metrics_missing",
			"container_cpu_metrics_unavailable", "container_memory_metrics_unavailable",
			"container_oom_events_unavailable", "container_start_time_unavailable",
			"container_cpu_metrics_missing", "container_memory_metrics_missing",
			"container_oom_events_missing", "container_start_time_missing_or_ambiguous",
			"container_lifecycle_events_missing", "container_lifecycle_events_unverified",
			"container_lifecycle_events_unavailable", "container_lifecycle_events_truncated",
			"container_lifecycle_events_time_skewed", "container_lifecycle_events_outside_window",
			"container_incarnation_ambiguous", "mapped_container_metrics_missing", "runtime_peer_links_truncated", "runtime_events_truncated":
		default:
			return false
		}
	}
	_, points, err := BoundedQueryLimits(r.End.Sub(r.Start), r.Step)
	if err != nil || points < 1 {
		return false
	}
	last := r.Start.Add(time.Duration(points-1) * r.Step)
	if !host.LastObservedAt.Equal(last) {
		return false
	}
	return r.completeMeasurements(points, host.CPU, host.MemoryAvailable, host.Load)
}

func (r Result) completeMeasurements(points int, measurements ...Measurement) bool {
	last := r.Start.Add(time.Duration(points-1) * r.Step)
	for _, m := range measurements {
		if measurementIncomplete(m) || strings.TrimSpace(m.SourceReference) == "" || m.Delay != r.End.Sub(last) || len(m.Samples) != points {
			return false
		}
		for i, s := range m.Samples {
			if !s.Timestamp.Equal(r.Start.Add(time.Duration(i)*r.Step)) || s.Value < 0 || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
				return false
			}
		}
	}
	return true
}
