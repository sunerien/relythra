package runtime

import (
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

// Compare evaluation times only. An OOM estimate's five-minute lookback
// remains scoped to the cgroup, never to a particular incarnation.
func (c *Container) observedBefore(startSeconds float64) bool {
	for _, metric := range []Measurement{c.CPU, c.Memory, c.OOMEvents, c.StartEvidence} {
		for _, sample := range metric.Samples {
			// Compare in Prometheus seconds. Converting the start value to
			// nanoseconds first can round it past an equal evaluation time.
			at := sample.Timestamp
			if float64(at.Unix())+float64(at.Nanosecond())/1e9 < startSeconds {
				return true
			}
		}
	}
	return false
}

// Check exporter identity before collectContainers replaces raw cgroup IDs
// with opaque IDs. Do not persist the exporter label as a container identity.
func (r *Result) checkContainerExporter(results map[string]prometheus.Result) {
	instance := ""
	verified := true
	for _, id := range []string{"prometheus.runtime.container.memory.v1", "prometheus.runtime.container.oom_events.v1", "prometheus.runtime.container.start_time.v1"} {
		metric := results[id]
		verified = verified && metric.ContainerScrapesChecked
		for _, series := range metric.Series {
			if series.Labels["host_id"] != r.HostID || series.Labels["id"] == "/" {
				continue
			}
			current := series.Labels["instance"]
			if strings.TrimSpace(current) == "" {
				verified = false
				continue
			}
			if instance != "" && instance != current {
				// Keep this distinct from an unknown scrape age. A consumer
				// of partial evidence must not join conflicting exporters.
				r.Gaps = append(r.Gaps, "container_exporter_mismatch")
				r.Partial = true
				return
			}
			instance = current
		}
	}
	r.containerScrapesChecked = verified && instance != ""
}

// CompleteContainerGrid rechecks all mapped containers after Worker clipping.
// CPU, peer health and lifecycle evidence retain their own uncertainty.
func (r Result) CompleteContainerGrid(collectedAt time.Time) bool {
	if !r.containerScrapesChecked || len(r.Containers) == 0 || r.MappingVersion < 1 || r.End.After(collectedAt) {
		return false
	}
	for _, gap := range r.Gaps {
		switch gap {
		case "healthy_peer_evidence_unavailable", "exporter_scrape_freshness_unavailable",
			"container_lifecycle_events_missing", "container_lifecycle_events_unverified",
			"container_lifecycle_events_unavailable", "container_lifecycle_events_truncated",
			"container_lifecycle_events_time_skewed", "container_lifecycle_events_outside_window":
		default:
			return false
		}
	}
	_, points, err := BoundedQueryLimits(r.End.Sub(r.Start), r.Step)
	if err != nil {
		return false
	}
	last := r.Start.Add(time.Duration(points-1) * r.Step)
	for _, c := range r.Containers {
		if c.MappingStatus != "explicit_mapping" || c.HostID != r.HostID || c.MappingVersion != r.MappingVersion || c.Service != r.Service ||
			c.Stale || c.ClockSkew || c.LastObservedAt == nil || !c.LastObservedAt.Equal(last) ||
			c.InstanceID == "" || c.StartTime == nil || c.StartTime.After(r.Start.Add(-oomObservationWindow)) ||
			!r.completeMeasurements(points, c.Memory, c.OOMEvents, c.StartEvidence) {
			return false
		}
		// Even the earliest five-minute OOM estimate must belong to this
		// incarnation. Never certify a restart or a mixed start sequence.
		value := c.StartEvidence.Samples[0].Value
		if value <= 0 || !c.StartTime.Equal(time.Unix(0, int64(value*float64(time.Second)))) {
			return false
		}
		for _, s := range c.StartEvidence.Samples[1:] {
			if s.Value != value {
				return false
			}
		}
	}
	return true
}
