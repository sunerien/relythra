package diagnosis

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
)

type hostLifecycle struct {
	item    Evidence
	summary runtimeSummary
}

func alignedHostLifecycle(anchor Evidence, q queryMetadata, metrics map[queryMetadata][]Evidence) hostLifecycle {
	q.TemplateID, q.UnderlyingSource = containerRestartTemplateID, "LOKI"
	var log Evidence
	for _, item := range metrics[q] {
		if !item.ObservedStart.Equal(anchor.ObservedStart) || !item.ObservedEnd.Equal(anchor.ObservedEnd) {
			continue
		}
		// Count corrections before filtering unavailable records.
		if log.ID != "" {
			return hostLifecycle{}
		}
		log = item
	}
	var params struct {
		TimeBasis string `json:"time_basis"`
	}
	if log.EntityID == nil || *log.EntityID != q.HostID || log.Completeness != "PARTIAL" ||
		log.IndependenceGroup != "loki:"+containerRestartTemplateID+":v1" ||
		json.Unmarshal(log.QueryParameters, &params) != nil || params.TimeBasis != "unverified_log_time" {
		return hostLifecycle{}
	}
	var summary runtimeSummary
	if json.Unmarshal(log.ValueSummary, &summary) != nil || !summary.Partial {
		return hostLifecycle{}
	}
	return hostLifecycle{item: log, summary: summary}
}

// A service-wide Loki skew flag can originate on another host or another
// page. Require a retained, explicitly mapped event in the selected scope.
// Absence of a conflict cannot demonstrate that clocks are synchronized.
func (page hostLifecycle) clockConflict(q queryMetadata) string {
	log, summary := page.item, page.summary
	if !slices.Contains(summary.Gaps, "container_lifecycle_events_time_skewed") ||
		!slices.Contains(summary.Gaps, "container_lifecycle_events_outside_window") {
		return ""
	}
	for _, event := range summary.Events {
		if !event.OutsideTimeWindow || event.Timestamp.IsZero() || !validContainerEvidenceID(event.ContainerID) ||
			event.MappingVersion != q.MappingVersion || event.Classification != "unverified_log_match" ||
			event.Line.Trust != "untrusted_data" || event.Line.Source != "loki" || strings.TrimSpace(event.SourceReference) == "" {
			continue
		}
		if loki.OutsideClockTolerance(event.Timestamp, log.ObservedStart, log.ObservedEnd) {
			return log.ID
		}
	}
	return ""
}

const serviceClockTemplateID = "prometheus.service.clock_difference.v1"

// HostClockConflict is a sampled application-minus-scrape difference,
// including request latency. SampledAt is the UTC evaluation point.
type HostClockConflict struct {
	ContainerID       string    `json:"container_id"`
	SampledAt         time.Time `json:"sampled_at"`
	DifferenceSeconds float64   `json:"difference_seconds"`
	EvidenceID        string    `json:"evidence_id"`
}

func validClockSeries(series instanceSeries, start time.Time, step time.Duration, n int) bool {
	if len(series.Samples) != n {
		return false
	}
	for i, s := range series.Samples {
		if s.Value == nil || !s.Timestamp.Equal(start.Add(time.Duration(i)*step)) {
			return false
		}
	}
	return true
}

// Only compare stable, explicitly bound instances in the selected pressure
// and OOM interval. Lack of a conflict cannot certify clock synchronization.
func compareServiceClock(memory, starts *hostContainerSnapshot, host string, scope ServiceScope, items []Evidence, from, to time.Time) *HostClockConflict {
	if scope.ProjectSlug == "" || len(items) == 0 {
		return nil
	}
	item, ok := alignedInstanceMetric(memory.item, &scope, items, serviceClockTemplateID, "seconds")
	if !ok {
		return nil
	}
	byInstance := indexInstanceSeries(item, runtimeMetricStep(memory.item), scope, host, validClockSeries)
	var first *HostClockConflict
	for id, binding := range uniqueReadinessBindings(memory.summary) {
		obs, valid := memory.observations[id]
		start := starts.observations[id]
		series, found := byInstance[instanceKey{host, binding.Container}]
		if !valid || !found || series.Labels["release"] != binding.Release || start.InstanceID != obs.InstanceID ||
			!continuousContainerIncarnation(memory.item, starts.item, obs.Measurement.Samples, start.Measurement.Samples) {
			continue
		}
		for _, s := range series.Samples {
			if s.Timestamp.Before(from) || s.Timestamp.After(to) || math.Abs(*s.Value) <= loki.ClockTolerance.Seconds() {
				continue
			}
			if first == nil || s.Timestamp.Before(first.SampledAt) || s.Timestamp.Equal(first.SampledAt) && id < first.ContainerID {
				first = &HostClockConflict{ContainerID: id, SampledAt: s.Timestamp.UTC(), DifferenceSeconds: *s.Value, EvidenceID: item.ID}
			}
			break
		}
	}
	return first
}
