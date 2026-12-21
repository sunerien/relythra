package diagnosis

import (
	"encoding/json"
	"slices"
	"strings"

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
