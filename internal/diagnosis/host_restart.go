package diagnosis

import (
	"encoding/json"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

// HostRestartSignal pairs a sampled start change with an unverified log.
// Neither the container identity nor the reported start comes from log text.
type HostRestartSignal struct {
	ContainerID   string    `json:"container_id"`
	ReportedStart time.Time `json:"reported_start"`
	LoggedAt      time.Time `json:"logged_at"`
	LogEvidenceID string    `json:"log_evidence_id"`
}

// The collector copies the batch gaps to each container and lifecycle
// snapshot. Only tolerate incarnation ambiguity on this path, where the
// original start sequence can establish a single transition.
func (page hostLifecycle) restartSignals(memory Evidence, q queryMetadata, metrics map[queryMetadata][]Evidence, pressure HostPressureWindow) ([]HostRestartSignal, string) {
	gaps := page.summary.Gaps
	if !slices.Contains(gaps, "container_incarnation_ambiguous") ||
		!slices.Contains(gaps, "container_start_time_missing_or_ambiguous") ||
		!slices.Contains(gaps, "container_lifecycle_events_unverified") {
		return nil, ""
	}
	for _, gap := range gaps {
		switch gap {
		case "container_incarnation_ambiguous", "container_start_time_missing_or_ambiguous", "container_lifecycle_events_unverified",
			"healthy_peer_evidence_unavailable", "exporter_scrape_freshness_unavailable":
		default:
			return nil, ""
		}
	}
	for _, event := range page.summary.Events {
		if event.OutsideTimeWindow || event.Timestamp.Before(page.item.ObservedStart) || event.Timestamp.After(page.item.ObservedEnd) {
			return nil, ""
		}
	}
	startQuery := q
	startQuery.TemplateID = containerStartTimeTemplateID
	starts, ok := alignedRuntimeMetric(memory, q, metrics, containerStartTimeTemplateID)
	if !ok || len(metrics[startQuery]) != 1 {
		return nil, ""
	}
	series := func(item Evidence) *hostContainerSnapshot {
		var summary runtimeSummary
		if item.Completeness != "PARTIAL" || json.Unmarshal(item.ValueSummary, &summary) != nil || !summary.Partial ||
			!slices.Equal(summary.Gaps, gaps) || !explicitMemorySampleValues(item) {
			return nil
		}
		return validatedHostSeries(item, q, summary, true)
	}
	growing, changes := series(memory), series(starts)
	if growing == nil || changes == nil {
		return nil, ""
	}
	var signals []HostRestartSignal
	for id, obs := range growing.observations {
		start, ok := changes.observations[id]
		if !ok {
			continue
		}
		reported, next := restartAfterPressure(obs.Measurement.Samples, start.Measurement.Samples, pressure)
		if reported.IsZero() {
			continue
		}
		var logged time.Time
		for _, event := range page.summary.Events {
			line := event.Line
			if event.ContainerID != id || event.MappingVersion != q.MappingVersion ||
				event.Timestamp.Before(reported) || event.Timestamp.After(next) || event.Timestamp.After(reported.Add(containerRestartCorrelation)) ||
				event.Classification != "unverified_log_match" || strings.TrimSpace(event.SourceReference) == "" ||
				line.Trust != "untrusted_data" || line.Source != "loki" || line.Truncated || line.OriginalBytes != len(line.Content) ||
				strings.TrimSpace(line.Content) != "container restarted" {
				continue
			}
			if logged.IsZero() || event.Timestamp.Before(logged) {
				logged = event.Timestamp.UTC()
			}
		}
		if !logged.IsZero() {
			signals = append(signals, HostRestartSignal{ContainerID: id, ReportedStart: reported, LoggedAt: logged, LogEvidenceID: page.item.ID})
		}
	}
	sort.Slice(signals, func(i, j int) bool { return signals[i].ContainerID < signals[j].ContainerID })
	return signals, starts.ID
}

// Both complete grids share the host timestamps. Require exactly one
// forward jump, first visible immediately after the selected triple.
func restartAfterPressure(memory, starts []prometheus.Sample, pressure HostPressureWindow) (time.Time, time.Time) {
	if len(memory) != len(starts) {
		return time.Time{}, time.Time{}
	}
	var reported, next time.Time
	for i, sample := range starts {
		v := sample.Value
		if v <= 0 || v != math.Trunc(v) || v > float64(sample.Timestamp.Unix()) {
			return time.Time{}, time.Time{}
		}
		if i == 0 || v == starts[i-1].Value {
			continue
		}
		if !reported.IsZero() || i < 3 || !memory[i-3].Timestamp.Equal(pressure.Start) ||
			!memory[i-2].Timestamp.Equal(pressure.Middle) || !memory[i-1].Timestamp.Equal(pressure.End) ||
			!risingMemoryTriple(memory, i-1) || v <= float64(pressure.End.Unix()) {
			return time.Time{}, time.Time{}
		}
		reported, next = time.Unix(int64(v), 0).UTC(), sample.Timestamp
	}
	return reported, next
}
