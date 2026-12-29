package diagnosis

import (
	"encoding/json"
	"math"
	"slices"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/domain"
)

// Retention is a hypothesis about a process lifetime. A rising series alone,
// a restart log or a drop on another container cannot establish the pattern.
func retainedMemoryWitness(container string, growth Evidence, items map[string]Evidence, scope ServiceScope) []string {
	const memory = "prometheus.runtime.container.memory.v1"
	var query retentionQuery
	if !domain.IsID(scope.ProjectID) || !validContainerEvidenceID(container) || growth.SourceType != "RUNTIME" ||
		json.Unmarshal(growth.QueryParameters, &query) != nil {
		return nil
	}
	q := query.queryMetadata
	if q.TemplateID != memory || q.TemplateVersion != 1 ||
		q.Runtime != "docker-compose" || q.Service != scope.ServiceSlug || q.Environment != scope.Environment ||
		q.UnderlyingSource != "PROMETHEUS" || q.MappingVersion < 1 || !validHostID(q.HostID) {
		return nil
	}
	step := runtimeMetricStep(growth)
	if step == 0 {
		return nil
	}
	var starts, other Evidence
	for _, item := range items {
		if item.ID == growth.ID || item.SourceType != "RUNTIME" {
			continue
		}
		m, _, _ := registeredTemplate(item)
		if m.HostID != q.HostID || m.Service != q.Service || m.Environment != q.Environment {
			continue
		}
		switch m.TemplateID {
		case memory:
			if other.ID != "" {
				return nil
			}
			other = item
		case containerStartTimeTemplateID:
			if starts.ID != "" {
				return nil
			}
			starts = item
		}
	}
	if starts.ID == "" {
		return nil
	}
	var values, startGrid []prometheus.Sample
	var recoveryAt time.Time
	ids := []string{growth.ID, starts.ID}
	if growth.Completeness == "PARTIAL" {
		if other.ID != "" || query.SourceVersion < 1 || query.Basis != "query_evaluation_time" ||
			!growth.ObservedStart.Equal(starts.ObservedStart) || !growth.ObservedEnd.Equal(starts.ObservedEnd) {
			return nil
		}
		memorySeries, gaps := restartBatchSeries(growth, query, container)
		query.TemplateID = containerStartTimeTemplateID
		startSeries, startGaps := restartBatchSeries(starts, query, container)
		if !slices.Equal(gaps, startGaps) {
			return nil
		}
		values, startGrid = memorySeries, startSeries
	} else {
		// Earlier recordings may contain the reset as a separate reading.
		var instance string
		read := func(item Evidence, template string) []prometheus.Sample {
			var actual retentionQuery
			obs, ok := memoryTimingObservation(item, q, container, template)
			query.TemplateID = template
			if !ok || item.Completeness != "COMPLETE" || json.Unmarshal(item.QueryParameters, &actual) != nil || actual != query ||
				obs.Instance == "" || obs.InstanceID != "" || obs.StartTime != nil || instance != "" && instance != obs.Instance {
				return nil
			}
			instance = obs.Instance
			points, ok := orderedMemoryDeploymentSamples(item, obs.Measurement.Samples)
			pointReading := len(points) == 1 && item.ObservedStart.Equal(item.ObservedEnd)
			if !ok || !pointReading && !completeRuntimeGrid(item, step, points) {
				return nil
			}
			return points
		}
		values = read(growth, memory)
		startGrid = read(starts, containerStartTimeTemplateID)
		if other.ID != "" {
			recovery := read(other, memory)
			if len(values) < 3 || len(recovery) != 1 || !values[len(values)-1].Timestamp.Before(recovery[0].Timestamp) {
				return nil
			}
			recoveryAt = recovery[0].Timestamp
			values = append(values, recovery...)
			ids = append(ids, other.ID)
		}
	}
	if !resetAfterGrowth(values, startGrid, step, recoveryAt) {
		return nil
	}
	return uniqueSorted(ids)
}

type retentionQuery struct {
	queryMetadata
	SourceVersion int    `json:"source_mapping_version"`
	Basis         string `json:"time_basis"`
	Step          string `json:"step"`
}

// The runtime collector omits a single incarnation when the start changes.
// These gaps do not remove samples. Require both intact grids in the same
// partial batch. This cannot satisfy lifecycle or independent-source proofs.
func restartBatchSeries(item Evidence, expected retentionQuery, container string) ([]prometheus.Sample, []string) {
	var actual retentionQuery
	var s runtimeSummary
	if item.Completeness != "PARTIAL" || item.EntityType != "HOST" || item.EntityID == nil || *item.EntityID != expected.HostID ||
		item.IndependenceGroup != "prometheus:"+expected.TemplateID+":v1" ||
		json.Unmarshal(item.QueryParameters, &actual) != nil || actual != expected ||
		json.Unmarshal(item.ValueSummary, &s) != nil || !s.Partial || !explicitMemorySampleValues(item) ||
		!slices.Contains(s.Gaps, "container_incarnation_ambiguous") || !slices.Contains(s.Gaps, "container_start_time_missing_or_ambiguous") {
		return nil, nil
	}
	for _, gap := range s.Gaps {
		switch gap {
		case "container_incarnation_ambiguous", "container_start_time_missing_or_ambiguous", "container_lifecycle_events_unverified",
			"container_lifecycle_events_missing", "healthy_peer_evidence_unavailable", "exporter_scrape_freshness_unavailable":
		default:
			return nil, nil
		}
	}
	obs := validatedHostSeries(item, actual.queryMetadata, s, true).observations[container]
	if obs.Instance != "" {
		return nil, nil
	}
	return obs.Measurement.Samples, s.Gaps
}

func resetAfterGrowth(memory, starts []prometheus.Sample, step time.Duration, recoveryAt time.Time) bool {
	if len(memory) < 4 || len(starts) < 2 {
		return false
	}
	jump := 0
	for i, p := range starts {
		if p.Value <= 0 || p.Value != math.Trunc(p.Value) || p.Value > float64(p.Timestamp.Unix()) {
			return false
		}
		if i == 0 || p.Value == starts[i-1].Value {
			continue
		}
		if jump != 0 || p.Value <= float64(starts[i-1].Timestamp.Unix()) {
			return false
		}
		jump = i
	}
	if jump == 0 {
		return false
	}
	at := time.Unix(int64(starts[jump].Value), 0)
	for i, p := range memory {
		if p.Timestamp.Before(at) {
			continue
		}
		if !recoveryAt.IsZero() && !p.Timestamp.Equal(recoveryAt) {
			return false
		}
		if i < 3 || p.Timestamp.Sub(at) > step || !risingMemoryTriple(memory, i-1) {
			return false
		}
		base, peak := memory[i-3], memory[i-1]
		return starts[jump-1].Timestamp.Equal(peak.Timestamp) && !starts[jump].Timestamp.After(p.Timestamp) &&
			starts[0].Value <= float64(base.Timestamp.Unix()) && at.Sub(peak.Timestamp) <= step &&
			base.Value > 0 && peak.Value-base.Value >= 16<<20 && peak.Value >= 1.25*base.Value && p.Value <= base.Value
	}
	return false
}
