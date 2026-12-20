package diagnosis

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

// HostOOMWindow is a range-query estimate for a mapped container, not a
// confirmed lifecycle event. Only the opaque container ID is exposed.
type HostOOMWindow struct {
	ContainerID    string    `json:"container_id"`
	StartExclusive time.Time `json:"start_exclusive"`
	EndInclusive   time.Time `json:"end_inclusive"`
}

func hostOOMWindows(candidate Candidate, items map[string]Evidence, metrics map[queryMetadata][]Evidence, scope *ServiceScope, investigationID string) ([]HostOOMWindow, []string) {
	if candidate.HostPressureWindow == nil || len(candidate.SupportEvidenceIDs) != 3 || scope == nil ||
		scope.InvestigationID != investigationID || !domain.IsID(scope.ProjectID) || !domain.IsID(scope.ServiceID) ||
		scope.ServiceSlug == "" || scope.Environment == "" {
		return nil, nil
	}
	anchor := items[candidate.SupportEvidenceIDs[0]]
	q, ok, err := registeredTemplate(anchor)
	if err != nil || !ok || q.HostID != candidate.EntityID || q.Service != scope.ServiceSlug || q.Environment != scope.Environment ||
		q.Runtime != "docker-compose" || q.UnderlyingSource != "PROMETHEUS" || q.MappingVersion < 1 {
		return nil, nil
	}
	q.TemplateID = "prometheus.runtime.container.memory.v1"
	if len(metrics[q]) != 1 {
		return nil, nil
	}
	memory := metrics[q][0]
	// Bind to the already selected pressure witness. Never switch to a
	// different host snapshot merely because it has a matching estimate.
	for _, template := range []string{hostCPUtemplateID, hostMemoryTemplateID, hostLoadTemplateID} {
		curve := alignedHostMetric(memory, q, metrics, template)
		if curve == nil || curve.controlInstance == "" || !slices.Contains(candidate.SupportEvidenceIDs, curve.evidenceID) ||
			!verifiedHostScrapes(items[curve.evidenceID]) {
			return nil, nil
		}
	}
	growing := hostContainerSeries(memory, q, metrics, q.TemplateID)
	starts := hostContainerSeries(memory, q, metrics, containerStartTimeTemplateID)
	estimates := hostContainerSeries(memory, q, metrics, containerOOMTemplateID)
	if growing == nil || starts == nil || estimates == nil {
		return nil, nil
	}
	var windows []HostOOMWindow
	for id, obs := range growing.observations {
		start, oom := starts.observations[id], estimates.observations[id]
		if obs.InstanceID != start.InstanceID || obs.InstanceID != oom.InstanceID ||
			!continuousContainerIncarnation(memory, starts.item, obs.Measurement.Samples, start.Measurement.Samples) {
			continue
		}
		at := firstOOMAfterGrowth(obs.Measurement.Samples, oom.Measurement.Samples, candidate.HostPressureWindow)
		if !at.IsZero() {
			windows = append(windows, HostOOMWindow{ContainerID: id, StartExclusive: at.Add(-oomEstimateWindow), EndInclusive: at})
		}
	}
	if len(windows) == 0 {
		return nil, nil
	}
	sort.Slice(windows, func(i, j int) bool { return windows[i].ContainerID < windows[j].ContainerID })
	ids := append(slices.Clone(candidate.SupportEvidenceIDs), memory.ID, starts.item.ID, estimates.item.ID)
	return windows, uniqueSorted(ids)
}

type hostContainerSnapshot struct {
	item         Evidence
	observations map[string]runtimeMeasurementObservation
}

// Process each snapshot jointly for all mapped containers. Count snapshots
// before quality filtering to avoid selecting a preferred correction.
func hostContainerSeries(memory Evidence, q queryMetadata, metrics map[queryMetadata][]Evidence, template string) *hostContainerSnapshot {
	q.TemplateID = template
	item, ok := alignedRuntimeMetric(memory, q, metrics, template)
	if !ok || len(metrics[q]) != 1 || item.Completeness != memory.Completeness {
		return nil
	}
	var summary runtimeSummary
	if json.Unmarshal(item.ValueSummary, &summary) != nil || !allowsMemoryTiming(item.Completeness, summary) || !explicitMemorySampleValues(item) {
		return nil
	}
	result := &hostContainerSnapshot{item: item, observations: make(map[string]runtimeMeasurementObservation)}
	step := runtimeMetricStep(item)
	// An incarnation must identify just one mapped container. Count before
	// filtering samples so a stale duplicate cannot resolve an ambiguity.
	instances := make(map[string]int)
	for _, obs := range summary.Measurements {
		instances[obs.InstanceID]++
	}
	for _, obs := range mappedContainerMeasurements(summary, q) {
		if !validContainerEvidenceID(obs.InstanceID) || instances[obs.InstanceID] != 1 ||
			strings.TrimSpace(obs.Measurement.SourceReference) == "" {
			continue
		}
		samples, ok := orderedMemoryDeploymentSamples(item, obs.Measurement.Samples)
		if !ok || !completeRuntimeGrid(item, step, samples) {
			continue
		}
		last := samples[len(samples)-1].Timestamp
		if obs.LastObservedAt == nil || !obs.LastObservedAt.Equal(last) || obs.Measurement.Delay != item.ObservedEnd.Sub(last) {
			continue
		}
		obs.Measurement.Samples = samples
		result.observations[obs.EntityID] = obs
	}
	return result
}
