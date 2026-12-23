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

type hostRuntimeProof struct {
	restarts        []HostRestartSignal
	heap            *HostHeapGrowth
	requestFailure  *HostRequestFailure
	codeConflict    *HostCodeConflict
	redeployment    *HostRedeployment
	clockConflictID string
	serviceClock    *HostClockConflict
	alignment       *HostClockAlignment
	timing          *HostDeploymentTiming
	windows         []HostOOMWindow
	eventIDs        []string
	comparison      *HostReadinessComparison
	peerControl     bool
}

func hostRuntimeEvidence(candidate Candidate, items map[string]Evidence, metrics map[queryMetadata][]Evidence,
	scope *ServiceScope, investigationID string, instances instanceMetrics, deployments []Evidence, alternatives hostCodeAlternatives) hostRuntimeProof {
	if candidate.HostPressureWindow == nil || len(candidate.SupportEvidenceIDs) != 3 || scope == nil ||
		scope.InvestigationID != investigationID || !domain.IsID(scope.ProjectID) || !domain.IsID(scope.ServiceID) ||
		scope.ServiceSlug == "" || scope.Environment == "" {
		return hostRuntimeProof{}
	}
	anchor := items[candidate.SupportEvidenceIDs[0]]
	q, ok, err := registeredTemplate(anchor)
	if err != nil || !ok || q.HostID != candidate.EntityID || q.Service != scope.ServiceSlug || q.Environment != scope.Environment ||
		q.Runtime != "docker-compose" || q.UnderlyingSource != "PROMETHEUS" || q.MappingVersion < 1 {
		return hostRuntimeProof{}
	}
	// Verify the selected host grid independently of container availability.
	// Clock, deployment and OOM comparisons must use this same witness.
	for _, template := range []string{hostCPUtemplateID, hostMemoryTemplateID, hostLoadTemplateID} {
		curve := alignedHostMetric(anchor, q, metrics, template)
		if curve == nil || curve.controlInstance == "" || !slices.Contains(candidate.SupportEvidenceIDs, curve.evidenceID) ||
			!verifiedHostScrapes(items[curve.evidenceID]) {
			return hostRuntimeProof{}
		}
	}
	page := alignedHostLifecycle(anchor, q, metrics)
	result := hostRuntimeProof{
		timing:          compareHostDeployment(*candidate.HostPressureWindow, deployments),
		clockConflictID: page.clockConflict(q),
	}
	q.TemplateID = "prometheus.runtime.container.memory.v1"
	memory, ok := alignedRuntimeMetric(anchor, q, metrics, q.TemplateID)
	if !ok || len(metrics[q]) != 1 {
		return result
	}
	// A changed start time leaves InstanceID empty. Keep that path
	// separate from OOM windows, which require a stable incarnation.
	if signals, startID := page.restartSignals(memory, q, metrics, *candidate.HostPressureWindow); len(signals) > 0 {
		result.restarts = signals
		result.eventIDs = uniqueSorted(append(slices.Clone(candidate.SupportEvidenceIDs), memory.ID, startID, page.item.ID))
		return result
	}
	growing := hostContainerSeries(memory, q, metrics, q.TemplateID)
	starts := hostContainerSeries(memory, q, metrics, containerStartTimeTemplateID)
	estimates := hostContainerSeries(memory, q, metrics, containerOOMTemplateID)
	if growing == nil || starts == nil || estimates == nil {
		return result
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
		return result
	}
	sort.Slice(windows, func(i, j int) bool { return windows[i].ContainerID < windows[j].ContainerID })
	ids := append(slices.Clone(candidate.SupportEvidenceIDs), memory.ID, starts.item.ID, estimates.item.ID)
	result.windows, result.eventIDs = windows, uniqueSorted(ids)
	var bounds *HostClockAlignment
	result.serviceClock, bounds = compareServiceClock(growing, starts, q.HostID, *scope, instances.clockDifferences, candidate.HostPressureWindow.Start, windows[0].EndInclusive)
	if result.serviceClock != nil {
		return result
	}
	if len(instances.readiness) > 0 {
		result.comparison, result.peerControl = compareHostReadiness(windows, growing, starts, estimates, q, *scope, instances.readiness)
	}
	if result.clockConflictID != "" || len(windows) != 1 {
		return result
	}
	window := windows[0]
	id := window.ContainerID
	containerStart := starts.observations[id].Measurement.Samples[0].Value
	if bounds != nil && bounds.InstanceCount == 1 && result.timing != nil && result.timing.Relation == "after" &&
		containerStart >= unixSeconds(result.timing.DeploymentStart) && containerStart <= unixSeconds(result.timing.DeploymentEnd) {
		if alternatives.configuration != nil {
			result.codeConflict = hostConfigurationConflict(*alternatives.configuration, items, growing, id, candidate, *bounds)
		}
		if result.codeConflict == nil && alternatives.query != nil {
			result.codeConflict = hostQueryConflict(*alternatives.query, items, growing, starts, window, candidate, *scope, instances)
		}
	}
	result.heap, bounds = hostHeapGrowth(items, *scope, growing, id, q.HostID, *candidate.HostPressureWindow, containerStart, bounds)
	// A request comparison needs an isolated failure. The stronger clock
	// check also needs certified scrape timing for the whole probe group.
	if result.comparison == nil || len(result.comparison.ReadyContainerIDs) == 0 {
		return result
	}
	result.requestFailure, bounds = hostRequestFailure(items, *scope, growing, window, q.HostID, bounds)
	if result.peerRequestFailed() {
		result.peerControl = false
	} else if result.comparison.ScrapeMaxAgeSeconds > 0 {
		result.alignment = bounds
		if result.peerControl && bounds != nil && result.heap != nil && result.requestFailure != nil && !alternatives.serviceSignal {
			result.redeployment = matchHostRedeployment(deployments, items, scope.ServiceID, growing, starts)
		}
	}
	return result
}

type hostContainerSnapshot struct {
	summary      runtimeSummary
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
	return validatedHostSeries(item, q, summary, false)
}

func validatedHostSeries(item Evidence, q queryMetadata, summary runtimeSummary, restarting bool) *hostContainerSnapshot {
	result := &hostContainerSnapshot{item: item, summary: summary, observations: make(map[string]runtimeMeasurementObservation)}
	step := runtimeMetricStep(item)
	// An incarnation must identify just one mapped container. Count before
	// filtering samples so a stale duplicate cannot resolve an ambiguity.
	instances := make(map[string]int)
	for _, obs := range summary.Measurements {
		instances[obs.InstanceID]++
	}
	for _, obs := range mappedContainerMeasurements(summary, q) {
		if restarting {
			if obs.InstanceID != "" || obs.StartTime != nil {
				continue
			}
		} else if !validContainerEvidenceID(obs.InstanceID) || instances[obs.InstanceID] != 1 {
			continue
		}
		if strings.TrimSpace(obs.Measurement.SourceReference) == "" {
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
