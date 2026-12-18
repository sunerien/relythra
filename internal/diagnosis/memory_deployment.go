package diagnosis

import (
	"encoding/json"
	"math"
	"sort"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/domain"
)

type memoryDeploymentSummary struct {
	ProjectID         string   `json:"project_id"`
	Environment       string   `json:"environment"`
	Status            string   `json:"status"`
	Finished          bool     `json:"finished"`
	SourceConsistency string   `json:"source_consistency"`
	SourceConflicts   []string `json:"source_conflicts"`
}

type memoryDeploymentWitness struct {
	status      string
	evidenceIDs []string
	samples     []prometheusconnector.Sample
}

type memoryTimeline struct {
	memory       Evidence
	startID      string
	startedAt    float64
	samples      []prometheusconnector.Sample
	metadata     queryMetadata
	containerID  string
	oomSnapshots []Evidence
}

// Require one whole witness. Multiple snapshots are left unresolved because the
// current input does not specify an authoritative correction/version ordering.
func findMemoryTimeline(candidate Candidate, items map[string]Evidence, scope *ServiceScope, investigationID string) *memoryTimeline {
	if scope == nil || scope.InvestigationID != investigationID || !domain.IsID(scope.ProjectID) ||
		!domain.IsID(scope.ServiceID) || scope.ServiceSlug == "" || scope.Environment == "" ||
		candidate.EntityType != "CONTAINER" || len(candidate.SupportEvidenceIDs) != 1 {
		return nil
	}
	memory := items[candidate.SupportEvidenceIDs[0]]
	var metadata queryMetadata
	if json.Unmarshal(memory.QueryParameters, &metadata) != nil || metadata.Service != scope.ServiceSlug || metadata.Environment != scope.Environment ||
		metadata.Runtime != string(datasource.RuntimeDockerCompose) || metadata.MappingVersion < 1 || !validHostID(metadata.HostID) || metadata.UnderlyingSource != "PROMETHEUS" {
		return nil
	}
	observation, ok := memoryTimingObservation(memory, metadata, candidate.EntityID, "prometheus.runtime.container.memory.v1")
	if !ok {
		return nil
	}
	samples, ok := orderedMemoryDeploymentSamples(memory, observation.Measurement.Samples)
	if !ok {
		return nil
	}
	var starts, oomSnapshots []Evidence
	startQuery, oomQuery := metadata, metadata
	startQuery.TemplateID = containerStartTimeTemplateID
	oomQuery.TemplateID = containerOOMTemplateID
	memorySnapshots := 0
	for _, item := range items {
		var other queryMetadata
		if item.SourceType != "RUNTIME" || json.Unmarshal(item.QueryParameters, &other) != nil {
			continue
		}
		switch other {
		case metadata:
			memorySnapshots++
		case startQuery:
			starts = append(starts, item)
		case oomQuery:
			oomSnapshots = append(oomSnapshots, item)
		}
	}
	if len(starts) != 1 || memorySnapshots != 1 || starts[0].Completeness != memory.Completeness {
		return nil
	}
	startObservation, ok := memoryTimingObservation(starts[0], metadata, candidate.EntityID, containerStartTimeTemplateID)
	if !ok {
		return nil
	}
	startSamples, ok := orderedMemoryDeploymentSamples(starts[0], startObservation.Measurement.Samples)
	if !ok || !continuousContainerIncarnation(memory, starts[0], samples, startSamples) {
		return nil
	}
	return &memoryTimeline{
		memory: memory, startID: starts[0].ID, startedAt: startSamples[0].Value, samples: samples, metadata: metadata,
		containerID: candidate.EntityID, oomSnapshots: oomSnapshots,
	}
}

func (timeline *memoryTimeline) deploymentWitness(deployments []Evidence) *memoryDeploymentWitness {
	if len(deployments) != 1 {
		return nil
	}
	deployment := deployments[0]
	samples := timeline.samples
	if memoryGrowthPredatesDeployment(samples, deployment) {
		// The curve already supports same_container_memory_growth. Cite only
		// the additional timing records against the proposed onset.
		return &memoryDeploymentWitness{
			status:      ProofStatusContradicted,
			evidenceIDs: uniqueSorted([]string{timeline.startID, deployment.ID}),
		}
	}
	if !memoryGrowthAfterDeployment(samples, deployment) {
		return nil
	}
	return &memoryDeploymentWitness{
		status:      ProofStatusSatisfied,
		evidenceIDs: uniqueSorted([]string{timeline.memory.ID, timeline.startID, deployment.ID}),
		samples:     samples,
	}
}

// With multiple deployments the target must have started during its own
// verified rollout. Unlike an in-place update, this incarnation has no
// pre-rollout baseline. Require a flat post-rollout interval before the rise.
func (timeline *memoryTimeline) rolloutWitness(target Evidence, readinessID string) *memoryDeploymentWitness {
	if timeline.startedAt < unixSeconds(target.ObservedStart) || timeline.startedAt > unixSeconds(target.ObservedEnd) ||
		target.ObservedEnd.After(timeline.memory.ObservedStart) {
		return nil
	}
	samples := timeline.samples
	// The completion instant itself does not count toward the baseline.
	firstRise, baselinePoints := 0, 0
	for firstRise < len(samples) && samples[firstRise].Value == samples[0].Value {
		if samples[firstRise].Timestamp.After(target.ObservedEnd) {
			baselinePoints++
		}
		firstRise++
	}
	if baselinePoints < 3 || len(samples)-firstRise < 3 {
		return nil
	}
	for i := firstRise; i < len(samples); i++ {
		if samples[i].Value <= samples[i-1].Value {
			return nil
		}
	}
	return &memoryDeploymentWitness{
		status:      ProofStatusSatisfied,
		evidenceIDs: uniqueSorted([]string{timeline.memory.ID, timeline.startID, readinessID, target.ID}),
		samples:     samples,
	}
}

// The normal sample DTO decodes absent and null values as zero. Require
// explicit numbers before using a flat curve as a control or baseline.
// The caller separately validates the timestamps, grid and series identity.
func explicitMemorySampleValues(item Evidence) bool {
	type series struct {
		Samples []struct {
			Value *float64 `json:"value"`
		} `json:"samples"`
	}
	var raw struct {
		Series       []series `json:"series"`
		Measurements []struct {
			Measurement series `json:"measurement"`
		} `json:"measurements"`
	}
	if json.Unmarshal(item.ValueSummary, &raw) != nil {
		return false
	}
	curves := raw.Series
	if item.SourceType == "RUNTIME" {
		curves = make([]series, 0, len(raw.Measurements))
		for _, obs := range raw.Measurements {
			curves = append(curves, obs.Measurement)
		}
	}
	for _, curve := range curves {
		for _, sample := range curve.Samples {
			if sample.Value == nil {
				return false
			}
		}
	}
	return len(curves) > 0
}

// Runtime reports batch-wide limitations even when both metric grids are
// intact. These gaps limit confidence but do not change query-time ordering.
// Leave the original completeness on the evidence passed to EvaluateProofs.
func allowsMemoryTiming(completeness string, summary runtimeSummary) bool {
	if completeness == "COMPLETE" {
		return !summary.Partial && len(summary.Gaps) == 0
	}
	if completeness != "PARTIAL" || !summary.Partial || len(summary.Gaps) == 0 {
		return false
	}
	for _, gap := range summary.Gaps {
		switch gap {
		case "healthy_peer_evidence_unavailable", "exporter_scrape_freshness_unavailable",
			"container_lifecycle_events_unverified", "container_lifecycle_events_missing":
		default:
			return false
		}
	}
	return true
}

func memoryTimingObservation(item Evidence, metadata queryMetadata, containerID, templateID string) (runtimeMeasurementObservation, bool) {
	if item.SourceType != "RUNTIME" || item.EntityType != "HOST" || item.EntityID == nil || *item.EntityID != metadata.HostID ||
		item.IndependenceGroup != "prometheus:"+templateID+":v1" {
		return runtimeMeasurementObservation{}, false
	}
	var actual queryMetadata
	expected := metadata
	expected.TemplateID = templateID
	expected.TemplateVersion = 1
	if json.Unmarshal(item.QueryParameters, &actual) != nil || actual != expected {
		return runtimeMeasurementObservation{}, false
	}
	var summary runtimeSummary
	if json.Unmarshal(item.ValueSummary, &summary) != nil || !allowsMemoryTiming(item.Completeness, summary) || !explicitMemorySampleValues(item) {
		return runtimeMeasurementObservation{}, false
	}
	matches := []runtimeMeasurementObservation{}
	for _, observation := range summary.Measurements {
		if observation.EntityID == containerID {
			matches = append(matches, observation)
		}
	}
	if len(matches) != 1 {
		return runtimeMeasurementObservation{}, false
	}
	observation := matches[0]
	usable := observation.EntityType == "CONTAINER" && observation.HostID == metadata.HostID && observation.Service == metadata.Service &&
		observation.MappingVersion == metadata.MappingVersion && observation.MappingStatus == "explicit_mapping" && observation.State == "observed" &&
		observation.Stale != nil && !*observation.Stale && !observation.ClockSkew && !observation.Measurement.Empty && !observation.Measurement.Stale && !observation.Measurement.Partial
	return observation, usable
}

func orderedMemoryDeploymentSamples(item Evidence, input []prometheusconnector.Sample) ([]prometheusconnector.Sample, bool) {
	samples := append([]prometheusconnector.Sample(nil), input...)
	sort.Slice(samples, func(i, j int) bool { return samples[i].Timestamp.Before(samples[j].Timestamp) })
	for index, sample := range samples {
		if sample.Timestamp.IsZero() || sample.Timestamp.Before(item.ObservedStart) || sample.Timestamp.After(item.ObservedEnd) ||
			sample.Value < 0 || math.IsNaN(sample.Value) || math.IsInf(sample.Value, 0) ||
			index > 0 && sample.Timestamp.Equal(samples[index-1].Timestamp) {
			return nil, false
		}
	}
	return samples, len(samples) > 0
}

// Never select a preferred correction or silently drop a failed deployment.
// Timing needs exactly one event. Label comparison needs one per version.
func scopedMemoryDeployments(items []Evidence, scope *ServiceScope) []Evidence {
	if scope == nil {
		return nil
	}
	events := map[string][]Evidence{}
	summaries := map[string]memoryDeploymentSummary{}
	for _, item := range items {
		if item.SourceType != "DEPLOYMENT" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != scope.ServiceID {
			continue
		}
		var parameters configurationDeploymentQueryParameters
		var summary memoryDeploymentSummary
		if json.Unmarshal(item.QueryParameters, &parameters) != nil || !domain.IsID(parameters.DeploymentEventID) ||
			json.Unmarshal(item.ValueSummary, &summary) != nil || summary.ProjectID == "" || summary.Environment == "" {
			return nil
		}
		events[parameters.DeploymentEventID] = append(events[parameters.DeploymentEventID], item)
		summaries[item.ID] = summary
	}
	candidates := []Evidence{}
	for eventID, snapshots := range events {
		relevant := false
		for _, item := range snapshots {
			summary := summaries[item.ID]
			if summary.ProjectID == scope.ProjectID && summary.Environment == scope.Environment {
				relevant = true
			}
		}
		if !relevant {
			continue
		}
		if len(snapshots) != 1 {
			return nil
		}
		item := snapshots[0]
		summary := summaries[item.ID]
		if item.Completeness != "COMPLETE" || item.IndependenceGroup != "deployment:"+eventID || summary.Status != "SUCCEEDED" ||
			!summary.Finished || summary.SourceConsistency != "MATCHED" || summary.SourceConflicts == nil || len(summary.SourceConflicts) != 0 {
			return nil
		}
		candidates = append(candidates, item)
	}
	return candidates
}

// Follow the current increasing run back from the end of the window. A
// separate earlier rise cannot contradict the onset of a later trend.
func memoryGrowthPredatesDeployment(samples []prometheusconnector.Sample, deployment Evidence) bool {
	before, after := 0, 0
	for i := len(samples) - 1; i >= 0; i-- {
		if i+1 < len(samples) && samples[i].Value >= samples[i+1].Value {
			break
		}
		if samples[i].Timestamp.Before(deployment.ObservedStart) {
			before++
		} else if samples[i].Timestamp.After(deployment.ObservedEnd) {
			after++
		}
	}
	return before >= 3 && after >= 3
}

// The first post-release sample must still be at the flat pre-release baseline.
// This establishes observed ordering while leaving gaps between samples unknown.
func memoryGrowthAfterDeployment(samples []prometheusconnector.Sample, deployment Evidence) bool {
	if len(samples) < 6 {
		return false
	}
	baseline := samples[0].Value
	before, after := 0, 0
	previous := baseline
	for _, sample := range samples {
		if !sample.Timestamp.After(deployment.ObservedEnd) {
			if sample.Value != baseline {
				return false
			}
			if sample.Timestamp.Before(deployment.ObservedStart) {
				before++
			}
			continue
		}
		if after == 0 && sample.Value != baseline || after > 0 && sample.Value <= previous {
			return false
		}
		previous = sample.Value
		after++
	}
	return before >= 3 && after >= 3
}

// Read step separately from queryMetadata. A correction at a different
// resolution must still count towards snapshot ambiguity in the same scope.
func runtimeMetricStep(item Evidence) time.Duration {
	var params struct {
		Step string `json:"step"`
	}
	if json.Unmarshal(item.QueryParameters, &params) != nil {
		return 0
	}
	step, err := time.ParseDuration(params.Step)
	if err != nil || step < datasource.MinQueryStep || step > datasource.MaxQueryStep || step%time.Second != 0 {
		return 0
	}
	return step
}

// Compare sorted points to the actual query grid. Matching two series only
// to each other would hide gaps shared by both.
func completeRuntimeGrid(item Evidence, step time.Duration, samples []prometheusconnector.Sample) bool {
	_, points, err := runtimeconnector.BoundedQueryLimits(item.ObservedEnd.Sub(item.ObservedStart), step)
	if err != nil || len(samples) != points {
		return false
	}
	for i, sample := range samples {
		if !sample.Timestamp.Equal(item.ObservedStart.Add(time.Duration(i) * step)) {
			return false
		}
	}
	return true
}

func continuousContainerIncarnation(memory, start Evidence, samples, starts []prometheusconnector.Sample) bool {
	step := runtimeMetricStep(memory)
	if step == 0 || step != runtimeMetricStep(start) ||
		!memory.ObservedStart.Equal(start.ObservedStart) || !memory.ObservedEnd.Equal(start.ObservedEnd) {
		return false
	}
	if !completeRuntimeGrid(memory, step, samples) || !completeRuntimeGrid(start, step, starts) {
		return false
	}
	startedAt := starts[0].Value
	if startedAt <= 0 || startedAt > unixSeconds(memory.ObservedStart) {
		return false
	}
	for _, sample := range starts {
		if sample.Value != startedAt {
			return false
		}
	}
	return true
}
