package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/security/redact"
)

// RuntimeEvidenceContext supplies ownership and collection time, which are not
// part of the runtime connector's observation.
type RuntimeEvidenceContext struct {
	PrometheusMappingVersion int
	LokiMappingVersion       int
	InvestigationID          string
	ToolCallID               string
	CollectedAt              time.Time
}

type runtimeQueryParameters struct {
	SourceMappingVersion         int `json:"source_mapping_version,omitempty"`
	ContainerScrapeMaxAgeSeconds int `json:"container_scrape_max_age_seconds,omitempty"`
	HostScrapeMaxAgeSeconds      int `json:"host_scrape_max_age_seconds,omitempty"`

	Runtime          datasource.RuntimeType `json:"runtime"`
	Service          string                 `json:"service"`
	Environment      string                 `json:"environment"`
	HostID           string                 `json:"host_id"`
	MappingVersion   int                    `json:"mapping_version"`
	TemplateID       string                 `json:"template_id"`
	TemplateVersion  int                    `json:"template_version"`
	UnderlyingSource string                 `json:"underlying_source"`
	TimeBasis        string                 `json:"time_basis"`
	Step             string                 `json:"step,omitempty"`
}

type runtimeMeasurementObservation struct {
	ReadinessBinding *datasource.ReadinessBinding `json:"readiness_binding,omitempty"`
	EntityType       string                       `json:"entity_type"`
	EntityID         string                       `json:"entity_id"`
	HostID           string                       `json:"host_id"`
	Instance         string                       `json:"instance,omitempty"`
	InstanceID       string                       `json:"instance_id,omitempty"`
	Service          string                       `json:"service,omitempty"`
	MappingStatus    string                       `json:"mapping_status,omitempty"`
	MappingVersion   int                          `json:"mapping_version,omitempty"`
	StartTime        *time.Time                   `json:"start_time,omitempty"`
	LastObservedAt   *time.Time                   `json:"last_observed_at,omitempty"`
	State            string                       `json:"state,omitempty"`
	Stale            *bool                        `json:"stale,omitempty"`
	ClockSkew        bool                         `json:"clock_skew"`
	PeerContainerIDs []string                     `json:"peer_container_ids,omitempty"`
	Measurement      runtimeconnector.Measurement `json:"measurement"`
}

const (
	runtimeEvidencePayloadTruncatedGap = "runtime_evidence_payload_truncated"
	runtimeRawCgroupsTruncatedGap      = "runtime_raw_cgroups_truncated"
)

type runtimeValueSummary struct {
	OOMWindowObservations    []runtimeconnector.OOMWindowObservation `json:"oom_window_observations,omitempty"`
	Measurements             []runtimeMeasurementObservation         `json:"measurements"`
	Events                   []runtimeconnector.Event                `json:"events"`
	Gaps                     []string                                `json:"gaps"`
	Partial                  bool                                    `json:"partial"`
	SourceReferenceAvailable bool                                    `json:"source_reference_available"`
	OmittedRawCgroups        int                                     `json:"omitted_raw_cgroups,omitempty"`
}

// FromRuntimeResult emits one record for each of the collector's seven metric
// templates and one lifecycle log template. Failed templates become source-level
// MISSING Evidence while successful templates remain available. Reusing their
// source independence groups prevents derived observations from becoming
// independent votes. It returns no records if any query fails validation,
// redaction or size bounds.
func FromRuntimeResult(ctx context.Context, result runtimeconnector.Result, metadata RuntimeEvidenceContext, filter *redact.Filter) ([]Record, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if filter == nil {
		return nil, redact.ErrUnsafeOutput
	}
	if result.Runtime != datasource.RuntimeDockerCompose || strings.TrimSpace(result.HostID) == "" ||
		strings.TrimSpace(result.Service) == "" || strings.TrimSpace(result.Environment) == "" ||
		result.MappingVersion < 0 || result.Start.IsZero() || result.End.IsZero() || !result.End.After(result.Start) ||
		result.End.Sub(result.Start) > runtimeconnector.MaxQueryWindow || result.Duration < 0 {
		return nil, ErrInvalidInput
	}
	if result.Step != 0 && (result.Step < datasource.MinQueryStep || result.Step > datasource.MaxQueryStep || result.Step%time.Second != 0) {
		return nil, ErrInvalidInput
	}
	templates := []string{
		"prometheus.runtime.host.cpu.v1", "prometheus.runtime.host.memory_available.v1", "prometheus.runtime.host.load.v1",
		"prometheus.runtime.container.cpu.v1", "prometheus.runtime.container.memory.v1", "prometheus.runtime.container.oom_events.v1",
		"prometheus.runtime.container.start_time.v1", "loki.container.restarts.v1",
	}
	templateIndexes := make(map[string]int, len(templates))
	for index, template := range templates {
		templateIndexes[template] = index
	}
	failuresByTemplate := make(map[string]runtimeconnector.CollectionFailure, len(result.Failures))
	for _, failure := range result.Failures {
		index, exists := templateIndexes[failure.TemplateID]
		if !exists || failure.TemplateVersion != 1 ||
			(failure.SourceType != SourcePrometheus && failure.SourceType != SourceLoki) ||
			(index == len(templates)-1) != (failure.SourceType == SourceLoki) ||
			!validCollectionFailureCode(CollectionFailureCode(failure.ReasonCode)) {
			return nil, ErrInvalidInput
		}
		if _, duplicate := failuresByTemplate[failure.TemplateID]; duplicate {
			return nil, ErrInvalidInput
		}
		failuresByTemplate[failure.TemplateID] = failure
	}
	buckets := make([][]runtimeMeasurementObservation, len(templates))
	for i := range buckets {
		buckets[i] = []runtimeMeasurementObservation{}
	}
	explicitlyMappedContainers := make(map[string]struct{}, len(result.Containers))
	containerIDs := make(map[string]int, len(result.Containers))
	peerContainerIDs := make(map[string][]string, len(result.Containers))
	oomWindows := []runtimeconnector.OOMWindowObservation{}
	for _, host := range result.Hosts {
		if host.HostID != result.HostID || invalidRuntimeObservationTime(host.LastObservedAt, result.End, host.ClockSkew) {
			return nil, ErrInvalidInput
		}
		for i, measurement := range []runtimeconnector.Measurement{host.CPU, host.MemoryAvailable, host.Load} {
			buckets[i] = append(buckets[i], runtimeMeasurementObservation{
				EntityType: "HOST", EntityID: host.HostID, HostID: host.HostID, Instance: host.Instance,
				LastObservedAt: utcTimePointer(host.LastObservedAt), ClockSkew: host.ClockSkew, Measurement: measurement,
			})
		}
	}
	for _, container := range result.Containers {
		if container.HostID != result.HostID || strings.TrimSpace(container.ID) == "" || (container.StartTime != nil && container.StartTime.IsZero()) ||
			!validRuntimeContainerState(container.State, container.Stale, container.ClockSkew) ||
			invalidRuntimeObservationTime(container.LastObservedAt, result.End, container.ClockSkew) {
			return nil, ErrInvalidInput
		}
		containerIDs[container.ID]++
		switch container.MappingStatus {
		case "explicit_mapping":
			if result.MappingVersion < 1 || container.MappingVersion != result.MappingVersion || container.Service != result.Service {
				return nil, ErrInvalidInput
			}
			explicitlyMappedContainers[container.ID] = struct{}{}
		case "raw_cgroup_only":
			if container.MappingVersion != 0 || container.Service != "" {
				return nil, ErrInvalidInput
			}
		default:
			return nil, ErrInvalidInput
		}
		windows, err := canonicalRuntimeOOMWindows(container, result.Start, result.End)
		if err != nil {
			return nil, err
		}
		oomWindows = append(oomWindows, windows...)
		for i, measurement := range []runtimeconnector.Measurement{container.CPU, container.Memory, container.OOMEvents, container.StartEvidence} {
			stale := container.Stale
			observation := runtimeMeasurementObservation{EntityType: "CONTAINER", EntityID: container.ID, HostID: container.HostID,
				InstanceID: container.InstanceID, Service: container.Service, MappingStatus: container.MappingStatus,
				MappingVersion: container.MappingVersion, LastObservedAt: utcTimePointer(container.LastObservedAt),
				State: container.State, Stale: &stale, ClockSkew: container.ClockSkew, Measurement: measurement}
			if i == 1 {
				observation.ReadinessBinding = container.ReadinessBinding
			}
			if i == 3 && container.StartTime != nil {
				started := container.StartTime.UTC()
				observation.StartTime = &started
			}
			buckets[i+3] = append(buckets[i+3], observation)
		}
	}
	mappedIDs := make([]string, 0, len(explicitlyMappedContainers))
	for containerID := range explicitlyMappedContainers {
		mappedIDs = append(mappedIDs, containerID)
	}
	sort.Strings(mappedIDs)
	bound := make(map[string]struct{})
	for _, container := range result.Containers {
		if binding := container.ReadinessBinding; binding != nil {
			// Each result covers one host. A binding must be one-to-one in
			// both directions, including when there are no other mapped peers.
			_, duplicate := bound[binding.Container]
			if duplicate || containerIDs[container.ID] != 1 || !binding.Valid() ||
				container.MappingStatus != "explicit_mapping" || len(container.Memory.Samples) == 0 {
				return nil, ErrInvalidInput
			}
			bound[binding.Container] = struct{}{}
		}
		expected := make([]string, 0, len(mappedIDs))
		if container.MappingStatus == "explicit_mapping" {
			for _, peerID := range mappedIDs {
				if peerID != container.ID {
					expected = append(expected, peerID)
				}
			}
		}
		peers := append([]string(nil), container.PeerContainerIDs...)
		sort.Strings(peers)
		if len(peers) != len(expected) || (len(expected) > 0 && containerIDs[container.ID] != 1) {
			return nil, ErrInvalidInput
		}
		for i, peerID := range peers {
			if strings.TrimSpace(peerID) == "" || peerID == container.ID || (i > 0 && peers[i-1] == peerID) ||
				peerID != expected[i] || containerIDs[peerID] != 1 {
				return nil, ErrInvalidInput
			}
		}
		if len(peers) > 0 {
			peerContainerIDs[container.ID] = peers
		}
	}
	for i := 3; i < 7; i++ {
		for j := range buckets[i] {
			buckets[i][j].PeerContainerIDs = append([]string(nil), peerContainerIDs[buckets[i][j].EntityID]...)
		}
	}
	if err := sortRuntimeObservations(oomWindows); err != nil {
		return nil, err
	}
	memoryIndex := templateIndexes["prometheus.runtime.container.memory.v1"]
	oomIndex := templateIndexes["prometheus.runtime.container.oom_events.v1"]
	startIndex := templateIndexes["prometheus.runtime.container.start_time.v1"]
	completeHost := result.CompleteHostGrid(metadata.CollectedAt) && runtimeSummariesFit(buckets[:3], nil)
	completeContainer := result.CompleteContainerGrid(metadata.CollectedAt) && runtimeSummariesFit(buckets[memoryIndex:startIndex+1], oomWindows)
	gaps := append([]string{}, result.Gaps...)
	sort.Strings(gaps)
	records := make([]Record, 0, len(templates))
	for i, template := range templates {
		if failure, failed := failuresByTemplate[template]; failed {
			if runtimeMeasurementsHaveData(buckets[i]) || (i == len(templates)-1 && len(result.Events) > 0) {
				return nil, ErrInvalidInput
			}
			record, err := FromCollectionFailure(ctx, CollectionGapInput{
				InvestigationID: metadata.InvestigationID, ToolCallID: metadata.ToolCallID,
				SourceType: failure.SourceType, EntityType: "HOST", EntityID: result.HostID,
				TemplateID: failure.TemplateID, TemplateVersion: failure.TemplateVersion,
				ObservedStart: result.Start, ObservedEnd: result.End, CollectedAt: metadata.CollectedAt,
				ReasonCode: CollectionFailureCode(failure.ReasonCode),
			}, filter)
			if err != nil {
				return nil, fmt.Errorf("normalize collection gap for %s: %w", template, err)
			}
			records = append(records, record)
			continue
		}
		summary := runtimeValueSummary{Measurements: buckets[i], Events: []runtimeconnector.Event{}, Gaps: append([]string{}, gaps...), Partial: result.Partial}
		if i == oomIndex {
			summary.OOMWindowObservations = oomWindows
		}
		verifiedHost := completeHost && strings.HasPrefix(template, "prometheus.runtime.host.")
		verifiedContainer := completeContainer && i >= memoryIndex && i <= startIndex
		if verifiedHost || verifiedContainer {
			summary.Partial = false
			summary.Gaps = []string{}
		}
		partial := summary.Partial || len(summary.Gaps) > 0
		hasData, hasEmpty := false, false
		reference := ""
		for j := range summary.Measurements {
			measurement := &summary.Measurements[j].Measurement
			if err := canonicalRuntimeMeasurement(measurement); err != nil {
				return nil, err
			}
			if !mergeRuntimeReference(&reference, measurement.SourceReference) {
				return nil, ErrInvalidInput
			}
			partial = partial || measurement.Stale || measurement.Partial
			hasEmpty = hasEmpty || measurement.Empty
			for _, sample := range measurement.Samples {
				hasData = true
				partial = partial || sample.Timestamp.Before(result.Start) || sample.Timestamp.After(result.End) || sample.Timestamp.After(metadata.CollectedAt)
			}
		}
		origin, prefix, basis := SourcePrometheus, "prometheus:", "query_evaluation_time"
		if i == len(templates)-1 {
			origin, prefix, basis = SourceLoki, "loki:", "unverified_log_time"
			for _, event := range result.Events {
				if event.Timestamp.IsZero() || event.Line.Trust != "untrusted_data" || event.Line.Source != "loki" ||
					event.Classification != "unverified_log_match" || strings.TrimSpace(event.SourceReference) == "" ||
					!mergeRuntimeReference(&reference, event.SourceReference) {
					return nil, ErrInvalidInput
				}
				if event.ContainerID == "" {
					if event.MappingVersion != 0 {
						return nil, ErrInvalidInput
					}
				} else if event.MappingVersion != result.MappingVersion || result.MappingVersion < 1 {
					return nil, ErrInvalidInput
				} else if _, mapped := explicitlyMappedContainers[event.ContainerID]; !mapped {
					return nil, ErrInvalidInput
				}
				event.Timestamp = event.Timestamp.UTC()
				summary.Events = append(summary.Events, event)
				// A log match is always unverified, even inside the query window.
				partial, hasData = true, true
			}
		}
		if err := sortRuntimeObservations(summary.Measurements); err != nil {
			return nil, err
		}
		if err := sortRuntimeObservations(summary.Events); err != nil {
			return nil, err
		}
		summary.SourceReferenceAvailable = reference != ""
		truncated, err := boundRuntimeValueSummary(&summary)
		if err != nil {
			return nil, err
		}
		partial = partial || truncated
		completeness := CompletenessComplete
		switch {
		case partial || (hasData && hasEmpty):
			completeness = CompletenessPartial
		case !hasData:
			completeness = CompletenessMissing
		}
		query := runtimeQueryParameters{Runtime: result.Runtime, Service: result.Service, Environment: result.Environment,
			HostID: result.HostID, MappingVersion: result.MappingVersion, TemplateID: template, TemplateVersion: 1, UnderlyingSource: origin, TimeBasis: basis}
		switch origin {
		case SourcePrometheus:
			query.SourceMappingVersion = metadata.PrometheusMappingVersion
		case SourceLoki:
			query.SourceMappingVersion = metadata.LokiMappingVersion
		}
		if verifiedHost && completeness == CompletenessComplete {
			query.HostScrapeMaxAgeSeconds = prometheus.HostScrapeMaxAgeSeconds
		}
		if verifiedContainer && completeness == CompletenessComplete {
			query.ContainerScrapeMaxAgeSeconds = prometheus.ContainerScrapeMaxAgeSeconds
		}
		if origin == SourcePrometheus && result.Step != 0 {
			query.Step = result.Step.String()
		}
		parameters, err := json.Marshal(query)
		if err != nil {
			return nil, ErrInvalidInput
		}
		values, err := json.Marshal(summary)
		if err != nil {
			return nil, ErrInvalidInput
		}
		sourceTimezone, sourceTimeText := sourceTimeMetadata(result.Start, result.End)
		record, err := Normalize(ctx, Input{
			InvestigationID: metadata.InvestigationID, ToolCallID: metadata.ToolCallID, CollectedAt: metadata.CollectedAt,
			SourceType: SourceRuntime, EntityType: "HOST", EntityID: result.HostID,
			ObservedStart: result.Start, ObservedEnd: result.End, RawReference: reference,
			QueryParameters: parameters, ValueSummary: values, Completeness: completeness,
			IndependenceGroup: prefix + template + ":v1", SourceTimezone: sourceTimezone,
			SourceTimeText: sourceTimeText,
		}, filter)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// Preflight each verified trio together. A later payload reduction
// in just one template must withhold verification from the whole set.
func runtimeSummariesFit(buckets [][]runtimeMeasurementObservation, windows []runtimeconnector.OOMWindowObservation) bool {
	for i, observations := range buckets {
		summary := runtimeValueSummary{
			Measurements: observations, Events: []runtimeconnector.Event{}, Gaps: []string{}, SourceReferenceAvailable: true,
		}
		// The OOM record is the second container template in this trio.
		if i == 1 {
			summary.OOMWindowObservations = windows
		}
		encoded, err := json.Marshal(summary)
		if err != nil || len(encoded) > maxJSONBytes {
			return false
		}
	}
	return true
}

func boundRuntimeValueSummary(summary *runtimeValueSummary) (bool, error) {
	encoded, err := json.Marshal(summary)
	if err != nil {
		return false, ErrInvalidInput
	}
	if len(encoded) <= maxJSONBytes {
		return false, nil
	}

	truncated := false
	for len(encoded) > maxJSONBytes {
		if !truncated {
			truncated = true
			summary.Partial = true
			summary.Gaps = append(summary.Gaps, runtimeEvidencePayloadTruncatedGap)
			sort.Strings(summary.Gaps)
		}
		reduced := false
		for index := range summary.Measurements {
			measurement := &summary.Measurements[index].Measurement
			if len(measurement.Samples) <= 2 {
				continue
			}
			samples := measurement.Samples
			bounded := make([]prometheus.Sample, max(2, (len(samples)+1)/2))
			for sampleIndex := range bounded {
				sourceIndex := sampleIndex * (len(samples) - 1) / (len(bounded) - 1)
				bounded[sampleIndex] = samples[sourceIndex]
			}
			measurement.Samples = bounded
			measurement.Partial = true
			reduced = true
		}
		if windows, changed := thinRuntimeOOMWindows(summary.OOMWindowObservations); changed {
			summary.OOMWindowObservations = windows
			reduced = true
		}
		if !reduced {
			reduced = omitRuntimeRawCgroup(summary)
		}
		if !reduced {
			return false, ErrInvalidInput
		}
		encoded, err = json.Marshal(summary)
		if err != nil {
			return false, ErrInvalidInput
		}
	}
	return truncated, nil
}

// Only raw cgroups may be omitted here. Explicitly mapped peers retain their
// validated complete relationships. Observations are already in canonical order,
// so omitting the last raw cgroup gives deterministic replay and content hashes.
func omitRuntimeRawCgroup(summary *runtimeValueSummary) bool {
	for index := len(summary.Measurements) - 1; index >= 0; index-- {
		observation := summary.Measurements[index]
		if observation.EntityType != "CONTAINER" || observation.MappingStatus != "raw_cgroup_only" {
			continue
		}
		summary.Measurements = append(summary.Measurements[:index], summary.Measurements[index+1:]...)
		windows := summary.OOMWindowObservations[:0]
		for _, window := range summary.OOMWindowObservations {
			if window.ContainerID != observation.EntityID {
				windows = append(windows, window)
			}
		}
		summary.OOMWindowObservations = windows
		if summary.OmittedRawCgroups == 0 {
			summary.Gaps = append(summary.Gaps, runtimeRawCgroupsTruncatedGap)
			sort.Strings(summary.Gaps)
		}
		summary.OmittedRawCgroups++
		return true
	}
	return false
}

func thinRuntimeOOMWindows(windows []runtimeconnector.OOMWindowObservation) ([]runtimeconnector.OOMWindowObservation, bool) {
	byContainer := make(map[string][]int, len(windows))
	for index, observation := range windows {
		byContainer[observation.ContainerID] = append(byContainer[observation.ContainerID], index)
	}
	keep := make([]bool, len(windows))
	changed := false
	for _, indexes := range byContainer {
		if len(indexes) == 0 {
			continue
		}
		if len(indexes) == 1 {
			keep[indexes[0]] = true
			continue
		}
		changed = true
		count := max(1, (len(indexes)+1)/2)
		if count == 1 {
			// If even the first/last pair will not fit, keep the most recent
			// estimate for each entity and mark the summary partial.
			keep[indexes[len(indexes)-1]] = true
			continue
		}
		for sampleIndex := 0; sampleIndex < count; sampleIndex++ {
			position := sampleIndex * (len(indexes) - 1) / (count - 1)
			keep[indexes[position]] = true
		}
	}
	if !changed {
		return windows, false
	}
	bounded := make([]runtimeconnector.OOMWindowObservation, 0, len(windows))
	for index, observation := range windows {
		if keep[index] {
			bounded = append(bounded, observation)
		}
	}
	return bounded, true
}

func runtimeMeasurementsHaveData(measurements []runtimeMeasurementObservation) bool {
	for _, observation := range measurements {
		if len(observation.Measurement.Samples) > 0 || observation.Measurement.SourceReference != "" {
			return true
		}
	}
	return false
}

func validRuntimeContainerState(state string, stale, clockSkew bool) bool {
	switch state {
	case "observed":
		return !stale && !clockSkew
	case "stale":
		return stale && !clockSkew
	case "unknown":
		return true
	default:
		return false
	}
}

func invalidRuntimeObservationTime(observedAt *time.Time, end time.Time, clockSkew bool) bool {
	return observedAt != nil && (observedAt.IsZero() || (observedAt.After(end) && !clockSkew))
}

func utcTimePointer(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	utc := value.UTC()
	return &utc
}

// Copy before sorting: the connector result may be replayed by another consumer.
func canonicalRuntimeMeasurement(measurement *runtimeconnector.Measurement) error {
	if measurement.Delay < 0 || measurement.Empty != (len(measurement.Samples) == 0) ||
		(!measurement.Empty && strings.TrimSpace(measurement.SourceReference) == "") {
		return ErrInvalidInput
	}
	samples := make([]prometheus.Sample, len(measurement.Samples))
	for i, sample := range measurement.Samples {
		if sample.Timestamp.IsZero() || math.IsNaN(sample.Value) || math.IsInf(sample.Value, 0) {
			return ErrInvalidInput
		}
		sample.Timestamp = sample.Timestamp.UTC()
		samples[i] = sample
	}
	if err := sortRuntimeObservations(samples); err != nil {
		return err
	}
	measurement.Samples = samples
	return nil
}

func mergeRuntimeReference(common *string, reference string) bool {
	if reference == "" {
		return true
	}
	if strings.TrimSpace(reference) == "" || (*common != "" && *common != reference) {
		return false
	}
	*common = reference
	return true
}

// Use the entire projected observation as a tie breaker, preserving duplicate
// observations without depending on upstream entity/event/sample ordering.
func sortRuntimeObservations[T any](values []T) error {
	type keyed struct {
		value T
		key   string
	}
	ordered := make([]keyed, len(values))
	for i, value := range values {
		encoded, err := json.Marshal(value)
		if err != nil {
			return ErrInvalidInput
		}
		ordered[i] = keyed{value: value, key: string(encoded)}
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].key < ordered[j].key })
	for i, value := range ordered {
		values[i] = value.value
	}
	return nil
}
