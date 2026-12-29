package diagnosis

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	lokiconnector "github.com/Weiki886/relythra/internal/connector/loki"
	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/security/redact"
)

const (
	RuleSetVersion               = "v0.57.0"
	diskRuleSetVersion           = "v0.56.0"
	queryFailureRuleSetVersion   = "v0.55.0"
	RuleDiskCapacity             = "host-disk-capacity.v1"
	previousRuleSetVersion       = "v0.54.0"
	RuleSlowQueryLatency         = "slow-query-latency-correlation.v1"
	RuleContainerMemoryGrowth    = "container-memory-growth-trend.v1"
	RuleConfigurationErrorSignal = "configuration-error-log-signal.v1"
	RuleHostResourcePressure     = "host-resource-pressure-signal.v1"
	RuleContainerRestartSignal   = "container-restart-signal.v1"

	StatusCandidatesFound = "CANDIDATES_FOUND"
	StatusInconclusive    = "INCONCLUSIVE"

	ConfidenceLow    = "LOW"
	ConfidenceMedium = "MEDIUM"

	latencyTemplateID            = "prometheus.database.query_latency.v1"
	serviceLatencyTemplateID     = "prometheus.service.latency.v1"
	containerMemoryTemplateID    = "prometheus.container.memory.v1"
	slowQueryTemplateID          = "loki.service.slow_queries.v1"
	configurationErrorTemplateID = "loki.service.config_errors.v1"
	hostCPUtemplateID            = "prometheus.runtime.host.cpu.v1"
	hostMemoryTemplateID         = "prometheus.runtime.host.memory_available.v1"
	hostLoadTemplateID           = "prometheus.runtime.host.load.v1"
	containerStartTimeTemplateID = "prometheus.runtime.container.start_time.v1"
	containerRestartTemplateID   = "loki.container.restarts.v1"
	containerRestartCorrelation  = 5 * time.Minute
)

var ErrInvalidInput = errors.New("invalid diagnosis input")

// Evidence is the read-only subset of persisted Evidence consumed by rules.
type Evidence struct {
	ID                string          `json:"id"`
	InvestigationID   string          `json:"investigation_id"`
	SourceType        string          `json:"source_type"`
	EntityType        string          `json:"entity_type"`
	EntityID          *string         `json:"entity_id"`
	ObservedStart     time.Time       `json:"observed_start"`
	ObservedEnd       time.Time       `json:"observed_end"`
	QueryParameters   json.RawMessage `json:"query_parameters"`
	ValueSummary      json.RawMessage `json:"value_summary"`
	Completeness      string          `json:"completeness"`
	IndependenceGroup string          `json:"independence_group"`
}

// ServiceScope is trusted registration context supplied by the caller. It must
// never be constructed from external Evidence or request parameters.
type ServiceScope struct {
	InvestigationID string
	ProjectID       string
	ProjectSlug     string
	ServiceID       string
	ServiceSlug     string
	Environment     string
}

type AnalysisInput struct {
	InvestigationID string
	Evidence        []Evidence
	Scope           *ServiceScope
}

// InputEvidence identifies a snapshot member, including inputs that did
// not support a candidate. Mapping versions belong to individual records.
type InputEvidence struct {
	SourceMappingType     string `json:"source_mapping_type,omitempty"`
	SourceMappingVersion  int    `json:"source_mapping_version,omitempty"`
	EvidenceID            string `json:"evidence_id"`
	RuntimeMappingVersion int    `json:"runtime_mapping_version,omitempty"`
}

type AnalysisResult struct {
	RuleSetVersion      string          `json:"rule_set_version"`
	ProofPolicyVersion  string          `json:"proof_policy_version"`
	ThresholdVersion    string          `json:"threshold_version"`
	InputEvidence       []InputEvidence `json:"input_evidence"`
	Status              string          `json:"status"`
	Candidates          []Candidate     `json:"candidates"`
	MissingRequirements []string        `json:"missing_requirements"`
}

type Candidate struct {
	EntityType                 string                   `json:"entity_type"`
	RuleID                     string                   `json:"rule_id"`
	FaultType                  string                   `json:"fault_type"`
	EntityID                   string                   `json:"entity_id"`
	Confidence                 string                   `json:"confidence"`
	SupportEvidenceIDs         []string                 `json:"support_evidence_ids"`
	ContradictEvidenceIDs      []string                 `json:"contradict_evidence_ids"`
	MissingRequirements        []string                 `json:"missing_requirements"`
	TriggerChange              string                   `json:"trigger_change,omitempty"`
	PeerComparison             *PeerMemoryComparison    `json:"peer_memory_comparison,omitempty"`
	HostRedeployment           *HostRedeployment        `json:"host_redeployment,omitempty"`
	HostCodeConflict           *HostCodeConflict        `json:"host_code_conflict,omitempty"`
	HostClockAlignment         *HostClockAlignment      `json:"host_clock_alignment,omitempty"`
	HostClockConflict          *HostClockConflict       `json:"host_clock_conflict,omitempty"`
	HostHeapGrowth             *HostHeapGrowth          `json:"host_heap_growth,omitempty"`
	HostRequestFailure         *HostRequestFailure      `json:"host_request_failure,omitempty"`
	HostReadinessComparison    *HostReadinessComparison `json:"host_readiness_comparison,omitempty"`
	HostRestartSignals         []HostRestartSignal      `json:"host_restart_signals,omitempty"`
	HostOOMWindows             []HostOOMWindow          `json:"host_oom_windows,omitempty"`
	HostDeploymentTiming       *HostDeploymentTiming    `json:"host_deployment_timing,omitempty"`
	HostPressureWindow         *HostPressureWindow      `json:"host_pressure_window,omitempty"`
	Proof                      *ProofEvaluation         `json:"proof,omitempty"`
	latencyLogPairs            []latencyLogEvidencePair
	latencyIncreaseEvidenceIDs []string
	memoryRestartWitnesses     []memoryRestartWitness
	memoryHostMetricIDs        []string
	diskZeroEvidenceID         string
	refinement                 mechanismRefinement
}

type memoryRestartWitness struct {
	memoryID string
	startID  string
	logID    string
	complete bool
}

type latencyLogEvidencePair struct {
	rises     []slowQueryRise
	latencyID string
	logID     string
	complete  bool
}

// PeerMemoryComparison describes sampled trends, not peer health.
type PeerMemoryComparison struct {
	Snapshots []PeerMemorySnapshot `json:"snapshots"`
}

// PeerMemorySnapshot keeps classifications scoped to the Evidence window that
// supports them, so separate observations cannot create contradictory unions.
type PeerMemorySnapshot struct {
	CrossReleaseGrowth            CrossReleaseGrowth       `json:"cross_release_growth"`
	EvidenceID                    string                   `json:"evidence_id"`
	ObservedStart                 time.Time                `json:"observed_start"`
	ObservedEnd                   time.Time                `json:"observed_end"`
	ObservedContainerIDs          []string                 `json:"observed_container_ids"`
	IncreasingContainerIDs        []string                 `json:"increasing_container_ids"`
	NoIncreasingTrendContainerIDs []string                 `json:"no_increasing_trend_container_ids"`
	UnavailableContainerIDs       []string                 `json:"unavailable_container_ids"`
	ConcurrentGrowth              []ConcurrentMemoryGrowth `json:"concurrent_growth"`
	PeerRuntime                   []PeerRuntime            `json:"peer_runtime"`
	HostMemoryComparison          *HostMemoryComparison    `json:"host_memory_comparison,omitempty"`
}

// ConcurrentMemoryGrowth records the earliest three consecutive query points
// at which both the target and the named peer show strictly rising memory.
type ConcurrentMemoryGrowth struct {
	ContainerID string    `json:"container_id"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
}

type queryMetadata struct {
	TemplateID       string `json:"template_id"`
	TemplateVersion  int    `json:"template_version"`
	Runtime          string `json:"runtime"`
	Service          string `json:"service"`
	Environment      string `json:"environment"`
	HostID           string `json:"host_id"`
	MappingVersion   int    `json:"mapping_version"`
	UnderlyingSource string `json:"underlying_source"`
}

type prometheusSummary struct {
	Series []prometheusconnector.Series `json:"series"`
}

type lokiSummary struct {
	Entries []lokiconnector.Entry `json:"entries"`
}

type runtimeMeasurementObservation struct {
	InstanceID       string                       `json:"instance_id,omitempty"`
	Instance         string                       `json:"instance,omitempty"`
	ReadinessBinding json.RawMessage              `json:"readiness_binding,omitempty"`
	EntityType       string                       `json:"entity_type"`
	EntityID         string                       `json:"entity_id"`
	HostID           string                       `json:"host_id"`
	Service          string                       `json:"service"`
	MappingStatus    string                       `json:"mapping_status"`
	MappingVersion   int                          `json:"mapping_version"`
	PeerContainerIDs []string                     `json:"peer_container_ids"`
	StartTime        *time.Time                   `json:"start_time"`
	LastObservedAt   *time.Time                   `json:"last_observed_at"`
	State            string                       `json:"state"`
	Stale            *bool                        `json:"stale"`
	ClockSkew        bool                         `json:"clock_skew"`
	Measurement      runtimeconnector.Measurement `json:"measurement"`
}

type runtimeSummary struct {
	Measurements          []runtimeMeasurementObservation         `json:"measurements"`
	Events                []runtimeconnector.Event                `json:"events"`
	OOMWindowObservations []runtimeconnector.OOMWindowObservation `json:"oom_window_observations"`
	Gaps                  []string                                `json:"gaps"`
	Partial               bool                                    `json:"partial"`
}

type runtimeMemoryObservation struct {
	Observation  runtimeMeasurementObservation
	Increasing   bool
	CompleteGrid bool
	PeerLinks    map[string]int
}

type matchedEvidence struct {
	evidence Evidence
	complete bool
}

type hostResourceScope struct {
	runtime          string
	service          string
	environment      string
	mappingVersion   int
	underlyingSource string
}

type hostResourceWitness struct {
	items    [3]matchedEvidence
	window   HostPressureWindow
	complete int
}

func hostResourceScopeFor(metadata queryMetadata) hostResourceScope {
	return hostResourceScope{
		runtime:          metadata.Runtime,
		service:          metadata.Service,
		environment:      metadata.Environment,
		mappingVersion:   metadata.MappingVersion,
		underlyingSource: metadata.UnderlyingSource,
	}
}

func hostResourceScopeLess(left, right hostResourceScope) bool {
	if left.runtime != right.runtime {
		return left.runtime < right.runtime
	}
	if left.service != right.service {
		return left.service < right.service
	}
	if left.environment != right.environment {
		return left.environment < right.environment
	}
	if left.mappingVersion != right.mappingVersion {
		return left.mappingVersion < right.mappingVersion
	}
	return left.underlyingSource < right.underlyingSource
}

type hostResourceWitnessSelection struct {
	witness *hostResourceWitness
	missing []string
}

func hostResourceWitnessLess(left, right hostResourceWitness) bool {
	if left.complete != right.complete {
		return left.complete > right.complete
	}
	for index := range left.items {
		if left.items[index].evidence.ID != right.items[index].evidence.ID {
			return left.items[index].evidence.ID < right.items[index].evidence.ID
		}
	}
	if !left.window.Start.Equal(right.window.Start) {
		return left.window.Start.Before(right.window.Start)
	}
	return left.window.End.Before(right.window.End)
}

type containerRestartScope struct {
	hostID         string
	service        string
	environment    string
	mappingVersion int
	containerID    string
}

type containerStartChange struct {
	previousStart time.Time
	scope         containerRestartScope
	at            time.Time
	observedStart time.Time
	observedEnd   time.Time
	evidenceID    string
	complete      bool
}

type containerRestartEvent struct {
	complete      bool
	scope         containerRestartScope
	at            time.Time
	observedStart time.Time
	observedEnd   time.Time
	evidenceID    string
}

type containerRestartIdentity struct {
	hostID      string
	containerID string
}

func newAnalysisResult(inputCount int) AnalysisResult {
	return AnalysisResult{
		RuleSetVersion:     RuleSetVersion,
		ProofPolicyVersion: ProofPolicyVersion,
		// Thresholds are compiled into the rules, with no runtime overrides.
		ThresholdVersion: RuleSetVersion,
		InputEvidence:    make([]InputEvidence, inputCount),
		Status:           StatusInconclusive,
		Candidates:       []Candidate{},
	}
}

// IncompleteSnapshot never represents a selected prefix as analyzed input.
func IncompleteSnapshot() AnalysisResult {
	result := newAnalysisResult(0)
	result.MissingRequirements = []string{"complete_evidence_snapshot"}
	return result
}

// Analyze evaluates a complete evidence snapshot without making external calls.
func Analyze(ctx context.Context, input AnalysisInput) (AnalysisResult, error) {
	return AnalyzeVersion(ctx, input, RuleSetVersion)
}

// SupportsRuleSet identifies the implementations retained for immutable replays.
func SupportsRuleSet(version string) bool {
	return PolicyForRuleSet(version) != ""
}

// AnalyzeVersion is for replaying a sealed rule version. New investigations use Analyze.
func AnalyzeVersion(ctx context.Context, input AnalysisInput, version string) (AnalysisResult, error) {
	if !SupportsRuleSet(version) || ctx == nil || !domain.IsID(input.InvestigationID) {
		return AnalysisResult{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return AnalysisResult{}, err
	}

	result := newAnalysisResult(len(input.Evidence))
	result.RuleSetVersion, result.ThresholdVersion = version, version
	result.ProofPolicyVersion = PolicyForRuleSet(version)
	seenIDs := make(map[string]struct{}, len(input.Evidence))
	var latencyEvidence, serviceLatencyEvidence []observedLatency
	var slowQueryEvidence []slowQueryLog
	var memoryEvidence, configurationErrorEvidence []matchedEvidence
	runtimeMemoryEvidence := make([]matchedEvidence, 0)
	var instances instanceMetrics
	comparisonMetrics := make(map[queryMetadata][]Evidence)
	latencySourcePresent, memorySourcePresent, memoryUsableSourcePresent, slowQuerySourcePresent, configurationErrorSourcePresent, configurationErrorUsableSourcePresent := false, false, false, false, false, false
	hostSourcePresent := map[string]bool{}
	hostUsableSourcePresent := map[string]bool{}
	hostTrendPresent := map[string]bool{}
	hostTrendByHost := make(map[string]map[hostResourceScope]map[string][]hostMetricTrend)
	hostIndependenceMismatch := make(map[string]map[hostResourceScope]bool)
	containerStartChanges := make([]containerStartChange, 0)
	containerRestartEvents := make([]containerRestartEvent, 0)
	independenceMismatch := false
	for index, item := range input.Evidence {
		if !domain.IsID(item.ID) || item.InvestigationID != input.InvestigationID {
			return AnalysisResult{}, ErrInvalidInput
		}
		if _, duplicate := seenIDs[item.ID]; duplicate {
			return AnalysisResult{}, ErrInvalidInput
		}
		seenIDs[item.ID] = struct{}{}
		ref := &result.InputEvidence[index]
		ref.EvidenceID = item.ID
		// A Runtime observation also depends on its Prometheus or Loki mapping.
		// Read provenance separately so it cannot change rule matching or grouping.
		switch item.SourceType {
		case "PROMETHEUS", "LOKI", "GITHUB", "RUNTIME":
			var source struct {
				Version    int    `json:"source_mapping_version"`
				Underlying string `json:"underlying_source"`
			}
			if len(item.QueryParameters) != 0 && (json.Unmarshal(item.QueryParameters, &source) != nil || source.Version < 0) {
				return AnalysisResult{}, ErrInvalidInput
			}
			if source.Version > 0 {
				ref.SourceMappingType, ref.SourceMappingVersion = item.SourceType, source.Version
				if item.SourceType == "RUNTIME" {
					if item.EntityType != "HOST" || (source.Underlying != "PROMETHEUS" && source.Underlying != "LOKI") {
						return AnalysisResult{}, ErrInvalidInput
					}
					ref.SourceMappingType = source.Underlying
				}
			}
		}
		if item.ObservedStart.IsZero() || item.ObservedEnd.IsZero() || item.ObservedEnd.Before(item.ObservedStart) {
			return AnalysisResult{}, ErrInvalidInput
		}
		switch item.Completeness {
		case "COMPLETE", "PARTIAL", "MISSING", "EXPIRED":
		default:
			return AnalysisResult{}, ErrInvalidInput
		}
		if item.SourceType == "RUNTIME" && item.EntityType == "HOST" {
			metadata, recognized, err := registeredTemplate(item)
			if err != nil {
				return AnalysisResult{}, err
			}
			if metadata.MappingVersion > 0 {
				result.InputEvidence[index].RuntimeMappingVersion = metadata.MappingVersion
			}
			if !recognized || metadata.TemplateVersion != 1 {
				continue
			}
			if item.EntityID == nil || !validHostID(*item.EntityID) {
				return AnalysisResult{}, ErrInvalidInput
			}
			// Count matching snapshots before filtering by quality. A later
			// correction cannot be distinguished from the original record.
			switch metadata.TemplateID {
			case containerRestartTemplateID, containerOOMTemplateID, containerStartTimeTemplateID, hostMemoryTemplateID, hostCPUtemplateID, hostLoadTemplateID, "prometheus.runtime.container.memory.v1":
				comparisonMetrics[metadata] = append(comparisonMetrics[metadata], item)
			}
			if metadata.TemplateID == "prometheus.runtime.container.memory.v1" {
				if item.Completeness == "MISSING" || item.Completeness == "EXPIRED" {
					continue
				}
				if item.IndependenceGroup != "prometheus:prometheus.runtime.container.memory.v1:v1" {
					independenceMismatch = true
					continue
				}
				runtimeMemoryEvidence = append(runtimeMemoryEvidence, matchedEvidence{evidence: item, complete: item.Completeness == "COMPLETE"})
				continue
			}
			switch metadata.TemplateID {
			case containerOOMTemplateID:
				continue
			case containerStartTimeTemplateID:
				if item.Completeness == "MISSING" || item.Completeness == "EXPIRED" {
					continue
				}
				if item.IndependenceGroup != "prometheus:"+containerStartTimeTemplateID+":v1" {
					independenceMismatch = true
					continue
				}
				changes, err := findContainerStartChanges(item, metadata, *item.EntityID)
				if err != nil {
					return AnalysisResult{}, err
				}
				containerStartChanges = append(containerStartChanges, changes...)
				continue
			case containerRestartTemplateID:
				if item.Completeness == "MISSING" || item.Completeness == "EXPIRED" {
					continue
				}
				if item.IndependenceGroup != "loki:"+containerRestartTemplateID+":v1" {
					independenceMismatch = true
					continue
				}
				events, err := findContainerRestartEvents(item, metadata, *item.EntityID)
				if err != nil {
					return AnalysisResult{}, err
				}
				containerRestartEvents = append(containerRestartEvents, events...)
				continue
			default:
				templateID := metadata.TemplateID
				hostSourcePresent[templateID] = true
				if item.Completeness == "MISSING" || item.Completeness == "EXPIRED" {
					continue
				}
				hostUsableSourcePresent[templateID] = true
				scope := hostResourceScopeFor(metadata)
				if item.IndependenceGroup != "prometheus:"+templateID+":v1" {
					if hostIndependenceMismatch[*item.EntityID] == nil {
						hostIndependenceMismatch[*item.EntityID] = make(map[hostResourceScope]bool)
					}
					hostIndependenceMismatch[*item.EntityID][scope] = true
					independenceMismatch = true
					continue
				}
				points, err := hostPressurePoints(item, metadata)
				if err != nil {
					return AnalysisResult{}, err
				}
				if len(points) > 0 {
					hostTrendPresent[templateID] = true
					if hostTrendByHost[*item.EntityID] == nil {
						hostTrendByHost[*item.EntityID] = make(map[hostResourceScope]map[string][]hostMetricTrend)
					}
					if hostTrendByHost[*item.EntityID][scope] == nil {
						hostTrendByHost[*item.EntityID][scope] = make(map[string][]hostMetricTrend)
					}
					trends := hostTrendByHost[*item.EntityID][scope]
					trends[templateID] = append(trends[templateID], hostMetricTrend{
						item: matchedEvidence{evidence: item, complete: item.Completeness == "COMPLETE"}, points: points,
					})
				}
				continue
			}
		}
		if item.EntityType != "SERVICE" || item.EntityID == nil || !domain.IsID(*item.EntityID) {
			continue
		}

		metadata, recognized, err := registeredTemplate(item)
		if err != nil {
			return AnalysisResult{}, err
		}
		// Count corrections before filtering on version or completeness.
		if item.SourceType == "PROMETHEUS" {
			switch metadata.TemplateID {
			case serviceClockTemplateID:
				instances.clockDifferences = append(instances.clockDifferences, item)
				continue
			case readinessTemplateID:
				instances.readiness = append(instances.readiness, item)
				continue
			case cpuPressureTemplateID:
				instances.cpuPressure = append(instances.cpuPressure, item)
				continue
			case ioPressureTemplateID:
				instances.ioPressure = append(instances.ioPressure, item)
				continue
			case ioWaitsTemplateID:
				instances.ioWaits = append(instances.ioWaits, item)
				continue
			case lockWaitsTemplateID:
				instances.lockWaits = append(instances.lockWaits, item)
				continue
			case poolWaitsTemplateID:
				instances.poolWaits = append(instances.poolWaits, item)
				continue
			}
		}
		if !recognized {
			continue
		}
		if metadata.TemplateVersion != 1 {
			continue
		}
		entry := matchedEvidence{evidence: item, complete: item.Completeness == "COMPLETE"}
		switch {
		case item.SourceType == "PROMETHEUS" && (metadata.TemplateID == latencyTemplateID || metadata.TemplateID == serviceLatencyTemplateID):
			if metadata.TemplateID == latencyTemplateID {
				latencySourcePresent = true
			}
			if item.Completeness == "MISSING" || item.Completeness == "EXPIRED" {
				continue
			}
			if item.IndependenceGroup != "prometheus:"+metadata.TemplateID+":v1" {
				independenceMismatch = true
				continue
			}
			latency, usable, err := readLatency(entry, input.Scope)
			if err != nil {
				return AnalysisResult{}, err
			}
			if !usable {
				continue
			}
			if metadata.TemplateID == serviceLatencyTemplateID {
				serviceLatencyEvidence = append(serviceLatencyEvidence, latency)
			} else {
				latencyEvidence = append(latencyEvidence, latency)
			}
		case item.SourceType == "PROMETHEUS" && metadata.TemplateID == containerMemoryTemplateID:
			memorySourcePresent = true
			if item.Completeness == "MISSING" || item.Completeness == "EXPIRED" {
				continue
			}
			memoryUsableSourcePresent = true
			if item.IndependenceGroup != "prometheus:prometheus.container.memory.v1:v1" {
				independenceMismatch = true
				continue
			}
			var summary prometheusSummary
			if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
				return AnalysisResult{}, fmt.Errorf("%w: decode container memory Evidence summary", ErrInvalidInput)
			}
			increasing, err := hasIncreasingMemoryTrend(summary, item.ObservedStart, item.ObservedEnd)
			if err != nil {
				return AnalysisResult{}, err
			}
			if increasing {
				memoryEvidence = append(memoryEvidence, entry)
			}
		case item.SourceType == "LOKI" && metadata.TemplateID == slowQueryTemplateID:
			slowQuerySourcePresent = true
			if item.Completeness == "MISSING" || item.Completeness == "EXPIRED" {
				continue
			}
			if item.IndependenceGroup != "loki:loki.service.slow_queries.v1:v1" {
				independenceMismatch = true
				continue
			}
			var summary lokiSummary
			if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
				return AnalysisResult{}, fmt.Errorf("%w: decode Loki Evidence summary", ErrInvalidInput)
			}
			if events := slowQueryEvents(summary, item.ObservedStart, item.ObservedEnd, input.Scope); len(events) > 0 {
				slowQueryEvidence = append(slowQueryEvidence, slowQueryLog{entry, events})
			}
		case item.SourceType == "LOKI" && metadata.TemplateID == configurationErrorTemplateID:
			configurationErrorSourcePresent = true
			if item.Completeness == "MISSING" || item.Completeness == "EXPIRED" {
				continue
			}
			configurationErrorUsableSourcePresent = true
			if item.IndependenceGroup != "loki:loki.service.config_errors.v1:v1" {
				independenceMismatch = true
				continue
			}
			var summary lokiSummary
			if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
				return AnalysisResult{}, fmt.Errorf("%w: decode configuration error Evidence summary", ErrInvalidInput)
			}
			if hasLogEntryInWindow(summary, item.ObservedStart, item.ObservedEnd) {
				configurationErrorEvidence = append(configurationErrorEvidence, entry)
			}
		}
	}

	missing := make(map[string]struct{})
	if !latencySourcePresent {
		missing["database_latency_metric"] = struct{}{}
	}
	if !slowQuerySourcePresent {
		missing["slow_query_log"] = struct{}{}
	}
	if !configurationErrorSourcePresent {
		missing["configuration_error_log"] = struct{}{}
	}
	if configurationErrorSourcePresent && !configurationErrorUsableSourcePresent {
		missing["configuration_error_log_unavailable"] = struct{}{}
	}
	if !memorySourcePresent {
		missing["container_memory_metric"] = struct{}{}
	}
	if memorySourcePresent && !memoryUsableSourcePresent {
		missing["container_memory_metric_unavailable"] = struct{}{}
	}
	if latencySourcePresent && len(latencyEvidence) == 0 {
		missing["database_latency_sample_in_window"] = struct{}{}
	}
	if slowQuerySourcePresent && len(slowQueryEvidence) == 0 {
		missing["slow_query_log_in_window"] = struct{}{}
	}
	if configurationErrorUsableSourcePresent && len(configurationErrorEvidence) == 0 {
		missing["configuration_error_log_in_window"] = struct{}{}
	}
	if memoryUsableSourcePresent && len(memoryEvidence) == 0 {
		missing["container_memory_growth_trend"] = struct{}{}
	}
	if independenceMismatch {
		missing["approved_independence_groups"] = struct{}{}
	}
	for _, templateID := range []string{hostCPUtemplateID, hostMemoryTemplateID, hostLoadTemplateID} {
		if !hostSourcePresent[templateID] {
			missing[hostMetricRequirement(templateID)] = struct{}{}
		} else if !hostUsableSourcePresent[templateID] {
			missing[hostMetricRequirement(templateID)+"_unavailable"] = struct{}{}
		} else if !hostTrendPresent[templateID] {
			missing[hostMetricRequirement(templateID)+"_trend"] = struct{}{}
		}
	}

	byService := make(map[string]*Candidate)
	completePairByService := make(map[string]bool)
	for _, latency := range latencyEvidence {
		for _, slowQuery := range slowQueryEvidence {
			serviceID := *latency.evidence.EntityID
			if serviceID != *slowQuery.evidence.EntityID {
				missing["same_service"] = struct{}{}
				continue
			}
			windowStart := maxTime(latency.evidence.ObservedStart, slowQuery.evidence.ObservedStart)
			windowEnd := minTime(latency.evidence.ObservedEnd, slowQuery.evidence.ObservedEnd)
			if windowEnd.Before(windowStart) {
				missing["overlapping_observation"] = struct{}{}
				continue
			}
			matched, rises := latency.matchSlowQueries(slowQuery.events, windowStart, windowEnd)
			if !matched {
				missing["slow_query_observation_pair"] = struct{}{}
				continue
			}
			candidate := byService[serviceID]
			if candidate == nil {
				candidate = &Candidate{
					EntityType: "SERVICE", RuleID: RuleSlowQueryLatency, FaultType: "DATABASE_PERFORMANCE", EntityID: serviceID,
					Confidence: ConfidenceMedium, SupportEvidenceIDs: []string{},
					ContradictEvidenceIDs: []string{}, MissingRequirements: []string{},
				}
				byService[serviceID] = candidate
			}
			candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, latency.evidence.ID, slowQuery.evidence.ID)
			candidate.latencyLogPairs = append(candidate.latencyLogPairs, latencyLogEvidencePair{
				rises:     rises,
				latencyID: latency.evidence.ID,
				logID:     slowQuery.evidence.ID,
				complete:  latency.complete && slowQuery.complete,
			})
			if len(rises) > 0 {
				candidate.latencyIncreaseEvidenceIDs = appendUnique(candidate.latencyIncreaseEvidenceIDs, latency.evidence.ID)
			}
			if latency.complete && slowQuery.complete {
				completePairByService[serviceID] = true
			}
		}
	}

	if len(byService) > 0 {
		delete(missing, "slow_query_observation_pair")
	}
	serviceIDs := make([]string, 0, len(byService))
	for id := range byService {
		serviceIDs = append(serviceIDs, id)
	}
	sort.Strings(serviceIDs)
	for _, id := range serviceIDs {
		candidate := byService[id]
		if !completePairByService[id] {
			candidate.Confidence = ConfidenceLow
			candidate.MissingRequirements = append(candidate.MissingRequirements, "complete_source_evidence")
		}
		sort.Strings(candidate.SupportEvidenceIDs)
		sort.Strings(candidate.MissingRequirements)
		result.Candidates = append(result.Candidates, *candidate)
	}

	memoryByService := make(map[string]*Candidate)
	completeMemoryByService := make(map[string]bool)
	for _, memory := range memoryEvidence {
		serviceID := *memory.evidence.EntityID
		candidate := memoryByService[serviceID]
		if candidate == nil {
			candidate = &Candidate{
				EntityType: "SERVICE", RuleID: RuleContainerMemoryGrowth, FaultType: "CONTAINER_MEMORY_GROWTH_SIGNAL",
				EntityID: serviceID, Confidence: ConfidenceLow,
				SupportEvidenceIDs: []string{}, ContradictEvidenceIDs: []string{},
				MissingRequirements: []string{"independent_memory_corroboration", "memory_leak_causality_unproven"},
			}
			memoryByService[serviceID] = candidate
		}
		candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, memory.evidence.ID)
		if memory.complete {
			completeMemoryByService[serviceID] = true
		}
	}
	memoryServiceIDs := make([]string, 0, len(memoryByService))
	for id := range memoryByService {
		memoryServiceIDs = append(memoryServiceIDs, id)
	}
	sort.Strings(memoryServiceIDs)
	for _, id := range memoryServiceIDs {
		candidate := memoryByService[id]
		if !completeMemoryByService[id] {
			candidate.MissingRequirements = append(candidate.MissingRequirements, "complete_memory_source_evidence")
		}
		sort.Strings(candidate.SupportEvidenceIDs)
		sort.Strings(candidate.MissingRequirements)
		result.Candidates = append(result.Candidates, *candidate)
	}
	serviceDeployments := scopedDeployments(input.Evidence, input.Scope)
	runtimeMemoryCandidates := make(map[string]*Candidate)
	for _, memory := range runtimeMemoryEvidence {
		metadata, _, err := registeredTemplate(memory.evidence)
		if err != nil {
			return AnalysisResult{}, err
		}
		if metadata.Runtime != "docker-compose" || metadata.HostID != *memory.evidence.EntityID || metadata.MappingVersion < 1 || metadata.Service == "" || metadata.UnderlyingSource != "PROMETHEUS" {
			continue
		}
		var summary runtimeSummary
		if err := json.Unmarshal(memory.evidence.ValueSummary, &summary); err != nil {
			return AnalysisResult{}, fmt.Errorf("%w: decode runtime container memory Evidence", ErrInvalidInput)
		}
		observations, err := findRuntimeContainerMemoryTrends(memory.evidence, metadata, summary)
		if err != nil {
			return AnalysisResult{}, err
		}
		hostMemory := alignedHostMetric(memory.evidence, metadata, comparisonMetrics, hostMemoryTemplateID)
		peerRuntime, controls := peerRuntimeByContainer(memory.evidence, metadata, comparisonMetrics)
		releases := attachPeerReadiness(peerRuntime, memory.evidence, metadata, summary, input.Scope, instances.readiness)
		crossRelease := releaseGrowthByContainer(observations, summary, releases)
		var deployments *releaseDeployments
		var isolatedLabel string
		if len(comparisonMetrics[metadata]) == 1 && allowsMemoryTiming(memory.evidence.Completeness, summary) && explicitMemorySampleValues(memory.evidence) {
			deployments = matchedReleaseDeployments(serviceDeployments, releases, memory.evidence.ObservedStart)
			if deployments != nil {
				isolatedLabel = deployments.isolatedLabel(observations, releases, peerRuntime, controls)
			}
		}
		var hostControlIDs []string
		if isolatedLabel != "" {
			hostControlIDs = hostMemory.controlEvidenceIDs(memory.evidence, metadata, comparisonMetrics)
		}
		byContainer := make(map[string]runtimeMemoryObservation, len(observations))
		for _, observation := range observations {
			byContainer[observation.Observation.EntityID] = observation
		}
		for _, observation := range observations {
			if !observation.Increasing {
				continue
			}
			comparison := PeerMemorySnapshot{EvidenceID: memory.evidence.ID,
				CrossReleaseGrowth:   crossRelease[observation.Observation.EntityID],
				HostMemoryComparison: hostMemory.compare(observation),
				ObservedStart:        memory.evidence.ObservedStart, ObservedEnd: memory.evidence.ObservedEnd,
				ObservedContainerIDs: []string{}, IncreasingContainerIDs: []string{},
				NoIncreasingTrendContainerIDs: []string{}, UnavailableContainerIDs: []string{},
				ConcurrentGrowth: []ConcurrentMemoryGrowth{}}
			growth := &comparison.CrossReleaseGrowth
			if deployments != nil && growth.AllLabelsConcurrent != nil {
				if *growth.AllLabelsConcurrent {
					growth.DeploymentEvidenceIDs = deployments.ids
				} else if isolatedLabel != "" && releases.byContainer[observation.Observation.EntityID] == isolatedLabel {
					growth.DeploymentEvidenceIDs = deployments.ids
					growth.TargetLabelDeploymentEvidenceID = deployments.byLabel[isolatedLabel].ID
					growth.ControlMetricEvidenceIDs = uniqueSorted([]string{controls.startID, controls.oomID})
				}
			}
			for peerID, links := range observation.PeerLinks {
				peer, exists := byContainer[peerID]
				if !exists || !observation.CompleteGrid || !peer.CompleteGrid ||
					links != 1 || peer.PeerLinks[observation.Observation.EntityID] != 1 {
					comparison.UnavailableContainerIDs = append(comparison.UnavailableContainerIDs, peerID)
					continue
				}
				comparison.ObservedContainerIDs = append(comparison.ObservedContainerIDs, peerID)
				if peer.Increasing {
					comparison.IncreasingContainerIDs = append(comparison.IncreasingContainerIDs, peerID)
					if growth, ok := firstConcurrentGrowth(observation.Observation, peer.Observation); ok {
						comparison.ConcurrentGrowth = append(comparison.ConcurrentGrowth, growth)
					}
				} else {
					comparison.NoIncreasingTrendContainerIDs = append(comparison.NoIncreasingTrendContainerIDs, peerID)
				}
			}
			sort.Strings(comparison.ObservedContainerIDs)
			comparison.PeerRuntime = make([]PeerRuntime, 0, len(comparison.ObservedContainerIDs))
			for _, id := range comparison.ObservedContainerIDs {
				check := peerRuntime[id]
				check.ContainerID = id
				check.SampledControl = assessPeerControl(byContainer[id], check, releases.byContainer[observation.Observation.EntityID], releases.byContainer[id])
				comparison.PeerRuntime = append(comparison.PeerRuntime, check)
			}
			sort.Strings(comparison.IncreasingContainerIDs)
			sort.Strings(comparison.NoIncreasingTrendContainerIDs)
			sort.Strings(comparison.UnavailableContainerIDs)
			sort.Slice(comparison.ConcurrentGrowth, func(i, j int) bool {
				return comparison.ConcurrentGrowth[i].ContainerID < comparison.ConcurrentGrowth[j].ContainerID
			})
			key := fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s", metadata.HostID, metadata.Service, metadata.Environment, metadata.MappingVersion, observation.Observation.EntityID)
			candidate := runtimeMemoryCandidates[key]
			if candidate == nil {
				candidate = &Candidate{
					EntityType: "CONTAINER", RuleID: RuleContainerMemoryGrowth, FaultType: "CONTAINER_MEMORY_GROWTH_SIGNAL",
					EntityID: observation.Observation.EntityID, Confidence: ConfidenceLow,
					SupportEvidenceIDs: []string{}, ContradictEvidenceIDs: []string{},
					MissingRequirements: []string{"memory_leak_causality_unproven", "peer_health_not_established"},
					PeerComparison:      &PeerMemoryComparison{Snapshots: []PeerMemorySnapshot{}},
				}
				runtimeMemoryCandidates[key] = candidate
			}
			if len(hostControlIDs) > 0 && len(growth.ControlMetricEvidenceIDs) > 0 {
				candidate.memoryHostMetricIDs = hostControlIDs
			}
			candidate.memoryRestartWitnesses = append(candidate.memoryRestartWitnesses,
				findMemoryRestartWitnesses(memory, metadata, observation.Observation, containerStartChanges, containerRestartEvents)...)
			candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, memory.evidence.ID)
			if !memory.complete {
				candidate.MissingRequirements = appendUnique(candidate.MissingRequirements, "complete_memory_source_evidence")
			}
			if len(observation.PeerLinks) == 0 || len(comparison.UnavailableContainerIDs) > 0 {
				candidate.MissingRequirements = appendUnique(candidate.MissingRequirements, "healthy_peer_evidence_unavailable")
			}
			candidate.PeerComparison.Snapshots = append(candidate.PeerComparison.Snapshots, comparison)
		}
	}
	runtimeMemoryCandidateKeys := make([]string, 0, len(runtimeMemoryCandidates))
	for key := range runtimeMemoryCandidates {
		runtimeMemoryCandidateKeys = append(runtimeMemoryCandidateKeys, key)
	}
	sort.Strings(runtimeMemoryCandidateKeys)
	for _, key := range runtimeMemoryCandidateKeys {
		candidate := runtimeMemoryCandidates[key]
		sort.Strings(candidate.SupportEvidenceIDs)
		sort.Strings(candidate.MissingRequirements)
		sort.Slice(candidate.PeerComparison.Snapshots, func(left, right int) bool {
			if candidate.PeerComparison.Snapshots[left].ObservedStart.Equal(candidate.PeerComparison.Snapshots[right].ObservedStart) {
				if candidate.PeerComparison.Snapshots[left].ObservedEnd.Equal(candidate.PeerComparison.Snapshots[right].ObservedEnd) {
					return candidate.PeerComparison.Snapshots[left].EvidenceID < candidate.PeerComparison.Snapshots[right].EvidenceID
				}
				return candidate.PeerComparison.Snapshots[left].ObservedEnd.Before(candidate.PeerComparison.Snapshots[right].ObservedEnd)
			}
			return candidate.PeerComparison.Snapshots[left].ObservedStart.Before(candidate.PeerComparison.Snapshots[right].ObservedStart)
		})
		result.Candidates = append(result.Candidates, *candidate)
	}

	hostIDs := make([]string, 0, len(hostTrendByHost))
	for hostID := range hostTrendByHost {
		hostIDs = append(hostIDs, hostID)
	}
	sort.Strings(hostIDs)
	for _, hostID := range hostIDs {
		scopes := make([]hostResourceScope, 0, len(hostTrendByHost[hostID]))
		for scope := range hostTrendByHost[hostID] {
			scopes = append(scopes, scope)
		}
		sort.Slice(scopes, func(left, right int) bool { return hostResourceScopeLess(scopes[left], scopes[right]) })
		var selected *hostResourceWitness
		hostMissing := make(map[string]struct{})
		for _, scope := range scopes {
			if hostIndependenceMismatch[hostID][scope] {
				continue
			}
			selection := selectHostResourceWitness(hostTrendByHost[hostID][scope])
			for _, requirement := range selection.missing {
				hostMissing[requirement] = struct{}{}
			}
			if selection.witness != nil {
				if selected == nil || hostResourceWitnessLess(*selection.witness, *selected) {
					selected = selection.witness
				}
			}
		}
		if selected == nil {
			for requirement := range hostMissing {
				missing[requirement] = struct{}{}
			}
			continue
		}
		candidate := &Candidate{
			EntityType: "HOST", RuleID: RuleHostResourcePressure, FaultType: "HOST_RESOURCE_PRESSURE_SIGNAL", EntityID: hostID, Confidence: ConfidenceLow,
			SupportEvidenceIDs: []string{}, ContradictEvidenceIDs: []string{},
			HostPressureWindow:  &selected.window,
			MissingRequirements: []string{"independent_resource_corroboration", "host_pressure_causality_unproven"},
		}
		for _, item := range selected.items {
			candidate.SupportEvidenceIDs = append(candidate.SupportEvidenceIDs, item.evidence.ID)
			if !item.complete {
				candidate.MissingRequirements = append(candidate.MissingRequirements, "complete_host_resource_evidence")
			}
		}
		sort.Strings(candidate.SupportEvidenceIDs)
		sort.Strings(candidate.MissingRequirements)
		result.Candidates = append(result.Candidates, *candidate)
	}

	configurationByService := make(map[string]*Candidate)
	completeConfigurationByService := make(map[string]bool)
	for _, configurationError := range configurationErrorEvidence {
		serviceID := *configurationError.evidence.EntityID
		candidate := configurationByService[serviceID]
		if candidate == nil {
			candidate = &Candidate{
				EntityType: "SERVICE", RuleID: RuleConfigurationErrorSignal, FaultType: "CONFIGURATION_ERROR_LOG_SIGNAL",
				EntityID: serviceID, Confidence: ConfidenceLow,
				SupportEvidenceIDs: []string{}, ContradictEvidenceIDs: []string{},
				MissingRequirements: []string{"independent_configuration_corroboration", "configuration_error_causality_unproven"},
			}
			configurationByService[serviceID] = candidate
		}
		candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, configurationError.evidence.ID)
		if configurationError.complete {
			completeConfigurationByService[serviceID] = true
		}
	}
	configurationServiceIDs := make([]string, 0, len(configurationByService))
	for id := range configurationByService {
		configurationServiceIDs = append(configurationServiceIDs, id)
	}
	sort.Strings(configurationServiceIDs)
	for _, id := range configurationServiceIDs {
		candidate := configurationByService[id]
		if !completeConfigurationByService[id] {
			candidate.MissingRequirements = append(candidate.MissingRequirements, "complete_configuration_log_evidence")
		}
		sort.Strings(candidate.SupportEvidenceIDs)
		sort.Strings(candidate.MissingRequirements)
		result.Candidates = append(result.Candidates, *candidate)
	}
	restartCandidates := make(map[containerRestartIdentity]*Candidate)
	for _, change := range containerStartChanges {
		for _, event := range containerRestartEvents {
			windowStart := maxTime(change.observedStart, event.observedStart)
			windowEnd := minTime(change.observedEnd, event.observedEnd)
			if event.scope != change.scope || windowEnd.Before(windowStart) ||
				change.at.Before(windowStart) || change.at.After(windowEnd) || event.at.Before(windowStart) || event.at.After(windowEnd) ||
				event.at.Before(change.at.Add(-containerRestartCorrelation)) || event.at.After(change.at.Add(containerRestartCorrelation)) {
				continue
			}
			identity := containerRestartIdentity{hostID: change.scope.hostID, containerID: change.scope.containerID}
			candidate := restartCandidates[identity]
			if candidate == nil {
				candidate = &Candidate{
					EntityType: "CONTAINER", RuleID: RuleContainerRestartSignal, FaultType: "CONTAINER_RESTART_SIGNAL",
					EntityID: change.scope.containerID, Confidence: ConfidenceLow,
					SupportEvidenceIDs: []string{}, ContradictEvidenceIDs: []string{},
					MissingRequirements: []string{"independent_restart_corroboration", "lifecycle_log_unverified", "restart_causality_unproven"},
				}
				restartCandidates[identity] = candidate
			}
			candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, change.evidenceID, event.evidenceID)
			if !change.complete {
				candidate.MissingRequirements = appendUnique(candidate.MissingRequirements, "complete_start_time_evidence")
			}
		}
	}
	for _, candidate := range restartCandidates {
		sort.Strings(candidate.SupportEvidenceIDs)
		sort.Strings(candidate.MissingRequirements)
		result.Candidates = append(result.Candidates, *candidate)
	}

	if version == RuleSetVersion || version == diskRuleSetVersion {
		if disk, gap := diskPressure(input); disk != nil {
			result.Candidates = append(result.Candidates, *disk)
		} else if gap != "" {
			missing[gap] = struct{}{}
		}
	}
	sort.Slice(result.Candidates, func(left, right int) bool {
		if result.Candidates[left].RuleID == result.Candidates[right].RuleID {
			return result.Candidates[left].EntityID < result.Candidates[right].EntityID
		}
		return result.Candidates[left].RuleID < result.Candidates[right].RuleID
	})
	// Resolve service-level code alternatives before any host proof, regardless
	// of the candidate presentation order.
	var alternatives hostCodeAlternatives
	for i := range result.Candidates {
		c := &result.Candidates[i]
		if c.FaultType != ProofFaultConfiguration && c.FaultType != ProofFaultSlowSQL {
			continue
		}
		if err := attachCandidateProof(c, input, serviceLatencyEvidence, serviceDeployments, instances, comparisonMetrics, hostCodeAlternatives{}, version); err != nil {
			return AnalysisResult{}, err
		}
		if input.Scope == nil || c.EntityID != input.Scope.ServiceID {
			continue
		}
		alternatives.serviceSignal = true
		if c.Confidence != ConfidenceHigh {
			continue
		}
		if c.FaultType == ProofFaultConfiguration {
			alternatives.configuration = c
		} else {
			alternatives.query = c
		}
	}
	for index := range result.Candidates {
		if result.Candidates[index].Proof != nil {
			continue
		}
		if err := attachCandidateProof(&result.Candidates[index], input, serviceLatencyEvidence, serviceDeployments, instances, comparisonMetrics, alternatives, version); err != nil {
			return AnalysisResult{}, err
		}
	}
	slices.SortFunc(result.InputEvidence, func(a, b InputEvidence) int {
		return strings.Compare(a.EvidenceID, b.EvidenceID)
	})
	result.MissingRequirements = sortedKeys(missing)
	if len(result.Candidates) > 0 {
		result.Status = StatusCandidatesFound
	}
	return result, nil
}

func attachCandidateProof(candidate *Candidate, input AnalysisInput, serviceLatencyEvidence []observedLatency,
	serviceDeployments []Evidence, instances instanceMetrics, comparisonMetrics map[queryMetadata][]Evidence, alternatives hostCodeAlternatives, version string) error {
	evidence, scope, investigationID := input.Evidence, input.Scope, input.InvestigationID
	policy, supported := LookupProofPolicy(candidate.FaultType)
	if !supported {
		return nil
	}

	evidenceByID := make(map[string]Evidence, len(evidence))
	for _, item := range evidence {
		evidenceByID[item.ID] = item
	}
	proofInput := ProofEvaluationInput{
		InvestigationID: investigationID,
		FaultType:       candidate.FaultType,
		TemporalAligned: true,
		ScopeAligned:    true,
		Evidence:        []ProofEvidence{},
		Assessments:     []ProofAssessment{},
	}
	proofEvidenceSeen := make(map[string]struct{}, len(candidate.SupportEvidenceIDs))
	var configurationChangeIDs, configurationControlIDs []string
	if candidate.FaultType == ProofFaultConfiguration {
		var err error
		configurationChangeIDs, err = matchingConfigurationChangeProofEvidenceIDs(*candidate, evidenceByID, investigationID)
		if err != nil {
			return err
		}
		configurationControlIDs = configurationDependencyEvidenceIDs(candidate.EntityID, configurationChangeIDs, evidenceByID, scope, investigationID)
	}
	var memoryControlIDs []string
	var unverifiedControl bool
	var deployment *memoryDeploymentWitness
	var oom *memoryOOMWitness
	var memoryTrafficIDs, memoryEventIDs, releaseCounterIDs, releaseSupportIDs []string
	if candidate.FaultType == ProofFaultMemoryLeak {
		memoryEventIDs = memoryRestartProofEvidenceIDs(candidate.memoryRestartWitnesses)
		if candidate.PeerComparison != nil && len(candidate.PeerComparison.Snapshots) == 1 {
			snapshot := candidate.PeerComparison.Snapshots[0]
			releaseSupportIDs, releaseCounterIDs = snapshot.releaseIsolationEvidence()
			if len(releaseSupportIDs) > 0 {
				memoryControlIDs, unverifiedControl = snapshot.hostControlEvidence(candidate.memoryHostMetricIDs, evidenceByID)
			}
		}
		if timeline := findMemoryTimeline(*candidate, evidenceByID, scope, investigationID); timeline != nil {
			if len(releaseSupportIDs) > 0 {
				growth := candidate.PeerComparison.Snapshots[0].CrossReleaseGrowth
				deployment = timeline.rolloutWitness(evidenceByID[growth.TargetLabelDeploymentEvidenceID], growth.ReadinessEvidenceID)
			} else {
				deployment = timeline.deploymentWitness(serviceDeployments)
			}
			if deployment != nil && deployment.status == ProofStatusSatisfied {
				memoryTrafficIDs = memoryTrafficProofEvidenceIDs(deployment, evidenceByID, *scope)
			}
			// A start record used as release counterevidence cannot also support
			// the OOM assessment. Preserve the existing restart path and its IDs.
			if len(memoryEventIDs) == 0 && (deployment == nil || deployment.status != ProofStatusContradicted) {
				oom = timeline.oomWitness()
				if oom != nil {
					memoryEventIDs = oom.evidenceIDs
				}
			}
		}
	}
	var host hostRuntimeProof
	if candidate.FaultType == ProofFaultRuntimeResource {
		host = hostRuntimeEvidence(*candidate, evidenceByID, comparisonMetrics, scope, investigationID, instances, serviceDeployments, alternatives)
		candidate.HostCodeConflict = host.codeConflict
		candidate.HostRedeployment = host.redeployment
		proofInput.ConflictingCandidates = host.codeConflict != nil
		candidate.HostClockConflict = host.serviceClock
		candidate.HostClockAlignment = host.alignment
		candidate.HostDeploymentTiming = host.timing
		candidate.HostRestartSignals = host.restarts
		candidate.HostOOMWindows = host.windows
		candidate.HostReadinessComparison = host.comparison
		candidate.HostRequestFailure = host.requestFailure
		candidate.HostHeapGrowth = host.heap
	}
	var correlatedIDs []string
	var sqlChecks slowQueryChecks
	if candidate.FaultType == ProofFaultSlowSQL {
		correlatedIDs = slowSQLCorrelatedLatencyProofEvidenceIDs(*candidate, evidenceByID, serviceLatencyEvidence)
		sqlChecks = checkSlowQueryRises(*candidate, correlatedIDs, evidenceByID, comparisonMetrics, serviceDeployments, instances, scope)
	}
	for _, id := range append(append([]string(nil), policy.MinimumObligationIDs...), policy.HighConfidenceObligationIDs...) {
		var proofIDs []string
		status := ProofStatusSatisfied
		if isMinimumProofObligation(policy, id) {
			proofIDs = candidateMinimumProofEvidenceIDs(*candidate, id, evidenceByID, policy.ExpectedSourceFamilies[id])
		} else if candidate.FaultType == ProofFaultConfiguration && id == "configuration_key_identified" {
			var err error
			proofIDs, err = configurationKeyProofEvidenceIDs(*candidate, evidenceByID)
			if err != nil {
				return err
			}
		} else if candidate.FaultType == ProofFaultConfiguration && id == "matching_configuration_change" {
			proofIDs = configurationChangeIDs
		} else if candidate.FaultType == ProofFaultConfiguration && id == "dependency_network_alternatives_checked" {
			proofIDs = configurationControlIDs
		} else if candidate.FaultType == ProofFaultSlowSQL && id == "database_query_latency_increased" {
			proofIDs = slowSQLLatencyIncreaseProofEvidenceIDs(*candidate, evidenceByID)
		} else if candidate.FaultType == ProofFaultSlowSQL && id == "service_and_query_latency_rise_correlated" {
			proofIDs = correlatedIDs
			candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, proofIDs...)
			sort.Strings(candidate.SupportEvidenceIDs)
		}
		if version == RuleSetVersion && id == "same_container_memory_growth" && len(proofIDs) == 1 && scope != nil && scope.InvestigationID == investigationID {
			if ids := retainedMemoryWitness(candidate.EntityID, evidenceByID[proofIDs[0]], evidenceByID, *scope); len(ids) > 0 {
				candidate.refinement = mechanismRefinement{RetainedMemoryMechanism, ids}
				proofIDs = ids
				candidate.SupportEvidenceIDs = uniqueSorted(append(candidate.SupportEvidenceIDs, ids...))
			}
		}
		if candidate.FaultType == ProofFaultDiskCapacity && id == "zero_available_bytes" && candidate.diskZeroEvidenceID != "" {
			proofIDs = []string{candidate.diskZeroEvidenceID}
		}
		if candidate.FaultType == ProofFaultRuntimeResource && !isMinimumProofObligation(policy, id) {
			status, proofIDs = host.assessment(id)
		}
		if id == "dependency_probes_ready" && sqlChecks.probeID != "" {
			status, proofIDs = sqlChecks.probeStatus, []string{sqlChecks.probeID}
			if status == ProofStatusSatisfied {
				candidate.SupportEvidenceIDs = uniqueSorted(append(candidate.SupportEvidenceIDs, sqlChecks.probeID))
			}
		}
		if id == "relevant_deployment_change" && len(sqlChecks.changeIDs) > 0 {
			proofIDs = sqlChecks.changeIDs
			candidate.SupportEvidenceIDs = uniqueSorted(append(candidate.SupportEvidenceIDs, proofIDs...))
		}
		if id == "resource_and_traffic_alternatives_checked" {
			if len(sqlChecks.counterIDs) > 0 {
				status, proofIDs = ProofStatusContradicted, sqlChecks.counterIDs
			} else if len(sqlChecks.controlIDs) > 0 {
				proofIDs = sqlChecks.controlIDs
				candidate.SupportEvidenceIDs = uniqueSorted(append(candidate.SupportEvidenceIDs, proofIDs...))
			}
		}
		if deployment != nil && id == "growth_started_after_deployment" {
			status, proofIDs = deployment.status, deployment.evidenceIDs
			if status == ProofStatusSatisfied {
				candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, proofIDs...)
				sort.Strings(candidate.SupportEvidenceIDs)
			}
		}
		if id == "growth_isolated_to_one_release_label" {
			if len(releaseCounterIDs) > 0 {
				status, proofIDs = ProofStatusContradicted, releaseCounterIDs
			} else if len(releaseSupportIDs) > 0 {
				proofIDs = releaseSupportIDs
				candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, proofIDs...)
				sort.Strings(candidate.SupportEvidenceIDs)
			}
		}
		if id == "healthy_peer_or_host_comparison" && len(memoryControlIDs) > 0 {
			proofIDs = memoryControlIDs
			candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, proofIDs...)
			sort.Strings(candidate.SupportEvidenceIDs)
		}
		if candidate.FaultType == ProofFaultMemoryLeak && id == "oom_or_restart_after_growth" {
			proofIDs = memoryEventIDs
			candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, proofIDs...)
			sort.Strings(candidate.SupportEvidenceIDs)
		}
		if candidate.FaultType == ProofFaultMemoryLeak && id == "traffic_spike_checked" {
			proofIDs = memoryTrafficIDs
			candidate.SupportEvidenceIDs = appendUnique(candidate.SupportEvidenceIDs, proofIDs...)
			sort.Strings(candidate.SupportEvidenceIDs)
		}
		if len(proofIDs) == 0 {
			status = ProofStatusMissing
		} else {
			for _, evidenceID := range proofIDs {
				item, exists := evidenceByID[evidenceID]
				if !exists {
					return fmt.Errorf("%w: candidate references unknown proof Evidence", ErrInvalidInput)
				}
				if _, seen := proofEvidenceSeen[item.ID]; !seen {
					proofInput.Evidence = append(proofInput.Evidence, ProofEvidence{
						ID: item.ID, InvestigationID: item.InvestigationID, SourceType: item.SourceType,
						IndependenceGroup: item.IndependenceGroup, Completeness: item.Completeness,
					})
					proofEvidenceSeen[item.ID] = struct{}{}
				}
			}
		}
		proofInput.Assessments = append(proofInput.Assessments, ProofAssessment{
			ObligationID: id, Status: status, EvidenceIDs: proofIDs,
		})
	}
	proof, err := EvaluateProofs(proofInput)
	if err != nil {
		return err
	}
	proof.PolicyVersion = PolicyForRuleSet(version)
	if candidate.FaultType == ProofFaultDiskCapacity {
		proof.Explanation += " Available bytes on app-data were at most 1% of capacity at the last three samples. Two services reported ENOSPC during that interval. Check quotas and inodes separately. This does not establish deployment causality."
	}
	if len(host.eventIDs) > 0 {
		candidate.SupportEvidenceIDs = slices.Clone(proof.SupportEvidenceIDs)
	}
	if len(host.restarts) > 0 {
		candidate.MissingRequirements = appendUnique(candidate.MissingRequirements, "lifecycle_log_unverified")
		proof.Reasons = append(proof.Reasons, "host_pressure_followed_by_restart_signal")
		proof.Explanation += " Mapped container memory grew at the three host pressure samples. The next sample reported a new start time with a matching unverified log. This does not confirm a restart, resource exhaustion or causality."
	}
	if len(candidate.HostOOMWindows) > 0 {
		proof.Reasons = append(proof.Reasons, "host_pressure_followed_by_oom_window")
		proof.Explanation += " Mapped container memory grew at the three host pressure samples before a positive five-minute OOM estimate. The metrics share one source. Exact event times, counts and causality remain unknown."
		if host.comparison != nil {
			host.explain(&proof)
		}
	}
	if host.heap != nil {
		candidate.MissingRequirements = slices.DeleteFunc(candidate.MissingRequirements, func(gap string) bool { return gap == "independent_resource_corroboration" })
		proof.Reasons = append(proof.Reasons, "mapped_heap_growth")
		proof.Explanation += " Application logs independently show rising Go heap object bytes in the mapped container during host pressure. These samples do not establish a leak or explain the OOM estimate."
	}
	if host.timing != nil {
		host.timing.explain(&proof)
	}
	if host.redeployment != nil {
		proof.Reasons = append(proof.Reasons, "same_release_redeployed")
		proof.Explanation += " Two successive recorded deployments used the same release, commit and image digest, with matching GitHub snapshots. This weighs against a new code change in the second deployment. It cannot verify running images, exclude existing defects or establish deployment causality."
	}
	if host.codeConflict != nil && host.codeConflict.RuleID == RuleSlowQueryLatency {
		proof.Reasons = append(proof.Reasons, "competing_deployed_query_change")
		proof.Explanation += " On the mapped container, a slow query matched a deployed SQL change. Service and database latency rose while host controls held through the first pressure sample. Later pressure and the OOM estimate cannot explain the earlier rise or establish its cause."
	} else if host.codeConflict != nil {
		proof.Reasons = append(proof.Reasons, "competing_deployed_configuration_change")
		proof.Explanation += " A high-confidence configuration candidate links repeated errors on the same mapped container during pressure to a deployed configuration change. The resource observations remain valid but cannot identify the cause of the failure."
	}
	if host.alignment != nil {
		proof.Reasons = append(proof.Reasons, "sampled_host_clock_alignment")
		proof.Explanation += " Across mapped instances the sampled application-to-scrape differences and zero spanned less than 15 seconds. Shifting log times within these bounds preserved heap order, pressure intervals and any cited HTTP failure window. This cannot establish clock synchronization between samples or rule out a code change."
	}
	if host.serviceClock != nil {
		proof.Reasons = append(proof.Reasons, "service_clock_difference_out_of_bounds")
		proof.Explanation += " A mapped application timestamp differed from its Prometheus scrape by more than five minutes. Readiness and request comparisons were withheld. This difference includes collection delay and cannot identify which clock is wrong."
	}
	if host.clockConflictID != "" {
		proof.Reasons = append(proof.Reasons, "runtime_log_timestamp_out_of_bounds")
		proof.Explanation += " A mapped container log timestamp falls outside the host query window by more than the Loki tolerance. This conflicts with cross-source timing but does not establish clock drift or a restart."
	}
	if candidate.FaultType == ProofFaultRuntimeResource {
		sort.Strings(proof.Reasons)
	}
	if candidate.FaultType == ProofFaultConfiguration {
		candidate.SupportEvidenceIDs = uniqueSorted(append(candidate.SupportEvidenceIDs, proof.SupportEvidenceIDs...))
		if len(configurationControlIDs) > 0 {
			candidate.MissingRequirements = slices.DeleteFunc(candidate.MissingRequirements, func(gap string) bool {
				return gap == "independent_configuration_corroboration"
			})
			proof.Reasons = append(proof.Reasons, "configuration_dependency_probes_ready")
			sort.Strings(proof.Reasons)
			proof.Explanation += " The sampled dependency probes passed and the general error log contained only the same repeated configuration error. Transient or unmonitored failures remain possible. This does not establish causality."
		}
	}
	switch sqlChecks.probeStatus {
	case ProofStatusSatisfied:
		proof.Reasons = append(proof.Reasons, "slow_query_dependency_probes_ready")
		sort.Strings(proof.Reasons)
		proof.Explanation += " Dependency probes on the instances that logged slow queries passed at all three samples of each matched latency rise. Failures between samples remain possible."
	case ProofStatusContradicted:
		proof.Reasons = append(proof.Reasons, "slow_query_dependency_probe_failed")
		sort.Strings(proof.Reasons)
		proof.Explanation += " A dependency probe failed at the slow query time or probes failed on both sides of it on the same instance. This does not identify the failing dependency or establish causality."
	}
	if len(sqlChecks.changeIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "deployed_query_change_matched")
		sort.Strings(proof.Reasons)
		proof.Explanation += " The slow query fingerprint matches a changed SQL file in the commit deployed before the latency rise. The logged release matches the deployment. This links the query to a change without establishing causality."
	}
	if len(sqlChecks.controlIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "sampled_slow_query_resource_controls")
		sort.Strings(proof.Reasons)
		proof.Explanation += " During the matched rise, request rate, host load and database pressure stayed within the control limits. No new pool, lock or I/O waits were observed. Sampling cannot exclude transient contention or prove deployment causality."
	}
	if len(sqlChecks.cpuPressureIDs) > 0 || len(sqlChecks.ioPressureIDs) > 0 {
		if len(sqlChecks.cpuPressureIDs) > 0 {
			proof.Reasons = append(proof.Reasons, "concurrent_database_cpu_pressure")
			proof.Explanation += " Database container CPU pressure reached at least 10% at all three samples of a matched latency rise."
		}
		if len(sqlChecks.ioPressureIDs) > 0 {
			proof.Reasons = append(proof.Reasons, "concurrent_database_io_pressure")
			proof.Explanation += " Database container I/O pressure reached at least 10% at all three samples of a matched latency rise."
		}
		sort.Strings(proof.Reasons)
		proof.Explanation += " These container-wide observations include other work and cannot identify the stalled query or establish causality."
	}
	if len(sqlChecks.ioIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "concurrent_database_io_waits")
		sort.Strings(proof.Reasons)
		proof.Explanation += " PostgreSQL I/O waits were observed in both intervals of the latency rise on connections used by the instance that logged the slow query. These samples do not identify the waiting query or establish storage saturation."
	}
	if len(sqlChecks.lockIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "concurrent_database_lock_waits")
		sort.Strings(proof.Reasons)
		proof.Explanation += " PostgreSQL lock waits were observed in both intervals of the latency rise on connections used by the instance that logged the slow query. The counter cannot identify which query waited or establish causality."
	}
	if len(sqlChecks.poolIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "concurrent_database_pool_waits")
		sort.Strings(proof.Reasons)
		proof.Explanation += " Database connection pool waits increased in both intervals of the latency rise on the instance that logged the slow query. This does not establish that the logged query waited or that the database server was saturated."
	}
	if len(sqlChecks.hostIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "concurrent_host_resource_pressure")
		sort.Strings(proof.Reasons)
		proof.Explanation += " CPU usage and load rose while available memory fell on the host that logged the slow query. These changes coincided with rising service and database latency. They do not establish saturation or identify the database host."
	}
	if len(sqlChecks.trafficIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "concurrent_route_traffic_surge")
		sort.Strings(proof.Reasons)
		proof.Explanation += " The five-minute request rate at least doubled over three rising samples on a route whose latency rose alongside database latency. Increased load is a possible alternative. The query cannot be attributed to a specific request."
	}
	if deployment != nil && deployment.status == ProofStatusContradicted {
		proof.Reasons = append(proof.Reasons, "memory_growth_predates_deployment")
		sort.Strings(proof.Reasons)
		proof.Explanation += " Memory growth was already observable before deployment and continued across the release."
	}
	if deployment != nil && deployment.status == ProofStatusSatisfied && len(releaseSupportIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "growth_after_matched_rollout")
		sort.Strings(proof.Reasons)
		proof.Explanation += " The observed container started during the rollout matching its label. Memory held a flat baseline after completion, then rose through the end of the window."
	}
	if oom != nil {
		proof.Reasons = append(proof.Reasons, "oom_window_after_memory_growth")
		sort.Strings(proof.Reasons)
		proof.Explanation += fmt.Sprintf(" Memory growth preceded a positive OOM estimate for (%s, %s]. The exact event time and count remain unknown.", oom.windowStart.Format(time.RFC3339Nano), oom.evaluation.Format(time.RFC3339Nano))
	}
	if candidate.PeerComparison != nil {
		for _, snapshot := range candidate.PeerComparison.Snapshots {
			concurrent := snapshot.CrossReleaseGrowth.AllLabelsConcurrent
			if concurrent != nil && *concurrent {
				proof.Reasons = append(proof.Reasons, "memory_growth_across_release_labels")
				sort.Strings(proof.Reasons)
				proof.Explanation += " Memory grew concurrently across the observed release labels in at least one snapshot. Check shared causes before attributing growth to a deployment. Image versions remain unverified."
				break
			}
		}
	}
	if len(releaseCounterIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "concurrent_growth_across_deployed_releases")
		sort.Strings(proof.Reasons)
		proof.Explanation += " Each label matches a distinct successful deployment, commit and image digest. Each deployment finished by the start of the observation window. This weighs against growth isolated to one release."
	}
	if len(releaseSupportIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "growth_observed_on_one_release_label")
		sort.Strings(proof.Reasons)
		proof.Explanation += " Only one observed release label showed growth. Every sampled peer on other labels passed the control checks and had non-increasing memory. This does not establish continuous health, running image identity or deployment causality."
	}
	if unverifiedControl {
		proof.Reasons = append(proof.Reasons, "memory_control_scrape_timing_unverified")
		sort.Strings(proof.Reasons)
		proof.Explanation += " The sampled trends remain visible, but scrape freshness was not verified for every host, container and readiness metric. The comparison cannot support high confidence."
	} else if len(memoryControlIDs) > 0 {
		proof.Reasons = append(proof.Reasons, "sampled_host_and_peer_control")
		sort.Strings(proof.Reasons)
		proof.Explanation += " On the same host, available memory stayed positive and never fell, and neither CPU usage nor load rose between samples. This comparison does not establish spare capacity or prove a memory leak."
	}
	if version != previousRuleSetVersion {
		capQueryFailures(&proof, candidate, input.Scope, evidenceByID)
	}
	candidate.Confidence = proof.Confidence
	candidate.ContradictEvidenceIDs = proof.ContradictEvidenceIDs
	candidate.Proof = &proof
	if version == RuleSetVersion && scope != nil && scope.InvestigationID == investigationID && candidate.EntityType == "SERVICE" && candidate.EntityID == scope.ServiceID {
		candidate.refinement = changedMechanism(*candidate, evidenceByID, *scope)
	}
	return nil
}

type configurationGitHubQueryParameters struct {
	CommitSHA         string `json:"commit_sha"`
	DeploymentEventID string `json:"deployment_event_id"`
	DiffSHA256        string `json:"diff_sha256"`
}

type configurationDeploymentQueryParameters struct {
	DeploymentEventID string `json:"deployment_event_id"`
}

type configurationDeploymentSummary struct {
	CommitSHA         string   `json:"commit_sha"`
	Status            string   `json:"status"`
	SourceConsistency string   `json:"source_consistency"`
	SourceConflicts   []string `json:"source_conflicts"`
}

type configurationGitHubSummary struct {
	OmittedFiles          []string              `json:"omitted_files"`
	PullRequests          []json.RawMessage     `json:"pull_requests"`
	Diff                  *redact.UntrustedData `json:"diff"`
	Warnings              []string              `json:"warnings"`
	Partial               bool                  `json:"partial"`
	Truncated             bool                  `json:"truncated"`
	MissingPullRequest    bool                  `json:"missing_pull_request"`
	PullRequestsTruncated bool                  `json:"pull_requests_truncated"`
}

var configurationDiffAssignment = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_-]{0,127})[ \t]*(?:=|:)[ \t]*([A-Za-z0-9_./:@%-]*|\[REDACTED\])$`)
var configurationDiffYAMLAssignment = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_-]{0,127})[ \t]*:[ \t]+([A-Za-z_][A-Za-z0-9_./@%-]*|\[REDACTED\])$`)

// Keep TOML values canonical and bounded: simple basic strings, booleans and
// nonnegative decimal integers of at most 18 digits. Other syntax is unproven.
var configurationDiffTOMLAssignment = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_-]{0,127})[ \t]*=[ \t]*("[A-Za-z0-9_./:@% -]*"|true|false|0|[1-9][0-9]{0,17}|\[REDACTED\])$`)
var configurationDiffInitialHunk = regexp.MustCompile(`^@@ -[01](?:,[0-9]+)? \+[01](?:,[0-9]+)? @@`)
var configurationDiffFileMode = regexp.MustCompile(`^(?:(?:new file|deleted file|old|new) mode|index [0-9a-f]+\.\.[0-9a-f]+) ([0-7]{6})$`)

func matchingConfigurationChangeProofEvidenceIDs(candidate Candidate, evidenceByID map[string]Evidence, investigationID string) ([]string, error) {
	type configurationLogMatch struct {
		key        string
		evidenceID string
		timestamp  time.Time
	}
	logMatches := []configurationLogMatch{}
	for _, id := range candidate.SupportEvidenceIDs {
		item, exists := evidenceByID[id]
		if !exists || item.SourceType != "LOKI" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != candidate.EntityID ||
			item.InvestigationID != investigationID || item.Completeness != "COMPLETE" {
			continue
		}
		var logs lokiSummary
		if err := json.Unmarshal(item.ValueSummary, &logs); err != nil {
			return nil, fmt.Errorf("%w: decode configuration change log evidence", ErrInvalidInput)
		}
		for _, entry := range logs.Entries {
			if entry.OutsideTimeWindow || !inWindow(entry.Timestamp, item.ObservedStart, item.ObservedEnd) || entry.Line.Truncated ||
				entry.Line.Trust != "untrusted_data" || entry.Line.Source != "loki" {
				continue
			}
			match := configurationKeyError.FindStringSubmatch(entry.Line.Content)
			if len(match) == 0 {
				continue
			}
			key := strings.Trim(match[3], `"'`)
			logMatches = append(logMatches, configurationLogMatch{key: key, evidenceID: item.ID, timestamp: entry.Timestamp})
		}
	}
	if len(logMatches) == 0 {
		return nil, nil
	}

	deploymentsByID := make(map[string][]Evidence)
	for _, id := range sortedEvidenceIDs(evidenceByID) {
		item := evidenceByID[id]
		if item.SourceType != "DEPLOYMENT" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != candidate.EntityID ||
			item.InvestigationID != investigationID {
			continue
		}
		var params configurationDeploymentQueryParameters
		if err := json.Unmarshal(item.QueryParameters, &params); err != nil {
			return nil, fmt.Errorf("%w: decode deployment change metadata", ErrInvalidInput)
		}
		if !domain.IsID(params.DeploymentEventID) {
			continue
		}
		// Preserve incomplete and conflicting corrections in the same event group.
		// Filtering them here could make an obsolete snapshot appear unique.
		deploymentsByID[params.DeploymentEventID] = append(deploymentsByID[params.DeploymentEventID], item)
	}

	githubIDs := []string{}
	deploymentIDs := []string{}
	logIDs := []string{}
	for _, id := range sortedEvidenceIDs(evidenceByID) {
		item := evidenceByID[id]
		if item.SourceType != "GITHUB" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != candidate.EntityID ||
			item.InvestigationID != investigationID || item.Completeness != "COMPLETE" {
			continue
		}
		var params configurationGitHubQueryParameters
		var summary configurationGitHubSummary
		if err := json.Unmarshal(item.QueryParameters, &params); err != nil {
			return nil, fmt.Errorf("%w: decode GitHub change metadata", ErrInvalidInput)
		}
		if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
			return nil, fmt.Errorf("%w: decode GitHub change summary", ErrInvalidInput)
		}
		deployments := deploymentsByID[params.DeploymentEventID]
		if len(deployments) != 1 || !domain.IsID(params.DeploymentEventID) || item.IndependenceGroup != "deployment:"+params.DeploymentEventID ||
			!validCommitSHA(params.CommitSHA) || summary.Partial || summary.Truncated || summary.MissingPullRequest || summary.PullRequestsTruncated ||
			len(summary.PullRequests) == 0 || len(summary.Warnings) != 0 || len(summary.OmittedFiles) != 0 ||
			summary.Diff == nil || summary.Diff.Trust != "untrusted_data" || summary.Diff.Source != "github" || summary.Diff.Truncated ||
			summary.Diff.OriginalBytes <= 0 || !validDiffSHA256(params.DiffSHA256) {
			continue
		}
		deployment := deployments[0]
		var deploymentSummary configurationDeploymentSummary
		if err := json.Unmarshal(deployment.ValueSummary, &deploymentSummary); err != nil {
			return nil, fmt.Errorf("%w: decode deployment change summary", ErrInvalidInput)
		}
		if deployment.Completeness != "COMPLETE" || deployment.ObservedStart.After(deployment.ObservedEnd) ||
			deployment.IndependenceGroup != "deployment:"+params.DeploymentEventID ||
			deploymentSummary.Status != "SUCCEEDED" || deploymentSummary.SourceConsistency != "MATCHED" || len(deploymentSummary.SourceConflicts) != 0 ||
			!validCommitSHA(deploymentSummary.CommitSHA) || !strings.EqualFold(params.CommitSHA, deploymentSummary.CommitSHA) {
			continue
		}
		keys := configurationKeysFromUnifiedDiff(summary.Diff.Content)
		matchingLogIDs := []string{}
		for _, logMatch := range logMatches {
			if _, exists := keys[logMatch.key]; exists && !deployment.ObservedStart.After(logMatch.timestamp) {
				matchingLogIDs = append(matchingLogIDs, logMatch.evidenceID)
			}
		}
		if len(matchingLogIDs) == 0 {
			continue
		}
		githubIDs = append(githubIDs, item.ID)
		deploymentIDs = append(deploymentIDs, deployment.ID)
		logIDs = append(logIDs, matchingLogIDs...)
	}
	if len(githubIDs) == 0 {
		return nil, nil
	}
	return uniqueSorted(append(append(githubIDs, deploymentIDs...), logIDs...)), nil
}

func sortedEvidenceIDs(evidenceByID map[string]Evidence) []string {
	ids := make([]string, 0, len(evidenceByID))
	for id := range evidenceByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func validCommitSHA(value string) bool {
	if len(value) != 40 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// The connector hashes the raw response before redaction. The digest remains
// provenance metadata and cannot be compared with the safe persisted text.
func validDiffSHA256(expected string) bool {
	if len(expected) != 64 {
		return false
	}
	_, err := hex.DecodeString(expected)
	return err == nil
}

// A single initial hunk of flat scalars has a known scope. Unseen prefixes,
// sections and complex values cannot establish a bare configuration key.
func configurationKeysFromUnifiedDiff(diff string) map[string]struct{} {
	keys := map[string]struct{}{}
	keysByFile := map[string]map[string]struct{}{}
	nonRegularFiles := map[string]bool{}
	filename := ""
	inHunk, ambiguous, nonRegular := false, false, false
	added, removed := map[string]string{}, map[string]string{}
	oldKeyOccurrences, newKeyOccurrences := map[string]int{}, map[string]int{}
	collect := func() {
		if nonRegular {
			nonRegularFiles[filename] = true
		}
		if ambiguous || !inHunk || !supportedConfigurationDiffPath(filename) {
			return
		}
		if keysByFile[filename] == nil {
			keysByFile[filename] = map[string]struct{}{}
		}
		for key, value := range added {
			old, exists := removed[key]
			if value != redact.RedactedValue && old != redact.RedactedValue && (!exists || value != old) {
				keysByFile[filename][key] = struct{}{}
			}
		}
		for key, value := range removed {
			if _, exists := added[key]; !exists && value != redact.RedactedValue {
				keysByFile[filename][key] = struct{}{}
			}
		}
	}
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "diff --git ") {
			collect()
			filename = ""
			inHunk, ambiguous, nonRegular = false, false, false
			added, removed = map[string]string{}, map[string]string{}
			oldKeyOccurrences, newKeyOccurrences = map[string]int{}, map[string]int{}
			continue
		}
		if !inHunk {
			if mode := configurationDiffFileMode.FindStringSubmatch(line); len(mode) == 2 && mode[1] != "100644" && mode[1] != "100755" {
				ambiguous, nonRegular = true, true
			}
		}
		if !inHunk && strings.HasPrefix(line, "--- a/") {
			filename = strings.TrimPrefix(line, "--- a/")
			continue
		}
		if !inHunk && strings.HasPrefix(line, "+++ b/") {
			filename = strings.TrimPrefix(line, "+++ b/")
			continue
		}
		if strings.HasPrefix(line, "@@") {
			ambiguous = ambiguous || inHunk || !configurationDiffInitialHunk.MatchString(line)
			inHunk = true
			continue
		}
		if !inHunk || ambiguous || line == "" || strings.HasPrefix(line, "\\ No newline at end of file") {
			continue
		}
		if line[0] != '+' && line[0] != '-' && line[0] != ' ' {
			ambiguous = true
			continue
		}
		content := line[1:]
		if line[0] == ' ' {
			// An unchanged context line proves only that this local hunk contains
			// that line. The rest of the file may contain another occurrence of
			// the same key, so a partial hunk cannot establish a unique change.
			ambiguous = true
			continue
		}
		isTOML := strings.EqualFold(path.Ext(filename), ".toml")
		isYAML := isYAMLConfigurationDiffPath(filename)
		if strings.TrimSpace(content) == "" || strings.HasPrefix(content, "#") || (!isTOML && !isYAML && strings.HasPrefix(content, ";")) {
			continue
		}
		match := configurationDiffAssignment.FindStringSubmatch(content)
		if isYAML {
			match = configurationDiffYAMLAssignment.FindStringSubmatch(content)
			if len(match) == 3 {
				// Implicit scalars can have equivalent spellings and vary by schema.
				// Only the supported plain string subset can prove a lexical change.
				switch strings.ToLower(match[2]) {
				case "y", "n", "yes", "no", "true", "false", "on", "off", "null":
					match = nil
				}
			}
		} else if isTOML {
			match = configurationDiffTOMLAssignment.FindStringSubmatch(content)
		}
		if len(match) != 3 {
			ambiguous = true
			continue
		}
		if line[0] == '-' || line[0] == ' ' {
			oldKeyOccurrences[match[1]]++
			if oldKeyOccurrences[match[1]] > 1 {
				ambiguous = true
			}
		}
		if line[0] == '+' || line[0] == ' ' {
			newKeyOccurrences[match[1]]++
			if newKeyOccurrences[match[1]] > 1 {
				ambiguous = true
			}
		}
		switch line[0] {
		case '+':
			if _, duplicate := added[match[1]]; duplicate {
				ambiguous = true
			}
			added[match[1]] = match[2]
		case '-':
			if _, duplicate := removed[match[1]]; duplicate {
				ambiguous = true
			}
			removed[match[1]] = match[2]
		}
	}
	collect()
	for filename, fileKeys := range keysByFile {
		if nonRegularFiles[filename] {
			continue
		}
		for key := range fileKeys {
			keys[key] = struct{}{}
		}
	}
	return keys
}

func isYAMLConfigurationDiffPath(filename string) bool {
	switch strings.ToLower(path.Ext(path.Base(filename))) {
	case ".yaml", ".yml":
		return true
	default:
		return false
	}
}

func supportedConfigurationDiffPath(filename string) bool {
	if filename == "" || strings.Contains(filename, "\\") || strings.HasPrefix(filename, "/") {
		return false
	}
	for _, segment := range strings.Split(filename, "/") {
		if segment == ".." {
			return false
		}
	}
	base := path.Base(filename)
	if strings.HasPrefix(base, ".env.") || base == ".env" {
		return true
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".yaml", ".yml", ".toml", ".ini", ".conf", ".properties":
		return true
	default:
		return false
	}
}

// Only explicit, whole error lines identify a key. Generic log matches remain
// symptoms. Keep the payload in Evidence instead of copying untrusted text into
// candidate fields.
const configurationKeyIdentifier = `[A-Za-z_][A-Za-z0-9_.-]{0,127}`

var configurationKeyError = regexp.MustCompile(
	`^(?i:(configuration error|invalid config): (missing key|invalid value for key)) ` +
		`("` + configurationKeyIdentifier + `"|'` + configurationKeyIdentifier + `'|` + configurationKeyIdentifier + `)$`,
)

func configurationKeyProofEvidenceIDs(candidate Candidate, evidenceByID map[string]Evidence) ([]string, error) {
	completeIDs, partialIDs := []string{}, []string{}
	for _, id := range candidate.SupportEvidenceIDs {
		item := evidenceByID[id]
		var summary lokiSummary
		if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
			return nil, fmt.Errorf("%w: decode configuration key proof", ErrInvalidInput)
		}
		for _, entry := range summary.Entries {
			if entry.OutsideTimeWindow || !inWindow(entry.Timestamp, item.ObservedStart, item.ObservedEnd) ||
				entry.Line.Truncated || entry.Line.Trust != "untrusted_data" || entry.Line.Source != "loki" ||
				!configurationKeyError.MatchString(entry.Line.Content) {
				continue
			}
			if item.Completeness == "COMPLETE" {
				completeIDs = append(completeIDs, id)
			} else {
				partialIDs = append(partialIDs, id)
			}
			break
		}
	}
	if len(completeIDs) > 0 {
		return uniqueSorted(completeIDs), nil
	}
	return uniqueSorted(partialIDs), nil
}

// Keep each three-source witness together. Selecting records independently can
// hide a partial member or combine trends that cross different log entries.
func slowSQLCorrelatedLatencyProofEvidenceIDs(candidate Candidate, evidenceByID map[string]Evidence, services []observedLatency) []string {
	var completeIDs, partialIDs []string
	for _, pair := range candidate.latencyLogPairs {
		if len(pair.rises) == 0 {
			continue
		}
		database, log := evidenceByID[pair.latencyID], evidenceByID[pair.logID]
		for _, service := range services {
			if *service.evidence.EntityID != candidate.EntityID {
				continue
			}
			start := maxTime(service.evidence.ObservedStart, maxTime(database.ObservedStart, log.ObservedStart))
			end := minTime(service.evidence.ObservedEnd, minTime(database.ObservedEnd, log.ObservedEnd))
			if !service.confirmsRise(pair.rises, start, end) {
				continue
			}
			if pair.complete && service.complete {
				completeIDs = append(completeIDs, database.ID, log.ID, service.evidence.ID)
			} else {
				partialIDs = append(partialIDs, database.ID, log.ID, service.evidence.ID)
			}
		}
	}
	if len(completeIDs) > 0 {
		return uniqueSorted(completeIDs)
	}
	return uniqueSorted(partialIDs)
}

func isMinimumProofObligation(policy ProofPolicy, obligationID string) bool {
	for _, id := range policy.MinimumObligationIDs {
		if id == obligationID {
			return true
		}
	}
	return false
}

func candidateMinimumProofEvidenceIDs(candidate Candidate, obligationID string, evidenceByID map[string]Evidence, expectedFamilies []string) []string {
	if candidate.FaultType == ProofFaultSlowSQL &&
		(obligationID == "service_latency_observed" || obligationID == "slow_query_log_correlated") {
		return slowSQLProofEvidenceIDs(candidate, evidenceByID, obligationID)
	}

	wantedFamily := ""
	switch candidate.FaultType {
	case ProofFaultDiskCapacity:
		if obligationID == "sustained_low_available_bytes" {
			wantedFamily = "prometheus"
		} else if obligationID == "multiple_services_reporting_enospc" {
			wantedFamily = "loki"
		}
	case ProofFaultMemoryLeak:
		if obligationID == "same_container_memory_growth" {
			wantedFamily = "prometheus"
		}
	case ProofFaultConfiguration:
		if obligationID == "configuration_error_log" {
			wantedFamily = "loki"
		}
	case ProofFaultRuntimeResource:
		if obligationID == "host_or_container_resource_pressure" {
			// The rule requires CPU, memory and load trends in the same
			// overlap window. Keep the complete required metric set together;
			// selecting only complete records from this source family would hide
			// a partial metric that is part of the minimum obligation.
			return uniqueSorted(filterEvidenceIDsByFamily(candidate.SupportEvidenceIDs, evidenceByID, "prometheus"))
		}
	}
	if wantedFamily == "" || !containsSourceFamily(expectedFamilies, wantedFamily) {
		return []string{}
	}
	completeIDs := make([]string, 0)
	partialIDs := make([]string, 0)
	for _, id := range candidate.SupportEvidenceIDs {
		item, exists := evidenceByID[id]
		if exists && independenceFamily(item.IndependenceGroup) == wantedFamily {
			if candidate.FaultType == ProofFaultMemoryLeak {
				metadata, _, _ := registeredTemplate(item)
				if metadata.TemplateID != containerMemoryTemplateID && metadata.TemplateID != "prometheus.runtime.container.memory.v1" {
					continue
				}
			}
			switch item.Completeness {
			case "COMPLETE":
				completeIDs = append(completeIDs, id)
			case "PARTIAL":
				partialIDs = append(partialIDs, id)
			}
		}
	}
	if len(completeIDs) > 0 {
		return uniqueSorted(completeIDs)
	}
	return uniqueSorted(partialIDs)
}

func slowSQLProofEvidenceIDs(candidate Candidate, evidenceByID map[string]Evidence, obligationID string) []string {
	selectedPairs := candidate.latencyLogPairs
	for _, pair := range candidate.latencyLogPairs {
		if pair.complete {
			selectedPairs = make([]latencyLogEvidencePair, 0, len(candidate.latencyLogPairs))
			for _, completePair := range candidate.latencyLogPairs {
				if completePair.complete {
					selectedPairs = append(selectedPairs, completePair)
				}
			}
			break
		}
	}
	selectedIDs := make([]string, 0, len(selectedPairs)*2)
	for _, pair := range selectedPairs {
		selectedIDs = append(selectedIDs, pair.latencyID, pair.logID)
	}
	if obligationID == "service_latency_observed" {
		return filterEvidenceIDsByFamily(selectedIDs, evidenceByID, "prometheus")
	}
	return filterEvidenceIDsByFamily(selectedIDs, evidenceByID, "loki")
}

func slowSQLLatencyIncreaseProofEvidenceIDs(candidate Candidate, evidenceByID map[string]Evidence) []string {
	completeIDs := make([]string, 0, len(candidate.latencyIncreaseEvidenceIDs))
	partialIDs := make([]string, 0, len(candidate.latencyIncreaseEvidenceIDs))
	for _, id := range candidate.latencyIncreaseEvidenceIDs {
		item, exists := evidenceByID[id]
		if !exists {
			continue
		}
		switch item.Completeness {
		case "COMPLETE":
			completeIDs = append(completeIDs, id)
		case "PARTIAL":
			partialIDs = append(partialIDs, id)
		}
	}
	if len(completeIDs) > 0 {
		return uniqueSorted(completeIDs)
	}
	return uniqueSorted(partialIDs)
}

func filterEvidenceIDsByFamily(ids []string, evidenceByID map[string]Evidence, family string) []string {
	filtered := make([]string, 0, len(ids))
	for _, id := range ids {
		if item, exists := evidenceByID[id]; exists && independenceFamily(item.IndependenceGroup) == family {
			filtered = append(filtered, id)
		}
	}
	return uniqueSorted(filtered)
}

func registeredTemplate(item Evidence) (queryMetadata, bool, error) {
	if item.SourceType != "PROMETHEUS" && item.SourceType != "LOKI" && item.SourceType != "RUNTIME" {
		return queryMetadata{}, false, nil
	}
	var metadata queryMetadata
	if err := json.Unmarshal(item.QueryParameters, &metadata); err != nil {
		return queryMetadata{}, false, fmt.Errorf("%w: decode Evidence query parameters", ErrInvalidInput)
	}
	if metadata.TemplateID == "" || metadata.TemplateVersion <= 0 {
		return queryMetadata{}, false, fmt.Errorf("%w: missing Evidence template identity", ErrInvalidInput)
	}
	if item.SourceType == "PROMETHEUS" &&
		(metadata.TemplateID == latencyTemplateID || metadata.TemplateID == serviceLatencyTemplateID || metadata.TemplateID == containerMemoryTemplateID) ||
		item.SourceType == "LOKI" && (metadata.TemplateID == slowQueryTemplateID || metadata.TemplateID == configurationErrorTemplateID) ||
		item.SourceType == "RUNTIME" && (metadata.TemplateID == hostCPUtemplateID || metadata.TemplateID == hostMemoryTemplateID || metadata.TemplateID == hostLoadTemplateID || metadata.TemplateID == containerOOMTemplateID || metadata.TemplateID == containerStartTimeTemplateID || metadata.TemplateID == containerRestartTemplateID || metadata.TemplateID == "prometheus.runtime.container.memory.v1") {
		return metadata, true, nil
	}
	return metadata, false, nil
}

func mappedContainerMeasurements(summary runtimeSummary, metadata queryMetadata) []runtimeMeasurementObservation {
	// Count before quality filtering so a stale duplicate cannot silently
	// select the other record as the authoritative observation.
	counts := make(map[string]int, len(summary.Measurements))
	for _, observation := range summary.Measurements {
		counts[observation.EntityID]++
	}
	observations := make([]runtimeMeasurementObservation, 0, len(summary.Measurements))
	for _, observation := range summary.Measurements {
		if counts[observation.EntityID] != 1 || observation.EntityType != "CONTAINER" || observation.HostID != metadata.HostID ||
			observation.MappingStatus != "explicit_mapping" || observation.MappingVersion != metadata.MappingVersion ||
			observation.Service != metadata.Service || !validContainerEvidenceID(observation.EntityID) {
			continue
		}
		usable := observation.Stale != nil && !*observation.Stale && !observation.ClockSkew && observation.State == "observed" &&
			!observation.Measurement.Empty && !observation.Measurement.Stale && !observation.Measurement.Partial
		if !usable {
			continue
		}
		observations = append(observations, observation)
	}
	return observations
}

func findRuntimeContainerMemoryTrends(item Evidence, metadata queryMetadata, summary runtimeSummary) ([]runtimeMemoryObservation, error) {
	step := runtimeMetricStep(item)
	observations := make([]runtimeMemoryObservation, 0)
	for _, observation := range mappedContainerMeasurements(summary, metadata) {
		trend, complete, err := analyzeMemorySamples(observation.Measurement.Samples, item, step)
		if err != nil {
			return nil, err
		}
		links := make(map[string]int)
		for _, id := range observation.PeerContainerIDs {
			if id != observation.EntityID && validContainerEvidenceID(id) {
				links[id]++
			}
		}
		observations = append(observations, runtimeMemoryObservation{
			Observation: observation, Increasing: trend, CompleteGrid: complete, PeerLinks: links,
		})
	}
	sort.Slice(observations, func(left, right int) bool {
		return observations[left].Observation.EntityID < observations[right].Observation.EntityID
	})
	return observations, nil
}

// Correlate whole witnesses inside the common observation window. Growth must
// belong to the incarnation immediately preceding the observed start change.
func findMemoryRestartWitnesses(memory matchedEvidence, metadata queryMetadata, observation runtimeMeasurementObservation, changes []containerStartChange, events []containerRestartEvent) []memoryRestartWitness {
	scope := containerRestartScope{hostID: metadata.HostID, service: metadata.Service,
		environment: metadata.Environment, mappingVersion: metadata.MappingVersion, containerID: observation.EntityID}
	samples := append([]prometheusconnector.Sample(nil), observation.Measurement.Samples...)
	sort.Slice(samples, func(left, right int) bool { return samples[left].Timestamp.Before(samples[right].Timestamp) })
	for index := 1; index < len(samples); index++ {
		if samples[index].Timestamp.Equal(samples[index-1].Timestamp) {
			return nil
		}
	}
	witnesses := []memoryRestartWitness{}
	for _, change := range changes {
		if change.scope != scope {
			continue
		}
		for _, event := range events {
			start := maxTime(memory.evidence.ObservedStart, maxTime(change.observedStart, event.observedStart))
			end := minTime(memory.evidence.ObservedEnd, minTime(change.observedEnd, event.observedEnd))
			if event.scope != scope || end.Before(start) || change.at.Before(start) || change.at.After(end) ||
				event.at.Before(start) || event.at.After(end) ||
				event.at.Before(change.at.Add(-containerRestartCorrelation)) || event.at.After(change.at.Add(containerRestartCorrelation)) {
				continue
			}
			for index := 2; index < len(samples); index++ {
				first, second, third := samples[index-2], samples[index-1], samples[index]
				if first.Timestamp.Before(start) || first.Timestamp.Before(change.previousStart) ||
					third.Timestamp.After(end) || !third.Timestamp.Before(change.at) || !third.Timestamp.Before(event.at) ||
					first.Value >= second.Value || second.Value >= third.Value {
					continue
				}
				witnesses = append(witnesses, memoryRestartWitness{memoryID: memory.evidence.ID,
					startID: change.evidenceID, logID: event.evidenceID,
					complete: memory.complete && change.complete && event.complete})
				break
			}
		}
	}
	return witnesses
}

func memoryRestartProofEvidenceIDs(witnesses []memoryRestartWitness) []string {
	completeIDs, partialIDs := []string{}, []string{}
	for _, witness := range witnesses {
		if witness.complete {
			completeIDs = append(completeIDs, witness.memoryID, witness.startID, witness.logID)
		} else {
			partialIDs = append(partialIDs, witness.memoryID, witness.startID, witness.logID)
		}
	}
	if len(completeIDs) > 0 {
		return uniqueSorted(completeIDs)
	}
	return uniqueSorted(partialIDs)
}

// Both observations have been sorted and validated against the same complete
// grid. Search all triples, since the first rises can occur at different times.
func firstConcurrentGrowth(target, peer runtimeMeasurementObservation) (ConcurrentMemoryGrowth, bool) {
	a, b := target.Measurement.Samples, peer.Measurement.Samples
	for i := 2; i < len(a); i++ {
		if risingMemoryTriple(a, i) && risingMemoryTriple(b, i) {
			return ConcurrentMemoryGrowth{ContainerID: peer.EntityID, Start: a[i-2].Timestamp, End: a[i].Timestamp}, true
		}
	}
	return ConcurrentMemoryGrowth{}, false
}

func risingMemoryTriple(samples []prometheusconnector.Sample, end int) bool {
	first, second, third := samples[end-2], samples[end-1], samples[end]
	return first.Timestamp.Before(second.Timestamp) && second.Timestamp.Before(third.Timestamp) &&
		first.Value < second.Value && second.Value < third.Value
}

// Sort the locally decoded samples in place for subsequent peer comparisons.
func analyzeMemorySamples(samples []prometheusconnector.Sample, item Evidence, step time.Duration) (bool, bool, error) {
	for _, sample := range samples {
		if sample.Timestamp.IsZero() || sample.Timestamp.Before(item.ObservedStart) || sample.Timestamp.After(item.ObservedEnd) ||
			math.IsNaN(sample.Value) || math.IsInf(sample.Value, 0) || sample.Value < 0 {
			return false, false, fmt.Errorf("%w: invalid container memory sample", ErrInvalidInput)
		}
	}
	sort.SliceStable(samples, func(left, right int) bool { return samples[left].Timestamp.Before(samples[right].Timestamp) })
	// Three observed points can still signal growth when the full window
	// cannot be used for a comparison against another container.
	complete := len(samples) >= 3 && completeRuntimeGrid(item, step, samples)
	for index := 2; index < len(samples); index++ {
		if risingMemoryTriple(samples, index) {
			return true, complete, nil
		}
	}
	return false, complete, nil
}

func validHostID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for index, character := range value {
		valid := character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '_' || character == '.' || character == ':' || character == '-'
		if !valid || (index == 0 && !(character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9')) {
			return false
		}
	}
	return true
}

func hostMetricRequirement(templateID string) string {
	switch templateID {
	case hostCPUtemplateID:
		return "host_cpu_metric"
	case hostMemoryTemplateID:
		return "host_memory_available_metric"
	default:
		return "host_load_metric"
	}
}

func validContainerEvidenceID(value string) bool {
	if len(value) != 16 {
		return false
	}
	for _, character := range value {
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
			return false
		}
	}
	return true
}

func findContainerStartChanges(item Evidence, metadata queryMetadata, hostID string) ([]containerStartChange, error) {
	if metadata.Runtime != "docker-compose" || metadata.HostID != hostID || metadata.MappingVersion < 1 || metadata.UnderlyingSource != "PROMETHEUS" {
		return nil, nil
	}
	var summary runtimeSummary
	if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
		return nil, fmt.Errorf("%w: decode container start-time Evidence", ErrInvalidInput)
	}
	changes := make([]containerStartChange, 0)
	for _, observation := range summary.Measurements {
		if observation.EntityType != "CONTAINER" || observation.HostID != hostID ||
			observation.MappingStatus != "explicit_mapping" || observation.MappingVersion != metadata.MappingVersion ||
			observation.Service != metadata.Service || !validContainerEvidenceID(observation.EntityID) ||
			observation.Stale == nil || *observation.Stale || observation.ClockSkew || observation.State != "observed" {
			continue
		}
		measurement := observation.Measurement
		if measurement.Stale || measurement.Partial || measurement.Empty || len(measurement.Samples) < 2 {
			continue
		}
		samples := append([]prometheusconnector.Sample(nil), measurement.Samples...)
		valid := true
		for _, sample := range samples {
			if sample.Timestamp.IsZero() || sample.Timestamp.Before(item.ObservedStart) || sample.Timestamp.After(item.ObservedEnd) ||
				math.IsNaN(sample.Value) || math.IsInf(sample.Value, 0) || sample.Value <= 0 || sample.Value >= float64(math.MaxInt64) ||
				time.Unix(int64(sample.Value), 0).After(sample.Timestamp) {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		sort.SliceStable(samples, func(left, right int) bool { return samples[left].Timestamp.Before(samples[right].Timestamp) })
		for index := 1; index < len(samples); index++ {
			previous, current := samples[index-1], samples[index]
			if !current.Timestamp.After(previous.Timestamp) {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		for index := 1; index < len(samples); index++ {
			previous, current := samples[index-1], samples[index]
			if current.Value < previous.Value {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		for index := 1; index < len(samples); index++ {
			previous, current := samples[index-1], samples[index]
			if current.Value == previous.Value {
				continue
			}
			startedAt := time.Unix(int64(current.Value), 0).UTC()
			if !startedAt.After(previous.Timestamp) || startedAt.After(current.Timestamp) {
				continue
			}
			changes = append(changes, containerStartChange{
				scope: containerRestartScope{hostID: hostID, service: metadata.Service, environment: metadata.Environment,
					mappingVersion: metadata.MappingVersion, containerID: observation.EntityID},
				at: startedAt, previousStart: time.Unix(int64(previous.Value), 0).UTC(),
				observedStart: item.ObservedStart, observedEnd: item.ObservedEnd,
				evidenceID: item.ID, complete: item.Completeness == "COMPLETE",
			})
		}
	}
	return changes, nil
}

func findContainerRestartEvents(item Evidence, metadata queryMetadata, hostID string) ([]containerRestartEvent, error) {
	if metadata.Runtime != "docker-compose" || metadata.HostID != hostID || metadata.MappingVersion < 1 || metadata.UnderlyingSource != "LOKI" {
		return nil, nil
	}
	var summary runtimeSummary
	if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
		return nil, fmt.Errorf("%w: decode container lifecycle Evidence", ErrInvalidInput)
	}
	events := make([]containerRestartEvent, 0)
	for _, event := range summary.Events {
		if event.Timestamp.IsZero() || event.Timestamp.Before(item.ObservedStart) || event.Timestamp.After(item.ObservedEnd) ||
			event.OutsideTimeWindow || event.ContainerID == "" || event.MappingVersion != metadata.MappingVersion ||
			event.Classification != "unverified_log_match" || event.Line.Trust != "untrusted_data" || event.Line.Source != "loki" ||
			!strings.Contains(strings.ToLower(event.Line.Content), "restart") || event.SourceReference == "" {
			continue
		}
		events = append(events, containerRestartEvent{
			scope: containerRestartScope{hostID: hostID, service: metadata.Service, environment: metadata.Environment,
				mappingVersion: metadata.MappingVersion, containerID: event.ContainerID},
			at: event.Timestamp.UTC(), observedStart: item.ObservedStart, observedEnd: item.ObservedEnd, evidenceID: item.ID,
			complete: item.Completeness == "COMPLETE",
		})
	}
	return events, nil
}

func hostResourceTrend(templateID string, first, second, third float64) bool {
	switch templateID {
	case hostCPUtemplateID, hostLoadTemplateID:
		return first < second && second < third
	case hostMemoryTemplateID:
		return first > second && second > third
	default:
		return false
	}
}

func hasIncreasingMemoryTrend(summary prometheusSummary, start, end time.Time) (bool, error) {
	for _, series := range summary.Series {
		samples := append([]prometheusconnector.Sample(nil), series.Samples...)
		for _, sample := range samples {
			if sample.Timestamp.IsZero() || sample.Timestamp.Before(start) || sample.Timestamp.After(end) ||
				math.IsNaN(sample.Value) || math.IsInf(sample.Value, 0) || sample.Value < 0 {
				return false, fmt.Errorf("%w: invalid container memory sample", ErrInvalidInput)
			}
		}
		sort.SliceStable(samples, func(left, right int) bool {
			return samples[left].Timestamp.Before(samples[right].Timestamp)
		})
		for index := 2; index < len(samples); index++ {
			first, second, third := samples[index-2], samples[index-1], samples[index]
			if first.Timestamp.Before(second.Timestamp) && second.Timestamp.Before(third.Timestamp) &&
				first.Value < second.Value && second.Value < third.Value {
				return true, nil
			}
		}
	}
	return false, nil
}

func hasLogEntryInWindow(summary lokiSummary, start, end time.Time) bool {
	for _, entry := range summary.Entries {
		if !entry.OutsideTimeWindow && inWindow(entry.Timestamp, start, end) {
			return true
		}
	}
	return false
}

func inWindow(value, start, end time.Time) bool {
	return !value.IsZero() && !value.Before(start) && !value.After(end)
}

func maxTime(left, right time.Time) time.Time {
	if left.After(right) {
		return left
	}
	return right
}

func minTime(left, right time.Time) time.Time {
	if left.Before(right) {
		return left
	}
	return right
}

func appendUnique(values []string, additions ...string) []string {
	seen := make(map[string]struct{}, len(values)+len(additions))
	for _, value := range values {
		seen[value] = struct{}{}
	}
	for _, value := range additions {
		if _, exists := seen[value]; exists {
			continue
		}
		values = append(values, value)
		seen[value] = struct{}{}
	}
	return values
}

func sortedKeys(values map[string]struct{}) []string {
	keys := make([]string, 0, len(values))
	for value := range values {
		keys = append(keys, value)
	}
	sort.Strings(keys)
	return keys
}
