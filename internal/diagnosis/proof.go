package diagnosis

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Weiki886/relythra/internal/domain"
)

const (
	ProofPolicyVersion     = "v1.17.0"
	ProofFaultDiskCapacity = "HOST_DISK_CAPACITY_PRESSURE"

	ProofFaultSlowSQL         = "DATABASE_PERFORMANCE"
	ProofFaultMemoryLeak      = "CONTAINER_MEMORY_GROWTH_SIGNAL"
	ProofFaultConfiguration   = "CONFIGURATION_ERROR_LOG_SIGNAL"
	ProofFaultRuntimeResource = "HOST_RESOURCE_PRESSURE_SIGNAL"

	ProofStatusSatisfied    = "satisfied"
	ProofStatusMissing      = "missing"
	ProofStatusContradicted = "contradicted"

	ConfidenceHigh         = "HIGH"
	ConfidenceInconclusive = "INCONCLUSIVE"
)

// ProofPolicy describes the minimum evidence needed to retain a fault
// hypothesis and the additional obligations required for high confidence.
// A policy is versioned independently so earlier evaluations remain legible
// when the catalog evolves.
type ProofPolicy struct {
	FaultType                   string              `json:"fault_type"`
	MinimumObligationIDs        []string            `json:"minimum_obligation_ids"`
	HighConfidenceObligationIDs []string            `json:"high_confidence_obligation_ids"`
	ExpectedSourceFamilies      map[string][]string `json:"expected_source_families"`
}

// ProofAssessment records whether one named obligation is supported,
// unavailable, or contradicted by the cited Evidence.
type ProofAssessment struct {
	ObligationID string   `json:"obligation_id"`
	Status       string   `json:"status"`
	EvidenceIDs  []string `json:"evidence_ids"`
}

// ProofEvidence is the minimal Evidence metadata needed to validate scope,
// availability and independence without reading or re-querying its payload.
type ProofEvidence struct {
	ID                string `json:"id"`
	InvestigationID   string `json:"investigation_id"`
	SourceType        string `json:"source_type"`
	IndependenceGroup string `json:"independence_group"`
	Completeness      string `json:"completeness"`
}

// ProofEvaluationInput contains one Investigation's prepared obligation checks
// and the Evidence metadata needed to validate their references.
type ProofEvaluationInput struct {
	InvestigationID       string            `json:"investigation_id"`
	FaultType             string            `json:"fault_type"`
	Assessments           []ProofAssessment `json:"assessments"`
	Evidence              []ProofEvidence   `json:"evidence"`
	TemporalAligned       bool              `json:"temporal_aligned"`
	ScopeAligned          bool              `json:"scope_aligned"`
	ConflictingCandidates bool              `json:"conflicting_candidates"`
}

// ProofEvaluation is the deterministic, versioned result attached to a
// diagnosis candidate.
type ProofEvaluation struct {
	PolicyVersion               string            `json:"policy_version"`
	FaultType                   string            `json:"fault_type"`
	Confidence                  string            `json:"confidence"`
	Assessments                 []ProofAssessment `json:"assessments"`
	SupportEvidenceIDs          []string          `json:"support_evidence_ids"`
	ContradictEvidenceIDs       []string          `json:"contradict_evidence_ids"`
	IndependentSourceGroups     []string          `json:"independent_source_groups"`
	IndependentSourceGroupCount int               `json:"independent_source_group_count"`
	Reasons                     []string          `json:"reasons"`
	Explanation                 string            `json:"explanation"`
}

type proofObligation struct {
	id      string
	minimum bool
}

// PolicyForRuleSet preserves the exact proof catalog of sealed snapshots.
func PolicyForRuleSet(version string) string {
	switch version {
	case RuleSetVersion, diskRuleSetVersion:
		return ProofPolicyVersion
	case previousRuleSetVersion, queryFailureRuleSetVersion:
		return "v1.16.0"
	default:
		return ""
	}
}

var proofPolicies = map[string]ProofPolicy{
	ProofFaultDiskCapacity: {
		FaultType:                   ProofFaultDiskCapacity,
		MinimumObligationIDs:        []string{"sustained_low_available_bytes", "multiple_services_reporting_enospc"},
		HighConfidenceObligationIDs: []string{"zero_available_bytes"},
		ExpectedSourceFamilies: map[string][]string{
			"sustained_low_available_bytes":      {"prometheus"},
			"multiple_services_reporting_enospc": {"loki"},
			"zero_available_bytes":               {"prometheus"},
		},
	},
	ProofFaultSlowSQL: {
		FaultType: ProofFaultSlowSQL,
		MinimumObligationIDs: []string{
			"service_latency_observed",
			"slow_query_log_correlated",
		},
		HighConfidenceObligationIDs: []string{
			"database_query_latency_increased",
			"service_and_query_latency_rise_correlated",
			"relevant_deployment_change",
			"resource_and_traffic_alternatives_checked",
			"dependency_probes_ready",
		},
		ExpectedSourceFamilies: map[string][]string{
			"service_latency_observed":                  {"prometheus"},
			"database_query_latency_increased":          {"prometheus"},
			"service_and_query_latency_rise_correlated": {"prometheus", "loki"},
			"slow_query_log_correlated":                 {"loki"},
			"relevant_deployment_change":                {"deployment", "github"},
			"resource_and_traffic_alternatives_checked": {"prometheus", "grafana"},
			"dependency_probes_ready":                   {"prometheus"},
		},
	},
	ProofFaultMemoryLeak: {
		FaultType: ProofFaultMemoryLeak,
		MinimumObligationIDs: []string{
			"same_container_memory_growth",
		},
		HighConfidenceObligationIDs: []string{
			"growth_started_after_deployment",
			"growth_isolated_to_one_release_label",
			"oom_or_restart_after_growth",
			"healthy_peer_or_host_comparison",
			"traffic_spike_checked",
		},
		ExpectedSourceFamilies: map[string][]string{
			"same_container_memory_growth":         {"prometheus"},
			"growth_isolated_to_one_release_label": {"deployment", "prometheus"},
			"growth_started_after_deployment":      {"deployment", "github", "prometheus"},
			"oom_or_restart_after_growth":          {"prometheus", "loki"},
			"healthy_peer_or_host_comparison":      {"prometheus", "loki"},
			"traffic_spike_checked":                {"prometheus", "grafana"},
		},
	},
	ProofFaultConfiguration: {
		FaultType: ProofFaultConfiguration,
		MinimumObligationIDs: []string{
			"configuration_error_log",
		},
		HighConfidenceObligationIDs: []string{
			"configuration_key_identified",
			"matching_configuration_change",
			"dependency_network_alternatives_checked",
		},
		ExpectedSourceFamilies: map[string][]string{
			"configuration_error_log":                 {"loki"},
			"configuration_key_identified":            {"loki"},
			"matching_configuration_change":           {"deployment", "github", "loki"},
			"dependency_network_alternatives_checked": {"prometheus", "loki"},
		},
	},
	ProofFaultRuntimeResource: {
		FaultType: ProofFaultRuntimeResource,
		MinimumObligationIDs: []string{
			"host_or_container_resource_pressure",
		},
		HighConfidenceObligationIDs: []string{
			"matching_runtime_event",
			"affected_scope_confirmed",
			"healthy_peer_comparison",
			"clock_skew_checked",
			"stronger_code_alternatives_checked",
		},
		ExpectedSourceFamilies: map[string][]string{
			"host_or_container_resource_pressure": {"prometheus"},
			"matching_runtime_event":              {"prometheus", "loki"},
			"affected_scope_confirmed":            {"prometheus", "loki", "deployment"},
			"healthy_peer_comparison":             {"prometheus", "loki"},
			"clock_skew_checked":                  {"prometheus", "loki"},
			"stronger_code_alternatives_checked":  {"deployment", "github"},
		},
	},
}

// LookupProofPolicy returns a defensive copy of the versioned proof policy.
func LookupProofPolicy(faultType string) (ProofPolicy, bool) {
	policy, ok := proofPolicies[faultType]
	if !ok {
		return ProofPolicy{}, false
	}
	policy.MinimumObligationIDs = append([]string(nil), policy.MinimumObligationIDs...)
	policy.HighConfidenceObligationIDs = append([]string(nil), policy.HighConfidenceObligationIDs...)
	policy.ExpectedSourceFamilies = make(map[string][]string, len(policy.ExpectedSourceFamilies))
	for obligationID, families := range proofPolicies[faultType].ExpectedSourceFamilies {
		policy.ExpectedSourceFamilies[obligationID] = append([]string(nil), families...)
	}
	return policy, true
}

// EvaluateProofs deterministically evaluates an explicitly prepared set of
// proof obligations. It does not infer semantic facts from Evidence payloads.
func EvaluateProofs(input ProofEvaluationInput) (ProofEvaluation, error) {
	if !domain.IsID(input.InvestigationID) {
		return ProofEvaluation{}, fmt.Errorf("%w: invalid Investigation ID", ErrInvalidInput)
	}
	policy, ok := LookupProofPolicy(input.FaultType)
	if !ok {
		return ProofEvaluation{}, fmt.Errorf("%w: unknown proof fault type", ErrInvalidInput)
	}

	obligations := make(map[string]proofObligation, len(policy.MinimumObligationIDs)+len(policy.HighConfidenceObligationIDs))
	for _, id := range policy.MinimumObligationIDs {
		obligations[id] = proofObligation{id: id, minimum: true}
	}
	for _, id := range policy.HighConfidenceObligationIDs {
		obligations[id] = proofObligation{id: id}
	}

	evidenceByID := make(map[string]ProofEvidence, len(input.Evidence))
	for _, evidence := range input.Evidence {
		if !domain.IsID(evidence.ID) || evidence.InvestigationID != input.InvestigationID || strings.TrimSpace(evidence.IndependenceGroup) == "" {
			return ProofEvaluation{}, fmt.Errorf("%w: invalid or foreign proof Evidence", ErrInvalidInput)
		}
		if _, duplicate := evidenceByID[evidence.ID]; duplicate {
			return ProofEvaluation{}, fmt.Errorf("%w: duplicate proof Evidence ID", ErrInvalidInput)
		}
		switch evidence.Completeness {
		case "COMPLETE", "PARTIAL", "MISSING", "EXPIRED":
		default:
			return ProofEvaluation{}, fmt.Errorf("%w: invalid proof Evidence completeness", ErrInvalidInput)
		}
		family := independenceFamily(evidence.IndependenceGroup)
		if !validEvidenceFamily(evidence.SourceType, family) {
			return ProofEvaluation{}, fmt.Errorf("%w: invalid proof Evidence independence group", ErrInvalidInput)
		}
		evidenceByID[evidence.ID] = evidence
	}

	assessmentByID := make(map[string]ProofAssessment, len(input.Assessments))
	evidenceRoles := make(map[string]string)
	for _, assessment := range input.Assessments {
		obligation, known := obligations[assessment.ObligationID]
		if !known {
			return ProofEvaluation{}, fmt.Errorf("%w: unknown proof obligation", ErrInvalidInput)
		}
		if _, duplicate := assessmentByID[assessment.ObligationID]; duplicate {
			return ProofEvaluation{}, fmt.Errorf("%w: duplicate proof assessment", ErrInvalidInput)
		}
		switch assessment.Status {
		case ProofStatusSatisfied, ProofStatusMissing, ProofStatusContradicted:
		default:
			return ProofEvaluation{}, fmt.Errorf("%w: invalid proof assessment status", ErrInvalidInput)
		}
		if (assessment.Status == ProofStatusMissing) != (len(assessment.EvidenceIDs) == 0) {
			return ProofEvaluation{}, fmt.Errorf("%w: proof status and Evidence references disagree", ErrInvalidInput)
		}
		hasDiff := false
		seenReferences := make(map[string]struct{}, len(assessment.EvidenceIDs))
		for _, evidenceID := range assessment.EvidenceIDs {
			evidence, exists := evidenceByID[evidenceID]
			if !domain.IsID(evidenceID) || !exists {
				return ProofEvaluation{}, fmt.Errorf("%w: unknown proof Evidence reference", ErrInvalidInput)
			}
			if _, duplicate := seenReferences[evidenceID]; duplicate {
				return ProofEvaluation{}, fmt.Errorf("%w: duplicate proof Evidence reference", ErrInvalidInput)
			}
			seenReferences[evidenceID] = struct{}{}
			if evidence.Completeness != "COMPLETE" && evidence.Completeness != "PARTIAL" {
				return ProofEvaluation{}, fmt.Errorf("%w: unavailable proof Evidence cannot be cited", ErrInvalidInput)
			}
			hasDiff = hasDiff || evidence.SourceType == "GITHUB"
			// A deployed GitHub record shares its deployment family. The
			// deployment record itself cannot establish a code change.
			if obligation.id == "stronger_code_alternatives_checked" && evidence.SourceType != "GITHUB" {
				return ProofEvaluation{}, fmt.Errorf("%w: code alternative requires GitHub Evidence", ErrInvalidInput)
			}
			if !containsSourceFamily(policy.ExpectedSourceFamilies[obligation.id], independenceFamily(evidence.IndependenceGroup)) {
				return ProofEvaluation{}, fmt.Errorf("%w: proof Evidence source type does not match obligation", ErrInvalidInput)
			}
			if assessment.Status == ProofStatusSatisfied || assessment.Status == ProofStatusContradicted {
				if role, cited := evidenceRoles[evidenceID]; cited && role != assessment.Status {
					return ProofEvaluation{}, fmt.Errorf("%w: Evidence cannot support and contradict proof obligations", ErrInvalidInput)
				}
				evidenceRoles[evidenceID] = assessment.Status
			}
		}
		// Deployment and log records can establish timing and scope, but
		// a positive change assessment must also cite its own diff.
		if assessment.Status == ProofStatusSatisfied && !hasDiff &&
			(obligation.id == "relevant_deployment_change" || obligation.id == "matching_configuration_change") {
			return ProofEvaluation{}, fmt.Errorf("%w: change requires GitHub Evidence", ErrInvalidInput)
		}
		assessment.EvidenceIDs = append([]string(nil), assessment.EvidenceIDs...)
		sort.Strings(assessment.EvidenceIDs)
		assessmentByID[obligation.id] = assessment
	}

	result := ProofEvaluation{
		PolicyVersion:           ProofPolicyVersion,
		FaultType:               input.FaultType,
		Confidence:              ConfidenceInconclusive,
		Assessments:             make([]ProofAssessment, 0, len(obligations)),
		SupportEvidenceIDs:      []string{},
		ContradictEvidenceIDs:   []string{},
		IndependentSourceGroups: []string{},
		Reasons:                 []string{},
	}
	sourceGroups := make(map[string]struct{})
	partialEvidence := false
	minimumMissing, minimumContradicted, highMissing, anyContradicted := false, false, false, false
	for _, obligationID := range policy.MinimumObligationIDs {
		appendAssessment(&result, assessmentByID, obligationID)
	}
	for _, obligationID := range policy.HighConfidenceObligationIDs {
		appendAssessment(&result, assessmentByID, obligationID)
	}
	for _, assessment := range result.Assessments {
		obligation := obligations[assessment.ObligationID]
		switch assessment.Status {
		case ProofStatusMissing:
			if obligation.minimum {
				minimumMissing = true
			} else {
				highMissing = true
			}
		case ProofStatusContradicted:
			anyContradicted = true
			if obligation.minimum {
				minimumContradicted = true
			}
			result.ContradictEvidenceIDs = append(result.ContradictEvidenceIDs, assessment.EvidenceIDs...)
		case ProofStatusSatisfied:
			result.SupportEvidenceIDs = append(result.SupportEvidenceIDs, assessment.EvidenceIDs...)
		}
	}

	for _, evidenceID := range result.SupportEvidenceIDs {
		evidence := evidenceByID[evidenceID]
		sourceGroups[independenceFamily(evidence.IndependenceGroup)] = struct{}{}
		if evidence.Completeness == "PARTIAL" {
			partialEvidence = true
		}
	}
	result.SupportEvidenceIDs = uniqueSorted(result.SupportEvidenceIDs)
	result.ContradictEvidenceIDs = uniqueSorted(result.ContradictEvidenceIDs)
	for family := range sourceGroups {
		result.IndependentSourceGroups = append(result.IndependentSourceGroups, family)
	}
	sort.Strings(result.IndependentSourceGroups)
	result.IndependentSourceGroupCount = len(result.IndependentSourceGroups)

	switch {
	case input.ConflictingCandidates:
		result.Reasons = append(result.Reasons, "conflicting_candidates")
	case minimumContradicted:
		result.Reasons = append(result.Reasons, "minimum_proof_obligation_contradicted")
	case minimumMissing:
		result.Reasons = append(result.Reasons, "minimum_proof_obligation_missing")
	case len(result.SupportEvidenceIDs) == 0:
		result.Reasons = append(result.Reasons, "no_supporting_evidence")
	case result.IndependentSourceGroupCount < 2:
		result.Confidence = ConfidenceLow
		result.Reasons = append(result.Reasons, "insufficient_independent_evidence")
	case partialEvidence:
		result.Confidence = ConfidenceLow
		result.Reasons = append(result.Reasons, "partial_evidence")
	case anyContradicted:
		result.Confidence = ConfidenceMedium
		result.Reasons = append(result.Reasons, "significant_contradiction")
	case !input.TemporalAligned:
		result.Confidence = ConfidenceMedium
		result.Reasons = append(result.Reasons, "temporal_alignment_not_proven")
	case !input.ScopeAligned:
		result.Confidence = ConfidenceMedium
		result.Reasons = append(result.Reasons, "scope_alignment_not_proven")
	case highMissing:
		result.Confidence = ConfidenceMedium
		result.Reasons = append(result.Reasons, "high_confidence_obligations_missing")
	default:
		result.Confidence = ConfidenceHigh
	}
	if result.Confidence == ConfidenceInconclusive && len(result.Reasons) == 0 {
		result.Reasons = append(result.Reasons, "proof_requirements_not_satisfied")
	}
	switch result.Confidence {
	case ConfidenceHigh:
		result.Explanation = "All proof obligations are satisfied by complete evidence from at least two independent source families, with aligned time and scope and no contradiction."
	case ConfidenceMedium:
		result.Explanation = "Minimum proof obligations are satisfied, but high-confidence evidence, time or scope alignment, or contradiction checks remain unresolved."
	case ConfidenceLow:
		result.Explanation = "A minimum signal is present, but evidence is partial or comes from fewer than two independent source families."
	default:
		result.Explanation = "Minimum proof obligations are missing or contradicted, or candidates conflict; no root-cause confidence is assigned."
	}
	sort.Strings(result.Reasons)
	return result, nil
}

func appendAssessment(result *ProofEvaluation, assessments map[string]ProofAssessment, obligationID string) {
	assessment, exists := assessments[obligationID]
	if !exists {
		assessment = ProofAssessment{ObligationID: obligationID, Status: ProofStatusMissing, EvidenceIDs: []string{}}
	}
	if assessment.EvidenceIDs == nil {
		assessment.EvidenceIDs = []string{}
	}
	result.Assessments = append(result.Assessments, assessment)
}

func independenceFamily(group string) string {
	family, _, ok := strings.Cut(strings.TrimSpace(group), ":")
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(family))
}

func validEvidenceFamily(sourceType, family string) bool {
	switch sourceType {
	case "PROMETHEUS":
		return family == "prometheus"
	case "LOKI":
		return family == "loki"
	case "GITHUB":
		return family == "github" || family == "deployment"
	case "DEPLOYMENT":
		return family == "deployment"
	case "GRAFANA":
		return family == "grafana"
	case "RUNTIME":
		return family == "prometheus" || family == "loki"
	default:
		return false
	}
}

func containsSourceFamily(families []string, family string) bool {
	for _, candidate := range families {
		if candidate == family {
			return true
		}
	}
	return false
}

func uniqueSorted(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	sort.Strings(values)
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}
