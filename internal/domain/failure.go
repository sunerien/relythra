package domain

import "strings"

// FailureKind describes the response to a failure. Only the explicit
// transient set grants automatic retry. Never expose arbitrary error text.
type FailureKind string

const (
	FailureTransient     FailureKind = "transient"
	FailurePermanent     FailureKind = "permanent"
	FailureLimit         FailureKind = "limit"
	FailurePermission    FailureKind = "permission"
	FailureMissing       FailureKind = "missing"
	FailureConfiguration FailureKind = "configuration"
	FailureCancelled     FailureKind = "cancelled"
)

// ClassifyAgentFailure returns a public reason and the recovery policy.
func ClassifyAgentFailure(raw string) (string, FailureKind) {
	switch raw {
	case "":
		return "", ""
	case "agent_cancelled":
		return raw, FailureCancelled
	case "agent_budget_exhausted":
		return raw, FailureLimit
	case "mapping_scope_conflict", "invalid_dependency", "mapping_source_unsupported", "runtime_template_missing", "runtime_template_invalid", "invalid_tool_arguments":
		return "mapping_conflict", FailureConfiguration
	case "investigation_context_unavailable":
		return "missing_context", FailureMissing
	case "github_revision_unavailable":
		return "missing_revision", FailureMissing
	case "diagnosis_failed":
		return "diagnosis_failed", FailurePermanent
	case "lease_expired":
		return raw, FailurePermanent
	case "tool_timeout":
		return "timeout", FailureTransient
	case "mapping_read_failed", "audit_unavailable", "evidence_persist_failed", "investigation_read_failed", "deployment_candidate_read_failed", "gap_persist_failed":
		return raw, FailureTransient
	case "invalid_tool_result", "prometheus_result_invalid", "runtime_invalid_response":
		return "invalid_response", FailurePermanent
	case "runtime_prometheus_timeout", "runtime_loki_timeout":
		return "timeout", FailureTransient
	case "runtime_prometheus_rate_limited", "runtime_loki_rate_limited":
		return "rate_limited", FailureTransient
	case "runtime_prometheus_unavailable", "runtime_loki_unavailable":
		return "unavailable", FailureTransient
	case "runtime_prometheus_secret_unavailable", "runtime_loki_secret_unavailable":
		return "secret_unavailable", FailurePermission
	}
	source, reason, _ := strings.Cut(raw, "_")
	switch source {
	case "prometheus", "loki", "github":
		switch reason {
		case "timeout", "network_error", "rate_limited":
			return reason, FailureTransient
		case "remote_unavailable":
			return "unavailable", FailureTransient
		case "permission_denied", "secret_unavailable":
			return reason, FailurePermission
		case "policy_rejected", "request_rejected":
			return "request_rejected", FailurePermission
		case "invalid_response":
			return reason, FailurePermanent
		case "response_too_large":
			return reason, FailureLimit
		case "secret_reference_invalid", "query_invalid", "invalid_query", "revision_not_deployment_verified":
			return "mapping_conflict", FailureConfiguration
		}
	}
	return "other_failure", FailurePermanent
}
