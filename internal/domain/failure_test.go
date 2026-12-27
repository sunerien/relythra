package domain

import "testing"

func TestAgentFailureClassification(t *testing.T) {
	for _, tt := range []struct{ raw, code, kind string }{
		{"prometheus_timeout", "timeout", "transient"}, {"runtime_loki_unavailable", "unavailable", "transient"},
		{"loki_permission_denied", "permission_denied", "permission"}, {"github_policy_rejected", "request_rejected", "permission"},
		{"agent_budget_exhausted", "agent_budget_exhausted", "limit"}, {"github_response_too_large", "response_too_large", "limit"},
		{"github_revision_unavailable", "missing_revision", "missing"}, {"mapping_scope_conflict", "mapping_conflict", "configuration"},
		{"agent_cancelled", "agent_cancelled", "cancelled"}, {"prometheus_result_invalid", "invalid_response", "permanent"},
		{"canary_timeout", "other_failure", "permanent"}, {"", "", ""},
	} {
		code, kind := ClassifyAgentFailure(tt.raw)
		if code != tt.code || string(kind) != tt.kind {
			t.Errorf("%s got %s %s", tt.raw, code, kind)
		}
	}
}
