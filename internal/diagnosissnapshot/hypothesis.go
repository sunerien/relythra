package diagnosissnapshot

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/store"
)

// Use named proof obligations, never the entity type as a proxy for impact.
// Scope is the observed signal, not a count of affected users.
func describeHypothesis(c diagnosis.Candidate, items map[string]store.InvestigationTimelineItem, coverage *diagnosis.DeploymentCoverage) *diagnosis.Hypothesis {
	h := &diagnosis.Hypothesis{AffectedScope: "unknown", TriggerChange: "unknown",
		EntityEvidenceIDs: []string{}, MechanismEvidenceIDs: []string{}, ScopeEvidenceIDs: []string{}, ChangeEvidenceIDs: []string{}}
	policy, ok := diagnosis.LookupProofPolicy(c.FaultType)
	if !ok {
		return h
	}
	checks := map[string][]string{}
	for _, a := range c.Proof.Assessments {
		if a.Status != diagnosis.ProofStatusSatisfied {
			continue
		}
		if slices.Contains(policy.MinimumObligationIDs, a.ObligationID) {
			h.MechanismEvidenceIDs = append(h.MechanismEvidenceIDs, a.EvidenceIDs...)
			if a.ObligationID == policy.MinimumObligationIDs[0] {
				h.EntityEvidenceIDs = sortedIDs(a.EvidenceIDs)
			}
		}
		if len(a.EvidenceIDs) > 0 && !slices.ContainsFunc(a.EvidenceIDs, func(id string) bool { return items[id].Completeness != "COMPLETE" }) {
			checks[a.ObligationID] = sortedIDs(a.EvidenceIDs)
		}
	}
	h.MechanismEvidenceIDs = slices.Compact(sortedIDs(h.MechanismEvidenceIDs))
	switch c.FaultType {
	case diagnosis.ProofFaultMemoryLeak:
		if c.EntityType != "CONTAINER" {
			break
		}
		// ConcurrentGrowth requires complete grids and reciprocal links for
		// both containers, even if other observations in the batch are partial.
		if ids := checks["same_container_memory_growth"]; len(ids) > 0 {
			h.AffectedScope, h.ScopeEvidenceIDs = "single_container", ids
		}
		if c.PeerComparison != nil {
			for _, s := range c.PeerComparison.Snapshots {
				if len(s.ConcurrentGrowth) == 0 {
					continue
				}
				if slices.Contains(c.Proof.SupportEvidenceIDs, s.EvidenceID) {
					h.AffectedScope, h.ScopeEvidenceIDs = "multi_instance", []string{s.EvidenceID}
					break
				}
				// A concurrent window excluded from the proof still prevents
				// us from reporting just one affected container.
				h.AffectedScope, h.ScopeEvidenceIDs = "unknown", []string{}
			}
		}
	case diagnosis.ProofFaultDiskCapacity:
		if ids := checks["multiple_services_reporting_enospc"]; len(ids) > 0 {
			h.AffectedScope, h.ScopeEvidenceIDs = "multi_instance", ids
		}
	case diagnosis.ProofFaultRuntimeResource:
		// A peer HTTP failure contradicts an isolated probe observation.
		peers := c.HostReadinessComparison
		if peers == nil || items[peers.ReadinessEvidenceID].Completeness != "COMPLETE" {
			break
		}
		id := peers.ReadinessEvidenceID
		switch {
		case len(peers.NotReadyContainerIDs) > 1 && slices.Contains(c.Proof.ContradictEvidenceIDs, id):
			h.AffectedScope, h.ScopeEvidenceIDs = "multi_instance", []string{id}
		case len(peers.NotReadyContainerIDs) == 1 && slices.Contains(checks["affected_scope_confirmed"], id) &&
			!slices.Contains(c.Proof.Reasons, "mapped_peer_http_5xx"):
			h.AffectedScope, h.ScopeEvidenceIDs = "single_container", []string{id}
		}
	case diagnosis.ProofFaultSlowSQL:
		// Service P95 is an aggregate. It does not show that every replica failed.
		for _, id := range checks["service_and_query_latency_rise_correlated"] {
			item := items[id]
			var q struct {
				Template string `json:"template_id"`
			}
			if item.SourceType == "PROMETHEUS" && item.EntityID != nil && *item.EntityID == c.EntityID &&
				json.Unmarshal(item.QueryParameters, &q) == nil && q.Template == "prometheus.service.latency.v1" {
				h.AffectedScope = "service_wide"
				h.ScopeEvidenceIDs = append(h.ScopeEvidenceIDs, id)
			}
		}
	}
	if len(c.Proof.ContradictEvidenceIDs) > 0 || coverage.Incomplete() {
		return h
	}
	var kind string
	var ids []string
	switch c.FaultType {
	case diagnosis.ProofFaultSlowSQL:
		kind, ids = "sql_change_associated", checks["relevant_deployment_change"]
	case diagnosis.ProofFaultConfiguration:
		kind, ids = "configuration_change_associated", checks["matching_configuration_change"]
	}
	if event := matchedChange(ids, items, coverage); event != "" {
		h.TriggerChange, h.DeploymentID, h.ChangeEvidenceIDs = kind, event, ids
	}
	return h
}

// The rule already checked the SQL fingerprint or configuration key and
// timing. Require one unambiguous event and revision within that assessment.
func matchedChange(ids []string, items map[string]store.InvestigationTimelineItem, coverage *diagnosis.DeploymentCoverage) string {
	if len(ids) == 0 {
		return ""
	}
	var deployment, github string
	for _, id := range ids {
		switch items[id].SourceType {
		case "DEPLOYMENT":
			if deployment != "" {
				return ""
			}
			deployment = id
		case "GITHUB":
			if github != "" {
				return ""
			}
			github = id
		}
	}
	var event struct {
		ID string `json:"deployment_event_id"`
	}
	var release struct {
		Commit      string `json:"commit_sha"`
		Consistency string `json:"source_consistency"`
	}
	var revision struct {
		ID     string `json:"deployment_event_id"`
		Commit string `json:"commit_sha"`
	}
	if json.Unmarshal(items[deployment].QueryParameters, &event) != nil || !domain.IsID(event.ID) ||
		json.Unmarshal(items[deployment].ValueSummary, &release) != nil || release.Consistency == "SOURCE_CONFLICT" ||
		json.Unmarshal(items[github].QueryParameters, &revision) != nil || revision.ID != event.ID ||
		len(revision.Commit) != 40 || !strings.EqualFold(release.Commit, revision.Commit) {
		return ""
	}
	if coverage != nil && (len(coverage.Candidates) != 1 || coverage.Candidates[0].DeploymentID != event.ID || coverage.Candidates[0].EvidenceID != github) {
		return ""
	}
	for _, item := range items {
		if item.SourceType == "DEPLOYMENT" && item.ID != deployment {
			return ""
		}
	}
	return event.ID
}
