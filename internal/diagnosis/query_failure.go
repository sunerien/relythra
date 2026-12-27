package diagnosis

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/Weiki886/relythra/internal/datasource"
)

// A failed query is a limit on certainty, never support or counterevidence.
// Match only the telemetry behind the proof, not the earlier deployment or diff.
func capQueryFailures(proof *ProofEvaluation, candidate *Candidate, scope *ServiceScope, items map[string]Evidence) {
	if proof.Confidence != ConfidenceHigh {
		return
	}
	service := candidate.EntityID
	if candidate.EntityType != "SERVICE" {
		if scope == nil {
			return
		}
		service = scope.ServiceID
	}
	var missing []string
	for _, gap := range items {
		if gap.Completeness != "MISSING" || gap.EntityType != "SERVICE" || gap.EntityID == nil || *gap.EntityID != service ||
			(gap.SourceType != "PROMETHEUS" && gap.SourceType != "LOKI") {
			continue
		}
		var summary struct {
			Kind       string `json:"kind"`
			Reason     string `json:"reason_code"`
			TemplateID string `json:"template_id"`
			Version    int    `json:"template_version"`
		}
		if json.Unmarshal(gap.ValueSummary, &summary) != nil || summary.Kind != "collection_gap" || summary.Reason == "" {
			continue
		}
		// Report only a registered template name, never arbitrary source text.
		query, _, err := registeredTemplate(gap)
		if err != nil || query.TemplateID != summary.TemplateID || query.TemplateVersion != summary.Version {
			continue
		}
		templates, issues := datasource.ResolveTemplates(datasource.SourceType(gap.SourceType), []string{query.TemplateID})
		if len(issues) != 0 || len(templates) != 1 || templates[0].Version != query.TemplateVersion {
			continue
		}
		for _, id := range proof.SupportEvidenceIDs {
			signal := items[id]
			switch signal.SourceType {
			case "PROMETHEUS", "LOKI", "RUNTIME":
				if !signal.ObservedEnd.Before(gap.ObservedStart) && !gap.ObservedEnd.Before(signal.ObservedStart) {
					missing = append(missing, templates[0].ID)
				}
			}
		}
	}
	if len(missing) == 0 {
		return
	}
	slices.Sort(missing)
	missing = slices.Compact(missing)
	proof.Confidence = ConfidenceMedium
	proof.Reasons = append(proof.Reasons, "source_query_failed")
	slices.Sort(proof.Reasons)
	proof.Explanation += " Confidence is capped at MEDIUM because these queries failed during the observation window: " + strings.Join(missing, ", ") + "."
	candidate.MissingRequirements = uniqueSorted(append(candidate.MissingRequirements, missing...))
}
