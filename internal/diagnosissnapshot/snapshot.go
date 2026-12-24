// Package diagnosissnapshot adapts persisted investigation inputs to the
// deterministic rules used by the API, Worker and offline replay.
package diagnosissnapshot

import (
	"context"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/store"
)

const EvidenceLimit = store.CollectionDiagnosisEvidenceLimit

type Result struct {
	InvestigationID   string `json:"investigation_id"`
	EvidenceTotal     int    `json:"evidence_total"`
	EvidenceLimit     int    `json:"evidence_limit"`
	EvidenceTruncated bool   `json:"evidence_truncated"`
	diagnosis.AnalysisResult
}

func Truncated(timeline store.InvestigationTimeline) bool {
	return timeline.HasMore || timeline.Total > len(timeline.Items) || len(timeline.Items) > EvidenceLimit
}

// Analyze takes the registration separately. Evidence labels must never
// supply the trusted project or service used for matching.
func Analyze(ctx context.Context, id string, registration store.InvestigationContext, timeline store.InvestigationTimeline) (diagnosis.AnalysisResult, error) {
	if Truncated(timeline) {
		return diagnosis.IncompleteSnapshot(), nil
	}
	var scope *diagnosis.ServiceScope
	if registration.InvestigationID == id && registration.MappingStatus == "MATCHED" && registration.Service != nil && registration.Environment != nil {
		scope = &diagnosis.ServiceScope{
			ProjectSlug:     registration.Project.Slug,
			InvestigationID: id, ProjectID: registration.Project.ID, ServiceID: registration.Service.ID,
			ServiceSlug: registration.Service.Slug, Environment: *registration.Environment,
		}
	}
	items := make([]diagnosis.Evidence, 0, len(timeline.Items))
	for _, item := range timeline.Items {
		items = append(items, diagnosis.Evidence{
			ID: item.ID, InvestigationID: item.InvestigationID,
			SourceType: item.SourceType, EntityType: item.EntityType, EntityID: item.EntityID,
			ObservedStart: item.ObservedStart, ObservedEnd: item.ObservedEnd,
			QueryParameters: item.QueryParameters, ValueSummary: item.ValueSummary,
			Completeness: item.Completeness, IndependenceGroup: item.IndependenceGroup,
		})
	}
	return diagnosis.Analyze(ctx, diagnosis.AnalysisInput{InvestigationID: id, Evidence: items, Scope: scope})
}
