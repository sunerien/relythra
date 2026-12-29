// Package diagnosissnapshot adapts persisted investigation inputs to the
// deterministic rules used by the API, Worker and offline replay.
package diagnosissnapshot

import (
	"context"
	"errors"
	"reflect"
	"slices"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/store"
)

const EvidenceLimit = store.CollectionDiagnosisEvidenceLimit

type Result struct {
	// Only sealed reports without a marker use the original projection.
	legacyHypotheses   bool
	DeploymentCoverage *diagnosis.DeploymentCoverage `json:"deployment_coverage,omitempty"`
	InvestigationID    string                        `json:"investigation_id"`
	EvidenceTotal      int                           `json:"evidence_total"`
	EvidenceLimit      int                           `json:"evidence_limit"`
	EvidenceTruncated  bool                          `json:"evidence_truncated"`
	diagnosis.AnalysisResult
}

func Truncated(timeline store.InvestigationTimeline) bool {
	return timeline.HasMore || timeline.Total > len(timeline.Items) || len(timeline.Items) > EvidenceLimit
}

// Analyze takes the registration separately. Evidence labels must never
// supply the trusted project or service used for matching.
func Analyze(ctx context.Context, id string, registration store.InvestigationContext, timeline store.InvestigationTimeline) (diagnosis.AnalysisResult, error) {
	return analyzeVersion(ctx, id, registration, timeline, diagnosis.RuleSetVersion)
}

func analyzeVersion(ctx context.Context, id string, registration store.InvestigationContext, timeline store.InvestigationTimeline, version string) (diagnosis.AnalysisResult, error) {
	if Truncated(timeline) {
		if !diagnosis.SupportsRuleSet(version) {
			return diagnosis.AnalysisResult{}, diagnosis.ErrInvalidInput
		}
		result := diagnosis.IncompleteSnapshot()
		result.RuleSetVersion, result.ThresholdVersion = version, version
		result.ProofPolicyVersion = diagnosis.PolicyForRuleSet(version)
		return result, nil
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
	analysis, err := diagnosis.AnalyzeVersion(ctx, diagnosis.AnalysisInput{InvestigationID: id, Evidence: items, Scope: scope}, version)
	if timeline.DeploymentCoverage.Incomplete() {
		for i := range analysis.Candidates {
			analysis.Candidates[i].TriggerChange = ""
		}
	}
	return analysis, err
}

// ReplayCollection uses the registration sealed by the Worker. Never fall
// back to the current service, mapping or timeline for an incomplete read.
func ReplayCollection(ctx context.Context, id string, inputs store.CollectionDiagnosisInputs) (Result, error) {
	saved := inputs.Snapshot
	if saved.HypothesisVersion != "" && (saved.HypothesisVersion != diagnosis.HypothesisVersion || saved.Report == nil) {
		return Result{}, errors.New("unsupported hypothesis manifest")
	}
	if saved.InvestigationID != id || !saved.ValidEvidenceList() || len(inputs.Items) != len(saved.InputEvidence) {
		return Result{}, errors.New("collection diagnosis input mismatch")
	}
	registration := store.InvestigationContext{
		InvestigationID: id, MappingStatus: "MATCHED",
		Project:     store.ContextEntity{ID: saved.ProjectID, Slug: saved.ProjectSlug},
		Service:     &store.ContextEntity{ID: saved.ServiceID, Slug: saved.ServiceSlug},
		Environment: &saved.Environment,
	}
	timeline := store.InvestigationTimeline{DeploymentCoverage: saved.DeploymentCoverage, InvestigationID: id, Items: inputs.Items, Total: saved.EvidenceTotal, Limit: EvidenceLimit}
	analysis, err := analyzeVersion(ctx, id, registration, timeline, saved.RuleSetVersion)
	if err != nil {
		return Result{}, errors.New("cannot analyze saved diagnosis inputs")
	}
	if analysis.RuleSetVersion != saved.RuleSetVersion || analysis.ThresholdVersion != saved.ThresholdVersion ||
		analysis.ProofPolicyVersion != saved.ProofPolicyVersion || analysis.Status != saved.AnalysisStatus() ||
		!slices.Equal(analysis.InputEvidence, saved.InputEvidence) {
		return Result{}, errors.New("recomputed diagnosis does not match the saved inputs or status")
	}
	result := Result{
		legacyHypotheses:   saved.HypothesisVersion == "",
		InvestigationID:    id,
		EvidenceTotal:      saved.EvidenceTotal,
		EvidenceLimit:      EvidenceLimit,
		EvidenceTruncated:  saved.EvidenceTruncated,
		DeploymentCoverage: saved.DeploymentCoverage,
		AnalysisResult:     analysis,
	}
	if saved.GapVersion != "" && (saved.Report == nil || (saved.GapVersion != "v1" && saved.GapVersion != store.RecoveryGapVersion)) {
		return Result{}, errors.New("unsupported recovery gap manifest")
	}
	if saved.Report != nil {
		expected := rebuild(result, inputs.Items, saved.Report.ModelReview, saved.GapVersion)
		if !reflect.DeepEqual(expected, *saved.Report) {
			return Result{}, errors.New("diagnosis report differs from the sealed result")
		}
	}
	return result, nil
}
