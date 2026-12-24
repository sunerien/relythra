package store

import (
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/domain"
)

// CollectionDiagnosisEvidenceLimit is the single page analyzed by the Worker.
const CollectionDiagnosisEvidenceLimit = 100

// CollectionDiagnosis identifies the exact inputs used at completion. Keep
// evidence payloads, candidate details and live configuration out of the job.
type CollectionDiagnosis struct {
	InvestigationID    string                    `json:"investigation_id"`
	ProjectID          string                    `json:"project_id"`
	ProjectSlug        string                    `json:"project_slug"`
	ServiceID          string                    `json:"service_id"`
	ServiceSlug        string                    `json:"service_slug"`
	Environment        string                    `json:"environment"`
	RuleSetVersion     string                    `json:"rule_set_version"`
	ThresholdVersion   string                    `json:"threshold_version"`
	ProofPolicyVersion string                    `json:"proof_policy_version"`
	Status             string                    `json:"status"`
	EvidenceTotal      int                       `json:"evidence_total"`
	EvidenceTruncated  bool                      `json:"evidence_truncated"`
	InputEvidence      []diagnosis.InputEvidence `json:"input_evidence"`
}

func (d *CollectionDiagnosis) validFor(status domain.InvestigationStatus) bool {
	if status == domain.InvestigationFailed {
		return d == nil
	}
	if d == nil || d.InputEvidence == nil || d.RuleSetVersion != diagnosis.RuleSetVersion ||
		d.ThresholdVersion != diagnosis.RuleSetVersion || d.ProofPolicyVersion != diagnosis.ProofPolicyVersion {
		return false
	}
	switch status {
	case domain.InvestigationCompleted:
		if d.Status != diagnosis.StatusCandidatesFound || len(d.InputEvidence) == 0 {
			return false
		}
	case domain.InvestigationInsufficientEvidence:
		if d.Status != diagnosis.StatusInconclusive {
			return false
		}
	default:
		return false
	}
	if d.EvidenceTruncated {
		return len(d.InputEvidence) == 0 && d.EvidenceTotal > CollectionDiagnosisEvidenceLimit
	}
	if d.EvidenceTotal != len(d.InputEvidence) || d.EvidenceTotal > CollectionDiagnosisEvidenceLimit {
		return false
	}
	var previous string
	for _, ref := range d.InputEvidence {
		if !domain.IsID(ref.EvidenceID) || ref.EvidenceID <= previous || ref.RuntimeMappingVersion < 0 {
			return false
		}
		previous = ref.EvidenceID
	}
	return true
}
