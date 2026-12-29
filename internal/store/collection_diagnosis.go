package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/domain"
)

// CollectionDiagnosisEvidenceLimit is the single page analyzed by the Worker.
const CollectionDiagnosisEvidenceLimit = 100

// RecoveryGapVersion selects the report projection sealed by new workers.
const RecoveryGapVersion = "v2"

// CollectionDiagnosis identifies the exact inputs used at completion. Keep
// evidence payloads, candidate details and live configuration out of the job.
type CollectionDiagnosis struct {
	HypothesisVersion  string                        `json:"hypothesis_version,omitempty"`
	DeploymentCoverage *diagnosis.DeploymentCoverage `json:"deployment_coverage,omitempty"`
	GapVersion         string                        `json:"gap_version,omitempty"`
	// Persisted separately from the job manifest. Nil for legacy jobs.
	Report             *diagnosis.Report         `json:"-"`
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

// AnalysisStatus distinguishes the reproducible rule result from an
// inconclusive terminal decision caused by unavailable model advice.
func (d *CollectionDiagnosis) AnalysisStatus() string {
	if d.Status == diagnosis.StatusInconclusive && d.Report.ModelDegraded() {
		return d.Report.AnalysisStatus
	}
	return d.Status
}

func (d *CollectionDiagnosis) supportedVersions() bool {
	return diagnosis.SupportsRuleSet(d.RuleSetVersion) && d.ThresholdVersion == d.RuleSetVersion &&
		d.ProofPolicyVersion == diagnosis.PolicyForRuleSet(d.RuleSetVersion)
}

func (d *CollectionDiagnosis) validFor(status domain.InvestigationStatus) bool {
	if status == domain.InvestigationFailed {
		return d == nil
	}
	// Only readers may select an older ruleset.
	return d != nil && d.RuleSetVersion == diagnosis.RuleSetVersion && d.supportedVersions() && d.matchesStatus(status)
}

func (d *CollectionDiagnosis) matchesStatus(status domain.InvestigationStatus) bool {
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
	return d.ValidEvidenceList()
}

// ValidEvidenceList distinguishes a skipped page from a complete (possibly
// empty) set and bounds the IDs used for both persistence and replay.
func (d *CollectionDiagnosis) ValidEvidenceList() bool {
	if d.InputEvidence == nil {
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
		switch ref.SourceMappingType {
		case "":
			if ref.SourceMappingVersion != 0 {
				return false
			}
		case "PROMETHEUS", "LOKI", "GITHUB":
			if ref.SourceMappingVersion < 1 {
				return false
			}
		default:
			return false
		}
		previous = ref.EvidenceID
	}
	return true
}

var ErrDiagnosisVersionUnavailable = errors.New("saved diagnosis version is unavailable")

// CollectionDiagnosisInputs is internal replay material, never an API response.
type CollectionDiagnosisInputs struct {
	ReportID string
	Snapshot CollectionDiagnosis
	Items    []InvestigationTimelineItem
}

// GetCollectionDiagnosis reads immutable records only. Both the sealed job
// and its Evidence are append-only, so later inserts cannot change this set.
func (repository *Postgres) GetCollectionDiagnosis(ctx context.Context, id string) (CollectionDiagnosisInputs, error) {
	if !domain.IsID(id) {
		return CollectionDiagnosisInputs{}, ErrInvalidInput
	}
	var raw []byte
	var status domain.InvestigationStatus
	var hasBounds bool
	var report []byte
	var reportID string
	err := repository.db.QueryRowContext(ctx, `
		SELECT j.diagnosis_snapshot, i.status, r.rule_report, COALESCE(r.id::text,''),
		       jsonb_strip_nulls(j.diagnosis_snapshot) ?& ARRAY['evidence_total','evidence_truncated']
		FROM investigation_collection_jobs j
		JOIN investigations i ON i.id=j.investigation_id
		LEFT JOIN reports r ON r.investigation_id=i.id AND r.rule_report IS NOT NULL
		WHERE j.investigation_id=$1 AND j.status='COMPLETED' AND j.diagnosis_snapshot IS NOT NULL
	`, id).Scan(&raw, &status, &report, &reportID, &hasBounds)
	if errors.Is(err, sql.ErrNoRows) {
		return CollectionDiagnosisInputs{}, ErrNotFound
	}
	if err != nil {
		return CollectionDiagnosisInputs{}, fmt.Errorf("read collection diagnosis: %w", err)
	}
	var saved CollectionDiagnosis
	if !hasBounds || json.Unmarshal(raw, &saved) != nil || saved.InvestigationID != id ||
		!domain.IsID(saved.ProjectID) || saved.ProjectSlug == "" || !domain.IsID(saved.ServiceID) ||
		saved.ServiceSlug == "" || saved.Environment == "" || saved.RuleSetVersion == "" ||
		saved.ThresholdVersion == "" || saved.ProofPolicyVersion == "" {
		return CollectionDiagnosisInputs{}, errors.New("invalid saved diagnosis metadata")
	}
	if !saved.supportedVersions() {
		return CollectionDiagnosisInputs{}, ErrDiagnosisVersionUnavailable
	}
	if !saved.matchesStatus(status) {
		return CollectionDiagnosisInputs{}, errors.New("invalid saved diagnosis inputs")
	}
	if reportID != "" && (json.Unmarshal(report, &saved.Report) != nil || saved.Report == nil) {
		return CollectionDiagnosisInputs{}, errors.New("invalid stored rule report")
	}
	inputs := CollectionDiagnosisInputs{ReportID: reportID, Snapshot: saved, Items: make([]InvestigationTimelineItem, 0, len(saved.InputEvidence))}
	if len(saved.InputEvidence) == 0 {
		return inputs, nil
	}

	ids := make([]string, len(saved.InputEvidence))
	for i, ref := range saved.InputEvidence {
		ids[i] = ref.EvidenceID
	}
	rows, err := repository.db.QueryContext(ctx, `
		SELECT `+evidenceColumns+` FROM evidence
		WHERE investigation_id=$1 AND id=ANY($2::uuid[])
		ORDER BY `+timelineEvidenceOrder, id, ids)
	if err != nil {
		return CollectionDiagnosisInputs{}, fmt.Errorf("read collection diagnosis evidence: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanEvidence(rows)
		if err != nil {
			return CollectionDiagnosisInputs{}, fmt.Errorf("scan collection diagnosis evidence: %w", err)
		}
		inputs.Items = append(inputs.Items, InvestigationTimelineItem{Evidence: item})
	}
	if err := rows.Err(); err != nil {
		return CollectionDiagnosisInputs{}, fmt.Errorf("iterate collection diagnosis evidence: %w", err)
	}
	if len(inputs.Items) != len(ids) {
		return CollectionDiagnosisInputs{}, errors.New("missing collection diagnosis evidence")
	}
	return inputs, nil
}
