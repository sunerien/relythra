package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/domain"
)

// Insert before releasing the lease. The final lease check and manifest
// trigger can still roll back the report and the terminal transition.
func insertRuleReport(ctx context.Context, tx *sql.Tx, jobID string, snapshot *CollectionDiagnosis, status domain.InvestigationStatus) error {
	r := snapshot.Report
	if (r.HypothesisVersion != "" && r.HypothesisVersion != diagnosis.HypothesisVersion) ||
		!reflect.DeepEqual(r.DeploymentCoverage, snapshot.DeploymentCoverage) || r.InvestigationID != snapshot.InvestigationID || r.AnalysisStatus != snapshot.AnalysisStatus() || (r.ModelDegraded() && status != domain.InvestigationInsufficientEvidence) ||
		r.RuleSetVersion != snapshot.RuleSetVersion || r.ThresholdVersion != snapshot.ThresholdVersion ||
		r.ProofPolicyVersion != snapshot.ProofPolicyVersion || r.ReportVersion != "v1" ||
		r.EvidenceLimit != CollectionDiagnosisEvidenceLimit || r.EvidenceTotal != snapshot.EvidenceTotal ||
		r.EvidenceTruncated != snapshot.EvidenceTruncated || !slices.Equal(r.InputEvidence, snapshot.InputEvidence) ||
		len(r.Timeline) != len(r.InputEvidence) || r.EligibleTotal < 0 || r.EligibleTotal > r.SignalTotal ||
		len(r.Candidates) != min(3, r.EligibleTotal) || (r.AnalysisStatus == diagnosis.StatusCandidatesFound) != (r.SignalTotal > 0) ||
		(r.Status != diagnosis.StatusInconclusive && r.Status != diagnosis.StatusCandidatesFound) ||
		(r.Status == diagnosis.StatusCandidatesFound) != (len(r.Candidates) > 0) {
		return ErrInvalidInput
	}
	ids := make(map[string]bool, len(r.InputEvidence))
	for _, ref := range r.InputEvidence {
		ids[ref.EvidenceID] = false
	}
	for _, obs := range r.Timeline {
		if seen, ok := ids[obs.EvidenceID]; !ok || seen {
			return ErrInvalidInput
		}
		ids[obs.EvidenceID] = true
	}
	confidence := diagnosis.ConfidenceInconclusive
	recommendations := make([]string, 0, len(r.Candidates))
	gaps := append([]string{}, r.MissingRequirements...)
	gaps = append(gaps, r.RecoveryGaps...)
	gaps = append(gaps, r.ExcludedReasons...)
	for i, c := range r.Candidates {
		switch c.Confidence {
		case diagnosis.ConfidenceHigh, diagnosis.ConfidenceMedium, diagnosis.ConfidenceLow:
		default:
			return ErrInvalidInput
		}
		if c.Mechanism == "" || c.Proof == nil || c.Confidence != c.Proof.Confidence || c.FaultType != c.Proof.FaultType ||
			c.Proof.PolicyVersion != r.ProofPolicyVersion || len(c.Proof.SupportEvidenceIDs) == 0 {
			return ErrInvalidInput
		}
		if (c.Hypothesis != nil) != (r.HypothesisVersion != "") || (c.Hypothesis != nil && !validHypothesis(c, r.DeploymentCoverage)) {
			return ErrInvalidInput
		}
		for _, refs := range [][]string{c.Proof.SupportEvidenceIDs, c.Proof.ContradictEvidenceIDs} {
			for _, id := range refs {
				if !ids[id] {
					return ErrInvalidInput
				}
			}
		}
		for _, check := range c.Proof.Assessments {
			for _, id := range check.EvidenceIDs {
				if !ids[id] {
					return ErrInvalidInput
				}
			}
		}
		if i == 0 && !r.ModelDegraded() {
			confidence = c.Confidence
		}
		recommendations = append(recommendations, c.Review)
		gaps = append(gaps, c.MissingRequirements...)
	}
	slices.Sort(gaps)
	raw, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode rule report: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
		WITH generated AS (
			INSERT INTO reports (investigation_id,result_status,confidence,summary,recommendations,data_gaps,timeline,rule_report,model,prompt_version)
			VALUES ($1,$2,$3,$4,to_jsonb($5::text[]),to_jsonb($6::text[]),$7::jsonb->'timeline',$7::jsonb,
 $7::jsonb->'model_review'->>'model',$7::jsonb->'model_review'->>'prompt_version')
			RETURNING id
		)
		INSERT INTO audit_events(actor,action,object_type,object_id,result,request_id,occurred_at)
		SELECT 'worker','report.generated','report',id::text,'SUCCEEDED',$8,clock_timestamp() FROM generated`,
		snapshot.InvestigationID, status, confidence, r.Summary, recommendations, slices.Compact(gaps), raw, jobID)
	if err != nil {
		return fmt.Errorf("insert rule report: %w", err)
	}
	return nil
}

// The report membership check above also applies to each field-specific
// citation. A failed readiness comparison can itself show wider impact.
func validHypothesis(c diagnosis.ReportCandidate, coverage *diagnosis.DeploymentCoverage) bool {
	h := c.Hypothesis
	if len(h.EntityEvidenceIDs) == 0 || len(h.MechanismEvidenceIDs) == 0 || h.ScopeEvidenceIDs == nil || h.ChangeEvidenceIDs == nil {
		return false
	}
	for _, group := range [][]string{h.EntityEvidenceIDs, h.MechanismEvidenceIDs, h.ChangeEvidenceIDs} {
		for _, id := range group {
			if !slices.Contains(c.Proof.SupportEvidenceIDs, id) {
				return false
			}
		}
	}
	for _, id := range h.ScopeEvidenceIDs {
		if !slices.Contains(c.Proof.SupportEvidenceIDs, id) && !slices.Contains(c.Proof.ContradictEvidenceIDs, id) {
			return false
		}
	}
	switch h.AffectedScope {
	case "unknown":
		if len(h.ScopeEvidenceIDs) > 0 {
			return false
		}
	case "single_container", "multi_instance", "service_wide":
		if len(h.ScopeEvidenceIDs) == 0 {
			return false
		}
	default:
		return false
	}
	switch h.TriggerChange {
	case "unknown":
		return h.DeploymentID == "" && len(h.ChangeEvidenceIDs) == 0
	case "sql_change_associated", "configuration_change_associated":
		if !domain.IsID(h.DeploymentID) || len(h.ChangeEvidenceIDs) < 2 || coverage.Incomplete() || len(c.Proof.ContradictEvidenceIDs) > 0 {
			return false
		}
		if coverage != nil && (len(coverage.Candidates) != 1 || coverage.Candidates[0].DeploymentID != h.DeploymentID ||
			!slices.Contains(h.ChangeEvidenceIDs, coverage.Candidates[0].EvidenceID)) {
			return false
		}
		fault, obligation := diagnosis.ProofFaultSlowSQL, "relevant_deployment_change"
		if h.TriggerChange == "configuration_change_associated" {
			fault, obligation = diagnosis.ProofFaultConfiguration, "matching_configuration_change"
		}
		return c.FaultType == fault && slices.ContainsFunc(c.Proof.Assessments, func(a diagnosis.ProofAssessment) bool {
			return a.ObligationID == obligation && a.Status == diagnosis.ProofStatusSatisfied && slices.Equal(a.EvidenceIDs, h.ChangeEvidenceIDs)
		})
	}
	return false
}
