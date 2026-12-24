package diagnosissnapshot

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/store"
)

// Report is a read-only projection of a verified replay. It has no stored
// Report ID or generation timestamp. Version the ranking independently.
type Report struct {
	ReportVersion       string                    `json:"report_version"`
	InvestigationID     string                    `json:"investigation_id"`
	RuleSetVersion      string                    `json:"rule_set_version"`
	ThresholdVersion    string                    `json:"threshold_version"`
	ProofPolicyVersion  string                    `json:"proof_policy_version"`
	EvidenceTotal       int                       `json:"evidence_total"`
	EvidenceLimit       int                       `json:"evidence_limit"`
	EvidenceTruncated   bool                      `json:"evidence_truncated"`
	InputEvidence       []diagnosis.InputEvidence `json:"input_evidence"`
	AnalysisStatus      string                    `json:"analysis_status"`
	Status              string                    `json:"status"`
	Summary             string                    `json:"summary"`
	SignalTotal         int                       `json:"signal_total"`
	EligibleTotal       int                       `json:"eligible_total"`
	Candidates          []ReportCandidate         `json:"candidates"`
	ExcludedReasons     []string                  `json:"excluded_reasons"`
	MissingRequirements []string                  `json:"missing_requirements"`
	Timeline            []ReportObservation       `json:"timeline"`
}

type ReportCandidate struct {
	EntityType          string                     `json:"entity_type"`
	EntityID            string                     `json:"entity_id"`
	RuleID              string                     `json:"rule_id"`
	FaultType           string                     `json:"fault_type"`
	Confidence          string                     `json:"confidence"`
	TriggerChange       string                     `json:"trigger_change,omitempty"`
	MissingRequirements []string                   `json:"missing_requirements"`
	Proof               *diagnosis.ProofEvaluation `json:"proof"`
	Review              string                     `json:"review"`
}

type ReportObservation struct {
	EvidenceID    string    `json:"evidence_id"`
	SourceType    string    `json:"source_type"`
	ObservedStart time.Time `json:"observed_start"`
	ObservedEnd   time.Time `json:"observed_end"`
	Completeness  string    `json:"completeness"`
}

func ReplayReport(ctx context.Context, id string, inputs store.CollectionDiagnosisInputs) (Report, error) {
	result, err := ReplayCollection(ctx, id, inputs)
	if err != nil {
		return Report{}, err
	}
	return buildReport(result, inputs.Items), nil
}

func buildReport(result Result, items []store.InvestigationTimelineItem) Report {
	report := Report{
		ReportVersion:       "v1",
		InvestigationID:     result.InvestigationID,
		RuleSetVersion:      result.RuleSetVersion,
		ThresholdVersion:    result.ThresholdVersion,
		ProofPolicyVersion:  result.ProofPolicyVersion,
		InputEvidence:       result.InputEvidence,
		EvidenceTotal:       result.EvidenceTotal,
		EvidenceLimit:       result.EvidenceLimit,
		EvidenceTruncated:   result.EvidenceTruncated,
		AnalysisStatus:      result.Status,
		Status:              diagnosis.StatusInconclusive,
		SignalTotal:         len(result.Candidates),
		Candidates:          []ReportCandidate{},
		ExcludedReasons:     []string{},
		MissingRequirements: append([]string{}, result.MissingRequirements...),
		Timeline:            make([]ReportObservation, 0, len(items)),
	}
	for _, item := range items {
		report.Timeline = append(report.Timeline, ReportObservation{
			EvidenceID:    item.ID,
			SourceType:    item.SourceType,
			Completeness:  item.Completeness,
			ObservedStart: item.ObservedStart.UTC(),
			ObservedEnd:   item.ObservedEnd.UTC(),
		})
	}

	// CANDIDATES_FOUND can include raw signals (such as a restart) and
	// proofs that failed their minimum obligations. Never pad the top three.
	for _, c := range result.Candidates {
		if c.Proof == nil {
			report.ExcludedReasons = append(report.ExcludedReasons, "no_proof_policy")
			continue
		}
		switch c.Proof.Confidence {
		case diagnosis.ConfidenceInconclusive:
			report.ExcludedReasons = append(report.ExcludedReasons, c.Proof.Reasons...)
			continue
		case diagnosis.ConfidenceHigh, diagnosis.ConfidenceMedium, diagnosis.ConfidenceLow:
			// Keep the grade assigned by the proof engine.
		default:
			report.ExcludedReasons = append(report.ExcludedReasons, "unknown_confidence")
			continue
		}
		report.Candidates = append(report.Candidates, ReportCandidate{
			EntityType:          c.EntityType,
			EntityID:            c.EntityID,
			RuleID:              c.RuleID,
			FaultType:           c.FaultType,
			Confidence:          c.Proof.Confidence,
			TriggerChange:       c.TriggerChange,
			Proof:               c.Proof,
			MissingRequirements: append([]string{}, c.MissingRequirements...),
			Review:              reviewStep(c.FaultType),
		})
	}
	slices.Sort(report.ExcludedReasons)
	report.ExcludedReasons = slices.Compact(report.ExcludedReasons)
	report.EligibleTotal = len(report.Candidates)
	switch {
	case report.EvidenceTruncated:
		report.Summary = "Analysis was skipped because the evidence exceeded the snapshot limit."
	case report.EvidenceTotal == 0:
		report.Summary = "No evidence was available when the investigation finished."
	case report.EligibleTotal == 0:
		report.Summary = "No signal met the minimum proof requirements. The cause remains unresolved."
	default:
		report.Summary = "Review the ranked hypotheses against their supporting evidence, counterevidence and gaps."
		report.Status = diagnosis.StatusCandidatesFound
		slices.SortStableFunc(report.Candidates, compareReportCandidates)
		report.Candidates = report.Candidates[:min(3, report.EligibleTotal)]
	}
	return report
}

// Break ties by identity, never by counting repeated observations.
func compareReportCandidates(a, b ReportCandidate) int {
	return cmp.Or(
		cmp.Compare(confidenceOrder(a.Confidence), confidenceOrder(b.Confidence)),
		cmp.Compare(a.FaultType, b.FaultType),
		cmp.Compare(a.EntityType, b.EntityType),
		cmp.Compare(a.EntityID, b.EntityID),
		cmp.Compare(a.RuleID, b.RuleID),
		slices.Compare(a.Proof.SupportEvidenceIDs, b.Proof.SupportEvidenceIDs),
	)
}

func confidenceOrder(confidence string) int {
	switch confidence {
	case diagnosis.ConfidenceHigh:
		return 0
	case diagnosis.ConfidenceMedium:
		return 1
	default:
		return 2
	}
}

// Suggestions are fixed review steps. They never interpolate evidence text.
func reviewStep(fault string) string {
	switch fault {
	case diagnosis.ProofFaultSlowSQL:
		return "Compare query latency and slow logs with request volume and host pressure in the same window."
	case diagnosis.ProofFaultMemoryLeak:
		return "Compare container memory with healthy peers and check whether growth preceded the restart or OOM window."
	case diagnosis.ProofFaultConfiguration:
		return "Check whether the deployed configuration changed the key named in repeated startup errors."
	case diagnosis.ProofFaultRuntimeResource:
		return "Compare host pressure and affected instances with healthy peers and competing code changes."
	default:
		return "Review the cited evidence and unresolved proof obligations."
	}
}
