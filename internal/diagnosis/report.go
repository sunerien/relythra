package diagnosis

import "time"

// Report is the versioned output of the deterministic ranking.
type Report struct {
	ReportVersion       string              `json:"report_version"`
	InvestigationID     string              `json:"investigation_id"`
	RuleSetVersion      string              `json:"rule_set_version"`
	ThresholdVersion    string              `json:"threshold_version"`
	ProofPolicyVersion  string              `json:"proof_policy_version"`
	EvidenceTotal       int                 `json:"evidence_total"`
	EvidenceLimit       int                 `json:"evidence_limit"`
	EvidenceTruncated   bool                `json:"evidence_truncated"`
	InputEvidence       []InputEvidence     `json:"input_evidence"`
	AnalysisStatus      string              `json:"analysis_status"`
	Status              string              `json:"status"`
	Summary             string              `json:"summary"`
	SignalTotal         int                 `json:"signal_total"`
	EligibleTotal       int                 `json:"eligible_total"`
	Candidates          []ReportCandidate   `json:"candidates"`
	ExcludedReasons     []string            `json:"excluded_reasons"`
	MissingRequirements []string            `json:"missing_requirements"`
	Timeline            []ReportObservation `json:"timeline"`
}

type ReportCandidate struct {
	EntityType          string           `json:"entity_type"`
	EntityID            string           `json:"entity_id"`
	RuleID              string           `json:"rule_id"`
	FaultType           string           `json:"fault_type"`
	Confidence          string           `json:"confidence"`
	Mechanism           string           `json:"mechanism"`
	TriggerChange       string           `json:"trigger_change,omitempty"`
	MissingRequirements []string         `json:"missing_requirements"`
	Proof               *ProofEvaluation `json:"proof"`
	Review              string           `json:"review"`
}

type ReportObservation struct {
	EvidenceID    string    `json:"evidence_id"`
	SourceType    string    `json:"source_type"`
	ObservedStart time.Time `json:"observed_start"`
	ObservedEnd   time.Time `json:"observed_end"`
	Completeness  string    `json:"completeness"`
}
