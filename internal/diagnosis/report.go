package diagnosis

import "time"

// Report is the versioned output of the deterministic ranking.
type Report struct {
	HypothesisVersion   string              `json:"hypothesis_version,omitempty"`
	DeploymentCoverage  *DeploymentCoverage `json:"deployment_coverage,omitempty"`
	RecoveryGaps        []string            `json:"recovery_gaps,omitempty"`
	ModelReview         *ModelReview        `json:"model_review,omitempty"`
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

const HypothesisVersion = "v1"

// Hypothesis explains the evidence behind a final candidate. TriggerChange
// describes a possible association, never an established causal attribution.
type Hypothesis struct {
	AffectedScope        string   `json:"affected_scope"`
	TriggerChange        string   `json:"trigger_change"`
	DeploymentID         string   `json:"deployment_id,omitempty"`
	EntityEvidenceIDs    []string `json:"entity_evidence_ids"`
	MechanismEvidenceIDs []string `json:"mechanism_evidence_ids"`
	ScopeEvidenceIDs     []string `json:"scope_evidence_ids"`
	ChangeEvidenceIDs    []string `json:"change_evidence_ids"`
}

type ReportCandidate struct {
	Hypothesis          *Hypothesis      `json:"hypothesis,omitempty"`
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

// ModelReview is the bounded, replayable output of the optional adviser.
// Never persist a raw response, prompt, provider error or credentials.
type ModelReview struct {
	Provider      string     `json:"provider"`
	Model         string     `json:"model"`
	PromptVersion string     `json:"prompt_version"`
	Temperature   int        `json:"temperature"`
	MaxTokens     int        `json:"max_tokens"`
	InputSHA256   string     `json:"input_sha256"`
	OutputSHA256  string     `json:"output_sha256"`
	Status        string     `json:"status"`
	Reasons       []string   `json:"reasons"`
	Proposals     []Proposal `json:"proposals"`
}

// Entity is a local alias. The report contains the resolved identity and
// the authoritative proof, never a model-selected confidence grade.
type Proposal struct {
	Option     int      `json:"option"`
	Entity     string   `json:"entity"`
	FaultType  string   `json:"fault_type"`
	Mechanism  string   `json:"mechanism"`
	Trigger    string   `json:"trigger_change"`
	Impact     string   `json:"impact"`
	Support    []string `json:"support"`
	Counter    []string `json:"counter"`
	Confidence string   `json:"confidence"`
	Score      int      `json:"score"`
}

func (r *Report) ModelDegraded() bool {
	return r != nil && r.ModelReview != nil && r.ModelReview.Status == "degraded"
}
