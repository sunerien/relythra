package diagnosissnapshot

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/store"
)

type Report = diagnosis.Report
type ReportCandidate = diagnosis.ReportCandidate
type ReportObservation = diagnosis.ReportObservation

func ReplayReport(ctx context.Context, id string, inputs store.CollectionDiagnosisInputs) (Report, error) {
	result, err := ReplayCollection(ctx, id, inputs)
	if err != nil {
		return Report{}, err
	}
	if inputs.Snapshot.Report != nil {
		return *inputs.Snapshot.Report, nil
	}
	return BuildReport(result, inputs.Items), nil
}

// Apply the limit and recovery guidance after ranking so model fallback cannot
// overwrite the guidance. Count corrections in the same deployment group once.
func finishReport(report Report, items []store.InvestigationTimelineItem, gapVersion string) Report {
	report.Candidates = report.Candidates[:min(3, len(report.Candidates))]
	if gapVersion == "" {
		return report // Sealed before recovery gaps were introduced.
	}
	if report.EvidenceTruncated {
		items = nil
	}
	hasDeployment := false
	var gaps []string
	deployments := map[string]bool{}
	for _, item := range items {
		switch item.SourceType {
		case "GRAFANA", "DEPLOYMENT", "PROMETHEUS", "LOKI", "GITHUB", "RUNTIME", "SYSTEM", "MAPPING":
			switch item.Completeness {
			case "PARTIAL", "MISSING", "EXPIRED":
				gaps = append(gaps, strings.ToLower(item.SourceType+"_"+item.Completeness))
			}
		}
		if item.SourceType == "DEPLOYMENT" {
			hasDeployment = true
			// v1 counted every group, even for unavailable observations.
			usable := item.Completeness == "COMPLETE" || item.Completeness == "PARTIAL"
			if item.IndependenceGroup != "" && (usable || gapVersion == "v1") {
				deployments[item.IndependenceGroup] = true
			}
			var summary struct {
				Consistency string `json:"source_consistency"`
			}
			if json.Unmarshal(item.ValueSummary, &summary) == nil && summary.Consistency == "SOURCE_CONFLICT" {
				gaps = append(gaps, "deployment_source_conflict")
			}
		}
	}
	if len(deployments) > 1 {
		gaps = append(gaps, "multiple_deployments")
	}
	if gapVersion == store.RecoveryGapVersion {
		switch {
		case report.EvidenceTruncated:
			gaps = append(gaps, "deployment_unavailable")
			report.Summary += " Deployment context is unavailable. Review the full timeline before attributing a release."
		case !hasDeployment:
			gaps = append(gaps, "no_deployment")
			report.Summary += " No deployment was recorded. Check the deployment history for this service and window before attributing a release."
		case len(deployments) == 0:
			gaps = append(gaps, "deployment_unavailable")
			report.Summary += " Deployment context is unavailable. Recover the deployment records before attributing a release."
		case len(deployments) > 1:
			report.Summary += " Multiple releases are possible. Compare each deployment with the incident timeline and affected instances."
		case slices.Contains(gaps, "deployment_source_conflict"):
			report.Summary += " Deployment sources disagree. Verify the release against the deployment records."
		case slices.Contains(gaps, "deployment_partial"):
			report.Summary += " Deployment details are incomplete. Verify the release version and affected instances."
		}
	}
	if report.DeploymentCoverage.Incomplete() {
		gaps = append(gaps, "deployment_comparison_incomplete")
		report.Summary += " GitHub checks are incomplete. The evidence cannot establish an exclusive deployment cause."
		for i := range report.Candidates {
			report.Candidates[i].TriggerChange = ""
		}
	}
	slices.Sort(gaps)
	report.RecoveryGaps = slices.Compact(gaps)
	return report
}

// BuildReport projects only analyzed inputs. A truncated page has no members.
func BuildReport(result Result, items []store.InvestigationTimelineItem) Report {
	return finishReport(eligibleReport(result, items), items, store.RecoveryGapVersion)
}

func eligibleReport(result Result, items []store.InvestigationTimelineItem) Report {
	if result.EvidenceTruncated {
		items = nil
	}
	report := Report{
		DeploymentCoverage:  result.DeploymentCoverage,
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
	if !result.legacyHypotheses {
		report.HypothesisVersion = diagnosis.HypothesisVersion
	}
	byID := make(map[string]store.InvestigationTimelineItem, len(items))
	for _, item := range items {
		byID[item.ID] = item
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
		var hypothesis *diagnosis.Hypothesis
		if !result.legacyHypotheses {
			hypothesis = describeHypothesis(c, byID, report.DeploymentCoverage)
		}
		candidate := ReportCandidate{
			Hypothesis:          hypothesis,
			EntityType:          c.EntityType,
			EntityID:            c.EntityID,
			RuleID:              c.RuleID,
			FaultType:           c.FaultType,
			Confidence:          c.Proof.Confidence,
			Mechanism:           mechanism(c.FaultType),
			TriggerChange:       c.TriggerChange,
			Proof:               c.Proof,
			MissingRequirements: append([]string{}, c.MissingRequirements...),
			Review:              reviewStep(c.FaultType),
		}
		c.RefineMechanism(&candidate)
		report.Candidates = append(report.Candidates, candidate)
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

// Describe a possible mechanism separately from its symptoms and trigger.
func mechanism(fault string) string {
	switch fault {
	case diagnosis.ProofFaultSlowSQL:
		return "Slow database queries may increase request latency."
	case diagnosis.ProofFaultMemoryLeak:
		return "Sustained container memory growth may exhaust available memory."
	case diagnosis.ProofFaultConfiguration:
		return "Missing or invalid configuration may prevent normal service operation."
	case diagnosis.ProofFaultDiskCapacity:
		return "Low available bytes on app-data may prevent writes by multiple services."
	case diagnosis.ProofFaultRuntimeResource:
		return "Host resource contention may disrupt workloads on the same host."
	default:
		return "The mechanism remains unknown."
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
	case diagnosis.ProofFaultDiskCapacity:
		return "Compare available bytes with ENOSPC events on the same host and mount. Check inode and quota limits."
	case diagnosis.ProofFaultRuntimeResource:
		return "Compare host pressure and affected instances with healthy peers and competing code changes."
	default:
		return "Review the cited evidence and unresolved proof obligations."
	}
}
