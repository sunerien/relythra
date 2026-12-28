package diagnosissnapshot

import (
	"reflect"
	"slices"
	"testing"

	"github.com/Weiki886/relythra/internal/diagnosis"
)

func TestReportRanksProofsWithoutPromotingSignals(t *testing.T) {
	candidate := func(entity, confidence string) diagnosis.Candidate {
		return diagnosis.Candidate{
			EntityType: "SERVICE", EntityID: entity, RuleID: "slow-sql", FaultType: diagnosis.ProofFaultSlowSQL,
			Confidence: confidence,
			Proof: &diagnosis.ProofEvaluation{
				FaultType: diagnosis.ProofFaultSlowSQL, PolicyVersion: diagnosis.ProofPolicyVersion,
				Confidence: confidence, SupportEvidenceIDs: []string{"metric", "log"},
			},
		}
	}
	high := candidate("z", diagnosis.ConfidenceHigh)
	first := candidate("a", diagnosis.ConfidenceMedium)
	first.Proof.ContradictEvidenceIDs = []string{"traffic"}
	second := candidate("b", diagnosis.ConfidenceMedium)
	low := candidate("c", diagnosis.ConfidenceLow)
	conflict := candidate("d", diagnosis.ConfidenceInconclusive)
	conflict.Proof.Reasons = []string{"conflicting_candidates"}
	signal := diagnosis.Candidate{RuleID: diagnosis.RuleContainerRestartSignal, Confidence: diagnosis.ConfidenceLow}
	result := Result{EvidenceTotal: 3, AnalysisResult: diagnosis.AnalysisResult{
		Status: diagnosis.StatusCandidatesFound, ProofPolicyVersion: diagnosis.ProofPolicyVersion,
		Candidates: []diagnosis.Candidate{low, second, conflict, high, first, signal},
	}}
	report := BuildReport(result, nil)
	if report.Status != diagnosis.StatusCandidatesFound || report.SignalTotal != 6 || report.EligibleTotal != 4 ||
		len(report.Candidates) != 3 || report.Candidates[0].EntityID != "z" || report.Candidates[1].EntityID != "a" || report.Candidates[2].EntityID != "b" ||
		!reflect.DeepEqual(report.Candidates[1].Proof, first.Proof) || report.Candidates[1].Review == "" {
		t.Fatalf("unexpected ranking: %+v", report)
	}
	if result.Candidates[0].EntityID != "c" {
		t.Fatal("report reordered the replay")
	}
	slices.Reverse(result.Candidates)
	if !reflect.DeepEqual(report, BuildReport(result, nil)) {
		t.Fatal("ranking depends on input order")
	}
	result.Candidates = []diagnosis.Candidate{low}
	if got := BuildReport(result, nil); len(got.Candidates) != 1 || got.Candidates[0].Confidence != diagnosis.ConfidenceLow {
		t.Fatal("a proof-backed low confidence hypothesis should retain its grade")
	}
	low.TriggerChange = "deploy-a"
	result.Candidates = []diagnosis.Candidate{low}
	for _, coverage := range []*diagnosis.DeploymentCoverage{
		{Omitted: 1},
		{Candidates: []diagnosis.DeploymentCheck{{Status: "verified"}, {Status: "unexamined", Reason: "agent_budget_exhausted"}}},
		{Candidates: []diagnosis.DeploymentCheck{{Status: "failed", Reason: "timeout"}}},
	} {
		result.DeploymentCoverage = coverage
		partial := BuildReport(result, nil)
		if partial.Candidates[0].TriggerChange != "" || !slices.Contains(partial.RecoveryGaps, "deployment_comparison_incomplete") {
			t.Fatal("attributed a trigger with unchecked deployments")
		}
	}
	result.DeploymentCoverage = nil
	result.Candidates = []diagnosis.Candidate{signal, conflict}
	got := BuildReport(result, nil)
	if got.Status != diagnosis.StatusInconclusive || got.AnalysisStatus != diagnosis.StatusCandidatesFound ||
		got.Candidates == nil || len(got.Candidates) != 0 || !slices.Contains(got.ExcludedReasons, "conflicting_candidates") ||
		!slices.Contains(got.ExcludedReasons, "no_proof_policy") {
		t.Fatalf("unsupported or inconclusive signals became report candidates: %+v", got)
	}
}

func TestReportDistinguishesSkippedAndEmptyAnalysis(t *testing.T) {
	result := Result{AnalysisResult: diagnosis.IncompleteSnapshot(), EvidenceTotal: 101, EvidenceLimit: 100, EvidenceTruncated: true}
	skipped := BuildReport(result, nil)
	result.EvidenceTruncated = false
	result.EvidenceTotal = 0
	result.MissingRequirements = nil
	empty := BuildReport(result, nil)
	if skipped.Summary == "" || empty.Summary == "" || skipped.Summary == empty.Summary || !skipped.EvidenceTruncated ||
		empty.EvidenceTruncated || !slices.Contains(skipped.MissingRequirements, "complete_evidence_snapshot") {
		t.Fatal("skipped analysis is indistinguishable from an empty input")
	}
	for _, report := range []Report{skipped, empty} {
		if report.Status != diagnosis.StatusInconclusive || report.Timeline == nil || len(report.Timeline) != 0 ||
			report.Candidates == nil || len(report.Candidates) != 0 || report.MissingRequirements == nil || report.InputEvidence == nil {
			t.Fatalf("unexpected incomplete report: %+v", report)
		}
	}
}
