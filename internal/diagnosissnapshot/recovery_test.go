package diagnosissnapshot

import (
	"slices"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/store"
)

func TestReportRecoveryGaps(t *testing.T) {
	item := func(group string) store.InvestigationTimelineItem {
		return store.InvestigationTimelineItem{Evidence: store.Evidence{SourceType: "DEPLOYMENT", IndependenceGroup: group, Completeness: "PARTIAL"}}
	}
	observations := []store.InvestigationTimelineItem{item("one"), item("one")}
	if slices.Contains(BuildReport(Result{}, observations).RecoveryGaps, "multiple_deployments") {
		t.Fatal("counted correction as independent deployment")
	}
	observations = append(observations, item("two"))
	observations[2].ValueSummary = []byte(`{"source_consistency":"SOURCE_CONFLICT","secret":"canary"}`)
	r := BuildReport(Result{}, observations)
	if !slices.Contains(r.RecoveryGaps, "multiple_deployments") || !slices.Contains(r.RecoveryGaps, "deployment_source_conflict") || !slices.Contains(r.RecoveryGaps, "deployment_partial") {
		t.Fatal(r.RecoveryGaps)
	}
}

func TestDeploymentContext(t *testing.T) {
	event := func(group, state string) store.InvestigationTimelineItem {
		return store.InvestigationTimelineItem{Evidence: store.Evidence{
			SourceType: "DEPLOYMENT", IndependenceGroup: group, Completeness: state,
		}}
	}
	one := event("deployment:one", "COMPLETE")
	two := event("deployment:two", "COMPLETE")
	conflict := event("deployment:one", "PARTIAL")
	conflict.ValueSummary = []byte(`{"source_consistency":"SOURCE_CONFLICT"}`)
	github := one
	github.SourceType = "GITHUB"
	for _, status := range []string{diagnosis.StatusCandidatesFound, diagnosis.StatusInconclusive} {
		for _, tc := range []struct {
			name   string
			events []store.InvestigationTimelineItem
			gaps   []string
			advice string
		}{
			{"absent", nil, []string{"no_deployment"}, "Check the deployment history"},
			{"code only", []store.InvestigationTimelineItem{github}, []string{"no_deployment"}, "Check the deployment history"},
			{"unidentified", []store.InvestigationTimelineItem{event("", "COMPLETE")}, []string{"deployment_unavailable"}, "Recover the deployment records"},
			{"missing record", []store.InvestigationTimelineItem{event("deployment:one", "MISSING")}, []string{"deployment_missing", "deployment_unavailable"}, "Recover the deployment records"},
			{"partial", []store.InvestigationTimelineItem{event("deployment:one", "PARTIAL")}, []string{"deployment_partial"}, "Verify the release version"},
			{"conflict", []store.InvestigationTimelineItem{conflict}, []string{"deployment_partial", "deployment_source_conflict"}, "Deployment sources disagree"},
			{"unique", []store.InvestigationTimelineItem{one}, nil, ""},
			{"correction", []store.InvestigationTimelineItem{one, one}, nil, ""},
			{"ambiguous", []store.InvestigationTimelineItem{one, two}, []string{"multiple_deployments"}, "Compare each deployment"},
			{"expired", []store.InvestigationTimelineItem{event("deployment:one", "EXPIRED")}, []string{"deployment_expired", "deployment_unavailable"}, "Recover the deployment records"},
		} {
			t.Run(status+"/"+tc.name, func(t *testing.T) {
				items := []store.InvestigationTimelineItem{
					{Evidence: store.Evidence{ID: "metric", SourceType: "PROMETHEUS", Completeness: "COMPLETE"}},
					{Evidence: store.Evidence{ID: "log", SourceType: "LOKI", Completeness: "COMPLETE"}},
				}
				items = append(items, tc.events...)
				result := Result{EvidenceTotal: len(items), AnalysisResult: diagnosis.AnalysisResult{Status: status}}
				if status == diagnosis.StatusCandidatesFound {
					result.Candidates = []diagnosis.Candidate{{FaultType: diagnosis.ProofFaultSlowSQL, Proof: &diagnosis.ProofEvaluation{
						Confidence: diagnosis.ConfidenceMedium, SupportEvidenceIDs: []string{"metric", "log"},
					}}}
				}
				r := BuildReport(result, items)
				if r.Status != status || !slices.Equal(r.RecoveryGaps, tc.gaps) || !strings.Contains(r.Summary, tc.advice) || (tc.advice == "" && strings.Contains(r.Summary, "deployment")) {
					t.Fatalf("status=%s gaps=%v summary=%q", r.Status, r.RecoveryGaps, r.Summary)
				}
				if len(r.Candidates) != len(result.Candidates) {
					t.Fatal("changed candidate eligibility")
				}
				for _, c := range r.Candidates {
					if c.TriggerChange != "" || c.Confidence != diagnosis.ConfidenceMedium || !slices.Equal(c.Proof.SupportEvidenceIDs, []string{"metric", "log"}) {
						t.Fatal("changed proof or attributed symptom to release")
					}
				}
			})
		}
	}
	truncated := BuildReport(Result{EvidenceTruncated: true, EvidenceTotal: 101}, []store.InvestigationTimelineItem{one, two})
	if !slices.Equal(truncated.RecoveryGaps, []string{"deployment_unavailable"}) || !strings.Contains(truncated.Summary, "snapshot limit") {
		t.Fatalf("truncated page cannot establish deployment count: %+v", truncated)
	}
}
