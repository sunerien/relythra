package diagnosissnapshot

import (
	"slices"
	"testing"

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
