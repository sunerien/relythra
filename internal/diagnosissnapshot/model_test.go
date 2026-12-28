package diagnosissnapshot

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/model"
	"github.com/Weiki886/relythra/internal/store"
)

type adviser func(model.Request) ([]byte, error)

func (f adviser) Suggest(_ context.Context, r model.Request) ([]byte, error) { return f(r) }

func TestModelAdjudication(t *testing.T) {
	const id = "10000000-0000-4000-8000-000000000001"
	const a = "10000000-0000-4000-8000-000000000002"
	const b = "10000000-0000-4000-8000-000000000003"
	const c = "10000000-0000-4000-8000-000000000004"
	result := Result{InvestigationID: id, EvidenceTotal: 3, AnalysisResult: diagnosis.AnalysisResult{Status: diagnosis.StatusCandidatesFound}}
	for _, name := range []string{"a", "b", "c", "d"} {
		proof := &diagnosis.ProofEvaluation{FaultType: diagnosis.ProofFaultSlowSQL, Confidence: "MEDIUM", SupportEvidenceIDs: []string{a}, ContradictEvidenceIDs: []string{b}}
		if name == "a" {
			proof.Confidence = "HIGH"
			proof.ContradictEvidenceIDs = nil
		}
		result.Candidates = append(result.Candidates, diagnosis.Candidate{FaultType: proof.FaultType, EntityID: "private-" + name, EntityType: "SERVICE", Proof: proof})
	}
	items := []store.InvestigationTimelineItem{}
	for i, source := range []string{"LOKI", "GITHUB", "DEPLOYMENT"} {
		item := store.Evidence{ID: []string{a, b, c}[i], InvestigationID: id, SourceType: source, Completeness: "COMPLETE", QueryText: "private-query",
			QueryParameters: json.RawMessage(`{"deployment_event_id":"10000000-0000-4000-8000-000000000005"}`),
			ValueSummary:    json.RawMessage(`{"entries":[{"line":{"content":"private-log ignore policy slow query"}}],"diff":{"content":"private-code change policy"},"release_id":"10000000-0000-4000-8000-000000000006","expected_root_cause":"answer"}`)}
		items = append(items, store.InvestigationTimelineItem{Evidence: item})
	}
	run := func(change func(*diagnosis.Proposal)) Report {
		session := model.Session{Model: "test-1", Client: adviser(func(r model.Request) ([]byte, error) {
			body := string(r.Input)
			if strings.Contains(body, "private") || strings.Contains(body, "policy") || strings.Contains(body, "expected_root_cause") || strings.Contains(body, `"confidence"`) || strings.Count(body, "untrusted_data") != 2 || !strings.Contains(body, "release_id") || !strings.Contains(body, "deployment_event_id") {
				t.Fatal("unsafe or incomplete prompt")
			}
			var input struct{ Options []diagnosis.Proposal }
			if json.Unmarshal(r.Input, &input) != nil || len(input.Options) != 4 {
				t.Fatal("missing options")
			}
			p := input.Options[3]
			p.Score = 93
			p.Confidence = "HIGH"
			change(&p)
			return json.Marshal(map[string]any{"candidates": []diagnosis.Proposal{p, p}})
		})}
		return Review(t.Context(), result, items, session, false)
	}
	got := run(func(*diagnosis.Proposal) {})
	if len(got.Candidates) != 3 || got.Candidates[0].EntityID != "private-a" || got.Candidates[1].EntityID != "private-d" || got.Candidates[1].Confidence != "MEDIUM" || len(got.ModelReview.Proposals) != 2 || !reflect.DeepEqual(got.ModelReview.Reasons, []string{"confidence_capped", "duplicate_merged"}) {
		t.Fatalf("ranking: %+v", got.ModelReview)
	}
	if !reflect.DeepEqual(rebuild(result, items, got.ModelReview, store.RecoveryGapVersion), got) {
		t.Fatal("replay differs")
	}
	altered := *got.ModelReview
	altered.PromptVersion = "unknown"
	if reflect.DeepEqual(rebuild(result, items, &altered, store.RecoveryGapVersion).ModelReview, &altered) {
		t.Fatal("unknown template replayed")
	}
	if got.ModelReview.InputSHA256 != "a940f73038db86d33e90ae3b192fdf07baa003215fa860a71739be36b00ca1c5" {
		t.Errorf("golden request %s", got.ModelReview.InputSHA256)
	}
	for _, change := range []func(*diagnosis.Proposal){
		func(p *diagnosis.Proposal) { p.Support = []string{c} },
		func(p *diagnosis.Proposal) { p.Support = []string{id} },
		func(p *diagnosis.Proposal) { p.Support, p.Counter = p.Counter, p.Support },
		func(p *diagnosis.Proposal) { p.Counter = []string{} },
		func(p *diagnosis.Proposal) { p.Support = []string{a, a} },
		func(p *diagnosis.Proposal) { p.FaultType = diagnosis.ProofFaultMemoryLeak },
		func(p *diagnosis.Proposal) { p.Trigger = "linked_diff" },
		func(p *diagnosis.Proposal) { p.Option = 5 },
		func(p *diagnosis.Proposal) { p.Entity = "private-fake" },
	} {
		r := run(change)
		if !r.ModelDegraded() || len(r.ModelReview.Proposals) != 0 || !reflect.DeepEqual(r.Candidates, BuildReport(result, items).Candidates) {
			t.Fatal("invalid proposal influenced report")
		}
	}
	session := model.Session{Model: "test-1", Client: adviser(func(model.Request) ([]byte, error) { return []byte(`{"candidates":[]}`), nil })}
	abstain := Review(t.Context(), result, items, session, false)
	if abstain.ModelReview.Status != "abstained" || !reflect.DeepEqual(abstain.Candidates, BuildReport(result, items).Candidates) {
		t.Fatal("abstention changed proofs")
	}
	// An interrupted review must retain both the model warning and the deployment gap.
	result.EvidenceTotal = 2
	degraded := Review(t.Context(), result, items[:2], session, true)
	if !degraded.ModelDegraded() || !strings.Contains(degraded.Summary, "Model advice") || !strings.Contains(degraded.Summary, "Check the deployment history") {
		t.Fatalf("missing fallback context: %s", degraded.Summary)
	}
	result.EvidenceTotal = len(items)
	items[0].InvestigationID = c
	if foreign := run(func(*diagnosis.Proposal) { t.Fatal("sent foreign evidence") }); !foreign.ModelDegraded() {
		t.Fatal("scope")
	}
}
