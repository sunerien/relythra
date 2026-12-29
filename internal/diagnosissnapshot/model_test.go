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
	got := run(func(p *diagnosis.Proposal) {
		if p.Impact != "unknown" || p.Trigger != "unknown" {
			t.Errorf("unsupported impact or trigger: %s/%s", p.Impact, p.Trigger)
		}
	})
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
	legacyResult := result
	legacyResult.legacyHypotheses = true
	legacy := rebuild(legacyResult, items, &diagnosis.ModelReview{Model: "test-1", Status: "abstained"}, store.RecoveryGapVersion)
	if legacy.ModelReview.PromptVersion != model.LegacyVersion || legacy.Candidates[0].Hypothesis != nil || legacy.ModelReview.InputSHA256 != "a940f73038db86d33e90ae3b192fdf07baa003215fa860a71739be36b00ca1c5" {
		t.Errorf("legacy golden request %s", legacy.ModelReview.InputSHA256)
	}
	v2Result := result
	v2Result.ProofPolicyVersion = "v1.16.0"
	v2 := rebuild(v2Result, items, &diagnosis.ModelReview{Model: "test-1", Status: "abstained"}, store.RecoveryGapVersion)
	if v2.ModelReview.PromptVersion != model.PreviousVersion || v2.ModelReview.InputSHA256 != "0d2f5eaa8176b74dbc791db16aa47b45fa0fc4e80d1b72541579ea4d4f983727" {
		t.Errorf("v2 golden request %s", v2.ModelReview.InputSHA256)
	}
	if got.ModelReview.PromptVersion != model.Version || got.ModelReview.InputSHA256 != "da782dabbd20c986874c7d9bd9b31cfbd6118adea2d8ed600a81a46f2696cb45" {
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
		func(p *diagnosis.Proposal) { p.Impact = "service_wide" },
		func(p *diagnosis.Proposal) { p.Trigger = "sql_change_associated" },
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

func TestChangeEvidenceSurvivesProjection(t *testing.T) {
	const (
		id     = "10000000-0000-4000-8000-000000000001"
		deploy = "10000000-0000-4000-8000-000000000002"
		diff   = "10000000-0000-4000-8000-000000000003"
		event  = "10000000-0000-4000-8000-000000000004"
		metric = "10000000-0000-4000-8000-000000000005"
		log    = "10000000-0000-4000-8000-000000000006"
	)
	for _, scenario := range []string{"matched", "linked only", "contradicted", "partial diff", "other revision", "omitted deployment"} {
		t.Run(scenario, func(t *testing.T) {
			revision := json.RawMessage(`{"deployment_event_id":"` + event + `","commit_sha":"0123456789012345678901234567890123456789"}`)
			items := []store.InvestigationTimelineItem{}
			for i, source := range []string{"DEPLOYMENT", "GITHUB", "PROMETHEUS", "LOKI"} {
				e := store.Evidence{ID: []string{deploy, diff, metric, log}[i], InvestigationID: id, SourceType: source, Completeness: "COMPLETE"}
				items = append(items, store.InvestigationTimelineItem{Evidence: e})
			}
			items[0].QueryParameters, items[0].ValueSummary, items[1].QueryParameters = revision, revision, revision
			proof := &diagnosis.ProofEvaluation{FaultType: diagnosis.ProofFaultSlowSQL, Confidence: "MEDIUM",
				SupportEvidenceIDs: []string{metric, log, deploy, diff},
				Assessments: []diagnosis.ProofAssessment{
					{ObligationID: "service_latency_observed", Status: "satisfied", EvidenceIDs: []string{metric}},
					{ObligationID: "slow_query_log_correlated", Status: "satisfied", EvidenceIDs: []string{log}},
					{ObligationID: "relevant_deployment_change", Status: "satisfied", EvidenceIDs: []string{deploy, diff}},
				}}
			coverage := &diagnosis.DeploymentCoverage{Candidates: []diagnosis.DeploymentCheck{{DeploymentID: event, Status: "verified", EvidenceID: diff}}}
			switch scenario {
			case "linked only":
				proof.Assessments = proof.Assessments[:2]
			case "contradicted":
				proof.ContradictEvidenceIDs = []string{metric}
			case "partial diff":
				items[1].Completeness = "PARTIAL"
			case "other revision":
				items[0].ValueSummary = json.RawMessage(`{"commit_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`)
			case "omitted deployment":
				coverage.Omitted = 1
			}
			result := Result{InvestigationID: id, EvidenceTotal: len(items), DeploymentCoverage: coverage}
			result.Candidates = []diagnosis.Candidate{{EntityType: "SERVICE", EntityID: id, FaultType: proof.FaultType, Proof: proof}}
			report := eligibleReport(result, items)
			p, reason := project(report, items)
			if reason != "" || len(p.Options) != 1 {
				t.Fatalf("projection: %s", reason)
			}
			h := report.Candidates[0].Hypothesis
			o := p.Options[0]
			if h == nil || !reflect.DeepEqual(h, o.Hypothesis) || o.Trigger != h.TriggerChange || o.Impact != "unknown" ||
				!reflect.DeepEqual(h.EntityEvidenceIDs, []string{metric}) || !reflect.DeepEqual(h.MechanismEvidenceIDs, []string{metric, log}) {
				t.Fatalf("lost field evidence: %+v / %+v", h, o)
			}
			if scenario == "matched" {
				if h.TriggerChange != "sql_change_associated" || h.DeploymentID != event || !reflect.DeepEqual(h.ChangeEvidenceIDs, []string{deploy, diff}) {
					t.Fatalf("lost matched change: %+v", h)
				}
			} else if h.TriggerChange != "unknown" || h.DeploymentID != "" || len(h.ChangeEvidenceIDs) > 0 {
				t.Fatalf("unsupported association: %+v", h)
			}
		})
	}
}

func TestExcludedConcurrentWindowCannotImplySingleContainer(t *testing.T) {
	// A complete sample can displace a different, partially collected batch
	// from the minimum proof, even when that batch contains a concurrent pair.
	c := diagnosis.Candidate{
		EntityType: "CONTAINER", FaultType: diagnosis.ProofFaultMemoryLeak,
		Proof: &diagnosis.ProofEvaluation{
			SupportEvidenceIDs: []string{"complete"},
			Assessments: []diagnosis.ProofAssessment{
				{ObligationID: "same_container_memory_growth", Status: "satisfied", EvidenceIDs: []string{"complete"}},
			},
		},
		PeerComparison: &diagnosis.PeerMemoryComparison{Snapshots: []diagnosis.PeerMemorySnapshot{
			{EvidenceID: "partial", ConcurrentGrowth: []diagnosis.ConcurrentMemoryGrowth{{ContainerID: "peer"}}},
		}},
	}
	items := map[string]store.InvestigationTimelineItem{
		"complete": {Evidence: store.Evidence{Completeness: "COMPLETE"}},
		"partial":  {Evidence: store.Evidence{Completeness: "PARTIAL"}},
	}
	if h := describeHypothesis(c, items, nil); h.AffectedScope != "unknown" || len(h.ScopeEvidenceIDs) != 0 {
		t.Fatalf("inconsistent scope: %+v", h)
	}
}
