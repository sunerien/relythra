package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/diagnosis"
)

func TestPairedReplay(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	check := guard(suite)
	for i, c := range suite {
		s := replay(i, c.Service, c.Environment, c.Window.Start, c.Window.End, false)
		p := compare(t.Context(), job{i, 1, false}, c, s, check)
		if p.V0.Error != "" || p.V1.Error != "" {
			t.Errorf("slot %d: %s %s", i, p.V0.Error, p.V1.Error)
			continue
		}
		var r diagnosis.Report
		if json.Unmarshal(p.V1.Raw, &r) != nil {
			t.Fatal("bad output")
		}

		if p.V1.Score.Verified != len(c.RequiredEvidence) {
			t.Error("incomplete trace", i, p.V1.Score)
		}
		if i == fixedDelay && (r.ModelReview == nil || r.ModelReview.Status != "accepted" || !p.V1.Score.Top1) {
			t.Error("missing reviewed SQL prediction")
		}
		if i == checkout && (len(p.V0.LookupChangeRanks) != 1 || len(p.V1.LookupChangeRanks) != 1 || !strings.Contains(string(p.V1.Raw), "deployed_query_change_matched")) {
			t.Error("missing deployed lookup change", p.V0.Score, p.V1.Score)
		}
		s.Timeline.Items[len(s.Timeline.Items)-1].ValueSummary = json.RawMessage(`{"entries":[{"line":{"content":"expected_root_cause"}}]}`)
		p = compare(t.Context(), job{i, 1, false}, c, s, check)
		if p.V0.Error != security || p.V1.Error != security || p.V1.Raw != nil {
			t.Error("tool leak")
		}
	}
}

func TestInterrupt(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := 0
	state := execute(ctx, suite, func(p pair) error { n++; cancel(); return nil })
	if n != 1 || state != incomplete {
		t.Fatal(state, n)
	}
}

func TestPredicateRequiresCitedWitness(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	c := suite[fixedDelay]
	s := replay(fixedDelay, c.Service, c.Environment, c.Window.Start, c.Window.End, false)
	p := predict(t.Context(), s, true, guard(suite))
	if len(p.picks) != 1 {
		t.Fatal("missing prediction")
	}
	p.picks[0].Support = []string{s.Timeline.Items[0].ID}
	if assess(c, s, false, p).Score.Top3 {
		t.Fatal("uncited observations counted")
	}
	refs := p.refs
	if !predicates(c, s, refs)["LOKI"] {
		t.Fatal("missing fingerprint")
	}
	for i, item := range s.Timeline.Items {
		if item.IndependenceGroup == "loki:loki.service.slow_queries.v1:v1" {
			s.Timeline.Items[i].Completeness = "MISSING"
		}
	}
	if predicates(c, s, refs)["LOKI"] {
		t.Fatal("missing evidence counted")
	}
}
func TestRunStopsOnLeakAndSeparatesExecutionErrors(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	suite[0].ExpectedRootCause.Summary = serviceID
	count := 0
	state := execute(t.Context(), suite, func(p pair) error {
		count++
		if p.V0.Raw != nil || p.V1.Raw != nil || p.V0.Error != security {
			t.Fatal("unsafe journal")
		}
		return nil
	})
	if state != security || count != 1 {
		t.Fatal("leak did not stop run")
	}
	suite[0].ExpectedRootCause.Summary = "unused synthetic marker"
	if execute(t.Context(), suite, func(pair) error { return invalid }) != infrastructure {
		t.Fatal("storage failure counted as miss")
	}
}

func lookupFingerprint() string {
	return hash([]byte("queries/inventory.sql\n" + lookupSQL + "\n"))
}

func TestLookupChangeNeedsMatchingEvidence(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	c := suite[checkout]
	for _, tc := range []struct {
		name  string
		alter func(*snapshot)
	}{
		{"different statement", func(s *snapshot) {
			for i := range s.Timeline.Items {
				item := &s.Timeline.Items[i]
				if item.SourceType == "LOKI" {
					item.ValueSummary = json.RawMessage(strings.ReplaceAll(string(item.ValueSummary), lookupFingerprint(), delayFingerprint))
				}
			}
		}},
		{"release during rise", func(s *snapshot) {
			item := &s.Timeline.Items[0]
			item.ObservedEnd = c.Window.Start.Add(5 * time.Minute)
		}},
		{"partial change", func(s *snapshot) { s.Timeline.Items[1].Completeness = "PARTIAL" }},
		{"stable database", func(s *snapshot) {
			item := &s.Timeline.Items[3]
			var v observation
			if err := json.Unmarshal(item.ValueSummary, &v); err != nil {
				t.Fatal(err)
			}
			for i := range v.Series[0].Samples {
				v.Series[0].Samples[i].Value = .006
			}
			item.ValueSummary = raw(object{"series": v.Series})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := replay(checkout, c.Service, c.Environment, c.Window.Start, c.Window.End, false)
			tc.alter(&s)
			p := compare(t.Context(), job{checkout, 1, false}, c, s, guard(suite))
			for _, a := range []attempt{p.V0, p.V1} {
				if a.Error != "" || a.Score.Top3 || strings.Contains(string(a.Raw), "deployed_query_change_matched") {
					t.Fatalf("unexpected result %s %+v", a.Error, a.Score)
				}
			}
		})
	}
}

func TestLookupRequiresProofAndCitations(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	c := suite[checkout]
	s := replay(checkout, c.Service, c.Environment, c.Window.Start, c.Window.End, false)
	for _, agent := range []bool{false, true} {
		p := predict(t.Context(), s, agent, guard(suite))
		if len(p.picks) != 1 || p.picks[0].Proof == nil {
			t.Fatal("missing candidate")
		}
		original := p.picks[0]
		// The generic sentence must still miss even with the same proof.
		generic := original
		generic.Mechanism = "slow-query"
		p.picks[0] = generic
		if assess(c, s, false, p).Score.Top3 {
			t.Fatal("borrowed a specific mechanism from the observations")
		}
		other := c
		other.ExpectedRootCause.Category = "healthy"
		other.AllowedVariants = nil
		if a := assess(other, s, false, p); a.Score.Top3 || len(a.LookupChangeRanks) != 1 || a.LookupChangeRanks[0] != 1 || p.picks[0].Mechanism != "slow-query" {
			t.Error("lookup diagnostic changed the generic prediction")
		}
		for i := range original.Support {
			p.picks[0] = original
			p.picks[0].Support = append(append([]string{}, original.Support[:i]...), original.Support[i+1:]...)
			if a := assess(c, s, false, p); a.Score.Top3 || len(a.LookupChangeRanks) > 0 {
				t.Fatal("uncited observation counted", i)
			}
		}
		p.picks[0] = generic
		p.picks[0].Proof = nil
		if a := assess(c, s, false, p); a.Score.Top3 || len(a.LookupChangeRanks) > 0 {
			t.Fatal("generic SQL counted as a plan regression")
		}
	}
}

func TestMixedStatementsRemainGeneric(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	c := suite[checkout]
	s := replay(checkout, c.Service, c.Environment, c.Window.Start, c.Window.End, false)
	log := &s.Timeline.Items[len(s.Timeline.Items)-1]
	log.ValueSummary = json.RawMessage(strings.Replace(string(log.ValueSummary), lookupFingerprint(), delayFingerprint, 1))
	p := compare(t.Context(), job{checkout, 1, false}, c, s, guard(suite))
	for _, a := range []attempt{p.V0, p.V1} {
		if a.Error != "" || a.Score.Top3 || len(a.LookupChangeRanks) > 0 || !strings.Contains(string(a.Raw), "deployed_query_change_matched") {
			t.Fatalf("mixed statements %s %+v", a.Error, a.Score)
		}
	}
}

func TestLookupPredicateChange(t *testing.T) {
	const before = "-SELECT name FROM accounts WHERE email = $2"
	for _, tc := range []struct {
		after string
		want  bool
	}{
		{"SELECT name FROM accounts WHERE lower(email) = lower($2)", true},
		{"SELECT name FROM accounts WHERE upper(email) = upper($2)", true},
		{"SELECT id FROM accounts WHERE email = $2", false},
		{"SELECT name FROM accounts WHERE email = lower($2)", false},
		{"SELECT name FROM accounts WHERE lower(phone) = lower($2)", false},
		{"SELECT name FROM accounts WHERE lower(email) = lower($1)", false},
		{"SELECT name FROM accounts WHERE lower(email) = lower($2) OR active", false},
	} {
		if changedLookupPredicate("@@ -1 +1 @@\n"+before+"\n+"+tc.after) != tc.want {
			t.Error(tc.after)
		}
	}
}

func TestCreditDoesNotInferMoreThanTheCandidate(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range []int{checkout, invalidConfig, memoryGrowth, fixedDelay} {
		c := suite[slot]
		s := replay(slot, c.Service, c.Environment, c.Window.Start, c.Window.End, false)
		for _, agent := range []bool{false, true} {
			p := predict(t.Context(), s, agent, guard(suite))
			if p.Error != "" || len(p.picks) == 0 {
				t.Fatal("missing prediction", slot, p.Error)
			}
			before := raw(p.picks)
			a := assess(c, s, false, p)
			want := slot == fixedDelay || agent
			if a.Score.Top1 != want || a.Score.Top3 != want || a.Score.Verified != len(c.RequiredEvidence) {
				t.Errorf("slot %d agent=%t: full evidence, want hit=%t, got %+v", slot, agent, want, a.Score)
			}
			if string(raw(p.picks)) != string(before) {
				t.Errorf("slot %d agent=%t: grading changed the prediction", slot, agent)
			}
			// The same prediction must receive the same credit when the
			// separate inspection of the source data can no longer verify it.
			empty := assess(c, snapshot{}, false, p).Score
			if empty.Top1 != a.Score.Top1 || empty.Top3 != a.Score.Top3 || empty.Verified != 0 {
				t.Errorf("slot %d agent=%t: observation-dependent credit", slot, agent)
			}
		}
	}
}

func TestReportCreditUsesTheStatedMechanismAndEntity(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		slot                    int
		rule, specific, generic string
	}{
		{checkout, diagnosis.RuleSlowQueryLatency, "query-plan-regression", "Slow database queries may increase request latency."},
		{invalidConfig, diagnosis.RuleConfigurationErrorSignal, "invalid-timeout", "Missing or invalid configuration may prevent normal service operation."},
		{memoryGrowth, diagnosis.RuleContainerMemoryGrowth, "retained-memory", "Sustained container memory growth may exhaust available memory."},
	} {
		c := suite[tc.slot]
		s := replay(tc.slot, c.Service, c.Environment, c.Window.Start, c.Window.End, false)
		p := predict(t.Context(), s, true, guard(suite))
		var report diagnosis.Report
		if err := json.Unmarshal(p.Raw, &report); err != nil || len(report.Candidates) != 1 {
			t.Fatal("missing final candidate", err)
		}
		candidate := report.Candidates[0]
		if candidate.RuleID != tc.rule || candidate.Hypothesis == nil || (tc.slot != memoryGrowth && candidate.Hypothesis.TriggerChange == "unknown") {
			t.Fatalf("missing change association for slot %d", tc.slot)
		}
		check := func(want bool) {
			t.Helper()
			p.picks = []pick{reportPick(candidate)}
			got := assess(c, s, false, p).Score
			if got.Top1 != want || got.Top3 != want {
				t.Fatalf("slot %d: want hit=%t, got %+v", tc.slot, want, got)
			}
		}
		check(true)
		stated := candidate.Mechanism
		if reportPick(candidate).Mechanism != tc.specific {
			t.Fatal("wrong or implicit mechanism", stated)
		}
		candidate.Mechanism = tc.generic
		check(false)
		candidate.Mechanism = ""
		check(false)
		candidate.Mechanism = tc.specific
		check(true)
		candidate.Mechanism = stated
		candidate.EntityID = hostID
		check(false)
		candidate.EntityID, candidate.EntityType = report.Candidates[0].EntityID, "HOST"
		check(false)
		candidate.EntityType = report.Candidates[0].EntityType
		candidate.Proof = nil
		check(false)
		candidate.Proof = report.Candidates[0].Proof
		candidate.Proof.SupportEvidenceIDs = []string{hostID}
		check(false)
	}
}
