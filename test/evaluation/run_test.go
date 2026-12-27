package main

import (
	"context"
	"encoding/json"
	"os"
	"testing"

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
		if i == checkout && p.V1.Score.Top3 {
			t.Error("generic SQL counted as plan regression")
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
