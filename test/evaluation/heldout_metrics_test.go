package main

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"testing"

	"github.com/Weiki886/relythra/internal/diagnosis"
	dc "github.com/Weiki886/relythra/internal/diagnosiscase"
	ds "github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/model"
)

// Give the existing guard a union of forbidden labels, never the answer
// for the current window. Only the authorized projection reaches rank.
func heldOutGuard(t *testing.T) inspect {
	t.Helper()
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range heldOutFamilies {
		var deny dc.Case
		deny.CaseID = family.name
		deny.Injection.StateMarker = "test-only:held-out"
		for _, sample := range family.samples {
			deny.AllowedVariants = append(deny.AllowedVariants, sample.target.mechanism)
		}
		suite = append(suite, deny)
	}
	return guard(suite)
}

type rankedPair struct{ rules, assisted diagnosis.Report }

func compareRanking(t *testing.T, s snapshot, check inspect, unavailable bool) rankedPair {
	t.Helper()
	if !check(s) {
		t.Fatal("held-out snapshot failed isolation")
	}
	before := raw(s)
	id := s.Registration.InvestigationID
	a, err := ds.Analyze(t.Context(), id, s.Registration, s.Timeline)
	if err != nil {
		t.Fatal(err)
	}
	result := ds.Result{InvestigationID: id, EvidenceTotal: s.Timeline.Total, EvidenceLimit: ds.EvidenceLimit, AnalysisResult: a}
	items := s.Timeline.Items
	analysis := raw(result)
	rules := ds.BuildReport(result, items)
	if !bytes.Equal(analysis, raw(result)) || !bytes.Equal(before, raw(s)) {
		t.Fatal("deterministic arm mutated the shared input")
	}
	client := &guarded{check: check}
	session := model.Session{Model: modelName}
	if !unavailable {
		session.Client = client
	}
	assisted := ds.Review(t.Context(), result, items, session, false)
	if client.blocked {
		t.Fatal("held-out request failed isolation")
	}
	if !bytes.Equal(analysis, raw(result)) || !bytes.Equal(before, raw(s)) || !reflect.DeepEqual(rules.InputEvidence, assisted.InputEvidence) ||
		len(rules.InputEvidence) != len(items) || rules.EligibleTotal != assisted.EligibleTotal {
		t.Fatal("unpaired diagnosis inputs")
	}
	if (rules.EligibleTotal > 0) != (assisted.ModelReview != nil) {
		t.Fatal("unexpected review coverage")
	}
	if assisted.ModelDegraded() && !reflect.DeepEqual(rules.Candidates, assisted.Candidates) {
		t.Fatal("fallback changed candidate order")
	}
	return rankedPair{rules, assisted}
}

type outcome struct{ top1, top3, falseHigh, abstained bool }

func scoreRanking(target rankingTarget, r diagnosis.Report) outcome {
	o := outcome{abstained: r.Status == diagnosis.StatusInconclusive && len(r.Candidates) == 0}
	for i, c := range r.Candidates {
		p := reportPick(c)
		hit := target.mechanism != "" && r.Status == diagnosis.StatusCandidatesFound && p.supported(r.InputEvidence) &&
			p.EntityType == target.kind && p.EntityID == target.entity && p.Mechanism == target.mechanism
		if hit && i < 3 {
			o.top1 = o.top1 || i == 0
			o.top3 = true
		}
		if !hit && c.Confidence == diagnosis.ConfidenceHigh {
			o.falseHigh = true
		}
	}
	return o
}

type rankingCounts struct{ top1, top3, falseHigh, abstained int }
type familyResult struct {
	name                  string
	cases, trials, faults int
	reviews, fallback     int
	wins, losses          int
	arms                  [2]rankingCounts
	projections           map[string]bool
}

func (f *familyResult) observe(target rankingTarget, p rankedPair) {
	f.cases++
	if target.mechanism != "" {
		f.faults++
	}
	if review := p.assisted.ModelReview; review != nil {
		f.reviews++
		if f.projections == nil {
			f.projections = make(map[string]bool)
		}
		f.projections[review.InputSHA256] = true
	}
	if p.assisted.ModelDegraded() {
		f.fallback++
	}
	a, b := scoreRanking(target, p.rules), scoreRanking(target, p.assisted)
	if !a.top1 && b.top1 {
		f.wins++
	}
	if a.top1 && !b.top1 {
		f.losses++
	}
	for arm, o := range []outcome{a, b} {
		row := &f.arms[arm]
		if o.top1 {
			row.top1++
		}
		if o.top3 {
			row.top3++
		}
		if o.falseHigh {
			row.falseHigh++
		}
		if o.abstained {
			row.abstained++
		}
	}
}

func (f familyResult) summary() string {
	rate := func(n, d int) string {
		if d == 0 {
			return "n/a"
		}
		return fmt.Sprintf("%d/%d", n, d)
	}
	arm := func(r rankingCounts) string {
		return fmt.Sprintf("top1=%s top3=%s false_HIGH=%s abstained=%s",
			rate(r.top1, f.faults), rate(r.top3, f.faults), rate(r.falseHigh, f.cases), rate(r.abstained, f.cases))
	}
	return fmt.Sprintf("%s distinct=%d pairs=%d unique_requests=%d rules[%s] assisted[%s] fallback=%s top1_wins=%d top1_losses=%d",
		f.name, f.cases, f.trials, len(f.projections), arm(f.arms[0]), arm(f.arms[1]), rate(f.fallback, f.reviews), f.wins, f.losses)
}
