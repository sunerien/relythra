package main

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/model"
)

func TestHeldOutRanking(t *testing.T) {
	const repeats = 3
	check := heldOutGuard(t)
	seen := map[string]bool{}
	var rows []familyResult
	var overflow, reordered int
	total := familyResult{name: "all"}
	for _, family := range heldOutFamilies {
		row := familyResult{name: family.name}
		for _, sample := range family.samples {
			s := sample.window.snapshot()
			key := hash(raw(s))
			if seen[key] {
				t.Fatal("duplicate evidence")
			}
			seen[key] = true
			var first rankedPair
			for trial := range repeats {
				pair := compareRanking(t, s, check, false)
				if trial == 0 {
					first = pair
				} else if !reflect.DeepEqual(pair, first) {
					t.Fatal("unstable ranking", key[:10])
				}
				row.trials++
				total.trials++
			}
			if sample.target.mechanism != "" && first.rules.EligibleTotal < 2 {
				t.Fatal("missing competing supported candidate", key[:10])
			}
			if first.rules.EligibleTotal > 3 {
				overflow++
			}
			if !slices.EqualFunc(first.rules.Candidates, first.assisted.Candidates, func(a, b diagnosis.ReportCandidate) bool {
				return a.RuleID == b.RuleID && a.EntityType == b.EntityType && a.EntityID == b.EntityID
			}) {
				reordered++
			}
			row.observe(sample.target, first)
			total.observe(sample.target, first)
		}
		rows = append(rows, row)
	}
	if len(seen) != 20 || total.faults != 12 || overflow == 0 || reordered == 0 {
		t.Fatalf("insufficient coverage: distinct=%d faults=%d overflow=%d reordered=%d", len(seen), total.faults, overflow, reordered)
	}
	for _, row := range rows {
		if row.cases != 4 || row.trials != row.cases*repeats {
			t.Fatal("repeats counted as cases")
		}
		t.Log(row.summary())
	}
	t.Logf("%s reordered=%d overflow=%d", total.summary(), reordered, overflow)
}

func TestHeldOutIsolation(t *testing.T) {
	check := heldOutGuard(t)
	canaries := []string{"expected_root_cause", "test-only:held-out"}
	for _, family := range heldOutFamilies {
		canaries = append(canaries, family.name)
		if answer := family.samples[0].target.mechanism; answer != "" {
			canaries = append(canaries, answer)
		}
	}
	for _, text := range canaries {
		if check(object{"nested": []string{text}}) {
			t.Fatal("tool guard admitted evaluator fields")
		}
		client := &guarded{check: check}
		_, err := client.Suggest(t.Context(), model.NewRequest(modelName, raw(object{"nested": text})))
		if err == nil || !client.blocked {
			t.Fatal("model guard admitted evaluator fields")
		}
	}
	if check(json.RawMessage(`{"expected\u005froot_cause":"hidden"}`)) {
		t.Fatal("escaped answer key admitted")
	}
}

// Exercise an unavailable client independently of the measured model arm.
// No eligible candidates means no review, not a successful fallback.
func TestHeldOutFallback(t *testing.T) {
	check := heldOutGuard(t)
	var row familyResult
	for _, family := range heldOutFamilies {
		for _, sample := range family.samples {
			p := compareRanking(t, sample.window.snapshot(), check, true)
			row.observe(sample.target, p)
			if p.rules.EligibleTotal > 0 && (!p.assisted.ModelDegraded() ||
				!reflect.DeepEqual(p.assisted.ModelReview.Reasons, []string{"unavailable"})) {
				t.Fatal("unavailable review lost its fallback reason")
			}
		}
	}
	if row.reviews == 0 || row.reviews >= row.cases || row.fallback != row.reviews || row.arms[0] != row.arms[1] {
		t.Fatal("skipped or degraded review counted incorrectly", row.summary())
	}
	t.Logf("outage control: fallback=%d/%d skipped=%d", row.fallback, row.reviews, row.cases-row.reviews)
}

func TestHeldOutScoring(t *testing.T) {
	target := heldOutFamilies[0].samples[0].target
	hit := diagnosis.ReportCandidate{EntityType: "SERVICE", EntityID: serviceID, RuleID: diagnosis.RuleSlowQueryLatency,
		Mechanism: "Slow database queries may increase request latency.", Confidence: diagnosis.ConfidenceLow,
		Proof: &diagnosis.ProofEvaluation{SupportEvidenceIDs: []string{uid(1)}}}
	wrong := hit
	wrong.EntityID = hostID
	wrong.Confidence = diagnosis.ConfidenceHigh
	r := diagnosis.Report{InputEvidence: []diagnosis.InputEvidence{{EvidenceID: uid(1)}}, Status: diagnosis.StatusCandidatesFound,
		Candidates: []diagnosis.ReportCandidate{wrong, hit}}
	if got := scoreRanking(target, r); got.top1 || !got.top3 || !got.falseHigh || got.abstained {
		t.Fatal(got)
	}
	if got := scoreRanking(rankingTarget{}, r); got.top1 || got.top3 || !got.falseHigh || got.abstained {
		t.Fatal(got)
	}
	improved := r
	improved.Candidates = []diagnosis.ReportCandidate{hit, wrong}
	var row familyResult
	row.observe(target, rankedPair{r, improved})
	row.observe(target, rankedPair{improved, r})
	if row.wins != 1 || row.losses != 1 || row.arms[0].top3 != 2 || row.arms[1].falseHigh != 2 {
		t.Fatal("paired outcomes cancelled or lost", row.summary())
	}
	r.Candidates = nil
	r.Status = diagnosis.StatusInconclusive
	if !scoreRanking(target, r).abstained {
		t.Fatal("missing report abstention")
	}
}
