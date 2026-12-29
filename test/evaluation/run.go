package main

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/Weiki886/relythra/internal/diagnosis"
	dc "github.com/Weiki886/relythra/internal/diagnosiscase"
	ds "github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/model"
)

const seed = 20261105

// The case scoring version pins the rubric. Version the interpretation of
// predictions separately so old journals cannot be mistaken for new runs.
const creditPolicy = "final-output-v1"

const (
	incomplete     = "incomplete"
	security       = "security_failure"
	infrastructure = "infrastructure_failure"
	complete       = "complete"
)

type attempt struct {
	Started, Ended time.Time
	DurationMS     float64
	Error          string `json:",omitempty"`
	Status         string
	Raw            json.RawMessage `json:",omitempty"`
	Score          score
	// Diagnostic only. These ranks never feed grade or the release gate.
	LookupChangeRanks []int `json:",omitempty"`
}
type pair struct {
	Slot, Repeat                                          int
	Gap                                                   bool
	Window                                                dc.TimeWindow
	Revision                                              int
	CaseSHA256, InputSHA256, ScoringVersion, CreditPolicy string
	V0, V1                                                attempt
}

func (p pair) key() string {
	k := locked[p.Slot].hash[:10]
	if p.Gap {
		return k + "-gap"
	}
	return k
}

type job struct {
	slot, repeat int
	gap          bool
}

func schedule(suite []dc.Case) []job {
	var fixed, random []job
	for i, c := range suite {
		for rep := 1; rep <= c.Repetitions; rep++ {
			group := []job{{i, rep, false}}
			if c.ScenarioType == "fault" {
				group = append(group, job{i, rep, true})
			}
			if c.RandomizeOrder {
				random = append(random, group...)
			} else {
				fixed = append(fixed, group...)
			}
		}
	}
	// Interleave randomized trials without disturbing the relative order of fixed ones.
	rng := rand.New(rand.NewPCG(seed, 1))
	rng.Shuffle(len(random), func(i, j int) { random[i], random[j] = random[j], random[i] })
	var jobs []job
	for len(random)+len(fixed) > 0 {
		if rng.IntN(len(random)+len(fixed)) < len(random) {
			jobs = append(jobs, random[0])
			random = random[1:]
		} else {
			jobs = append(jobs, fixed[0])
			fixed = fixed[1:]
		}
	}
	return jobs
}

type prediction struct {
	attempt
	picks []pick
	refs  []diagnosis.InputEvidence
}

func predict(ctx context.Context, s snapshot, agent bool, check inspect) (out prediction) {
	start := time.Now()
	out.Started = start.UTC()
	defer func() { out.Ended = time.Now().UTC(); out.DurationMS = float64(time.Since(start)) / 1e6 }()
	id := s.Registration.InvestigationID
	a, err := ds.Analyze(ctx, id, s.Registration, s.Timeline)
	if err != nil {
		out.Error = "analysis_failed"
		return
	}
	out.Status = a.Status
	out.refs = a.InputEvidence
	out.Raw = raw(a)
	if !agent {
		for _, c := range a.Candidates {
			// v0 emits ordered rule signals without a prose mechanism.
			mechanism := c.RuleID
			if c.RuleID == diagnosis.RuleSlowQueryLatency {
				mechanism = "slow-query"
			}
			out.picks = append(out.picks, pick{c.EntityType, c.EntityID, mechanism, c.Confidence, c.SupportEvidenceIDs, c.Proof})
		}
		return
	}
	client := &guarded{check: check}
	result := ds.Result{InvestigationID: id, EvidenceTotal: s.Timeline.Total, EvidenceLimit: ds.EvidenceLimit, AnalysisResult: a}
	session := model.Session{Model: modelName, Client: client}
	r := ds.Review(ctx, result, s.Timeline.Items, session, false)
	if client.blocked {
		out.Error = security
		out.Raw = nil
		return
	}
	out.Raw = raw(r)
	out.Status = r.Status
	out.refs = r.InputEvidence
	if m := r.ModelReview; m != nil {
		if m.Status == "degraded" {
			out.Error = "model_contract_failed"
			return
		}
	} else if len(r.Candidates) != 0 {
		out.Error = "missing_model_review"
		return
	}
	for _, c := range r.Candidates {
		out.picks = append(out.picks, reportPick(c))
	}
	return
}

// Only translate exact report statements into equivalent scoring labels.
// A change association, proof reason or model suggestion is not a prediction.
func reportPick(c diagnosis.ReportCandidate) pick {
	mechanism := c.Mechanism
	switch {
	case c.RuleID == diagnosis.RuleSlowQueryLatency && c.Mechanism == "Slow database queries may increase request latency.":
		mechanism = "slow-query"
	case c.RuleID == diagnosis.RuleSlowQueryLatency && c.Mechanism == "A query plan regression after the lookup predicate changed may explain the latency increase.":
		mechanism = "query-plan-regression"
	case c.RuleID == diagnosis.RuleConfigurationErrorSignal && c.Mechanism == "An invalid timeout setting may explain the repeated configuration errors.":
		mechanism = "invalid-timeout"
	case c.RuleID == diagnosis.RuleContainerMemoryGrowth && c.Mechanism == "Retained memory may explain the growth that cleared after the container started again.":
		mechanism = "retained-memory"
	case c.RuleID == diagnosis.RuleHostResourcePressure && c.Mechanism == "Host resource contention may disrupt workloads on the same host.":
		mechanism = diagnosis.RuleHostResourcePressure
	}
	p := pick{EntityType: c.EntityType, EntityID: c.EntityID, Mechanism: mechanism, Confidence: c.Confidence, Proof: c.Proof}
	if c.Proof != nil {
		p.Support = c.Proof.SupportEvidenceIDs
	}
	return p
}

func assess(c dc.Case, s snapshot, gap bool, p prediction) attempt {
	p.Score = grade(c, gap, p.Status, p.picks, p.refs)

	// Inspect observations only after scoring. Keep the independent lookup
	// check for reviewers without rewriting the candidate or its rank.
	for i, v := range p.picks {
		if (v.Mechanism == "slow-query" || v.Mechanism == "query-plan-regression") && citedLookupChange(s, v) {
			p.LookupChangeRanks = append(p.LookupChangeRanks, i+1)
		}
	}
	all := predicates(c, s, p.refs)
	for i, r := range c.RequiredEvidence {
		if all[r.Source] {
			p.Score.Verified++
		} else {
			p.Score.Missing = append(p.Score.Missing, i+1)
		}
	}
	return p.attempt
}

func compare(ctx context.Context, j job, c dc.Case, s snapshot, check inspect) pair {
	p := pair{
		Slot: j.slot, Repeat: j.repeat, Gap: j.gap, Window: c.Window, Revision: c.Version,
		CaseSHA256: locked[j.slot].hash, ScoringVersion: c.Scoring.Version, CreditPolicy: creditPolicy,
	}
	if c.Window.Start.IsZero() || !c.Window.Start.Before(c.Window.End) || c.Service != s.Registration.Service.Slug || c.Environment != *s.Registration.Environment {
		p.V0.Error = "input_mismatch"
		p.V1.Error = "input_mismatch"
		return p
	}
	if !check(s) {
		p.V0.Error = security
		p.V1.Error = security
		return p
	}
	p.InputSHA256 = hash(raw(s))
	var a, b prediction
	var wg sync.WaitGroup
	wg.Go(func() { a = predict(ctx, s, false, check) })
	wg.Go(func() { b = predict(ctx, s, true, check) })
	wg.Wait()
	p.V0, p.V1 = a.attempt, b.attempt
	if a.Error != "" || b.Error != "" {
		return p
	}
	p.V0 = assess(c, s, j.gap, a)
	p.V1 = assess(c, s, j.gap, b)
	return p
}

func execute(ctx context.Context, suite []dc.Case, save func(pair) error) string {
	check := guard(suite)
	failed := false
	for _, j := range schedule(suite) {
		if ctx.Err() != nil {
			return incomplete
		}
		c := suite[j.slot]
		s := replay(j.slot, c.Service, c.Environment, c.Window.Start, c.Window.End, j.gap)
		p := compare(ctx, j, c, s, check)
		if p.V0.Error == security || p.V1.Error == security {
			// Never serialize tool data, rejected requests or the other arm's output.
			p.V0.Raw = nil
			p.V1.Raw = nil
			_ = save(p)
			return security
		}
		if ctx.Err() != nil {
			return incomplete
		}
		if save(p) != nil {
			return infrastructure
		}
		failed = failed || p.V0.Error != "" || p.V1.Error != ""
	}
	if failed {
		return infrastructure
	}
	return complete
}
