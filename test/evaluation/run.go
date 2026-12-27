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
}
type pair struct {
	Slot, Repeat                            int
	Gap                                     bool
	Window                                  dc.TimeWindow
	Revision                                int
	CaseSHA256, InputSHA256, ScoringVersion string
	V0, V1                                  attempt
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
			out.picks = append(out.picks, pick{c.EntityType, c.EntityID, c.RuleID, c.Confidence, c.SupportEvidenceIDs, c.Proof})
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
		out.picks = append(out.picks, pick{c.EntityType, c.EntityID, c.RuleID, c.Confidence, c.Proof.SupportEvidenceIDs, c.Proof})
	}
	return
}

func assess(c dc.Case, s snapshot, gap bool, p prediction) attempt {
	// Resolve mechanism variants only against the cited observation, never
	// infer a specific cause from a generic fault type or an unrelated diff.
	all := predicates(c, s, p.refs)
	for i, v := range p.picks {
		var support []diagnosis.InputEvidence
		for _, id := range v.Support {
			support = append(support, diagnosis.InputEvidence{EvidenceID: id})
		}
		cited := predicates(c, s, support)
		switch v.Mechanism {
		case diagnosis.RuleSlowQueryLatency:
			if citedLookupChange(s, v) {
				p.picks[i].Mechanism = "query-plan-regression"
			} else if cited["LOKI"] && all["PROMETHEUS"] {
				p.picks[i].Mechanism = "slow-query"
			}
		case diagnosis.RuleConfigurationErrorSignal:
			if cited["LOKI"] && cited["GITHUB"] {
				p.picks[i].Mechanism = "invalid-timeout"
			}
		case diagnosis.RuleContainerMemoryGrowth:
			if all["RUNTIME"] && citedGrowth(s, v.Support) {
				p.picks[i].Mechanism = "retained-memory"
			}
		case diagnosis.RuleHostResourcePressure:
			if !all["RUNTIME"] {
				p.picks[i].Mechanism = ""
			}
		}
	}
	p.Score = grade(c, gap, p.Status, p.picks)
	for i, r := range c.RequiredEvidence {
		if all[r.Source] {
			p.Score.Verified++
		} else {
			p.Score.Missing = append(p.Score.Missing, i+1)
		}
	}
	return p.attempt
}
func citedGrowth(s snapshot, ids []string) bool {
	for _, item := range s.Timeline.Items {
		for _, id := range ids {
			if item.ID == id && item.IndependenceGroup == "prometheus:prometheus.runtime.container.memory.v1:v1" {
				return true
			}
		}
	}
	return false
}

func compare(ctx context.Context, j job, c dc.Case, s snapshot, check inspect) pair {
	p := pair{Slot: j.slot, Repeat: j.repeat, Gap: j.gap, Window: c.Window, Revision: c.Version, CaseSHA256: locked[j.slot].hash, ScoringVersion: c.Scoring.Version}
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
