// Command evaluation compares deterministic diagnosis with the production
// post-collection Agent review. Only this executable has access to cases.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing/fstest"

	"github.com/Weiki886/relythra/internal/diagnosis"
	dc "github.com/Weiki886/relythra/internal/diagnosiscase"
	"github.com/Weiki886/relythra/internal/model"
)

// Ordered slots bind the predicates and replay traces to immutable revisions.
// Reject extra files as well as omissions. A new case requires an explicit adapter.
var locked = []struct{ path, hash string }{
	{"inventory-healthy-release/v1.json", "9d4ba6cb2d7a98156bb355cc0e602e34dc88d92e16bb97799498b4e6d67c0c00"},
	{"inventory-host-pressure/v1.json", "7bb51d3cfef38d08b55bdc61347f0329e79393cb39e5dbd8424a6223f35b7b81"},
	{"inventory-invalid-config/v1.json", "31cb0d5219663477723c95677992a93e04a4ca9983ad3cef64d95436fb370f73"},
	{"inventory-memory-growth/v1.json", "9f483b6d44da6b597ca2643afd09f1e5ba790a85237afaff31c5a35b6e7ed72a"},
	{"inventory-multiple-releases/v1.json", "2e9fa4983c28a20c8a8f8b4d3f2d85339cd8f3d9c8a62b308a3d9a492e9075ea"},
	{"inventory-slow-sql/v1.json", "5e24c783bc85f6c0e1e6db0e2ad92e73cd650faabe802324850194347eec831a"},
	{"slow-sql/v1.json", "6f1353a3280c5fed4eef794a775f54715e2eb8d4b8d1960c4d63a85625344d74"},
}

func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

var invalid = errors.New("invalid evaluation input")

func load(root fs.FS) ([]dc.Case, error) {
	var suite []dc.Case
	err := fs.WalkDir(root, ".", func(n string, d fs.DirEntry, err error) error {
		if err != nil {
			return invalid
		}
		if d.IsDir() {
			return nil
		}
		i := len(suite)
		if !d.Type().IsRegular() || i >= len(locked) || locked[i].path != n {
			return invalid
		}
		b, err := fs.ReadFile(root, n)
		if err != nil || hash(b) != locked[i].hash {
			return invalid
		}
		// Decode the exact bytes checked above, without reopening a mutable file.
		c, err := dc.Read(fstest.MapFS{n: {Data: b}}, n, dc.Evaluator, nil)
		if err != nil || c.Repetitions < 10 {
			return invalid
		}
		suite = append(suite, c)
		return nil
	})
	if err != nil || len(suite) != len(locked) || dc.ValidateCaseSet(suite) != nil {
		return nil, invalid
	}
	return suite, nil
}

const modelName = "offline-support-v1"

type inspect func(any) bool

var forbidden = regexp.MustCompile(`(?i)expected[_ -]?(root|answer|change|telemetry)|ground[_ -]?truth|score[_ -]?rules|top1|top3|evidence_completeness|false_high_confidence|inconclusive_accuracy|recovery|randomize[_ -]?order|repetitions|allowed[_ -]?variants|case[_ -]?id|scenario[_ -]?type|injection|state[_ -]?marker|test-only:|scoring|forbidden[_ -]?conclusions|required[_ -]?evidence|counterexamples|healthy[_ -]?baseline|cleanup[_ -]?requirements|fault[_ -]?version|baseline[_ -]?version|bearer |password|authorization|api[_ -]?key|secret|access[_ -]?token`)

// Inspect decoded JSON tokens (including escaped names), never log the match.
// Legitimate option codes such as slow_query are not case labels like slow-query.
func guard(suite []dc.Case) inspect {
	var deny []string
	for _, c := range suite {
		deny = append(deny, c.CaseID, c.ExpectedRootCause.Summary, c.ExpectedRootCause.Category, c.Injection.StateMarker)
		for _, items := range [][]string{c.AllowedVariants, c.Injection.Steps, c.Injection.Cleanup, c.Recovery.Steps, c.Recovery.Cleanup,
			c.ExpectedChanges, c.ExpectedTelemetry, c.Counterexamples, c.ForbiddenConclusions, c.CleanupRequirements} {
			deny = append(deny, items...)
		}
		for _, r := range c.RequiredEvidence {
			deny = append(deny, r.Predicate)
		}
	}
	for i, s := range deny {
		deny[i] = strings.ToLower(s)
	}
	return func(v any) bool {
		b, err := json.Marshal(v)
		if err != nil {
			return false
		}
		dec := json.NewDecoder(strings.NewReader(string(b)))
		for {
			token, err := dec.Token()
			if err == io.EOF {
				return true
			}
			if err != nil {
				return false
			}
			s, ok := token.(string)
			if !ok {
				continue
			}
			if forbidden.MatchString(s) {
				return false
			}
			lower := strings.ToLower(s)
			for _, s := range deny {
				if s != "" && strings.Contains(lower, s) {
					return false
				}
			}
		}
	}
}

type guarded struct {
	check   inspect
	blocked bool
}

func (g *guarded) Suggest(_ context.Context, r model.Request) ([]byte, error) {
	if !g.check(r) {
		g.blocked = true
		return nil, invalid
	}
	return rank(r.Input)
}

// A pinned offline reference model. It sees only the real authorized projection,
// never the case, scoring code, slot number, or raw tool responses.
func rank(input json.RawMessage) ([]byte, error) {
	var p struct {
		Options      []diagnosis.Proposal
		Observations []diagnosis.ReportObservation `json:"trusted_evidence"`
	}
	if json.Unmarshal(input, &p) != nil {
		return nil, invalid
	}
	sources := map[string]string{}
	for _, o := range p.Observations {
		sources[o.EvidenceID] = o.SourceType
	}
	for i, v := range p.Options {
		families := map[string]bool{}
		for _, id := range v.Support {
			families[sources[id]] = true
		}
		p.Options[i].Score = max(0, min(100, len(families)*20-len(v.Counter)*10))
		p.Options[i].Confidence = diagnosis.ConfidenceLow
	}
	slices.SortStableFunc(p.Options, func(a, b diagnosis.Proposal) int { return b.Score - a.Score })
	return json.Marshal(map[string]any{"candidates": p.Options[:min(3, len(p.Options))]})
}
