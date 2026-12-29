package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReports(t *testing.T) {
	dir := t.TempDir()
	git, image := strings.Repeat("a", 40), "sha256:"+strings.Repeat("b", 64)
	if run(t.Context(), "cases", dir, git, image, "report") != 0 {
		t.Fatal("evaluation failed")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"expected_root_cause", "test-only:", "DEMO_STOCK_TIMEOUT", "query-plan-regression", "Bearer ", "injection", "untrusted_data"} {
			if bytes.Contains(b, []byte(forbidden)) {
				t.Fatal("unsafe report", name)
			}
		}
		return b
	}
	var r report
	if json.Unmarshal(read("report.json"), &r) != nil || r.Recorded != 110 || r.State != complete || r.V1[0].Denominator != 40 || r.V1[2].Denominator != 30 || r.V1[3].Denominator != 40 || r.V1[4].Denominator != 280 || r.V1[7].Denominator != 110 {
		t.Fatal(r)
	}
	if r.Gate != "pass" || !bytes.Contains(read("report.json"), []byte(`"CreditPolicy":"final-output-v1"`)) {
		t.Fatal("missing quality gate or prediction provenance")
	}
	for i, arm := range [][]metric{r.V0, r.V1} {
		want := []float64{10, 40}[i]
		if arm[0].Numerator != want || arm[1].Numerator != want || arm[0].Threshold != "≥80%" || arm[1].Threshold != "≥90%" ||
			arm[4].Numerator != 280 || arm[5].Numerator != 10 {
			t.Fatal("unexpected credit or evidence metrics", arm)
		}
	}
	for _, slot := range []int{checkout, invalidConfig, memoryGrowth, fixedDelay} {
		row := "| " + locked[slot].hash[:10] + " | 10 | 0 / 0 | 10 / 10 |"
		if slot == fixedDelay {
			row = "| " + locked[slot].hash[:10] + " | 10 | 10 / 10 | 10 / 10 |"
		}
		if bytes.Count(read("report.md"), []byte(row)) != 1 {
			t.Fatal("missing sanitized per-case count", slot)
		}
	}
	if bytes.Count(read("trials.csv"), []byte("\n")) != 221 || !bytes.Contains(read("report.md"), []byte(r.Comparison)) {
		t.Fatal("missing trials or comparison")
	}
	var pairs []pair
	for _, line := range bytes.Split(bytes.TrimSpace(read("pairs.jsonl")), []byte("\n")) {
		var p pair
		if json.Unmarshal(line, &p) != nil || len(p.V0.Raw) == 0 || len(p.V1.Raw) == 0 {
			t.Fatal("missing output")
		}
		pairs = append(pairs, p)
	}
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range pairs {
		pairs[i].V1.Score.Top1 = false
		pairs[i].V1.Score.Top3 = false
	}
	r = manifest(git, image, 110)
	r.finish(suite, pairs, complete)
	dir = t.TempDir()
	if publish(dir, r, suite, pairs) != nil || !bytes.Contains(read("report.json"), []byte(`"Gate":"fail"`)) || r.exitCode("gate") != 1 || r.exitCode("report") != 0 || r.Gate != "fail" || r.V1[0].Verdict != "fail" {
		t.Fatal("adverse results suppressed")
	}
	r = manifest(git, image, 110)
	r.Model = "other"
	r.finish(suite, pairs, complete)
	if r.Gate != "blocked" {
		t.Fatal("mixed models")
	}
	pairs[0].CreditPolicy = ""
	r = manifest(git, image, 110)
	r.finish(suite, pairs, complete)
	if r.Gate != "blocked" || r.State != infrastructure {
		t.Fatal("mixed scoring policies")
	}
	pairs[0].CreditPolicy = creditPolicy
	pairs[0].Window.End = pairs[0].Window.Start
	for _, state := range []string{incomplete, infrastructure, security, complete} {
		r = manifest(git, image, 110)
		r.finish(suite, pairs, state)
		if r.Gate != "blocked" || len(r.V0) > 0 {
			t.Fatal("invalid comparison")
		}
	}
	dir = t.TempDir()
	if run(t.Context(), "cases", dir, git, image, "gate") != 0 || !bytes.Contains(read("report.json"), []byte(`"Gate":"pass"`)) {
		t.Fatal("release command did not retain the passing result")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dir = t.TempDir()
	if run(ctx, "cases", dir, git, image, "gate") != 2 || !bytes.Contains(read("report.json"), []byte("incomplete")) {
		t.Fatal("interruption not preserved")
	}
}
