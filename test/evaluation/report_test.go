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
	if r.Gate != "fail" || r.V1[0].Verdict != "fail" {
		t.Fatal("adverse results suppressed")
	}
	r = manifest(git, image, 110)
	r.Model = "other"
	r.finish(suite, pairs, complete)
	if r.Gate != "blocked" {
		t.Fatal("mixed models")
	}
	pairs[0].Window.End = pairs[0].Window.Start
	for _, state := range []string{incomplete, infrastructure, security, complete} {
		r = manifest(git, image, 110)
		r.finish(suite, pairs, state)
		if r.Gate != "blocked" || len(r.V0) > 0 {
			t.Fatal("invalid comparison")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dir = t.TempDir()
	if run(ctx, "cases", dir, git, image, "gate") != 2 || !bytes.Contains(read("report.json"), []byte("incomplete")) {
		t.Fatal("interruption not preserved")
	}
}
