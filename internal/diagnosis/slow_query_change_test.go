package diagnosis

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/security/redact"
)

func TestSlowQueryDeploymentChange(t *testing.T) {
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	const path = "internal/demo/queries/stock.sql"
	const statement = "SELECT quantity FROM demo_stock WHERE schema_version = 1"
	fingerprint := configurationDiffSHA256(path + "\n" + statement + "\n")
	for _, tc := range []struct {
		name   string
		change func(*AnalysisInput, *loki.Entry, *github.ChangedFile)
		want   bool
	}{
		{"matching release and query", nil, true},
		{"old log", func(_ *AnalysisInput, e *loki.Entry, _ *github.ChangedFile) { e.Line = slowQueryLine(slowQueryMessage) }, false},
		{"different release label", func(_ *AnalysisInput, e *loki.Entry, _ *github.ChangedFile) { e.Labels["release"] = "v2" }, false},
		{"conflicting release in message", func(_ *AnalysisInput, e *loki.Entry, _ *github.ChangedFile) {
			e.Line = slowQueryLine(strings.Replace(e.Line.Content, "v1", "v2", 1))
		}, false},
		{"wrong statement", func(_ *AnalysisInput, e *loki.Entry, _ *github.ChangedFile) {
			e.Line = slowQueryLine(strings.Replace(e.Line.Content, fingerprint, strings.Repeat("f", 64), 1))
		}, false},
		{"deployment during rise", func(in *AnalysisInput, _ *loki.Entry, _ *github.ChangedFile) {
			in.Evidence[4].ObservedEnd = start.Add(time.Second)
		}, false},
		{"stale deployment", func(in *AnalysisInput, _ *loki.Entry, _ *github.ChangedFile) {
			in.Evidence[4].ObservedStart = start.Add(-4 * time.Hour)
			in.Evidence[4].ObservedEnd = start.Add(-3 * time.Hour)
		}, false},
		{"partial log", func(in *AnalysisInput, _ *loki.Entry, _ *github.ChangedFile) { in.Evidence[1].Completeness = "PARTIAL" }, false},
		{"partial deployment", func(in *AnalysisInput, _ *loki.Entry, _ *github.ChangedFile) { in.Evidence[4].Completeness = "PARTIAL" }, false},
		{"wrong commit", func(in *AnalysisInput, _ *loki.Entry, _ *github.ChangedFile) {
			d := &in.Evidence[4]
			d.ValueSummary = []byte(strings.Replace(string(d.ValueSummary), configurationCommitSHA, strings.Repeat("c", 40), 1))
		}, false},
		{"other deployment", func(in *AnalysisInput, _ *loki.Entry, _ *github.ChangedFile) {
			dup := in.Evidence[4]
			dup.ID = secondMemoryEvidenceID
			in.Evidence = append(in.Evidence, dup)
		}, false},
		{"partial GitHub", func(in *AnalysisInput, _ *loki.Entry, _ *github.ChangedFile) { in.Evidence[5].Completeness = "PARTIAL" }, false},
		{"ambiguous GitHub", func(in *AnalysisInput, _ *loki.Entry, _ *github.ChangedFile) {
			dup := in.Evidence[5]
			dup.ID = secondMemoryEvidenceID
			dup.Completeness = "EXPIRED"
			in.Evidence = append(in.Evidence, dup)
		}, false},
		{"wrong diff digest", func(in *AnalysisInput, _ *loki.Entry, _ *github.ChangedFile) {
			in.Evidence[5].QueryParameters = []byte(strings.Replace(string(in.Evidence[5].QueryParameters), `"diff_sha256":"`, `"diff_sha256":"0`, 1))
		}, false},
		{"unrelated file", func(_ *AnalysisInput, _ *loki.Entry, f *github.ChangedFile) { f.Filename = "queries/other.sql" }, false},
		{"renamed", func(_ *AnalysisInput, _ *loki.Entry, f *github.ChangedFile) { f.Status = "renamed" }, false},
		{"truncated patch", func(_ *AnalysisInput, _ *loki.Entry, f *github.ChangedFile) { f.Patch.Truncated = true }, false},
		{"no patch", func(_ *AnalysisInput, _ *loki.Entry, f *github.ChangedFile) { f.Patch = nil }, false},
		{"patch mismatch", func(_ *AnalysisInput, _ *loki.Entry, f *github.ChangedFile) {
			f.Patch.Content = strings.Replace(f.Patch.Content, "quantity", "discount", 1)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := slowQueryAlternativeFixture(t, start)
			deploy := configurationDependencyFixture(t).Evidence[1]
			patch := "@@ -1 +1 @@\n-SELECT quantity FROM demo_stock\n+" + statement
			raw := fmt.Sprintf("diff --git a/%s b/%s\nindex 0123456..abcdef0 100644\n--- a/%s\n+++ b/%s\n%s\n", path, path, path, path, patch)
			change := configurationGitHubEvidence(t, start.Add(-time.Hour), ruleTestServiceID, configurationDeploymentEventID, raw)
			input.Evidence = append(input.Evidence, deploy, change)
			entry := loki.Entry{Timestamp: start.Add(time.Minute), Labels: map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "release": "v1"},
				Line: slowQueryLine(`{"release":"v1","query_sha256":"` + fingerprint + `",` + slowQueryMessage[1:])}
			late := entry
			late.Timestamp = start.Add(3 * time.Minute)
			file := github.ChangedFile{Filename: path, Status: "modified", Additions: 1, Deletions: 1, Changes: 2, Patch: &redact.UntrustedData{Trust: "untrusted_data", Source: "github", Content: patch, OriginalBytes: len(patch)}}
			if tc.change != nil {
				tc.change(&input, &entry, &file)
			}
			input.Evidence[1].ValueSummary = marshalMemoryRestart(t, lokiSummary{Entries: []loki.Entry{late, entry}})
			input.Evidence[5].ValueSummary = marshalMemoryRestart(t, map[string]any{"diff": redact.UntrustedData{Trust: "untrusted_data", Source: "github", Content: raw, OriginalBytes: len(raw)}, "changed_files": []github.ChangedFile{file}, "pull_requests": []github.PullRequest{{Number: 1, State: "closed"}}})
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("candidate: %+v %v", result, err)
			}
			c := result.Candidates[0]
			a := memoryRestartAssessment(t, c, "relevant_deployment_change")
			var ids []string
			status := ProofStatusMissing
			groups := 2
			if tc.want {
				ids = []string{deploy.ID, change.ID}
				status = ProofStatusSatisfied
				groups = 3
			}
			support := append([]string{latencyEvidenceID, slowQueryEvidenceID, serviceLatencyEvidenceID}, ids...)
			slices.Sort(support)
			if a.Status != status || !slices.Equal(a.EvidenceIDs, ids) || !slices.Equal(c.SupportEvidenceIDs, support) || !slices.Equal(c.Proof.SupportEvidenceIDs, support) ||
				c.Proof.IndependentSourceGroupCount != groups || c.Confidence == ConfidenceHigh || c.TriggerChange != "" || slices.Contains(c.Proof.Reasons, "deployed_query_change_matched") != tc.want {
				t.Fatalf("assessment=%+v proof=%+v", a, c.Proof)
			}
			slices.Reverse(input.Evidence)
			again, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(again, result) {
				t.Fatalf("changed order: %+v %v", again, err)
			}
		})
	}
}

func TestChangedQueryFingerprint(t *testing.T) {
	const path = "internal/demo/queries/stock.sql"
	const hunk = "@@ -1 +1 @@\n-SELECT quantity FROM demo_stock\n+SELECT quantity FROM demo_stock WHERE schema_version = 1"
	const index = "index 0123456..abcdef0 100644"
	for _, tc := range []struct {
		name, path, index, patch string
		want                     bool
	}{
		{"complete replacement", path, index, hunk, true},
		{"documentation", "docs/stock.sql", index, hunk, false},
		{"traversal", "internal/../queries/stock.sql", index, hunk, false},
		{"symlink", path, "index 0123456..abcdef0 120000", hunk, false},
		{"no content change", path, "index 0123456..0123456 100644", hunk, false},
		{"partial hunk", path, index, strings.Replace(hunk, "-1 +1", "-4 +4", 1), false},
		{"extra lines", path, index, hunk + "\n+SELECT 1", false},
		{"comment", path, index, hunk + " -- note", false},
		{"redacted", path, index, hunk + " AND id = [REDACTED]", false},
		{"multiple statements", path, index, hunk + "; SELECT 1", false},
		{"format only", path, index, "@@ -1 +1 @@\n-SELECT 1\n+SELECT  1", false},
		{"wrong operation", path, index, strings.Replace(hunk, "+SELECT", "+UPDATE", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := func(body string) *redact.UntrustedData {
				return &redact.UntrustedData{Source: "github", Trust: "untrusted_data", Content: body, OriginalBytes: len(body)}
			}
			raw := fmt.Sprintf("diff --git a/%s b/%s\n%s\n--- a/%s\n+++ b/%s\n%s\n", tc.path, tc.path, tc.index, tc.path, tc.path, tc.patch)
			file := github.ChangedFile{Filename: tc.path, Status: "modified", Patch: text(tc.patch), Additions: 1, Deletions: 1, Changes: 2}
			summary := marshalMemoryRestart(t, map[string]any{"diff": text(raw), "changed_files": []github.ChangedFile{file}, "pull_requests": []github.PullRequest{{Number: 1}}})
			got := changedQueryFingerprint(summary, configurationDiffSHA256(raw))
			want := ""
			if tc.want {
				want = configurationDiffSHA256(path + "\nSELECT quantity FROM demo_stock WHERE schema_version = 1\n")
			}
			if got != want {
				t.Fatalf("fingerprint=%q want %q", got, want)
			}
		})
	}
}
