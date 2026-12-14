package diagnosis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	githubconnector "github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
)

const (
	configurationDeploymentEventID    = "99999999-9999-4999-8999-999999999999"
	configurationDeploymentEvidenceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab"
	configurationGitHubEvidenceID     = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc"
	configurationCommitSHA            = "0123456789abcdef0123456789abcdef01234567"
)

func TestAnalyzeConfigurationChangeProof(t *testing.T) {
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	log := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
	setConfigurationErrorLine(t, &log, `configuration error: missing key "DB_HOST"`)
	deployment := configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, configurationDeploymentEventID)
	github := configurationGitHubEvidence(t, start.Add(-time.Minute), ruleTestServiceID, configurationDeploymentEventID,
		"diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n")

	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{log, deployment, github}})
	if err != nil {
		t.Fatal(err)
	}
	candidate := result.Candidates[0]
	if !proofAssessmentHasStatus(candidate.Proof.Assessments, "matching_configuration_change", ProofStatusSatisfied) {
		t.Fatalf("matching configuration change was not proven: %+v", candidate.Proof.Assessments)
	}
	wantIDs := []string{configErrorEvidenceID, configurationDeploymentEvidenceID, configurationGitHubEvidenceID}
	for _, assessment := range candidate.Proof.Assessments {
		if assessment.ObligationID == "matching_configuration_change" && !reflect.DeepEqual(assessment.EvidenceIDs, wantIDs) {
			t.Fatalf("matching change Evidence IDs = %v, want %v", assessment.EvidenceIDs, wantIDs)
		}
	}
	if candidate.Confidence != ConfidenceMedium {
		t.Fatalf("one matching deployment must not satisfy unrelated high-confidence obligations: %s", candidate.Confidence)
	}

	reordered, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{github, log, deployment}})
	if err != nil || !reflect.DeepEqual(result, reordered) {
		t.Fatalf("input order changed proof result: %+v, %v", reordered, err)
	}
}

func TestAnalyzeConfigurationChangeProofAcceptsNormalizedRedactedDiff(t *testing.T) {
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	log := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
	setConfigurationErrorLine(t, &log, `configuration error: missing key "DB_HOST"`)
	deployment := configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, configurationDeploymentEventID)
	raw := "diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1,2 +1,2 @@\n-DB_HOST=old\n+DB_HOST=new\n-PASSWORD=fixture-before\n+PASSWORD=fixture-after\n"
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	diff, err := filter.Untrusted(context.Background(), "github", raw, 65536)
	if err != nil {
		t.Fatal(err)
	}
	record, err := evidence.FromGitHubResult(context.Background(), githubconnector.Result{
		CommitSHA: configurationCommitSHA, DeploymentEventID: configurationDeploymentEventID,
		AuthorDate: start.Add(-time.Hour), SourceReference: "https://github.com/example/service/commit/" + configurationCommitSHA,
		Message:        redact.UntrustedData{Trust: "untrusted_data", Source: "github", Content: "configuration update", OriginalBytes: 20},
		ResponseSHA256: strings.Repeat("b", 64), DiffSHA256: configurationDiffSHA256(raw), Diff: &diff,
		ChangedFiles: []githubconnector.ChangedFile{{Filename: ".env", Status: "modified", Patch: &diff}},
		PullRequests: []githubconnector.PullRequest{{Number: 1, Title: redact.UntrustedData{Trust: "untrusted_data", Source: "github", Content: "configuration update", OriginalBytes: 20}, State: "closed"}},
	}, evidence.GitHubEvidenceContext{InvestigationID: ruleTestInvestigationID, EntityType: "SERVICE", EntityID: ruleTestServiceID, CollectedAt: start.Add(5 * time.Minute)}, filter)
	if err != nil {
		t.Fatal(err)
	}
	if record.Completeness != "COMPLETE" || strings.Contains(string(record.ValueSummary), "fixture-before") {
		t.Fatal("expected complete, redacted Evidence")
	}
	github := Evidence{ID: configurationGitHubEvidenceID, InvestigationID: record.InvestigationID, SourceType: record.SourceType, EntityType: record.EntityType, EntityID: record.EntityID,
		ObservedStart: record.ObservedStart, ObservedEnd: record.ObservedEnd, QueryParameters: record.QueryParameters, ValueSummary: record.ValueSummary, Completeness: record.Completeness, IndependenceGroup: record.IndependenceGroup}
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{log, deployment, github}})
	if err != nil {
		t.Fatal(err)
	}
	if !proofAssessmentHasStatus(result.Candidates[0].Proof.Assessments, "matching_configuration_change", ProofStatusSatisfied) {
		t.Fatalf("normal redaction prevented a matching key proof: %+v", result.Candidates[0].Proof)
	}
}

func TestConfigurationDiffContentCannotChangeFileHeaders(t *testing.T) {
	diff := "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -0,0 +1,2 @@\n+++ b/.env\n+DB_HOST=new\n"
	if keys := configurationKeysFromUnifiedDiff(diff); len(keys) != 0 {
		t.Fatalf("added content was interpreted as a file header: %v", keys)
	}
}

func TestConfigurationDiffSupportsOnlyInitialFlatScalarHunk(t *testing.T) {
	cases := []struct {
		name, hunk string
		want       bool
	}{
		{"changed", "@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n", true},
		{"added", "@@ -0,0 +1 @@\n+DB_HOST=new\n", true},
		{"removed", "@@ -1 +0,0 @@\n-DB_HOST=old\n", true},
		{"colon assignment", "@@ -1 +1 @@\n-DB_HOST: old\n+DB_HOST: new\n", true},
		{"multiple hunks", "@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n@@ -8 +8 @@\n-PORT=80\n+PORT=81\n", false},
		{"nested", "@@ -1,2 +1,2 @@\n parent:\n-  DB_HOST: old\n+  DB_HOST: new\n", false},
		{"quoted scalar outside supported syntax", "@@ -1 +1 @@\n-DB_HOST=\"old\"\n+DB_HOST=\"new\"\n", false},
		{"duplicate changed assignment", "@@ -1 +1,2 @@\n-DB_HOST=old\n+DB_HOST=new\n+DB_HOST=other\n", false},
	}
	for _, filename := range []string{".env", ".env.local", "app.yaml", "app.yml", "app.ini", "app.conf", "app.properties"} {
		for _, test := range cases {
			t.Run(filename+"/"+test.name, func(t *testing.T) {
				diff := fmt.Sprintf("diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n%s", filename, filename, filename, filename, test.hunk)
				_, got := configurationKeysFromUnifiedDiff(diff)["DB_HOST"]
				want := test.want
				if (filename == "app.yaml" || filename == "app.yml") && test.name != "colon assignment" {
					want = false
				}
				if got != want {
					t.Fatalf("key matched = %v, want %v", got, want)
				}
			})
		}
	}
}

func TestConfigurationDiffUsesYAMLMappingSyntax(t *testing.T) {
	cases := []struct {
		name string
		hunk string
		want bool
	}{
		{name: "equals is missing", hunk: "@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n", want: false},
		{name: "colon without whitespace is missing", hunk: "@@ -1 +1 @@\n-DB_HOST:old\n+DB_HOST:new\n", want: false},
		{name: "mapping is accepted", hunk: "@@ -1 +1 @@\n-DB_HOST: old\n+DB_HOST: new\n", want: true},
		{name: "reserved at sign", hunk: "@@ -1 +1 @@\n-DB_HOST: @old\n+DB_HOST: @new\n", want: false},
		{name: "reserved percent sign", hunk: "@@ -1 +1 @@\n-DB_HOST: %old\n+DB_HOST: %new\n", want: false},
		{name: "trailing mapping indicator", hunk: "@@ -1 +1 @@\n-DB_HOST: old:\n+DB_HOST: new:\n", want: false},
		{name: "implicit boolean spelling", hunk: "@@ -1 +1 @@\n-DB_HOST: true\n+DB_HOST: True\n", want: false},
		{name: "implicit null spelling", hunk: "@@ -1 +1 @@\n-DB_HOST: null\n+DB_HOST: NULL\n", want: false},
		{name: "implicit numeric spelling", hunk: "@@ -1 +1 @@\n-DB_HOST: 01\n+DB_HOST: 1\n", want: false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			diff := fmt.Sprintf("diff --git a/app.yaml b/app.yaml\n--- a/app.yaml\n+++ b/app.yaml\n%s", test.hunk)
			_, got := configurationKeysFromUnifiedDiff(diff)["DB_HOST"]
			if got != test.want {
				t.Fatalf("key matched = %v, want %v", got, test.want)
			}
		})
	}
}

func TestConfigurationDiffRejectsPartialHunkWithUnseenTrailingKey(t *testing.T) {
	diff := "diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1,4 +1,4 @@\n-DB_HOST=old\n+DB_HOST=new\n # comment\n # comment\n # comment\n"
	if keys := configurationKeysFromUnifiedDiff(diff); len(keys) != 0 {
		t.Fatalf("partial hunk was treated as a complete configuration proof: %v", keys)
	}
}

func TestConfigurationDiffUsesTOMLScalarSyntax(t *testing.T) {
	cases := []struct {
		name, before, after string
		want                bool
	}{
		{"bare string", "old", "new", false},
		{"quoted string", `"old"`, `"new"`, true},
		{"boolean", "false", "true", true},
		{"integer", "10", "20", true},
		{"zero", "0", "1", true},
		{"leading zero", "01", "02", false},
		{"oversized integer", "999999999999999999999", "999999999999999999998", false},
		{"empty value", "", "", false},
		{"unsupported escape", `"old\q"`, `"new\q"`, false},
		{"unsupported single quotes", "'old'", "'new'", false},
		{"unsupported float", "1.0", "2.0", false},
		{"redacted value", "[REDACTED]", `"new"`, false},
		{"unchanged value", `"same"`, `"same"`, false},
	}
	for _, filename := range []string{"app.toml", "app.TOML"} {
		for _, test := range cases {
			t.Run(filename+"/"+test.name, func(t *testing.T) {
				diff := fmt.Sprintf("diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-DB_HOST=%s\n+DB_HOST=%s\n", filename, filename, filename, filename, test.before, test.after)
				_, got := configurationKeysFromUnifiedDiff(diff)["DB_HOST"]
				if got != test.want {
					t.Fatalf("key matched = %v, want %v", got, test.want)
				}
			})
		}
	}
}

func TestAnalyzeConfigurationChangeRejectsAmbiguousDiffSyntax(t *testing.T) {
	cases := []struct{ name, filename, hunk string }{
		{"YAML reserved scalar", "app.yaml", "@@ -1 +1 @@\n-DB_HOST: @old\n+DB_HOST: @new\n"},
		{"YAML reserved scalar uppercase extension", "app.YML", "@@ -1 +1 @@\n-DB_HOST: @old\n+DB_HOST: @new\n"},
		{"YAML semicolon line", "app.yaml", "@@ -1,2 +1,2 @@\n-; invalid comment\n-DB_HOST: old\n+; invalid comment\n+DB_HOST: new\n"},
		{"TOML section", "app.toml", "@@ -1,2 +1,2 @@\n [replica]\n-DB_HOST=old\n+DB_HOST=new\n"},
		{"TOML bare string", "app.toml", "@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n"},
		{"TOML colon assignment", "app.toml", "@@ -1 +1 @@\n-DB_HOST:old\n+DB_HOST:new\n"},
		{"TOML spaced colon assignment", "app.toml", "@@ -1 +1 @@\n-DB_HOST: old\n+DB_HOST: new\n"},
		{"TOML semicolon comment", "app.toml", "@@ -1,2 +1,2 @@\n-; invalid comment\n-DB_HOST=10\n+; invalid comment\n+DB_HOST=20\n"},
		{"INI section", "app.ini", "@@ -1,2 +1,2 @@\n [replica]\n-DB_HOST=old\n+DB_HOST=new\n"},
		{"env multiline", ".env", "@@ -1,3 +1,3 @@\n BANNER=\"\n-DB_HOST=old\n+DB_HOST=new\n \"\n"},
		{"unchanged duplicate key", "app.properties", "@@ -1,2 +1,2 @@\n-DB_HOST=old\n+DB_HOST=new\n DB_HOST=effective\n"},
		{"unseen prefix", ".env", "@@ -8 +8 @@\n-DB_HOST=old\n+DB_HOST=new\n"},
		{"same value moved", ".env", "@@ -1,2 +1,2 @@\n-DB_HOST=old\n # move\n+DB_HOST=old\n"},
		{"redacted value", ".env", "@@ -1 +1 @@\n-DB_HOST=[REDACTED]\n+DB_HOST=new\n"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
			log := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
			setConfigurationErrorLine(t, &log, `configuration error: missing key "DB_HOST"`)
			deployment := configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, configurationDeploymentEventID)
			diff := fmt.Sprintf("diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n%s", test.filename, test.filename, test.filename, test.filename, test.hunk)
			github := configurationGitHubEvidence(t, start, ruleTestServiceID, configurationDeploymentEventID, diff)
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{log, deployment, github}})
			if err != nil {
				t.Fatal(err)
			}
			candidate := result.Candidates[0]
			if proofAssessmentHasStatus(candidate.Proof.Assessments, "matching_configuration_change", ProofStatusSatisfied) || candidate.Confidence != ConfidenceLow {
				t.Fatalf("ambiguous assignment must keep LOW with missing change proof: %+v", candidate)
			}
		})
	}
}

func TestAnalyzeConfigurationChangeProofRequiresCompleteScopedDeploymentDiff(t *testing.T) {
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	log := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
	setConfigurationErrorLine(t, &log, `configuration error: missing key "DB_HOST"`)
	baseDeployment := configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, configurationDeploymentEventID)
	baseGitHub := configurationGitHubEvidence(t, start.Add(-time.Minute), ruleTestServiceID, configurationDeploymentEventID,
		"diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n")

	cases := []struct {
		name          string
		deployment    *Evidence
		mutateGitHub  func(*Evidence)
		wantSatisfied bool
	}{
		{name: "matching assignment", deployment: &baseDeployment, wantSatisfied: true},
		{name: "different key", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubDiff(t, item, "diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -0,0 +1 @@\n+DB_PORT=5432\n")
		}},
		{name: "key mentioned in comment", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubDiff(t, item, "diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -0,0 +1 @@\n+# DB_HOST changed\n")
		}},
		{name: "unsupported config file", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubDiff(t, item, "diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -0,0 +1 @@\n+DB_HOST = \"new\"\n")
		}},
		{name: "wrong service", deployment: ptrEvidence(configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), "99999999-9999-4999-8999-999999999998", configurationDeploymentEventID)), mutateGitHub: func(item *Evidence) { item.EntityID = stringPointer("99999999-9999-4999-8999-999999999998") }},
		{name: "no deployment evidence", deployment: nil},
		{name: "deployment event mismatch", deployment: ptrEvidence(configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, "99999999-9999-4999-8999-999999999997"))},
		{name: "deployment after error", deployment: ptrEvidence(configurationDeploymentEvidence(start.Add(2*time.Minute), start.Add(3*time.Minute), ruleTestServiceID, configurationDeploymentEventID))},
		{name: "deployment commit mismatch", deployment: ptrEvidence(configurationDeploymentEvidenceWithCommit(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, configurationDeploymentEventID, "1123456789abcdef0123456789abcdef01234567"))},
		{name: "partial GitHub Evidence", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) { item.Completeness = "PARTIAL" }},
		{name: "wrong GitHub independence group", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) { item.IndependenceGroup = "deployment:99999999-9999-4999-8999-999999999997" }},
		{name: "missing diff", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) { summary.Diff = nil })
		}},
		{name: "partial summary", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) { summary.Partial = true })
		}},
		{name: "missing PR", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) { summary.PullRequests = nil })
		}},
		{name: "truncated PR", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) { summary.PullRequestsTruncated = true })
		}},
		{name: "omitted file", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) { summary.OmittedFiles = []string{".env"} })
		}},
		{name: "wrong diff source", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) { summary.Diff.Source = "loki" })
		}},
		{name: "truncated diff", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) { summary.Diff.Truncated = true })
		}},
		{name: "warning present", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) { summary.Warnings = []string{"diff omitted"} })
		}},
		{name: "invalid diff trust marker", deployment: &baseDeployment, mutateGitHub: func(item *Evidence) {
			mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) { summary.Diff.Trust = "trusted" })
		}},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			github := baseGitHub
			if test.mutateGitHub != nil {
				test.mutateGitHub(&github)
			}
			evidence := []Evidence{log, github}
			if test.deployment != nil {
				evidence = append(evidence, *test.deployment)
			}
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: evidence})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 1 {
				t.Fatalf("candidate count = %d", len(result.Candidates))
			}
			assessmentSatisfied := proofAssessmentHasStatus(result.Candidates[0].Proof.Assessments, "matching_configuration_change", ProofStatusSatisfied)
			if assessmentSatisfied != test.wantSatisfied {
				t.Fatalf("matching change satisfied = %v, want %v; assessments=%+v", assessmentSatisfied, test.wantSatisfied, result.Candidates[0].Proof.Assessments)
			}
		})
	}
}

func TestAnalyzeConfigurationChangeProofRejectsConflictingDeploymentEvidence(t *testing.T) {
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	log := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
	setConfigurationErrorLine(t, &log, `configuration error: missing key "DB_HOST"`)
	deployment := configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, configurationDeploymentEventID)
	conflictingDeployment := configurationDeploymentEvidence(start.Add(2*time.Minute), start.Add(3*time.Minute), ruleTestServiceID, configurationDeploymentEventID)
	conflictingDeployment.ID = "00000000-0000-4000-8000-000000000001"
	github := configurationGitHubEvidence(t, start.Add(-time.Minute), ruleTestServiceID, configurationDeploymentEventID,
		"diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n")

	result, err := Analyze(context.Background(), AnalysisInput{
		InvestigationID: ruleTestInvestigationID,
		Evidence:        []Evidence{log, deployment, conflictingDeployment, github},
	})
	if err != nil {
		t.Fatal(err)
	}
	if proofAssessmentHasStatus(result.Candidates[0].Proof.Assessments, "matching_configuration_change", ProofStatusSatisfied) {
		t.Fatalf("conflicting deployment timestamps must not prove a matching change: %+v", result.Candidates[0].Proof.Assessments)
	}
}

func TestAnalyzeConfigurationChangeProofRejectsNonRegularFiles(t *testing.T) {
	// Generated with git diff --cached after adding a symbolic link named
	// app.properties whose target is DB_HOST=new.
	const regularDeletion = "diff --git a/app.properties b/app.properties\ndeleted file mode 100644\nindex e8669b7..0000000\n--- a/app.properties\n+++ /dev/null\n@@ -1 +0,0 @@\n-DB_HOST=old\n"
	const symlinkDiff = "diff --git a/app.properties b/app.properties\nnew file mode 120000\nindex 0000000..94cf6dc\n--- /dev/null\n+++ b/app.properties\n@@ -0,0 +1 @@\n+DB_HOST=new\n\\ No newline at end of file\n"
	cases := []struct {
		name, diff string
		want       bool
	}{
		{"symlink addition", symlinkDiff, false},
		{"regular replaced by symlink in two blocks", regularDeletion + symlinkDiff, false},
		{"symlink block before regular deletion", symlinkDiff + regularDeletion, false},
		{"unrelated regular file remains usable", regularDeletion + symlinkDiff + strings.ReplaceAll(strings.Replace(symlinkDiff, "120000", "100644", 1), "app.properties", "other.properties"), true},
		{"regular addition", strings.Replace(symlinkDiff, "120000", "100644", 1), true},
		{"executable addition", strings.Replace(symlinkDiff, "120000", "100755", 1), true},
		{"symlink modification", "diff --git a/app.properties b/app.properties\nindex 94cf6dc..af455c2 120000\n--- a/app.properties\n+++ b/app.properties\n@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n", false},
		{"symlink deletion", "diff --git a/app.properties b/app.properties\ndeleted file mode 120000\nindex 94cf6dc..0000000\n--- a/app.properties\n+++ /dev/null\n@@ -1 +0,0 @@\n-DB_HOST=old\n", false},
		{"symlink replaced by regular file", "diff --git a/app.properties b/app.properties\nold mode 120000\nnew mode 100644\nindex 94cf6dc..af455c2\n--- a/app.properties\n+++ b/app.properties\n@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n", false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
			log := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
			setConfigurationErrorLine(t, &log, `configuration error: missing key "DB_HOST"`)
			deployment := configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, configurationDeploymentEventID)
			github := configurationGitHubEvidence(t, start, ruleTestServiceID, configurationDeploymentEventID, test.diff)
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{log, deployment, github}})
			if err != nil {
				t.Fatal(err)
			}
			candidate := result.Candidates[0]
			got := proofAssessmentHasStatus(candidate.Proof.Assessments, "matching_configuration_change", ProofStatusSatisfied)
			if got != test.want || (!test.want && candidate.Confidence != ConfidenceLow) {
				t.Fatalf("file type change proof = %v, want %v; candidate=%+v", got, test.want, candidate)
			}
		})
	}
}

func TestAnalyzeConfigurationChangeProofAccountsForCorrectedSnapshots(t *testing.T) {
	cases := []struct {
		name, serviceID, eventID, completeness, consistency string
		want                                                bool
	}{
		{"partial conflicting correction", ruleTestServiceID, configurationDeploymentEventID, "PARTIAL", "SOURCE_CONFLICT", false},
		{"complete conflicting correction", ruleTestServiceID, configurationDeploymentEventID, "COMPLETE", "SOURCE_CONFLICT", false},
		{"partial corrected commit", ruleTestServiceID, configurationDeploymentEventID, "PARTIAL", "MATCHED", false},
		{"other event", ruleTestServiceID, "99999999-9999-4999-8999-999999999998", "PARTIAL", "SOURCE_CONFLICT", true},
		{"other service", "99999999-9999-4999-8999-999999999998", configurationDeploymentEventID, "PARTIAL", "SOURCE_CONFLICT", true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
			log := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, start.Add(5*time.Minute), true)
			setConfigurationErrorLine(t, &log, `configuration error: missing key "DB_HOST"`)
			deployment := configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, configurationDeploymentEventID)
			correction := configurationDeploymentEvidenceWithCommit(start, start.Add(time.Minute), test.serviceID, test.eventID, strings.Repeat("b", 40))
			correction.ID = "00000000-0000-4000-8000-000000000001"
			correction.Completeness = test.completeness
			var summary configurationDeploymentSummary
			if err := json.Unmarshal(correction.ValueSummary, &summary); err != nil {
				t.Fatal(err)
			}
			summary.SourceConsistency = test.consistency
			if test.consistency == "SOURCE_CONFLICT" {
				summary.SourceConflicts = []string{"commit_sha"}
			}
			correction.ValueSummary, _ = json.Marshal(summary)
			github := configurationGitHubEvidence(t, start, ruleTestServiceID, configurationDeploymentEventID,
				"diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n")
			input := AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: []Evidence{log, deployment, correction, github}}
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			candidate := result.Candidates[0]
			got := proofAssessmentHasStatus(candidate.Proof.Assessments, "matching_configuration_change", ProofStatusSatisfied)
			if got != test.want || (!test.want && candidate.Confidence != ConfidenceLow) {
				t.Fatalf("corrected snapshot proof = %v, want %v; candidate=%+v", got, test.want, candidate)
			}
			input.Evidence = []Evidence{github, correction, deployment, log}
			reordered, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reordered) {
				t.Fatalf("snapshot order changed result: %+v, %v", reordered, err)
			}
		})
	}
}

func configurationDeploymentEvidence(start, end time.Time, serviceID, eventID string) Evidence {
	return configurationDeploymentEvidenceWithCommit(start, end, serviceID, eventID, configurationCommitSHA)
}

func configurationDeploymentEvidenceWithCommit(start, end time.Time, serviceID, eventID, commitSHA string) Evidence {
	params, _ := json.Marshal(struct {
		DeploymentEventID string `json:"deployment_event_id"`
	}{eventID})
	summary, _ := json.Marshal(struct {
		CommitSHA         string   `json:"commit_sha"`
		Status            string   `json:"status"`
		SourceConsistency string   `json:"source_consistency"`
		SourceConflicts   []string `json:"source_conflicts"`
	}{CommitSHA: commitSHA, Status: "SUCCEEDED", SourceConsistency: "MATCHED", SourceConflicts: []string{}})
	return Evidence{ID: configurationDeploymentEvidenceID, InvestigationID: ruleTestInvestigationID, SourceType: "DEPLOYMENT", EntityType: "SERVICE", EntityID: stringPointer(serviceID), ObservedStart: start, ObservedEnd: end, QueryParameters: params, ValueSummary: summary, Completeness: "COMPLETE", IndependenceGroup: "deployment:" + eventID}
}

func configurationGitHubEvidence(t *testing.T, authorDate time.Time, serviceID, eventID, diff string) Evidence {
	t.Helper()
	sha := configurationCommitSHA
	params, _ := json.Marshal(struct {
		CommitSHA         string `json:"commit_sha"`
		DeploymentEventID string `json:"deployment_event_id"`
		DiffSHA256        string `json:"diff_sha256"`
	}{sha, eventID, configurationDiffSHA256(diff)})
	summary := configurationGitHubSummary{
		OmittedFiles: []string{},
		PullRequests: []json.RawMessage{json.RawMessage(`{"title":"configuration update"}`)},
		Diff:         &redact.UntrustedData{Trust: "untrusted_data", Source: "github", Content: diff, OriginalBytes: len(diff)},
		Warnings:     []string{},
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	return Evidence{ID: configurationGitHubEvidenceID, InvestigationID: ruleTestInvestigationID, SourceType: "GITHUB", EntityType: "SERVICE", EntityID: stringPointer(serviceID), ObservedStart: authorDate, ObservedEnd: authorDate, QueryParameters: params, ValueSummary: encoded, Completeness: "COMPLETE", IndependenceGroup: "deployment:" + eventID}
}

func configurationDiffSHA256(diff string) string {
	digest := sha256.Sum256([]byte(diff))
	return hex.EncodeToString(digest[:])
}

func setConfigurationErrorLine(t *testing.T, item *Evidence, line string) {
	t.Helper()
	var summary lokiSummary
	if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	summary.Entries[0].Line.Content = line
	summary.Entries[0].Line.OriginalBytes = len(line)
	item.ValueSummary, _ = json.Marshal(summary)
}

func mutateGitHubDiff(t *testing.T, item *Evidence, diff string) {
	mutateGitHubSummary(t, item, func(summary *configurationGitHubSummary) {
		summary.Diff.Content = diff
		summary.Diff.OriginalBytes = len(diff)
		var params struct {
			CommitSHA         string `json:"commit_sha"`
			DeploymentEventID string `json:"deployment_event_id"`
			DiffSHA256        string `json:"diff_sha256"`
		}
		if err := json.Unmarshal(item.QueryParameters, &params); err != nil {
			t.Fatal(err)
		}
		params.DiffSHA256 = configurationDiffSHA256(diff)
		item.QueryParameters, _ = json.Marshal(params)
	})
}

func mutateGitHubSummary(t *testing.T, item *Evidence, mutate func(*configurationGitHubSummary)) {
	t.Helper()
	var summary configurationGitHubSummary
	if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	mutate(&summary)
	item.ValueSummary, _ = json.Marshal(summary)
}

func ptrEvidence(item Evidence) *Evidence { return &item }
