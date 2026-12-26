package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

// Start from a persisted MEDIUM candidate with clock and peer checks.
// Add the two deployments in reverse order, then an ambiguous correction.
func checkHostRedeployment(t *testing.T, db *sql.DB, repo *store.Postgres, filter *redact.Filter, id, serviceID string, start, end time.Time, base diagnosis.Candidate, failed, addConfig bool) {
	t.Helper()
	ctx := context.Background()
	scope, err := repo.GetInvestigationContext(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	persist := func(record evidence.Record, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		saved, created, err := repo.PersistEvidence(ctx, record)
		if err != nil || !created {
			t.Fatalf("save %s: %v created=%v", record.SourceType, err, created)
		}
		return saved.ID
	}
	const sha = "0123456789abcdef0123456789abcdef01234567"
	const patch = "@@ -1 +1 @@\n-old\n+private-change"
	const diff = "diff --git a/demo.txt b/demo.txt\nindex 0a3b42a..e3e3497 100644\n--- a/demo.txt\n+++ b/demo.txt\n" + patch + "\n"
	text := func(value string) *redact.UntrustedData {
		s, err := filter.Untrusted(ctx, "github", value, 65536)
		if err != nil {
			t.Fatal(err)
		}
		return &s
	}
	change := github.Result{CommitSHA: sha, AuthorDate: start.Add(-3 * time.Hour), SourceReference: "https://github.com/example/service/commit/" + sha,
		Message: *text("private-change"), ResponseSHA256: strings.Repeat("b", 64), DiffSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(diff))), Diff: text(diff),
		ChangedFiles: []github.ChangedFile{{Filename: "demo.txt", Status: "modified", Patch: text(patch), Additions: 1, Deletions: 1, Changes: 2}},
		PullRequests: []github.PullRequest{{Number: 1, Title: *text("private-title"), State: "closed"}}}
	saveChange := func() string {
		return persist(evidence.FromGitHubResult(ctx, change, evidence.GitHubEvidenceContext{InvestigationID: id, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter))
	}
	var deployments, changes [2]string
	check := func(high bool) {
		t.Helper()
		res := serve(NewHandler(repo, discardLogger()), http.MethodGet, "/api/v1/investigations/"+id+"/diagnosis")
		var envelope struct {
			Data investigationDiagnosis `json:"data"`
		}
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &envelope) != nil {
			t.Fatalf("diagnosis status %d", res.Code)
		}
		for _, secret := range []string{sha, "private-", "demo.txt", "sha256:"} {
			if strings.Contains(res.Body.String(), secret) {
				t.Fatalf("leaked %q", secret)
			}
		}
		for _, c := range envelope.Data.Candidates {
			if c.RuleID != diagnosis.RuleHostResourcePressure {
				continue
			}
			want, groups, support := diagnosis.ConfidenceMedium, []string{"loki", "prometheus"}, slices.Clone(base.SupportEvidenceIDs)
			if high {
				want = diagnosis.ConfidenceHigh
				groups = []string{"deployment", "loki", "prometheus"}
				support = append(support, changes[:]...)
				slices.Sort(support)
			}
			if c.Proof == nil || c.Confidence != want || c.Proof.Confidence != want || !slices.Equal(c.Proof.IndependentSourceGroups, groups) ||
				!slices.Equal(c.SupportEvidenceIDs, support) || !slices.Equal(c.Proof.SupportEvidenceIDs, support) || c.TriggerChange != "" || c.HostDeploymentTiming != nil ||
				slices.Contains(c.Proof.Reasons, "same_release_redeployed") != high {
				t.Fatalf("want %s, got %s, proof %+v", want, c.Confidence, c.Proof)
			}
			pair := c.HostRedeployment
			if (pair != nil) != high {
				t.Fatal("unexpected deployment comparison")
			}
			if high && (pair.PreviousDeploymentEvidenceID != deployments[0] || pair.CurrentDeploymentEvidenceID != deployments[1] ||
				pair.PreviousGitHubEvidenceID != changes[0] || pair.CurrentGitHubEvidenceID != changes[1]) {
				t.Fatalf("wrong pairing %+v", pair)
			}
			for _, a := range c.Proof.Assessments {
				if a.ObligationID != "stronger_code_alternatives_checked" {
					continue
				}
				expected := slices.Sorted(slices.Values(changes[:]))
				if high && (a.Status != diagnosis.ProofStatusSatisfied || !slices.Equal(a.EvidenceIDs, expected)) ||
					!high && (a.Status != diagnosis.ProofStatusMissing || len(a.EvidenceIDs) != 0) {
					t.Fatalf("wrong assessment %+v", a)
				}
				return
			}
		}
		t.Fatal("missing code check")
	}
	for i := 1; i >= 0; i-- {
		at := start.Add(time.Duration(i-2) * time.Hour)
		finished := at.Add(time.Minute)
		event := store.DeploymentEvent{ID: fmt.Sprintf("99999999-9999-4999-8999-%012d", i+1), ProjectID: scope.Project.ID, ServiceID: serviceID,
			ReleaseID: "11111111-1111-4111-8111-111111111112", Environment: "prod", SourceSystem: "ci", SourceReference: "https://deploy.example.test/private-release",
			Version: "private-release", CommitSHA: sha, ImageDigest: "sha256:" + strings.Repeat("c", 64), InstanceCount: 2,
			SourceConsistency: "MATCHED", SourceConflicts: json.RawMessage(`[]`), Status: "SUCCEEDED", EventVersion: 1, StartedAt: at.Add(-time.Minute), FinishedAt: &finished}
		deployments[i] = persist(store.DeploymentEvidence(ctx, event, store.DeploymentEvidenceContext{InvestigationID: id, CollectedAt: end}, filter))
		change.DeploymentEventID = event.ID
		if i == 0 {
			check(false)
		}
		changes[i] = saveChange()
	}
	check(failed)
	if failed {
		defer sealHighReport(t, db, repo, id, diagnosis.ProofFaultRuntimeResource)()
	}
	if addConfig {
		// Even a configuration candidate too weak to contradict the host
		// proof independently prevents a positive code check.
		line, err := filter.Untrusted(ctx, "loki", "configuration error: missing key DB_HOST", 1024)
		if err != nil {
			t.Fatal(err)
		}
		page := loki.Result{TemplateID: "loki.service.config_errors.v1", TemplateVersion: 1, Query: "fixed errors", FirstPage: true, Direction: "backward", Limit: 20,
			SourceReference: "https://logs.example.test/private-config", Start: start, End: end, Entries: []loki.Entry{{Timestamp: start.Add(time.Minute), Line: line}}}
		persist(evidence.FromLokiResult(ctx, page, evidence.LokiEvidenceContext{InvestigationID: id, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter))
		check(false)
		return
	}
	change.Partial = true
	saveChange()
	check(false)
}
