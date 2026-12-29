package worker_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	github "github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/store"
	"github.com/Weiki886/relythra/internal/worker"
	"github.com/pressly/goose/v3"
)

func TestWorkerDeploymentCoverage(t *testing.T) {
	for _, tc := range []struct {
		name     string
		n, calls int
	}{
		{"two", 2, 2}, {"four", 4, 4}, {"partial", 5, 4}, {"limit", 5, 4}, {"budget", 6, 0}, {"rate", 5, 1}, {"overflow", 103, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := tc.n
			ctx := t.Context()
			f := newAgentFixture(t)
			id := f.job.InvestigationID
			if _, err := f.db.Exec(`WITH versions AS (
 INSERT INTO releases(project_id,service_id,version,commit_sha)
 SELECT project_id,id,'v'||n,repeat('a',40) FROM services CROSS JOIN generate_series(1,$1::int) n RETURNING *)
 INSERT INTO deployment_events(project_id,service_id,release_id,environment,source_system,idempotency_key,status,started_at,version,commit_sha)
 SELECT project_id,service_id,id,'prod','manual',version,'SUCCEEDED',now()-interval '2 minutes',version,commit_sha FROM versions`, n); err != nil {
				t.Fatal(err)
			}
			var alert string
			var version int64
			if err := f.db.QueryRow("SELECT id,event_version FROM alerts").Scan(&alert, &version); err != nil {
				t.Fatal(err)
			}
			if _, err := f.repo.RemapGrafanaAlert(ctx, alert, version, f.mapping.ServiceID, "prod", f.filter); err != nil {
				t.Fatal(err)
			}
			_, _, err := f.repo.CreateDataSourceMapping(ctx, store.CreateDataSourceMappingInput{
				ProjectID: f.mapping.ProjectID, ServiceID: f.mapping.ServiceID, Environment: "prod", SourceType: datasource.SourceGitHub,
				PublicSettings: datasource.PublicSettings{Endpoint: "https://api.github.com", Repository: "acme/orders"},
				TemplateIDs:    []string{"github.commits.v1", "github.pull_requests.v1", "github.diff.v1"}})
			if err != nil {
				t.Fatal(err)
			}
			events, err := f.repo.ListInvestigationDeploymentCandidates(ctx, id)
			if err != nil || len(events) != min(n, 21) {
				t.Fatal(len(events), err)
			}
			code := &githubCollectionFake{results: map[string]github.Result{}}
			for i, event := range events {
				r := githubCollectionResult(event)
				if tc.name != "partial" || i != 1 {
					diff := untrustedGitHubText("diff")
					r.Diff = &diff
					r.PullRequests = []github.PullRequest{{Number: 1, Title: untrustedGitHubText("fix"), State: "closed", Reference: "https://github.com/acme/orders/pull/1"}}
				}
				code.results[event.ID] = r
			}
			now := time.Now().UTC().Truncate(time.Millisecond)
			wantEnd, bound := now, "current_time"
			requestedEnd := now.Add(5 * time.Minute)
			if tc.name == "two" || tc.name == "four" {
				if _, err := f.db.Exec("UPDATE alerts SET status='RESOLVED',ends_at=$1", now); err != nil {
					t.Fatal(err)
				}
				if tc.name == "two" {
					wantEnd, bound = now.Add(5*time.Minute), "recovery"
					now = now.Add(6 * time.Minute)
				}
			}
			exhausted := tc.name == "budget" || tc.name == "overflow"
			if tc.name == "rate" {
				// The last claim seals usable evidence instead of scheduling another retry.
				f.job.AttemptCount = store.CollectionJobMaxAttempts
				if _, err := f.db.Exec("UPDATE investigation_collection_jobs SET attempt_count=$1 WHERE id=$2", f.job.AttemptCount, f.job.ID); err != nil {
					t.Fatal(err)
				}
				code.err = &github.QueryError{Category: github.ErrorRateLimited, RetryAfter: time.Minute}
			}
			if tc.name == "budget" {
				_, err = f.db.Exec(`INSERT INTO tool_calls(investigation_id,tool_name,tool_version,status,completed_at) SELECT investigation_id,'query_metric_template','agent-v1','FAILED',now() FROM investigation_collection_jobs CROSS JOIN generate_series(1,40)`)
				if err != nil {
					t.Fatal(err)
				}
			}
			p, err := worker.NewCollectionProcessor(f.repo, &integrationPrometheusQueryer{now: func() time.Time { return wantEnd }}, collectionSecretResolverFake{}, f.filter, worker.CollectionOptions{GitHubConnector: code, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			err = p.Process(ctx, f.job)
			if !exhausted && err != nil {
				t.Fatal(err)
			}
			page, err := f.repo.GetInvestigationTimeline(ctx, id, store.InvestigationTimelineFilter{}, 1, 0)
			if err != nil {
				t.Fatal(err)
			}
			coverage := page.DeploymentCoverage
			if coverage == nil || len(coverage.Candidates) != min(n, 100) || coverage.Omitted != max(0, n-100) ||
				len(code.calls) != tc.calls || coverage.Observation == nil ||
				!coverage.Observation.End.Equal(wantEnd) || coverage.Observation.EndBound != bound {
				t.Fatalf("coverage=%+v calls=%d", coverage, len(code.calls))
			}
			if n <= 4 && (coverage.Observation.RequestedEnd == nil || !coverage.Observation.RequestedEnd.Equal(requestedEnd)) {
				t.Fatal("missing pre-clip end")
			}
			for i, event := range events {
				check := coverage.Candidates[i]
				state, reason := "verified", "complete_evidence"
				switch {
				case exhausted:
					state, reason = "unexamined", "agent_budget_exhausted"
				case i >= 4:
					state, reason = "unexamined", "candidate_limit"
				case tc.name == "rate" && i == 0:
					state, reason = "failed", "rate_limited"
				case tc.name == "rate":
					state, reason = "unexamined", "rate_limited"
				case tc.name == "partial" && i == 1:
					state, reason = "failed", "partial_evidence"
				}
				if check.DeploymentID != event.ID || check.Status != state || check.Reason != reason || (state == "verified" && check.EvidenceID == "") {
					t.Fatalf("candidate %d expected %s %s, got %+v", i, state, reason, check)
				}
			}
			if exhausted {
				if _, err := f.repo.GetCollectionDiagnosis(ctx, id); err != store.ErrNotFound {
					t.Fatalf("budget failure created a report: %v", err)
				}
				if err := goose.DownToContext(ctx, f.db, ".", 17); err == nil || !strings.Contains(err.Error(), "cannot discard unsealed collection windows") {
					t.Fatalf("lost failed job plan: %v", err)
				}
				return
			}
			inputs, err := f.repo.GetCollectionDiagnosis(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			report, err := diagnosissnapshot.ReplayReport(ctx, id, inputs)
			if err != nil || !reflect.DeepEqual(report.DeploymentCoverage, coverage) || strings.Contains(report.Summary, "exclusive") != (n > 4) {
				t.Fatalf("replay %v: %+v", err, report.DeploymentCoverage)
			}
			inputs.Snapshot.Report.DeploymentCoverage.Candidates[0].Reason = "changed"
			if _, err := diagnosissnapshot.ReplayReport(ctx, id, inputs); err == nil {
				t.Fatal("accepted modified candidate reason")
			}
		})
	}
}
