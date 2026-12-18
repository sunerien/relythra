package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

func TestPersistedConfigurationDependencyChecks(t *testing.T) {
	db := openDiagnosisTestDB(t)
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	scope, err := repository.GetInvestigationContext(ctx, investigationID)
	if err != nil {
		t.Fatal(err)
	}
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 18, 2, 0, 0, 345600000, time.UTC)
	end := start.Add(8 * time.Minute)
	collected := end.Add(time.Minute)
	finished := start.Add(-time.Minute)
	event := store.DeploymentEvent{
		ID: "99999999-9999-4999-8999-999999999999", ProjectID: scope.Project.ID, ServiceID: serviceID, ReleaseID: "11111111-1111-4111-8111-111111111112",
		Environment: "prod", SourceSystem: "fixture", Status: "SUCCEEDED", StartedAt: finished.Add(-time.Minute), FinishedAt: &finished, Version: "v1",
		CommitSHA: "0123456789abcdef0123456789abcdef01234567", InstanceCount: 1, SourceReference: "https://deploy.example.test/release/1", SourceTimezone: "UTC", SourceTimeText: finished.Format(time.RFC3339Nano),
		EventVersion: 1, SourceConsistency: "MATCHED", SourceConflicts: json.RawMessage(`[]`)}
	persist := func(record evidence.Record, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		item, created, err := repository.PersistEvidence(ctx, record)
		if err != nil || !created {
			t.Fatalf("persist %s: created=%v err=%v", record.SourceType, created, err)
		}
		return item.ID
	}
	deployID := persist(store.DeploymentEvidence(ctx, event, store.DeploymentEvidenceContext{InvestigationID: investigationID, CollectedAt: collected}, filter))
	raw := "diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n"
	diff, err := filter.Untrusted(ctx, "github", raw, 65536)
	if err != nil {
		t.Fatal(err)
	}
	title := redact.UntrustedData{Trust: "untrusted_data", Source: "github", Content: "configuration update", OriginalBytes: 20}
	changeID := persist(evidence.FromGitHubResult(ctx, github.Result{
		CommitSHA: event.CommitSHA, DeploymentEventID: event.ID, AuthorDate: start.Add(-time.Hour), SourceReference: "https://github.com/example/service/commit/" + event.CommitSHA,
		Message: title, ResponseSHA256: strings.Repeat("b", 64), DiffSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), Diff: &diff,
		ChangedFiles: []github.ChangedFile{{Filename: ".env", Status: "modified", Patch: &diff}}, PullRequests: []github.PullRequest{{Number: 1, Title: title, State: "closed"}},
	}, evidence.GitHubEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: collected}, filter))

	const message = `configuration error: missing key "DB_HOST"`
	entry := loki.Entry{Labels: map[string]string{"project": "diagnosis", "env": "prod", "service": "checkout-api", "host": "private-node", "container": "private-app", "runtime_type": "docker-compose", "release": "v1"},
		Line: redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: message, OriginalBytes: len(message)}}
	logs := loki.Result{TemplateVersion: 1, Direction: "backward", Limit: 20, FirstPage: true, Start: start, End: end, SourceReference: "https://loki.example.test/loki/api/v1/query_range", Entries: []loki.Entry{entry, entry}}
	logs.Entries[0].Timestamp = start.Add(5 * time.Minute)
	logs.Entries[1].Timestamp = start.Add(3 * time.Minute)
	ids := []string{deployID, changeID}
	for _, template := range []string{"loki.service.config_errors.v1", "loki.service.errors.v1"} {
		logs.TemplateID, logs.Query = template, "private_query_"+template
		item, created, err := repository.PersistLokiEvidence(ctx, logs, evidence.LokiEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: collected}, filter)
		if err != nil || !created {
			t.Fatalf("persist %s: created=%v err=%v", template, created, err)
		}
		ids = append(ids, item.ID)
	}
	probe := prometheus.Result{TemplateID: "prometheus.service.readiness.v1", TemplateVersion: 1, Service: "checkout-api", Environment: "prod", QueryType: "range", Query: "private_probe", Unit: "boolean",
		Start: start.Round(time.Millisecond), End: end.Round(time.Millisecond), Step: 2 * time.Minute, SourceReference: "https://prometheus.example.test/graph",
		Series: []prometheus.Series{{Labels: map[string]string{"project": "diagnosis", "env": "prod", "service": "checkout-api", "host_id": "private-node", "container": "private-app", "runtime_type": "docker-compose", "release": "v1"}}}}
	for ts := probe.Start; !ts.After(probe.End); ts = ts.Add(probe.Step) {
		probe.Series[0].Samples = append(probe.Series[0].Samples, prometheus.Sample{Timestamp: ts, Value: 1})
	}
	saveProbe := func() string {
		t.Helper()
		item, created, err := repository.PersistPrometheusEvidence(ctx, probe, evidence.PrometheusEvidenceContext{InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: collected}, filter)
		if err != nil || !created {
			t.Fatalf("persist probe: created=%v err=%v", created, err)
		}
		return item.ID
	}
	ids = append(ids, saveProbe())
	slices.Sort(ids)
	read := func() diagnosis.Candidate {
		t.Helper()
		response := serve(NewHandler(repository, discardLogger()), http.MethodGet, "/api/v1/investigations/"+investigationID+"/diagnosis")
		var envelope struct {
			Data investigationDiagnosis `json:"data"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil || len(envelope.Data.Candidates) != 1 || envelope.Data.RuleSetVersion != diagnosis.RuleSetVersion {
			t.Fatalf("diagnosis %d: %s", response.Code, response.Body.String())
		}
		for _, private := range []string{"private_", "private-node", "private-app", "DB_HOST", event.CommitSHA, "diff --git"} {
			if strings.Contains(response.Body.String(), private) {
				t.Fatalf("diagnosis leaked %q", private)
			}
		}
		return envelope.Data.Candidates[0]
	}
	candidate := read()
	if candidate.Confidence != diagnosis.ConfidenceHigh || candidate.TriggerChange != "" || !slices.Equal(candidate.SupportEvidenceIDs, ids) || candidate.Proof.IndependentSourceGroupCount != 3 {
		t.Fatalf("configuration proof: %+v", candidate.Proof)
	}
	probe.Series[0].Samples[2].Value = 0
	saveProbe()
	if corrected := read(); corrected.Confidence != diagnosis.ConfidenceMedium || len(corrected.SupportEvidenceIDs) != 3 {
		t.Fatalf("ambiguous probes: %+v", corrected.Proof)
	}
}
