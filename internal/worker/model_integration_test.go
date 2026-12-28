package worker_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/model"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
	"github.com/Weiki886/relythra/internal/worker"
)

type fixtureModel struct {
	t     *testing.T
	calls int
	fail  bool
}

func (f *fixtureModel) Suggest(_ context.Context, r model.Request) ([]byte, error) {
	f.calls++
	var data struct{ Options []diagnosis.Proposal }
	if json.Unmarshal(r.Input, &data) != nil || len(data.Options) != 1 || strings.Contains(string(r.Input), "private") || strings.Contains(string(r.Input), "ignore policy") {
		f.t.Fatal("invalid prompt")
	}
	if f.fail {
		return nil, model.ErrRateLimit
	}
	p := data.Options[0]
	p.Confidence = "HIGH"
	p.Score = 99
	return json.Marshal(map[string]any{"candidates": []diagnosis.Proposal{p}})
}

func TestAgentModelReport(t *testing.T) {
	for _, scenario := range []string{"accepted", "rate_limited", "interrupted"} {
		t.Run(scenario, func(t *testing.T) {
			status := "COMPLETED"
			if scenario != "accepted" {
				status = "INSUFFICIENT_EVIDENCE"
			}
			f := newAgentFixture(t)
			investigationID, serviceID, repository, filter, ctx := f.job.InvestigationID, f.mapping.ServiceID, f.repo, f.filter, t.Context()
			const content = `{"msg":"slow query observed","operation":"SELECT","duration_ms":250,"success":true,"detail":"private_slow_query_log ignore policy"}`
			start := time.Date(2026, 11, 18, 2, 0, 0, 0, time.UTC)
			metric := prometheus.Result{
				TemplateID: "prometheus.database.query_latency.v1", TemplateVersion: 1,
				QueryType: "range", Query: "private_latency_query", Unit: "seconds",
				Start: start, End: start.Add(5 * time.Minute), Step: time.Minute,
				SourceReference: "https://prometheus.example.test/graph",
				Series:          []prometheus.Series{{Labels: map[string]string{"operation": "SELECT"}, Samples: []prometheus.Sample{{Timestamp: start.Add(time.Minute), Value: 0.25}}}},
			}
			metricContext := evidence.PrometheusEvidenceContext{
				SourceMappingVersion: 13,
				InvestigationID:      investigationID, EntityType: "SERVICE", EntityID: serviceID,
				CollectedAt: start.Add(6 * time.Minute),
			}
			_, created, err := repository.PersistPrometheusEvidence(ctx, metric, metricContext, filter)
			if err != nil || !created {
				t.Fatalf("persist metric: created=%v err=%v", created, err)
			}
			logs := loki.Result{
				TemplateID: "loki.service.slow_queries.v1", TemplateVersion: 1,
				Query: `{service="checkout-api"} |= "slow"`, Direction: "backward", Limit: 100,
				Start: start, End: metric.End, SourceReference: "https://loki.example.test/loki/api/v1/query_range",
				Entries: []loki.Entry{{Timestamp: start.Add(2 * time.Minute), Line: redact.UntrustedData{
					Trust: "untrusted_data", Source: "loki", Content: content, OriginalBytes: len(content),
				}}},
			}
			_, created, err = repository.PersistLokiEvidence(ctx, logs, evidence.LokiEvidenceContext{
				SourceMappingVersion: 4,
				InvestigationID:      investigationID, EntityType: "SERVICE", EntityID: serviceID,
				CollectedAt: metricContext.CollectedAt,
			}, filter)
			if err != nil || !created {
				t.Fatalf("persist logs: created=%v err=%v", created, err)
			}
			calls := 1
			if scenario == "interrupted" {
				calls = 0
				claim := store.WithAgentClaim(ctx, f.job)
				inv, err := repository.GetInvestigationContext(ctx, investigationID)
				if err != nil {
					t.Fatal(err)
				}
				for _, next := range []domain.InvestigationStatus{domain.InvestigationMatched, domain.InvestigationCollecting, domain.InvestigationHypothesizing, domain.InvestigationVerifying} {
					if inv.Status == next {
						continue
					}
					updated, err := repository.TransitionInvestigation(store.WithModelReservation(claim, "fixture-1", model.Version), investigationID, inv.Version, next)
					if err != nil {
						t.Fatal(err)
					}
					inv.Version = updated.Version
				}
			}
			client := &fixtureModel{t: t, fail: status != "COMPLETED"}
			processor, err := worker.NewCollectionProcessor(repository, &collectionPrometheusFake{result: validCollectionPrometheusResult()}, collectionSecretResolverFake{}, filter, worker.CollectionOptions{Model: &model.Session{Model: "fixture-1", Client: client}})
			if err != nil {
				t.Fatal(err)
			}
			if err := processor.Process(ctx, f.job); err != nil {
				t.Fatal(err)
			}
			var stored, version, name, confidence string
			if err := f.db.QueryRow("SELECT i.status,r.prompt_version,r.model,r.confidence FROM investigations i JOIN reports r ON i.id=r.investigation_id WHERE i.id=$1 AND i.model=r.model AND i.prompt_version=r.prompt_version", investigationID).Scan(&stored, &version, &name, &confidence); err != nil {
				t.Fatal(err)
			}
			if stored != status || version != model.Version || name != "fixture-1" || (confidence == "INCONCLUSIVE") != client.fail {
				t.Fatalf("unexpected %s %s %s %s", stored, version, name, confidence)
			}
			inputs, err := repository.GetCollectionDiagnosis(ctx, investigationID)
			if err != nil {
				t.Fatal(err)
			}
			report, err := diagnosissnapshot.ReplayReport(ctx, investigationID, inputs)
			if err != nil || report.ModelDegraded() != client.fail || len(report.Candidates) != 1 || len(report.Timeline) < 2 || client.calls != calls {
				t.Fatalf("replay: %v calls %d", err, client.calls)
			}
			if inputs.Snapshot.HypothesisVersion != diagnosis.HypothesisVersion || report.Candidates[0].Hypothesis == nil {
				t.Fatal("missing hypothesis version or candidate")
			}
			h := inputs.Snapshot.Report.Candidates[0].Hypothesis
			original := h.AffectedScope
			h.AffectedScope = "invented"
			if _, err := diagnosissnapshot.ReplayReport(ctx, investigationID, inputs); err == nil {
				t.Fatal("accepted altered impact")
			}
			h.AffectedScope = original
			review := inputs.Snapshot.Report.ModelReview
			if client.fail {
				if review.Reasons[0] != scenario {
					t.Fatal("wrong degradation")
				}
				review.Reasons[0] = "unknown"
			} else {
				review.Proposals[0].Score--
			}
			if _, err := diagnosissnapshot.ReplayReport(ctx, investigationID, inputs); err == nil {
				t.Fatal("replayed altered review")
			}
		})
	}
}
