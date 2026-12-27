package worker

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

type deadlineRecorder struct {
	collectionRepository
	gaps      []evidence.Record
	code      string
	committed bool
}

func (r *deadlineRecorder) StartAgentTool(context.Context, string, store.ToolArguments) (string, error) {
	return "started", nil
}
func (r *deadlineRecorder) EndAgentTool(_ context.Context, _ string, code string) error {
	r.code = code
	return nil
}
func (r *deadlineRecorder) PersistEvidence(ctx context.Context, rec evidence.Record) (store.Evidence, bool, error) {
	if ctx.Err() != nil {
		return store.Evidence{}, false, ctx.Err()
	}
	r.gaps = append(r.gaps, rec)
	return store.Evidence{}, true, nil
}
func (r *deadlineRecorder) PersistPrometheusEvidence(context.Context, prometheus.Result, evidence.PrometheusEvidenceContext, *redact.Filter) (store.Evidence, bool, error) {
	return store.Evidence{}, true, nil
}
func (r *deadlineRecorder) Query(ctx context.Context, _ prometheus.Target, q datasource.NormalizedQuery) (prometheus.Result, error) {
	if r.committed {
		return prometheus.Result{TemplateID: q.TemplateID, TemplateVersion: q.Version, Start: q.Start, End: q.End, Step: q.Step, QueryType: datasource.QueryTypeRange, Service: "api", Environment: "prod"}, nil
	}
	return prometheus.Result{}, ctx.Err()
}

func TestToolDeadlineRecordsGapOnlyWithLiveParent(t *testing.T) {
	for _, state := range []string{"timeout", "cancelled", "committed"} {
		cancelled := state == "cancelled"
		ctx, cancel := context.WithCancel(t.Context())
		if cancelled {
			cancel()
		}
		repo := &deadlineRecorder{committed: state == "committed"}
		filter, _ := redact.NewFilter()
		p := CollectionProcessor{repository: repo, connector: repo, filter: filter, now: time.Now}
		env := "prod"
		inv := store.InvestigationContext{Service: &store.ContextEntity{ID: "10000000-0000-4000-8000-000000000001", Slug: "api"}, Environment: &env}
		job := store.InvestigationCollectionJob{InvestigationID: "10000000-0000-4000-8000-000000000002"}
		req := toolRequest{source: datasource.SourcePrometheus, template: datasource.Template{ID: "prometheus.service.latency.v1", Version: 1, Source: datasource.SourcePrometheus}}
		end := time.Now().UTC().Truncate(time.Second)
		args := store.ToolArguments{Start: end.Add(-time.Minute), End: end}
		// A zero tool deadline expires synchronously, without sleeping.
		failure := p.invoke(ctx, job, inv, store.DataSourceMapping{}, nil, req, toolSpec{name: "query_metric_template"}, args, args.Start, end)
		cancel()
		// The deadline can race with a successful database commit. A
		// committed observation must not become a retryable timeout.
		if repo.committed {
			if failure != nil || len(repo.gaps) > 0 || repo.code != "" {
				t.Fatal("replayed committed observation", failure)
			}
			continue
		}
		if failure == nil || failure.code != "tool_timeout" {
			t.Fatal("lost deadline")
		}
		if cancelled {
			if len(repo.gaps) != 0 || repo.code != "" {
				t.Fatal("wrote after cancellation")
			}
		} else if len(repo.gaps) != 1 || repo.code != "tool_timeout" || !strings.Contains(string(repo.gaps[0].ValueSummary), `"reason_code":"timeout"`) {
			t.Fatalf("gaps=%v code=%s", repo.gaps, repo.code)
		}
	}
}
