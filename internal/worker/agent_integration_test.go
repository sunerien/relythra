package worker_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
	"github.com/Weiki886/relythra/internal/worker"
)

type agentFixture struct {
	db      *sql.DB
	repo    *store.Postgres
	job     store.InvestigationCollectionJob
	mapping store.DataSourceMapping
	filter  *redact.Filter
}

func newAgentFixture(t *testing.T) agentFixture {
	t.Helper()
	db := openCollectionIntegrationDB(t)
	ctx := t.Context()
	var project, service string
	err := db.QueryRow(`WITH p AS (INSERT INTO projects(slug,name) VALUES('agent','Agent') RETURNING id)
 INSERT INTO services(project_id,slug,name) SELECT id,'orders','Orders' FROM p RETURNING project_id::text,id::text`).Scan(&project, &service)
	if err != nil {
		t.Fatal(err)
	}
	repo := store.NewPostgres(db)
	filter, _ := redact.NewFilter()
	_, err = repo.IngestGrafanaAlerts(ctx, []store.GrafanaAlertInput{{
		ProjectSlug: "agent", ServiceSlug: "orders", Environment: "prod", Fingerprint: "agent", FingerprintVersion: "sha256-v1", Status: "FIRING", Severity: "ERROR", Summary: "bounded fixture", StartsAt: time.Now().Add(-time.Minute), Labels: json.RawMessage(`{"alertname":"Agent"}`), Annotations: json.RawMessage(`{}`), RedactedPayload: json.RawMessage(`{}`),
	}}, "agent-fixture", filter)
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := repo.CreateDataSourceMapping(ctx, store.CreateDataSourceMappingInput{ProjectID: project, ServiceID: service, Environment: "prod", SourceType: datasource.SourcePrometheus, PublicSettings: datasource.PublicSettings{Endpoint: "https://prometheus.example.test"}, TemplateIDs: []string{"prometheus.service.latency.v1"}})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := repo.ClaimInvestigationCollectionJobs(ctx, 1, time.Minute)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim: %v", err)
	}
	return agentFixture{db, repo, jobs[0], m, filter}
}

func (f agentFixture) processor(t *testing.T, connector interface {
	Query(context.Context, prometheus.Target, datasource.NormalizedQuery) (prometheus.Result, error)
}) *worker.CollectionProcessor {
	t.Helper()
	p, err := worker.NewCollectionProcessor(f.repo, connector, collectionSecretResolverFake{}, f.filter, worker.CollectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f agentFixture) startTool(t *testing.T, ctx context.Context) (int64, store.ToolArguments, string, evidence.Record) {
	t.Helper()
	id := f.job.InvestigationID
	inv, err := f.repo.GetInvestigationContext(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, next := range []domain.InvestigationStatus{domain.InvestigationMatched, domain.InvestigationCollecting} {
		if inv.Status == next {
			continue
		}
		updated, err := f.repo.TransitionInvestigation(ctx, id, inv.Version, next)
		if err != nil {
			t.Fatal(err)
		}
		inv.Version = updated.Version
	}
	args := store.ToolArguments{MappingID: f.mapping.ID, MappingVersion: f.mapping.Version, Template: "prometheus.service.latency.v1", Start: time.Now().Add(-time.Minute), End: time.Now()}
	call, err := f.repo.StartAgentTool(ctx, "query_metric_template", args)
	if err != nil {
		t.Fatal(err)
	}
	gap, err := evidence.FromCollectionFailure(ctx, evidence.CollectionGapInput{InvestigationID: id, SourceType: "PROMETHEUS", EntityType: "SERVICE", EntityID: inv.Service.ID, TemplateID: args.Template, TemplateVersion: 1, ObservedStart: args.Start, ObservedEnd: args.End, CollectedAt: args.End, ReasonCode: evidence.CollectionFailureTimeout}, f.filter)
	if err != nil {
		t.Fatal(err)
	}
	return inv.Version, args, call, gap
}

func TestAgentReclaimsCrashAndFencesStaleWrites(t *testing.T) {
	f := newAgentFixture(t)
	ctx := t.Context()
	old := store.WithAgentClaim(ctx, f.job)
	id := f.job.InvestigationID
	version, args, call, gap := f.startTool(t, old)
	if _, err := f.repo.StartAgentTool(old, "query_metric_template", args); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("overlapping call allowed: %v", err)
	}
	if err := f.repo.EndAgentTool(old, call, ""); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("empty success: %v", err)
	}
	if _, err := f.db.Exec(`UPDATE investigation_collection_jobs SET locked_until=now()+interval '10 seconds'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.RenewCollection(ctx, f.job, time.Minute); err != nil {
		t.Fatal(err)
	}
	var deadline time.Time
	if err := f.db.QueryRow(`SELECT agent_deadline FROM investigation_collection_jobs WHERE locked_until>now()+interval '30 seconds'`).Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	// Simulate process death after the durable STARTED and before a response.
	if _, err := f.db.Exec(`UPDATE investigation_collection_jobs SET locked_until=now()-interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.RenewCollection(ctx, f.job, time.Minute); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("revived expired claim: %v", err)
	}
	jobs, err := f.repo.ClaimInvestigationCollectionJobs(ctx, 1, time.Minute)
	if err != nil || len(jobs) != 1 || jobs[0].AttemptCount != 2 {
		t.Fatalf("reclaim: %v", err)
	}
	if _, err := f.repo.TransitionInvestigation(old, id, version, domain.InvestigationHypothesizing); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("late transition: %v", err)
	}
	if err := f.repo.EndAgentTool(old, call, ""); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("late end: %v", err)
	}
	if _, _, err := f.repo.PersistEvidence(store.WithAgentTool(old, call), gap); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("late evidence: %v", err)
	}
	connector := &collectionPrometheusFake{result: validCollectionPrometheusResult()}
	p := f.processor(t, connector)
	if err := p.Process(ctx, jobs[0]); err != nil {
		t.Fatal(err)
	}
	if err := p.Process(ctx, jobs[0]); err == nil || len(connector.calls) != 1 {
		t.Fatal("terminal claim was replayed")
	}
	var ok bool
	err = f.db.QueryRow(`SELECT agent_deadline=$1 AND status='COMPLETED'
 AND (SELECT count(*) FROM tool_calls WHERE status='FAILED' AND error_code='lease_expired')=1
 AND (SELECT count(*) FROM tool_calls WHERE status='SUCCEEDED')=1
 AND (SELECT count(*) FROM reports)=1
 AND (SELECT string_agg(to_status,',' ORDER BY version) FROM investigation_transition_audits)='RECEIVED,MATCHED,COLLECTING,HYPOTHESIZING,VERIFYING,INSUFFICIENT_EVIDENCE'
 FROM investigation_collection_jobs`, deadline).Scan(&ok)
	if err != nil || !ok {
		var path string
		if err := f.db.QueryRow(`SELECT string_agg(to_status,',' ORDER BY version) FROM investigation_transition_audits`).Scan(&path); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("invalid recovery %s or deadline: %v", path, err)
	}
	out := httptest.NewRecorder()
	worker.NewHeartbeat(time.Second).AgentMetricsHandler(f.repo).ServeHTTP(out, httptest.NewRequest("GET", "/metrics", nil))
	for _, s := range []string{`relythra_agent_tool_calls_5m{tool="query_metric_template",status="FAILED"} 1`, `relythra_agent_transitions_5m{from="COLLECTING",to="HYPOTHESIZING"} 1`, "relythra_agent_audit_available 1"} {
		if !strings.Contains(out.Body.String(), s) || strings.Contains(out.Body.String(), id) {
			t.Fatalf("unexpected metrics: %s", out.Body.String())
		}
	}
}

type agentQuery func(context.Context, datasource.NormalizedQuery) (prometheus.Result, error)

func (q agentQuery) Query(ctx context.Context, _ prometheus.Target, params datasource.NormalizedQuery) (prometheus.Result, error) {
	return q(ctx, params)
}

func TestAgentStopsOnPermanentFailuresAndBudgets(t *testing.T) {
	for _, tc := range []struct {
		name, setup, code string
		calls             int
	}{
		{"deadline", `UPDATE investigation_collection_jobs SET agent_deadline=now()-interval '1 second'`, "agent_budget_exhausted", 0},
		{"calls", `INSERT INTO tool_calls(investigation_id,tool_name,tool_version,status,completed_at) SELECT investigation_id,'query_metric_template','agent-v1','FAILED',now() FROM investigation_collection_jobs CROSS JOIN generate_series(1,40)`, "agent_budget_exhausted", 0},
		{"evidence", `INSERT INTO evidence(investigation_id,source_type,entity_type,entity_id,observed_start,observed_end,completeness,independence_group,content_hash)
 SELECT investigation_id,'RUNTIME','HOST','demo',now(),now(),'MISSING','runtime',lpad(i::text,64,'0') FROM investigation_collection_jobs CROSS JOIN generate_series(1,99) i`, "agent_budget_exhausted", 1},
		{"invalid_response", "", "prometheus_result_invalid", 1},
		{"cancel", "", "agent_cancelled", 1},
		{"forbidden", "", "prometheus_permission_denied", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAgentFixture(t)
			if tc.setup != "" {
				if _, err := f.db.Exec(tc.setup); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls int
			p := f.processor(t, agentQuery(func(call context.Context, q datasource.NormalizedQuery) (prometheus.Result, error) {
				calls++
				if _, ok := call.Deadline(); !ok {
					t.Fatal("unbounded call")
				}
				switch tc.name {
				case "cancel":
					cancel()
					<-call.Done()
					return prometheus.Result{}, call.Err()
				case "forbidden":
					return prometheus.Result{}, &prometheus.QueryError{Category: prometheus.ErrorUnauthorized, Cause: errors.New("secret-canary")}
				}
				result, _ := (&integrationPrometheusQueryer{now: time.Now}).Query(call, prometheus.Target{}, q)
				if tc.name == "invalid_response" {
					result.End = result.End.Add(time.Minute)
				}
				return result, nil
			}))
			if err := p.Process(ctx, f.job); err == nil || calls != tc.calls || strings.Contains(err.Error(), "secret-canary") {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
			var status, code string
			var ok bool
			err := f.db.QueryRow(`SELECT jobs.status,last_error_code, i.status='FAILED' AND i.error_code=$1 AND NOT EXISTS(SELECT 1 FROM reports)
 AND NOT EXISTS(SELECT 1 FROM tool_calls t WHERE status='STARTED' OR t::text LIKE '%secret-canary%' OR t::text LIKE '%'||$2||'%')
 AND (SELECT count(*) FROM evidence) BETWEEN 1 AND 100
 FROM investigation_collection_jobs jobs JOIN investigations i ON i.id=jobs.investigation_id`, tc.code, f.job.LeaseToken).Scan(&status, &code, &ok)
			if err != nil || !ok || status != "FAILED" || code != tc.code {
				t.Fatalf("status=%s code=%s safe=%v err=%v", status, code, ok, err)
			}
		})
	}
}

func TestAgentFailsClosedAfterCrashWithCommittedEvidence(t *testing.T) {
	f := newAgentFixture(t)
	ctx := store.WithAgentClaim(t.Context(), f.job)
	_, _, call, gap := f.startTool(t, ctx)
	item, created, err := f.repo.PersistEvidence(store.WithAgentTool(ctx, call), gap)
	if err != nil || !created {
		t.Fatalf("evidence before crash: %v", err)
	}
	if _, err := f.db.Exec(`UPDATE investigation_collection_jobs SET locked_until=now()-interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	jobs, err := f.repo.ClaimInvestigationCollectionJobs(t.Context(), 1, time.Minute)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("rescheduled despite partial commit: %v", err)
	}
	var ok bool
	err = f.db.QueryRow(`SELECT i.status='FAILED' AND j.status='FAILED' AND t.status='FAILED' AND t.error_code='lease_expired' AND t.raw_reference='evidence:'||e.id::text
 FROM evidence e JOIN tool_calls t ON t.id=e.tool_call_id JOIN investigations i ON i.id=t.investigation_id JOIN investigation_collection_jobs j ON j.investigation_id=i.id WHERE e.id=$1`, item.ID).Scan(&ok)
	if err != nil || !ok {
		t.Fatalf("lost interrupted evidence: %v", err)
	}
}
