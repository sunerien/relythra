package worker_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
	"github.com/Weiki886/relythra/internal/worker"
	"github.com/Weiki886/relythra/migrations"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func TestCollectionWorkerPersistsPrometheusEvidenceBeforeCompletingPostgresJob(t *testing.T) {
	db := openCollectionIntegrationDB(t)
	ctx := context.Background()
	var projectID, serviceID string
	if err := db.QueryRowContext(ctx, `INSERT INTO projects (slug,name) VALUES ('worker-integration','Worker integration') RETURNING id::text`).Scan(&projectID); err != nil {
		t.Fatalf("insert project: %v", err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO services (project_id,slug,name) VALUES ($1,'worker-api','Worker API') RETURNING id::text`, projectID).Scan(&serviceID); err != nil {
		t.Fatalf("insert service: %v", err)
	}
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	repository := store.NewPostgres(db)
	startsAt := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	alerts, err := repository.IngestGrafanaAlerts(ctx, []store.GrafanaAlertInput{{
		ProjectSlug: "worker-integration", ServiceSlug: "worker-api", Environment: "prod",
		Fingerprint: "worker-integration-alert", FingerprintVersion: "sha256-v1", Status: "FIRING",
		Severity: "ERROR", Summary: "Worker integration alert", StartsAt: startsAt,
		Labels: json.RawMessage(`{"alertname":"WorkerIntegration"}`), Annotations: json.RawMessage(`{"summary":"bounded fixture"}`),
		RedactedPayload: json.RawMessage(`{"alerts":[]}`),
	}}, "worker-integration-delivery", filter)
	if err != nil || len(alerts) != 1 || alerts[0].InvestigationID == "" {
		t.Fatalf("ingest alert results=%+v err=%v", alerts, err)
	}
	mapping, _, err := repository.CreateDataSourceMapping(ctx, store.CreateDataSourceMappingInput{
		ProjectID: projectID, ServiceID: serviceID, Environment: "prod", SourceType: datasource.SourcePrometheus,
		PublicSettings: datasource.PublicSettings{Endpoint: "https://prometheus.example.test"},
		TemplateIDs:    []string{"prometheus.service.latency.v1"},
	})
	if err != nil {
		t.Fatalf("create Prometheus mapping: %v", err)
	}
	_ = mapping
	claimed, err := repository.ClaimInvestigationCollectionJobs(ctx, 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim collection job=%+v err=%v", claimed, err)
	}
	// Missing Runtime data is still a versioned input, even without a candidate.
	var runtimeID string
	if err := db.QueryRowContext(ctx, `
		INSERT INTO evidence (investigation_id,source_type,entity_type,entity_id,observed_start,observed_end,
			completeness,independence_group,content_hash,query_parameters)
		VALUES ($1,'RUNTIME','HOST','host-1',now(),now(),'MISSING','runtime',repeat('a',64),
			'{"template_id":"prometheus.runtime.container.memory.v1","template_version":1,"mapping_version":7}')
		RETURNING id::text`, alerts[0].InvestigationID).Scan(&runtimeID); err != nil {
		t.Fatal(err)
	}
	connector := &integrationPrometheusQueryer{now: time.Now}
	processor, err := worker.NewCollectionProcessor(repository, connector, collectionSecretResolverFake{}, filter, worker.CollectionOptions{})
	if err != nil {
		t.Fatalf("create CollectionProcessor: %v", err)
	}
	if err := processor.Process(ctx, claimed[0]); err != nil {
		t.Fatalf("process collection job: %v", err)
	}
	if connector.calls != 1 {
		t.Fatalf("Prometheus query count=%d, want 1", connector.calls)
	}
	var status string
	var raw []byte
	if err := db.QueryRowContext(ctx, `SELECT status, diagnosis_snapshot FROM investigation_collection_jobs WHERE id=$1`, claimed[0].ID).Scan(&status, &raw); err != nil {
		t.Fatalf("read collection status: %v", err)
	}
	if status != "COMPLETED" {
		t.Fatalf("collection status=%q, want COMPLETED", status)
	}
	timeline, err := repository.GetInvestigationTimeline(ctx, alerts[0].InvestigationID, store.InvestigationTimelineFilter{}, 20, 0)
	if err != nil {
		t.Fatalf("read persisted Evidence: %v", err)
	}
	var snapshot store.CollectionDiagnosis
	if err := json.Unmarshal(raw, &snapshot); err != nil || len(snapshot.InputEvidence) != timeline.Total || snapshot.EvidenceTotal != timeline.Total {
		t.Fatalf("stored diagnosis count=%d want=%d err=%v", len(snapshot.InputEvidence), timeline.Total, err)
	}
	foundRuntime := false
	for _, ref := range snapshot.InputEvidence {
		if ref.EvidenceID == runtimeID && ref.RuntimeMappingVersion == 7 {
			foundRuntime = true
		}
	}
	if !foundRuntime || strings.Contains(string(raw), "registered-template-query") || strings.Contains(string(raw), claimed[0].LeaseToken) {
		t.Fatal("missing Runtime version or unexpected query/lease in diagnosis")
	}
	inputs, err := repository.GetCollectionDiagnosis(ctx, alerts[0].InvestigationID)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := diagnosissnapshot.ReplayCollection(ctx, alerts[0].InvestigationID, inputs)
	if err != nil || replayed.Status != snapshot.Status || !slices.Equal(replayed.InputEvidence, snapshot.InputEvidence) {
		t.Fatalf("Worker inputs did not replay: %v", err)
	}
	var reportID string
	if err := db.QueryRowContext(ctx, "SELECT id FROM reports WHERE investigation_id=$1", alerts[0].InvestigationID).Scan(&reportID); err != nil {
		t.Fatalf("missing terminal report: %v", err)
	}
	report, err := repository.GetReport(ctx, reportID)
	if err != nil || report.Confidence != "INCONCLUSIVE" || len(report.Evidence) != timeline.Total {
		t.Fatalf("wrong terminal report: %v, confidence=%s, count=%d", err, report.Confidence, len(report.Evidence))
	}
	if report.RuleReport == nil || inputs.ReportID != reportID || inputs.Snapshot.Report == nil {
		t.Fatal("missing sealed report")
	}
	if _, err := diagnosissnapshot.ReplayReport(ctx, alerts[0].InvestigationID, inputs); err != nil {
		t.Fatal(err)
	}
	inputs.Snapshot.Report.Summary = "changed"
	if _, err := diagnosissnapshot.ReplayReport(ctx, alerts[0].InvestigationID, inputs); err == nil {
		t.Fatal("accepted result drift")
	}
	if err := goose.DownToContext(ctx, db, ".", 16); err == nil || !strings.Contains(err.Error(), "cannot discard recorded deployment matching windows") {
		t.Fatalf("deployment match downgrade protection: %v", err)
	}
	// Remove only this fixture's projections to exercise the older report guard.
	if _, err := db.ExecContext(ctx, `DELETE FROM investigation_deployment_matches WHERE investigation_id = $1`, alerts[0].InvestigationID); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownToContext(ctx, db, ".", 14); err != nil {
		t.Fatal(err)
	}
	if err := goose.DownContext(ctx, db, "."); err == nil || !strings.Contains(err.Error(), "immutable rule reports") {
		t.Fatalf("report downgrade protection: %v", err)
	}
	if _, err := diagnosissnapshot.ReplayCollection(ctx, alerts[0].InvestigationID, inputs); err == nil {
		t.Error("replay accepted result drift")
	}
	var audited int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action='report.generated' AND actor='worker' AND object_type='report' AND object_id=$1 AND result='SUCCEEDED' AND request_id=$2 AND parameters='{}'::jsonb`, reportID, claimed[0].ID).Scan(&audited); err != nil || audited != 1 {
		t.Errorf("report audit count=%d: %v", audited, err)
	}
	foundPrometheus := false
	for _, item := range timeline.Items {
		if item.Evidence.SourceType == evidence.SourcePrometheus && item.Evidence.Completeness == evidence.CompletenessComplete {
			foundPrometheus = slices.ContainsFunc(snapshot.InputEvidence, func(ref diagnosis.InputEvidence) bool {
				return ref.EvidenceID == item.ID && ref.SourceMappingType == "PROMETHEUS" && ref.SourceMappingVersion == mapping.Version
			})
		}
	}
	if !foundPrometheus {
		t.Fatalf("timeline did not include completed Prometheus Evidence: %+v", timeline.Items)
	}
}

type integrationPrometheusQueryer struct {
	calls int
	now   func() time.Time
}

func (connector *integrationPrometheusQueryer) Query(_ context.Context, _ prometheusconnector.Target, query datasource.NormalizedQuery) (prometheusconnector.Result, error) {
	connector.calls++
	collected := connector.now().UTC()
	return prometheusconnector.Result{
		TemplateID: query.TemplateID, TemplateVersion: query.Version, QueryType: query.QueryType, Service: query.Service, Environment: query.Environment,
		Query: "registered-template-query", Unit: "seconds", Start: query.Start, End: query.End,
		Step: query.Step, Duration: time.Millisecond,
		SourceReference: "https://prometheus.example.test/api/v1/query_range",
		ResponseSHA256:  strings.Repeat("a", 64),
		Series:          []prometheusconnector.Series{{Labels: map[string]string{"route": "/checkout"}, Samples: []prometheusconnector.Sample{{Timestamp: collected.Add(-time.Minute), Value: 0.25}}}},
		LatestSampleAt:  &collected,
	}, nil
}

func openCollectionIntegrationDB(t *testing.T) *sql.DB {
	t.Helper()
	databaseURL := strings.TrimSpace(os.Getenv("RELYTHRA_TEST_DATABASE_URL"))
	if databaseURL == "" {
		t.Skip("RELYTHRA_TEST_DATABASE_URL is not set")
	}
	adminDB, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatalf("open integration database: %v", err)
	}
	t.Cleanup(func() { _ = adminDB.Close() })
	schema := fmt.Sprintf("worker_collection_test_%d", time.Now().UnixNano())
	if _, err := adminDB.ExecContext(context.Background(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create isolated schema: %v", err)
	}
	t.Cleanup(func() { _, _ = adminDB.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatalf("parse integration database URL: %v", err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	db, err := sql.Open("pgx", parsed.String())
	if err != nil {
		t.Fatalf("open isolated schema: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	goose.SetBaseFS(migrations.Files)
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("set migration dialect: %v", err)
	}
	if err := goose.UpContext(context.Background(), db, "."); err != nil {
		t.Fatalf("migrate isolated schema: %v", err)
	}
	return db
}
