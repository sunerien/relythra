package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
)

// Exercise the smoke script's actual query against the migrated schema so the
// persistence guard follows the Worker collection lifecycle.
func TestDemoSmokePersistedCollection(t *testing.T) {
	script, err := os.ReadFile("../../scripts/demo-smoke.sh")
	if err != nil {
		t.Fatal(err)
	}
	const start = "SELECT i.id\nFROM investigations i\n"
	if strings.Count(string(script), start) != 1 {
		t.Fatal("expected exactly one persisted Investigation query")
	}
	_, remainder, _ := strings.Cut(string(script), start)
	query, _, found := strings.Cut(remainder, "\nSQL\n")
	if !found {
		t.Fatal("persisted Investigation query heredoc is incomplete")
	}
	query = start + query
	db := openStoreTestDB(t)
	ctx := context.Background()
	tests := []struct {
		name          string
		change        string
		missingSource string
		runtimeCount  int
		want          bool
	}{
		{name: "matched investigation with completed collection", want: true},
		{name: "pending collection", change: "UPDATE investigation_collection_jobs SET status='PENDING'"},
		{name: "running collection", change: "UPDATE investigation_collection_jobs SET status='RUNNING', locked_until=now()+interval '1 minute', lease_token=gen_random_uuid()"},
		{name: "failed collection", change: "UPDATE investigation_collection_jobs SET status='FAILED', last_error_code='collection_failed'"},
		{name: "missing collection job", change: "DELETE FROM investigation_collection_jobs"},
		{name: "unresolved alert", change: "UPDATE alerts SET status='FIRING', ends_at=NULL"},
		{name: "too few runtime records", runtimeCount: 7},
		{name: "other project", change: "UPDATE projects SET slug='other-demo'"},
		{name: "other service", change: "UPDATE services SET slug='orders'"},
	}
	for _, source := range []string{"DEPLOYMENT", "GITHUB", "PROMETHEUS", "LOKI", "RUNTIME"} {
		tests = append(tests, struct {
			name          string
			change        string
			missingSource string
			runtimeCount  int
			want          bool
		}{name: "missing " + source, missingSource: source})
	}
	for _, scenario := range []string{"all", "runtime", "slow-sql"} {
		t.Run(scenario, func(t *testing.T) {
			sources := "'DEPLOYMENT', 'GITHUB', 'PROMETHEUS', 'LOKI', 'RUNTIME'"
			count := "5"
			if scenario == "runtime" {
				sources = "'PROMETHEUS', 'LOKI', 'RUNTIME'"
				count = "3"
			}
			scenarioQuery := strings.NewReplacer(
				"$persisted_sources", sources,
				"$persisted_source_count", count,
			).Replace(query)
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					tx, err := db.BeginTx(ctx, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = tx.Rollback() }()
					var investigationID string
					err = tx.QueryRowContext(ctx, `
						WITH project AS (
							INSERT INTO projects (slug, name) VALUES ('relythra-demo', 'Demo') RETURNING id
						), service AS (
							INSERT INTO services (project_id, slug, name)
							SELECT id, 'inventory', 'Inventory' FROM project RETURNING id, project_id
						), alert AS (
							INSERT INTO alerts (project_id, service_id, environment, fingerprint, idempotency_key, status, severity, summary, starts_at, ends_at)
							SELECT project_id, id, 'demo', 'persisted-alert', 'persisted-alert', 'RESOLVED', 'WARNING', 'Latency', now(), now()
							FROM service RETURNING id, project_id, service_id
						), incident AS (
							INSERT INTO incidents (project_id, service_id, alert_id, status, severity, summary, environment, started_at)
							SELECT project_id, service_id, id, 'RESOLVED', 'WARNING', 'Latency', 'demo', now()
							FROM alert RETURNING id, service_id
						)
						INSERT INTO investigations (incident_id, service_id, environment, status)
						SELECT id, service_id, 'demo', 'RECEIVED' FROM incident RETURNING id::text
					`).Scan(&investigationID)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := tx.ExecContext(ctx, "UPDATE investigations SET status='MATCHED', version=version+1 WHERE id=$1", investigationID); err != nil {
						t.Fatal(err)
					}
					if _, err := tx.ExecContext(ctx, `
						INSERT INTO investigation_collection_jobs (investigation_id, status) VALUES ($1, 'COMPLETED')
					`, investigationID); err != nil {
						t.Fatal(err)
					}
					runtimeCount := test.runtimeCount
					if runtimeCount == 0 {
						runtimeCount = 8
					}
					if _, err := tx.ExecContext(ctx, `
						INSERT INTO evidence (investigation_id, source_type, entity_type, observed_start, observed_end, completeness, independence_group, content_hash)
						SELECT $1, source, 'HOST', now(), now(), 'PARTIAL', source, md5(source || sample::text) || md5(source || sample::text)
						FROM unnest(ARRAY['DEPLOYMENT', 'GITHUB', 'PROMETHEUS', 'LOKI', 'RUNTIME']) AS source
						CROSS JOIN generate_series(1, 8) AS sample
						WHERE source <> $2 AND ((source='RUNTIME' AND sample <= $3) OR (source <> 'RUNTIME' AND sample=1))
					`, investigationID, test.missingSource, runtimeCount); err != nil {
						t.Fatal(err)
					}
					if test.change != "" {
						if _, err := tx.ExecContext(ctx, test.change); err != nil {
							t.Fatal(err)
						}
					}
					var got string
					err = tx.QueryRowContext(ctx, scenarioQuery).Scan(&got)
					want := test.want || scenario == "runtime" && (test.missingSource == "DEPLOYMENT" || test.missingSource == "GITHUB")
					if want {
						if err != nil || got != investigationID {
							t.Fatalf("persistence guard = %q, %v, want %s", got, err, investigationID)
						}
					} else if !errors.Is(err, sql.ErrNoRows) {
						t.Fatalf("persistence guard = %q, %v, want no qualifying Investigation", got, err)
					}
				})
			}
		})
	}
}
