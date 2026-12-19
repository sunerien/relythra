package demo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPostgresQueryIdentity(t *testing.T) {
	url := os.Getenv("RELYTHRA_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RELYTHRA_TEST_DATABASE_URL is not set")
	}
	db, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// Exercise both real database calls without touching a persistent table.
	if _, err := db.ExecContext(t.Context(), `CREATE TEMP VIEW demo_stock AS SELECT 42 AS quantity,'demo-sku' AS sku,1 AS schema_version FROM pg_sleep(0.2)`); err != nil {
		t.Fatal(err)
	}
	cfg := demoConfig("inventory")
	cfg.EnableFaults = true
	var logs bytes.Buffer
	h, err := NewHandler(cfg, postgresStock{db: db}, nil, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if res := request(h, "/stock"); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "42") {
		t.Fatalf("stock: %d %s", res.Code, res.Body)
	}
	if strings.Contains(logs.String(), "SELECT ") || strings.Contains(logs.String(), ".sql") || strings.Contains(logs.String(), "pg_sleep") {
		t.Fatal("query text or path leaked")
	}
	decoder := json.NewDecoder(&logs)
	for _, query := range []string{"delay.sql\nSELECT pg_sleep(0.2)\n", "stock.sql\nSELECT quantity FROM demo_stock WHERE sku = 'demo-sku' AND schema_version = 1\n"} {
		var event map[string]any
		if err := decoder.Decode(&event); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("%x", sha256.Sum256([]byte("internal/demo/queries/"+query)))
		if event["msg"] != "slow query observed" || event["success"] != true || event["query_sha256"] != want {
			t.Fatalf("missing or wrong query fingerprint: %v", event)
		}
	}
}

func TestInventoryPoolWaitCounter(t *testing.T) {
	url := os.Getenv("RELYTHRA_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RELYTHRA_TEST_DATABASE_URL is not set")
	}
	db, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	h, err := NewHandler(demoConfig("inventory"), &postgresStock{db: db}, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		body := request(h, "/metrics").Body.String()
		const metric = `db_client_pool_waits_total{project="relythra-demo",service="inventory",env="demo",host="demo-host",container="test-container",release="baseline",runtime_type="docker-compose"}`
		if !strings.Contains(body, "# TYPE db_client_pool_waits_total counter\n") || !strings.Contains(body, fmt.Sprintf("%s %d\n", metric, want)) {
			t.Fatalf("missing pool wait count %d: %s", want, body)
		}
	}
	check(0)
	// A held connection forces a wait. Cancellation must still count once.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := db.Conn(ctx); err != context.DeadlineExceeded {
		t.Fatalf("expected pool timeout: %v", err)
	}
	check(1)
	check(1)
	if stats := db.Stats(); stats.WaitCount != 1 || stats.InUse != 1 {
		t.Fatalf("scrape changed pool usage: %+v", stats)
	}
}

func TestDatabaseWaitClasses(t *testing.T) {
	observer := new(waitObserver)
	metrics := telemetry{identity: demoConfig("inventory"), waits: observer}
	for _, kind := range []string{"IO", "Lock", "IO", "LWLock", "Client", "Timeout", "io", ""} {
		observer.record(kind)
	}
	body := request(http.HandlerFunc(metrics.serve), "/metrics").Body.String()
	const labels = `{project="relythra-demo",service="inventory",env="demo",host="demo-host",container="test-container",release="baseline",runtime_type="docker-compose"}`
	for _, sample := range []string{"db_client_io_waits_observed_total" + labels + " 2\n", "db_client_lock_waits_observed_total" + labels + " 1\n"} {
		if !strings.Contains(body, sample) {
			t.Fatalf("missing %q in %s", sample, body)
		}
	}
}

func TestInventoryLockWaitCounter(t *testing.T) {
	url := os.Getenv("RELYTHRA_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RELYTHRA_TEST_DATABASE_URL is not set")
	}
	stock, err := openPostgresStock(url)
	if err != nil {
		t.Fatal(err)
	}
	defer stock.close()
	stock.db.SetMaxOpenConns(1)
	h, err := NewHandler(demoConfig("inventory"), stock, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	// Keep the test relation local to the business connection. The lock is
	// held on another connection and released even if the test fails.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	blocker, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	tx, err := blocker.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var key int
	if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&key); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(1717,$1)", key); err != nil {
		t.Fatal(err)
	}
	view := fmt.Sprintf(`CREATE TEMP VIEW demo_stock AS SELECT 42 AS quantity,'demo-sku' AS sku,1 AS schema_version FROM pg_advisory_xact_lock(1717,%d)`, key)
	if _, err := stock.db.ExecContext(ctx, view); err != nil {
		t.Fatal(err)
	}
	if err := stock.SlowQuery(ctx); err != nil {
		t.Fatal(err)
	}
	count := func(n int) bool {
		body := request(h, "/metrics").Body.String()
		const metric = `db_client_lock_waits_observed_total{project="relythra-demo",service="inventory",env="demo",host="demo-host",container="test-container",release="baseline",runtime_type="docker-compose"}`
		return strings.Contains(body, fmt.Sprintf("%s %d\n", metric, n))
	}
	ioZero := func() bool {
		const metric = `db_client_io_waits_observed_total{project="relythra-demo",service="inventory",env="demo",host="demo-host",container="test-container",release="baseline",runtime_type="docker-compose"}`
		return strings.Contains(request(h, "/metrics").Body.String(), metric+" 0\n")
	}
	if !ioZero() {
		t.Fatal("expected zero I/O waits after pg_sleep")
	}
	if !count(0) {
		t.Fatal("expected a zero lock count after pg_sleep")
	}
	result := make(chan error, 1)
	go func() { _, err := stock.Stock(ctx); result <- err }()
	for !count(1) {
		select {
		case err := <-result:
			t.Fatalf("query returned before the lock was observed: %v", err)
		case <-ctx.Done():
			t.Fatal("no lock observation")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if n, err := stock.Stock(ctx); n != 42 || err != nil {
		t.Fatalf("recovered stock: %d %v", n, err)
	}
	if !ioZero() || !count(1) || stock.db.Stats().WaitCount != 0 {
		t.Fatal("lock observation changed another counter or was counted twice")
	}
}

func TestUnavailableWaitObserverLeavesQueryAlone(t *testing.T) {
	url := os.Getenv("RELYTHRA_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RELYTHRA_TEST_DATABASE_URL is not set")
	}
	stock, err := openPostgresStock(url)
	if err != nil {
		t.Fatal(err)
	}
	defer stock.close()
	if err := stock.waits.db.Close(); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	cfg := demoConfig("inventory")
	cfg.EnableFaults = true
	h, err := NewHandler(cfg, &stock, nil, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if res := request(h, "/internal/test/slow-query"); res.Code != http.StatusOK {
		t.Fatalf("failed observer changed query result: %d", res.Code)
	}
	metrics := request(h, "/metrics").Body.String()
	if stock.waits.locks.Load() != 0 || stock.waits.ioWaits.Load() != 0 || !strings.Contains(metrics, "db_client_lock_waits_observed_total{") ||
		strings.Contains(logs.String()+metrics, "database is closed") || strings.Contains(logs.String()+metrics, "pg_stat_activity") {
		t.Fatal("observer failure produced a wait observation or leaked diagnostics")
	}
}
