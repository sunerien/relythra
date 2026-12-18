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
