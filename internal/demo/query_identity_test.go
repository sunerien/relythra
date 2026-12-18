package demo

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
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
