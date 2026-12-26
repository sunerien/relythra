package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type stockFake struct {
	quantity    int
	err         error
	slowQueries chan struct{}
}

func (s stockFake) Stock(context.Context) (int, error) { return s.quantity, s.err }
func (s stockFake) SlowQuery(context.Context) error {
	if s.slowQueries != nil {
		select {
		case s.slowQueries <- struct{}{}:
		default:
		}
	}
	return s.err
}
func demoConfig(service string) Config {
	return Config{Service: service, Project: "relythra-demo", Environment: "demo", Release: "baseline", Host: "demo-host", Container: "test-container"}
}
func request(h http.Handler, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w
}
func TestOrdersCallsInventoryAndRecordsTelemetry(t *testing.T) {
	var logs bytes.Buffer
	inventory, err := NewHandler(demoConfig("inventory"), stockFake{quantity: 42}, nil, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(inventory)
	defer upstream.Close()
	cfg := demoConfig("orders")
	cfg.InventoryURL = upstream.URL
	orders, err := NewHandler(cfg, nil, upstream.Client(), slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	w := request(orders, "/orders")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":42`) {
		t.Fatalf("%d: %s", w.Code, w.Body)
	}
	metrics := request(orders, "/metrics").Body.String()
	if !strings.Contains(metrics, `demo_service_info{project="relythra-demo",service="orders",env="demo",host="demo-host",container="test-container",release="baseline",runtime_type="docker-compose"} 1`) {
		t.Fatalf("missing explicit instance/release identity: %s", metrics)
	}
	for _, want := range []string{`demo_http_requests_total{service="orders",route="/orders",status="200"} 1`, `demo_http_request_duration_seconds_bucket`, `demo_http_request_duration_seconds_count{service="orders",route="/orders"} 1`} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("missing %s: %s", want, metrics)
		}
	}
	if strings.Contains(metrics, "db_client_") {
		t.Fatal("orders emitted database telemetry for an HTTP upstream call")
	}
	decoder := json.NewDecoder(&logs)
	for decoder.More() {
		var event map[string]any
		if err := decoder.Decode(&event); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"project", "service", "env", "host", "container", "runtime_type", "release"} {
			if event[key] == nil || event[key] == "" {
				t.Fatalf("missing log label %s: %v", key, event)
			}
		}
	}
}

func TestHeapSamples(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		h, err := NewHandler(demoConfig("inventory"), &readinessStock{}, nil, slog.New(slog.NewJSONHandler(&logs, nil)))
		if err != nil {
			t.Fatal(err)
		}
		request(h, "/health/ready")
		time.Sleep(time.Minute - time.Nanosecond)
		request(h, "/health/ready")
		time.Sleep(time.Nanosecond)
		request(h, "/health/ready")
		var samples []time.Time
		for _, line := range bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n")) {
			var entry struct {
				Msg       string
				Started   time.Time `json:"observer_started_at"`
				Bytes     uint64    `json:"heap_objects_bytes"`
				Container string
			}
			if len(line) == 0 {
				continue
			}
			if err := json.Unmarshal(line, &entry); err != nil {
				t.Fatal(err)
			}
			if entry.Msg == "heap sample" {
				if entry.Bytes == 0 || entry.Started.IsZero() || entry.Container != demoConfig("inventory").Container {
					t.Fatal(entry)
				}
				samples = append(samples, entry.Started)
			}
		}
		if len(samples) != 2 || !samples[0].Equal(samples[1]) {
			t.Fatal(samples)
		}
	})
}

func TestServiceClockAtScrape(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &readinessStock{}
		h, err := NewHandler(demoConfig("inventory"), store, nil, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		const prefix = `demo_service_time_seconds{project="relythra-demo",service="inventory",env="demo",host="demo-host",container="test-container",release="baseline",runtime_type="docker-compose"} `
		for range 2 {
			time.Sleep(125 * time.Millisecond)
			body := request(h, "/metrics").Body.String()
			want := prefix + strconv.FormatFloat(float64(time.Now().UnixMilli())/1000, 'f', 3, 64) + "\n"
			if !strings.Contains(body, want) || store.calls != 0 {
				t.Fatalf("missing live clock %q or unexpected dependency call", want)
			}
		}
	})
}

func TestReadinessMetricsExpireAndRecover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &readinessStock{}
		h, err := NewHandler(demoConfig("inventory"), store, nil, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		const labels = `{project="relythra-demo",service="inventory",env="demo",host="demo-host",container="test-container",release="baseline",runtime_type="docker-compose"}`
		check := func(want string, at time.Time) {
			t.Helper()
			before := store.calls
			body := request(h, "/metrics").Body.String()
			if store.calls != before || strings.Contains(body, "private-value") {
				t.Fatal("scrape queried the dependency or exposed an error")
			}
			var got []string
			for _, line := range strings.Split(body, "\n") {
				if strings.HasPrefix(line, "demo_service_read") {
					got = append(got, line)
				}
			}
			if want == "" {
				if len(got) != 0 {
					t.Fatalf("unknown readiness emitted samples: %v", got)
				}
				return
			}
			if len(got) != 2 || got[0] != "demo_service_ready"+labels+" "+want ||
				got[1] != "demo_service_readiness_timestamp_seconds"+labels+" "+strconv.FormatInt(at.Unix(), 10) {
				t.Fatalf("want ready=%s at %v, got %v", want, at, got)
			}
		}
		request(h, "/health/live")
		request(h, "/stock")
		check("", time.Time{})
		for _, status := range []int{200, 503, 200} {
			store.err = nil
			want := "1"
			if status == 503 {
				store.err = errors.New("private-value")
				want = "0"
			}
			if got := request(h, "/health/ready").Code; got != status {
				t.Fatalf("got %d, want %d", got, status)
			}
			at := time.Now()
			check(want, at)
			time.Sleep(5 * time.Second)
			request(h, "/health/live")
			check(want, at)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "GET", "/health/ready", nil))
		time.Sleep(9 * time.Second)
		check("1", time.Now().Add(-14*time.Second))
		time.Sleep(time.Second)
		check("", time.Time{})
	})
}

type readinessStock struct {
	stockFake
	calls int
}

func (s *readinessStock) Stock(ctx context.Context) (int, error) {
	s.calls++
	return s.stockFake.Stock(ctx)
}

func TestDependencyLossAffectsReadinessButNotLiveness(t *testing.T) {
	inventory, _ := NewHandler(demoConfig("inventory"), stockFake{err: errors.New("password=private-value")}, nil, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	upstream := httptest.NewServer(inventory)
	defer upstream.Close()
	cfg := demoConfig("orders")
	cfg.InventoryURL = upstream.URL
	orders, _ := NewHandler(cfg, nil, upstream.Client(), slog.Default())
	for _, h := range []http.Handler{inventory, orders} {
		for path, status := range map[string]int{"/health/ready": 503, "/health/live": 200} {
			if got := request(h, path); got.Code != status {
				t.Fatalf("%s = %d", path, got.Code)
			}
		}
	}
	if got := request(orders, "/metrics").Body.String(); !strings.Contains(got, `demo_service_ready{project="relythra-demo",service="orders",env="demo",host="demo-host",container="test-container",release="baseline",runtime_type="docker-compose"} 0`) {
		t.Fatal("orders did not report the failed inventory probe")
	}
	if w := request(inventory, "/stock"); w.Code != 503 || strings.Contains(w.Body.String(), "private-value") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := request(orders, "/orders"); w.Code != 503 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
func TestRoutesAndFaultGate(t *testing.T) {
	cfg := demoConfig("inventory")
	handler, _ := NewHandler(cfg, stockFake{quantity: 1}, nil, slog.Default())
	for _, path := range []string{"/unknown-secret-path", "/internal/test/slow-query"} {
		if w := request(handler, path); w.Code != 404 {
			t.Fatalf("%s = %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("POST", "/stock", nil))
	if w.Code != 405 {
		t.Fatalf("POST = %d", w.Code)
	}
	if strings.Contains(request(handler, "/metrics").Body.String(), "unknown-secret-path") {
		t.Fatal("unbounded path label")
	}
	cfg.EnableFaults = true
	handler, _ = NewHandler(cfg, stockFake{}, nil, slog.Default())
	if w := request(handler, "/internal/test/slow-query"); w.Code != 200 {
		t.Fatalf("enabled fault = %d", w.Code)
	}
}

func TestInventoryStockSlowSQLFaultIsGated(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			slowQueries := make(chan struct{}, 1)
			cfg := demoConfig("inventory")
			cfg.EnableFaults = enabled
			handler, err := NewHandler(cfg, stockFake{quantity: 42, slowQueries: slowQueries}, nil, slog.Default())
			if err != nil {
				t.Fatal(err)
			}

			if response := request(handler, "/stock"); response.Code != http.StatusOK {
				t.Fatalf("stock status = %d, body=%s", response.Code, response.Body.String())
			}
			if got := len(slowQueries); (got == 1) != enabled {
				t.Fatalf("slow query calls = %d, fault enabled = %v", got, enabled)
			}
		})
	}
}

func TestInventoryMemoryGrowthFaultIsDisabledUnlessExplicitlyEnabled(t *testing.T) {
	cfg := demoConfig("inventory")
	handler, err := NewHandler(cfg, stockFake{quantity: 42}, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/internal/test/memory-growth", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled memory-growth endpoint status = %d, want 404", response.Code)
	}

	cfg.MemoryGrowthEnabled = true
	handler, err = NewHandler(cfg, stockFake{quantity: 42}, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	wrongMethod := httptest.NewRecorder()
	handler.ServeHTTP(wrongMethod, httptest.NewRequest(http.MethodGet, "/internal/test/memory-growth", nil))
	if wrongMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET memory-growth endpoint status = %d, want 405", wrongMethod.Code)
	}
	var retained uint64
	for chunk := 1; chunk <= maxMemoryGrowthChunks; chunk++ {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/internal/test/memory-growth", nil))
		if response.Code != http.StatusAccepted {
			t.Fatalf("chunk %d status = %d, body=%s", chunk, response.Code, response.Body.String())
		}
		var result struct {
			RetainedBytes uint64 `json:"retained_bytes"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatalf("decode chunk %d response: %v", chunk, err)
		}
		retained += memoryGrowthChunkBytes
		if result.RetainedBytes != retained {
			t.Fatalf("chunk %d retained_bytes = %d, want %d", chunk, result.RetainedBytes, retained)
		}
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/internal/test/memory-growth", nil))
	if response.Code != http.StatusConflict {
		t.Fatalf("over-limit status = %d, want 409", response.Code)
	}

	orders := demoConfig("orders")
	orders.InventoryURL = "http://inventory"
	orders.MemoryGrowthEnabled = true
	ordersHandler, err := NewHandler(orders, nil, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	ordersHandler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/internal/test/memory-growth", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("orders memory-growth endpoint status = %d, want 404", response.Code)
	}
}

func TestInvalidConfiguration(t *testing.T) {
	for _, cfg := range []Config{{}, demoConfig("other"), func() Config { c := demoConfig("orders"); c.InventoryURL = "http://user:secret@localhost"; return c }(), func() Config { c := demoConfig("inventory"); c.Host = ""; return c }()} {
		if _, err := NewHandler(cfg, nil, nil, slog.Default()); err == nil {
			t.Fatalf("accepted %+v", cfg)
		}
	}
}

func TestOrdersRejectsMissingOrOversizedInventoryData(t *testing.T) {
	for _, body := range []string{`{}`, `{"available":-1}`, strings.Repeat(" ", 4096) + `{"available":42}`, `{"available":42}` + strings.Repeat(" ", 4096)} {
		t.Run(body[:min(len(body), 30)], func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer upstream.Close()
			cfg := demoConfig("orders")
			cfg.InventoryURL = upstream.URL
			handler, err := NewHandler(cfg, nil, upstream.Client(), slog.Default())
			if err != nil {
				t.Fatal(err)
			}
			if w := request(handler, "/orders"); w.Code != 503 {
				t.Fatalf("missing/invalid data treated as valid stock: %d %s", w.Code, w.Body)
			}
		})
	}
}

func TestInventoryRecordsDatabaseCallsAcrossNormalEntryPoints(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[failed], func(t *testing.T) {
			var logs bytes.Buffer
			store := stockFake{quantity: 42}
			if failed {
				store.err = errors.New("password=private-database-error")
			}
			cfg := demoConfig("inventory")
			cfg.EnableFaults = true
			handler, err := NewHandler(cfg, store, nil, slog.New(slog.NewJSONHandler(&logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			// Readiness executes Stock once, stock executes delay then Stock on
			// success, and the test endpoint executes the delay query once.
			for _, path := range []string{"/health/ready", "/stock", "/internal/test/slow-query"} {
				response := request(handler, path)
				wantStatus := http.StatusOK
				if failed {
					wantStatus = http.StatusServiceUnavailable
				}
				if response.Code != wantStatus {
					t.Fatalf("%s status=%d", path, response.Code)
				}
			}
			wantCount := "4"
			if failed {
				wantCount = "3"
			}
			metrics := request(handler, "/metrics").Body.String()
			for _, want := range []string{
				`# TYPE db_client_query_duration_seconds histogram`,
				`db_client_query_duration_seconds_count{service="inventory",operation="SELECT"} ` + wantCount,
				`db_client_query_duration_seconds_bucket{service="inventory",operation="SELECT",le="+Inf"} ` + wantCount,
			} {
				if !strings.Contains(metrics, want) {
					t.Fatalf("missing %s in %s", want, metrics)
				}
			}
			if strings.Contains(logs.String()+metrics, "private-database-error") {
				t.Fatal("database error leaked into telemetry")
			}
		})
	}
}

func TestDatabaseObservationUsesRealDurationAndBoundedSlowLog(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	metrics := &telemetry{service: "inventory"}
	metrics.recordQuery(149*time.Millisecond, nil, logger)
	metrics.recordQuery(150*time.Millisecond, nil, logger)
	metrics.recordQuery(200*time.Millisecond, errors.New("password=private-database-error"), logger)
	response := httptest.NewRecorder()
	metrics.serve(response, httptest.NewRequest("GET", "/metrics", nil))
	body := response.Body.String()
	for _, want := range []string{
		`db_client_query_duration_seconds_bucket{service="inventory",operation="SELECT",le="0.1"} 0`,
		`db_client_query_duration_seconds_bucket{service="inventory",operation="SELECT",le="0.5"} 3`,
		`db_client_query_duration_seconds_count{service="inventory",operation="SELECT"} 3`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %s in %s", want, body)
		}
	}
	decoder := json.NewDecoder(&logs)
	for _, expected := range []struct {
		duration float64
		success  bool
	}{{150, true}, {200, false}} {
		var event map[string]any
		if err := decoder.Decode(&event); err != nil {
			t.Fatal(err)
		}
		if event["msg"] != "slow query observed" || event["operation"] != "SELECT" || event["duration_ms"] != expected.duration || event["success"] != expected.success {
			t.Fatalf("unexpected database log: %v", event)
		}
	}
	if decoder.More() || strings.Contains(logs.String(), "private-database-error") {
		t.Fatalf("unexpected slow query logs: %s", logs.String())
	}
}

type timedStock struct{ stockFake }

func (s timedStock) Stock(ctx context.Context) (int, error) {
	time.Sleep(10 * time.Millisecond)
	return s.stockFake.Stock(ctx)
}

func (s timedStock) SlowQuery(ctx context.Context) error {
	time.Sleep(10 * time.Millisecond)
	return s.stockFake.SlowQuery(ctx)
}

func TestDatabaseTelemetryMeasuresBothQueryDurations(t *testing.T) {
	cfg := demoConfig("inventory")
	cfg.EnableFaults = true
	handler, err := NewHandler(cfg, timedStock{}, nil, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if response := request(handler, "/stock"); response.Code != http.StatusOK {
		t.Fatalf("stock status=%d", response.Code)
	}
	body := request(handler, "/metrics").Body.String()
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, `db_client_query_duration_seconds_sum{`) {
			fields := strings.Fields(line)
			seconds, err := strconv.ParseFloat(fields[len(fields)-1], 64)
			if err != nil || seconds < 0.02 {
				t.Fatalf("database query timing omitted actual store delay: %s", line)
			}
			return
		}
	}
	t.Fatal("database query duration sum is missing")
}

func TestStockDeadlineConfiguration(t *testing.T) {
	for _, tc := range []struct {
		value  string
		status int
	}{
		{"", 200}, {"2s", 200}, {"invalid-private-value", 503}, {"-1ms", 503}, {"0", 503}, {"3s", 503},
	} {
		t.Run(tc.value, func(t *testing.T) {
			var logs bytes.Buffer
			cfg := demoConfig("inventory")
			cfg.StockTimeout = tc.value
			h, err := NewHandler(cfg, stockFake{quantity: 42}, nil, slog.New(slog.NewJSONHandler(&logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if request(h, "/health/ready").Code != 200 {
				t.Fatal("configuration masked database readiness")
			}
			w := request(h, "/stock")
			if w.Code != tc.status || strings.Contains(logs.String(), "configuration error: invalid value for key DEMO_STOCK_TIMEOUT") != (tc.status == 503) {
				t.Fatalf("unexpected response %d or diagnostic %s", w.Code, logs.String())
			}
			if strings.Contains(w.Body.String()+logs.String(), "invalid-private-value") {
				t.Fatal("configuration value disclosed")
			}
		})
	}
}
