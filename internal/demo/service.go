// Package demo implements the deliberately small, read-only demonstration workload.
package demo

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime/metrics"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Service, Project, Environment, Release, Host, Container string
	InventoryURL, StockTimeout                              string
	EnableFaults, MemoryGrowthEnabled, ObserveWorkingSet    bool
}

const (
	memoryGrowthChunkBytes uint64 = 4 * 1024 * 1024
	maxMemoryGrowthChunks         = 8
)

type StockStore interface {
	Stock(context.Context) (int, error)
	SlowQuery(context.Context) error
}
type observation struct {
	Count   uint64
	Sum     float64
	Buckets [7]uint64
}

var bounds = [...]float64{.005, .01, .025, .05, .1, .5, 1}

// Three Compose healthcheck intervals. Scrapes must not refresh a probe.
const readinessTTL = 15 * time.Second

type telemetry struct {
	mu             sync.Mutex
	service        string
	identity       Config
	requests       map[string]uint64
	routes         map[string]*observation
	queries        observation
	poolStats      func() sql.DBStats
	waits          *waitObserver
	ready          int
	probedAt       time.Time
	lastHeapSample time.Time
	workingSetFS   fs.FS
}

func NewHandler(cfg Config, store StockStore, client *http.Client, logger *slog.Logger) (http.Handler, error) {
	if cfg.Service != "orders" && cfg.Service != "inventory" {
		return nil, errors.New("unknown demo service")
	}
	for _, label := range []string{cfg.Project, cfg.Environment, cfg.Release, cfg.Host, cfg.Container} {
		if label == "" || strings.ContainsAny(label, "\r\n") {
			return nil, errors.New("missing or invalid demo label")
		}
	}
	if cfg.Service == "inventory" && store == nil {
		return nil, errors.New("inventory requires stock store")
	}
	if cfg.Service == "orders" {
		u, err := url.Parse(cfg.InventoryURL)
		if err != nil || u.Host == "" || u.User != nil || u.Scheme != "http" || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
			return nil, errors.New("inventory requires fixed HTTP origin")
		}
	}
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if logger == nil {
		return nil, errors.New("logger required")
	}
	logger = logger.With("project", cfg.Project, "service", cfg.Service, "env", cfg.Environment, "release", cfg.Release, "host", cfg.Host, "container", cfg.Container, "runtime_type", "docker-compose")
	observerStartedAt := time.Now().UTC()
	metrics := &telemetry{service: cfg.Service, identity: cfg, requests: map[string]uint64{}, routes: map[string]*observation{}}
	if cfg.Service == "inventory" {
		if cfg.ObserveWorkingSet {
			metrics.workingSetFS = os.DirFS("/")
		}
		observed := observedStock{store: store, metrics: metrics, stockLogger: logger, delayLogger: logger}
		// Only the built-in store executes the embedded statements.
		switch pg := store.(type) {
		case postgresStock:
			metrics.poolStats, metrics.waits = pg.db.Stats, pg.waits
		case *postgresStock:
			metrics.poolStats, metrics.waits = pg.db.Stats, pg.waits
		}
		if metrics.poolStats != nil {
			observed.stockLogger = logger.With("query_sha256", stockQuery.fingerprint)
			observed.delayLogger = logger.With("query_sha256", delayQuery.fingerprint)
		}
		store = observed
	}
	mux := http.NewServeMux()
	fetch := func(ctx context.Context, path string) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.InventoryURL+path, nil)
		if err != nil {
			return 0, err
		}
		res, err := client.Do(req)
		if err != nil {
			return 0, errors.New("inventory unavailable")
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return 0, errors.New("inventory unavailable")
		}
		if path == "/health/ready" {
			return 0, nil
		}
		var body struct {
			Available *int `json:"available"`
		}
		data, readErr := io.ReadAll(io.LimitReader(res.Body, 4097))
		if readErr != nil || len(data) > 4096 || json.Unmarshal(data, &body) != nil || body.Available == nil || *body.Available < 0 {
			return 0, errors.New("inventory response invalid")
		}
		return *body.Available, nil
	}
	respond := func(w http.ResponseWriter, status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) { respond(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		var err error
		if cfg.Service == "inventory" {
			_, err = store.Stock(ctx)
		} else {
			_, err = fetch(ctx, "/health/ready")
		}
		// A disconnected caller does not establish dependency failure.
		if r.Context().Err() == nil {
			if metrics.recordReadiness(err == nil) {
				logHeapSample(logger, observerStartedAt)
			}
		}
		if err != nil {
			respond(w, 503, map[string]string{"error": "dependency or demo schema unavailable"})
			return
		}
		respond(w, 200, map[string]string{"status": "ready"})
	})
	// Keep the database probe independent of the business request deadline.
	timeout := 2 * time.Second
	var timeoutErr error
	if cfg.Service == "inventory" && cfg.StockTimeout != "" {
		timeout, timeoutErr = time.ParseDuration(cfg.StockTimeout)
		if timeoutErr != nil || timeout <= 0 || timeout > 2*time.Second {
			timeoutErr = errors.New("invalid stock timeout")
			timeout = 2 * time.Second
		}
	}
	route := "/stock"
	if cfg.Service == "orders" {
		route = "/orders"
	}
	mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var quantity int
		err := timeoutErr
		if err != nil {
			logger.Error("configuration error: invalid value for key DEMO_STOCK_TIMEOUT")
		} else if cfg.Service == "inventory" {
			if cfg.EnableFaults {
				err = store.SlowQuery(ctx)
			}
			if err == nil {
				quantity, err = store.Stock(ctx)
			}
		} else {
			quantity, err = fetch(ctx, "/stock")
		}
		status := 200
		if err != nil {
			status = 503
			respond(w, status, map[string]string{"error": "dependency unavailable"})
		} else {
			respond(w, status, map[string]any{"service": cfg.Service, "available": quantity, "release": cfg.Release})
		}
		elapsed := time.Since(start).Seconds()
		metrics.record(route, status, elapsed)
		logger.Info("request completed", "route", route, "status", status, "duration_ms", elapsed*1000)
	})
	if cfg.EnableFaults && cfg.Service == "inventory" {
		mux.HandleFunc("GET /internal/test/slow-query", func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), time.Second)
			defer cancel()
			start := time.Now()
			if err := store.SlowQuery(ctx); err != nil {
				respond(w, 503, map[string]string{"error": "test query unavailable"})
				return
			}
			logger.Info("test query completed", "query_id", "demo-fixed-delay", "duration_ms", float64(time.Since(start).Microseconds())/1000)
			respond(w, 200, map[string]string{"status": "ok"})
		})
	}
	if cfg.MemoryGrowthEnabled && cfg.Service == "inventory" {
		var memoryMu sync.Mutex
		chunks := make([][]byte, 0, maxMemoryGrowthChunks)
		mux.HandleFunc("POST /internal/test/memory-growth", func(w http.ResponseWriter, _ *http.Request) {
			memoryMu.Lock()
			defer memoryMu.Unlock()
			if len(chunks) == maxMemoryGrowthChunks {
				respond(w, http.StatusConflict, map[string]string{"error": "memory growth limit reached"})
				return
			}
			chunk := make([]byte, memoryGrowthChunkBytes)
			for offset := 0; offset < len(chunk); offset += 4096 {
				chunk[offset] = 1
			}
			chunks = append(chunks, chunk)
			respond(w, http.StatusAccepted, map[string]uint64{"retained_bytes": uint64(len(chunks)) * memoryGrowthChunkBytes})
		})
	}
	mux.HandleFunc("GET /metrics", metrics.serve)
	return mux, nil
}

// observedStock measures database calls, including failures, independently of
// HTTP response encoding and upstream request latency.
type observedStock struct {
	store                    StockStore
	metrics                  *telemetry
	stockLogger, delayLogger *slog.Logger
}

func (s observedStock) Stock(ctx context.Context) (int, error) {
	started := time.Now()
	quantity, err := s.store.Stock(ctx)
	s.metrics.recordQuery(time.Since(started), err, s.stockLogger)
	return quantity, err
}

func (s observedStock) SlowQuery(ctx context.Context) error {
	started := time.Now()
	err := s.store.SlowQuery(ctx)
	s.metrics.recordQuery(time.Since(started), err, s.delayLogger)
	return err
}

func (m *telemetry) recordQuery(elapsed time.Duration, err error, logger *slog.Logger) {
	m.mu.Lock()
	m.queries.record(elapsed.Seconds())
	m.mu.Unlock()
	if elapsed >= slowQueryThreshold {
		logger.Info("slow query observed", "operation", "SELECT", "duration_ms", float64(elapsed)/float64(time.Millisecond), "success", err == nil)
	}
}

func (m *telemetry) record(route string, status int, seconds float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[fmt.Sprintf("%s\x00%d", route, status)]++
	o := m.routes[route]
	if o == nil {
		o = &observation{}
		m.routes[route] = o
	}
	o.record(seconds)
}

func (o *observation) record(seconds float64) {
	o.Count++
	o.Sum += seconds
	for i, b := range bounds {
		if seconds <= b {
			o.Buckets[i]++
		}
	}
}
func logHeapSample(logger *slog.Logger, started time.Time) {
	samples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(samples)
	if value := samples[0].Value; value.Kind() == metrics.KindUint64 {
		logger.Info("heap sample", "observer_started_at", started, "heap_objects_bytes", value.Uint64())
	}
}

// Reuse the probe schedule. Reserve at most one sample per minute under
// the telemetry lock, but read the Go runtime and write logs outside it.
func (m *telemetry) recordReadiness(ready bool) (sampleHeap bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.probedAt = time.Now()
	m.ready = 0
	if ready {
		m.ready = 1
	}
	if !m.lastHeapSample.IsZero() && m.probedAt.Sub(m.lastHeapSample) < time.Minute {
		return false
	}
	m.lastHeapSample = m.probedAt
	return true
}

func (m *telemetry) serve(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintln(w, "# HELP demo_service_info Explicit demo instance identity.\n# TYPE demo_service_info gauge")
	labels := fmt.Sprintf("{project=%q,service=%q,env=%q,host=%q,container=%q,release=%q,runtime_type=\"docker-compose\"}", m.identity.Project, m.identity.Service, m.identity.Environment, m.identity.Host, m.identity.Container, m.identity.Release)
	_, _ = fmt.Fprintf(w, "demo_service_info%s 1\n", labels)
	if value, ok := privateWorkingSet(m.workingSetFS); ok {
		_, _ = fmt.Fprintln(w, "# HELP container_memory_working_set_bytes Private demo cgroup working set in bytes.\n# TYPE container_memory_working_set_bytes gauge")
		_, _ = fmt.Fprintf(w, "container_memory_working_set_bytes%s %d\n", labels, value)
	}
	// Generated for this scrape, independently of the cached readiness probe.
	_, _ = fmt.Fprintln(w, "# HELP demo_service_time_seconds Application Unix time while serving this scrape.\n# TYPE demo_service_time_seconds gauge")
	_, _ = fmt.Fprintf(w, "demo_service_time_seconds%s %.3f\n", labels, float64(time.Now().UnixMilli())/1000)
	if m.poolStats != nil {
		writeDatabasePressure(w, "/run/demo-pressure", labels, time.Now())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.poolStats != nil {
		_, _ = fmt.Fprintln(w, "# HELP db_client_pool_waits_total Times a database client waited for a connection.\n# TYPE db_client_pool_waits_total counter")
		_, _ = fmt.Fprintf(w, "db_client_pool_waits_total%s %d\n", labels, m.poolStats().WaitCount)
	}
	if m.waits != nil {
		_, _ = fmt.Fprintln(w, "# HELP db_client_lock_waits_observed_total Database calls observed waiting for a PostgreSQL lock.\n# TYPE db_client_lock_waits_observed_total counter")
		_, _ = fmt.Fprintf(w, "db_client_lock_waits_observed_total%s %d\n", labels, m.waits.locks.Load())
		_, _ = fmt.Fprintln(w, "# HELP db_client_io_waits_observed_total Database calls observed waiting for PostgreSQL I/O.\n# TYPE db_client_io_waits_observed_total counter")
		_, _ = fmt.Fprintf(w, "db_client_io_waits_observed_total%s %d\n", labels, m.waits.ioWaits.Load())
	}
	if !m.probedAt.IsZero() && time.Since(m.probedAt) < readinessTTL {
		_, _ = fmt.Fprintln(w, "# HELP demo_service_ready Result of the last dependency readiness check (1 ready, 0 unavailable).\n# TYPE demo_service_ready gauge")
		_, _ = fmt.Fprintf(w, "demo_service_ready%s %d\n", labels, m.ready)
		_, _ = fmt.Fprintln(w, "# HELP demo_service_readiness_timestamp_seconds Unix time of the last completed dependency readiness check.\n# TYPE demo_service_readiness_timestamp_seconds gauge")
		_, _ = fmt.Fprintf(w, "demo_service_readiness_timestamp_seconds%s %d\n", labels, m.probedAt.Unix())
	}
	_, _ = fmt.Fprintln(w, "# HELP demo_http_requests_total Completed business requests.\n# TYPE demo_http_requests_total counter")
	for key, count := range m.requests {
		parts := strings.Split(key, "\x00")
		_, _ = fmt.Fprintf(w, "demo_http_requests_total{service=%q,route=%q,status=%q} %d\n", m.service, parts[0], parts[1], count)
	}
	_, _ = fmt.Fprintln(w, "# HELP demo_http_request_duration_seconds Business request duration.\n# TYPE demo_http_request_duration_seconds histogram")
	if m.queries.Count > 0 {
		_, _ = fmt.Fprintln(w, "# HELP db_client_query_duration_seconds Database client query duration.\n# TYPE db_client_query_duration_seconds histogram")
		for i, b := range bounds {
			_, _ = fmt.Fprintf(w, "db_client_query_duration_seconds_bucket{service=%q,operation=\"SELECT\",le=%q} %d\n", m.service, fmt.Sprint(b), m.queries.Buckets[i])
		}
		_, _ = fmt.Fprintf(w, "db_client_query_duration_seconds_bucket{service=%q,operation=\"SELECT\",le=\"+Inf\"} %d\ndb_client_query_duration_seconds_sum{service=%q,operation=\"SELECT\"} %g\ndb_client_query_duration_seconds_count{service=%q,operation=\"SELECT\"} %d\n", m.service, m.queries.Count, m.service, m.queries.Sum, m.service, m.queries.Count)
	}
	for route, o := range m.routes {
		for i, b := range bounds {
			_, _ = fmt.Fprintf(w, "demo_http_request_duration_seconds_bucket{service=%q,route=%q,le=%q} %d\n", m.service, route, fmt.Sprint(b), o.Buckets[i])
		}
		_, _ = fmt.Fprintf(w, "demo_http_request_duration_seconds_bucket{service=%q,route=%q,le=\"+Inf\"} %d\ndemo_http_request_duration_seconds_sum{service=%q,route=%q} %g\ndemo_http_request_duration_seconds_count{service=%q,route=%q} %d\n", m.service, route, o.Count, m.service, route, o.Sum, m.service, route, o.Count)
	}
}
