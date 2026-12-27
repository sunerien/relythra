//go:build evaluation

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/demo"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

func checkControl(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type controlRelease struct {
	version, timeout, commit, diff, digest string
}

// Use real Git revisions without touching the checkout or contacting GitHub.
func controlReleases(t *testing.T) []controlRelease {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=Demo", "GIT_AUTHOR_EMAIL=demo@example.test", "GIT_COMMITTER_NAME=Demo", "GIT_COMMITTER_EMAIL=demo@example.test",
			"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z"}
		data, err := cmd.Output()
		checkControl(t, err)
		return strings.TrimSpace(string(data))
	}
	git("init", "-q")
	releases := []controlRelease{{version: "release-100", timeout: "2s"}, {version: "release-104", timeout: "2000ms"}, {version: "release-105", timeout: "2000000us"}}
	for i, r := range releases {
		config := []byte("DEMO_STOCK_TIMEOUT=" + r.timeout + "\n")
		checkControl(t, os.WriteFile(filepath.Join(dir, "inventory.env"), config, 0600))
		git("add", "inventory.env")
		git("commit", "-qm", r.version)
		releases[i].commit = git("rev-parse", "HEAD")
		releases[i].digest = fmt.Sprintf("sha256:%x", sha256.Sum256(config))
		if i > 0 {
			releases[i].diff = git("diff", "HEAD^", "HEAD")
		}
	}
	return releases
}

const controlHost = "demo-host"

// All versions share one dependency. Disturbance and recovery never change
// the deployed handler or its configuration.
type controlStock struct{ delay atomic.Int64 }

func (s *controlStock) Stock(ctx context.Context) (int, error) {
	d := time.Duration(s.delay.Load())
	if d < 0 {
		return 0, errors.New("unavailable")
	}
	if d > 0 {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(d):
		}
	}
	return 42, nil
}

func (*controlStock) SlowQuery(context.Context) error { return errors.New("unexpected fault switch") }

type controlInstance struct {
	server   *httptest.Server
	logs     bytes.Buffer
	totalSQL float64
	version  string
}

func launchControl(t *testing.T, r controlRelease, stock *controlStock) *controlInstance {
	timeout, err := time.ParseDuration(r.timeout)
	if err != nil || timeout != 2*time.Second {
		t.Fatal("release changed stock deadline")
	}
	inst := &controlInstance{version: r.version}
	cfg := demo.Config{Service: "inventory", Project: "relythra-demo", Environment: "demo", Host: controlHost, Container: "inventory-1", Release: r.version, StockTimeout: r.timeout}
	h, err := demo.NewHandler(cfg, stock, nil, slog.New(slog.NewJSONHandler(&inst.logs, nil)))
	checkControl(t, err)
	inst.server = httptest.NewServer(h)
	inst.server.Client().Timeout = 3 * time.Second
	t.Cleanup(inst.server.Close)
	return inst
}

type controlProbe struct {
	Release   string
	At        time.Time
	Status    int
	HTTP, SQL float64
}

func (inst *controlInstance) request(t *testing.T, path string) (int, string) {
	t.Helper()
	client := inst.server.Client()
	res, err := client.Get(inst.server.URL + path)
	checkControl(t, err)
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	checkControl(t, err)
	return res.StatusCode, string(raw)
}

func (inst *controlInstance) sqlSeconds(t *testing.T) float64 {
	status, metrics := inst.request(t, "/metrics")
	for line := range strings.Lines(metrics) {
		if status == 200 && strings.HasPrefix(line, "db_client_query_duration_seconds_sum{") {
			v, err := strconv.ParseFloat(strings.Fields(line)[1], 64)
			checkControl(t, err)
			return v
		}
	}
	t.Fatal("missing query telemetry")
	return 0
}

func (inst *controlInstance) probe(t *testing.T, want int, slow bool) controlProbe {
	t.Helper()
	offset := inst.logs.Len()
	status, body := inst.request(t, "/stock")
	total := inst.sqlSeconds(t)
	elapsed := total - inst.totalSQL
	inst.totalSQL = total
	if status != want || status == 200 && (!strings.Contains(body, inst.version) || !strings.Contains(body, `"available":42`)) || (elapsed >= 0.15) != slow {
		t.Fatalf("unstable control %s: HTTP %d, SELECT %.4fs", inst.version, status, elapsed)
	}
	p := controlProbe{Release: inst.version, Status: status, SQL: elapsed}
	// Decode the most recent completion, not the timing of the test client.
	for _, line := range bytes.Split(bytes.TrimSpace(inst.logs.Bytes()[offset:]), []byte("\n")) {
		var e struct {
			Msg      string
			Time     time.Time
			Status   int
			Duration float64 `json:"duration_ms"`
		}
		checkControl(t, json.Unmarshal(line, &e))
		if e.Msg == "request completed" {
			p.At = e.Time
			p.HTTP = e.Duration / 1000
			if e.Status != status {
				t.Fatal("unexpected completion status")
			}
		}
	}
	if p.At.IsZero() || (p.HTTP >= 0.15) != slow {
		t.Fatal("missing or unstable request telemetry")
	}
	return p
}

func untrustedControl(source, line string) redact.UntrustedData {
	return redact.UntrustedData{Trust: "untrusted_data", Source: source, Content: line, OriginalBytes: len(line)}
}

func controlLogs(t *testing.T, inst *controlInstance) []loki.Entry {
	var entries []loki.Entry
	for _, line := range strings.Split(strings.TrimSpace(inst.logs.String()), "\n") {
		var e struct {
			Time         time.Time
			Msg, Release string
		}
		checkControl(t, json.Unmarshal([]byte(line), &e))
		if e.Release != inst.version {
			t.Fatal("unexpected log release")
		}
		if e.Msg != "request completed" && e.Msg != "slow query observed" {
			continue
		}
		entries = append(entries, loki.Entry{Timestamp: e.Time, Line: untrustedControl("loki", line), Labels: map[string]string{
			"service": "inventory", "project": "relythra-demo", "env": "demo", "host": controlHost, "runtime_type": "docker-compose", "container": "inventory-1", "release": inst.version}})
	}
	return entries
}

func persistControlDiff(t *testing.T, repo *store.Postgres, filter *redact.Filter, id string, event store.DeploymentEvent, r controlRelease) {
	diff := untrustedControl("github", r.diff)
	msg := untrustedControl("github", r.version)
	result := github.Result{
		CommitSHA: r.commit, DeploymentEventID: event.ID, Message: msg, AuthorDate: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		SourceReference: "https://github.example.test/commit/" + r.commit, Diff: &diff, DiffSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(r.diff))),
		ChangedFiles: []github.ChangedFile{{Filename: "inventory.env", Status: "modified", Additions: 1, Deletions: 1}},
		PullRequests: []github.PullRequest{{Number: 1, Title: msg, State: "closed", Reference: "https://github.example.test/pull/1"}},
	}
	_, created, err := repo.PersistGitHubEvidence(t.Context(), result, evidence.GitHubEvidenceContext{InvestigationID: id, CollectedAt: time.Now()}, filter)
	checkControl(t, err)
	if !created {
		t.Fatal("missing GitHub evidence")
	}
}

func persistControlTelemetry(t *testing.T, repo *store.Postgres, filter *redact.Filter, id, service string, probes []controlProbe, entries []loki.Entry, end time.Time, pressure bool) {
	ctx := t.Context()
	start := end.Add(-10 * time.Minute)
	step := 2 * time.Minute
	// Place one point per probe at the tail of a fixed replay grid.
	// Earlier points hold the healthy baseline. Logs retain wall time.
	for _, db := range []bool{true, false} {
		template, labels := "prometheus.service.latency.v1", map[string]string{"route": "/stock"}
		if db {
			template, labels = "prometheus.database.query_latency.v1", map[string]string{"operation": "SELECT"}
		}
		var samples []prometheus.Sample
		for i := 0; i < 6; i++ {
			p := probes[max(0, i+len(probes)-6)]
			value := p.HTTP
			if db {
				value = p.SQL
			}
			samples = append(samples, prometheus.Sample{Timestamp: start.Add(time.Duration(i) * step), Value: value})
		}
		metric := prometheus.Result{Service: "inventory", Environment: "demo", TemplateID: template, TemplateVersion: 1, QueryType: datasource.QueryTypeRange,
			Query: template, Unit: "seconds", Start: start, End: end, Step: step, SourceReference: "https://metrics.example.test/query",
			Series: []prometheus.Series{{Labels: labels, Samples: samples}}}
		_, _, err := repo.PersistPrometheusEvidence(ctx, metric, evidence.PrometheusEvidenceContext{InvestigationID: id, EntityType: "SERVICE", EntityID: service, CollectedAt: end}, filter)
		checkControl(t, err)
	}
	slices.Reverse(entries)
	logs := loki.Result{TemplateID: "loki.service.slow_queries.v1", TemplateVersion: 1, Query: `{service="inventory",env="demo"} |= "duration_ms"`, Direction: "backward", Limit: 20, FirstPage: true,
		Start: start, End: end, SourceReference: "https://logs.example.test/query", Entries: entries}
	_, _, err := repo.PersistLokiEvidence(ctx, logs, evidence.LokiEvidenceContext{InvestigationID: id, EntityType: "SERVICE", EntityID: service, CollectedAt: end}, filter)
	checkControl(t, err)
	if !pressure {
		return
	}

	// Deterministic workload-host replay, never stress the real runner.
	const raw = "/system.slice/docker-inventory.scope"
	restart := start.Add(5 * time.Minute).Truncate(time.Second)
	lifecycle := loki.Result{SourceReference: "https://logs.example.test/restarts", Entries: []loki.Entry{{
		Timestamp: restart.Add(30 * time.Second), Labels: map[string]string{"cgroup_id": raw, "host_id": controlHost, "service": "inventory", "env": "demo"},
		Line: untrustedControl("loki", "container restarted")}}}
	collector, err := runtimeconnector.NewCollector(diagnosisRuntimeMetrics(func(q datasource.NormalizedQuery) prometheus.Result {
		labels := map[string]string{"host_id": controlHost, "id": raw}
		if q.Service == "host" {
			labels = map[string]string{"host_id": controlHost, "instance": "node:9100"}
		}
		var points []prometheus.Sample
		for i := 0; i < 6; i++ {
			v := float64(i + 1)
			switch q.TemplateID {
			case "prometheus.runtime.host.cpu.v1":
				v /= 8
			case "prometheus.runtime.host.memory_available.v1":
				v = (10 - v) * 1024 * 1024
			case "prometheus.runtime.container.memory.v1":
				v = float64(min(i, 2)+1) * 1024 * 1024
			case "prometheus.runtime.container.start_time.v1":
				v = float64(start.Add(-time.Hour).Unix())
				if i >= 3 {
					v = float64(restart.Unix())
				}
			case "prometheus.runtime.container.oom_events.v1":
				v = 0
			}
			points = append(points, prometheus.Sample{Timestamp: start.Add(time.Duration(i) * step), Value: v})
		}
		return prometheus.Result{
			TemplateID: q.TemplateID, TemplateVersion: q.Version, Service: q.Service, Environment: q.Environment,
			QueryType: datasource.QueryTypeRange, Start: q.Start, End: q.End, Step: q.Step,
			HostScrapesChecked: q.Service == "host", SourceReference: "https://metrics.example.test/query",
			Series: []prometheus.Series{{Labels: labels, Samples: points}},
		}
	}), diagnosisRuntimeLogClient{result: lifecycle})
	checkControl(t, err)
	batch, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
		Runtime: datasource.RuntimeDockerCompose, Service: "inventory", Environment: "demo", HostID: controlHost,
		Start: start, End: end, Step: step, MappingVersion: 1,
		ContainerMappings: []datasource.RuntimeContainerMapping{{HostID: controlHost, CgroupID: raw}},
	})
	checkControl(t, err)
	if !batch.CompleteHostGrid(end) {
		t.Fatal("incomplete host telemetry")
	}
	_, _, err = repo.PersistRuntimeEvidence(ctx, batch, store.RuntimeEvidencePersistenceContext{InvestigationID: id, ServiceID: service, CollectedAt: end}, filter)
	checkControl(t, err)
}
