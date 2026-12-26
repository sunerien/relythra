//go:build compose

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

// Captured by scripts/runtime-smoke.sh. Only the orchestrator controls the
// replicas. The collector receives ordinary, read-only source results.
type replicaSample struct {
	ID         string `json:"id"`
	Started    int64  `json:"started_ms"`
	Time       int64  `json:"sample_ms"`
	Memory     int64  `json:"working_set"`
	Available  int64  `json:"host_available"`
	OOMKills   *int   `json:"oom_kill"`
	Increments int    `json:"increments"`
}

const (
	composeHost       = "compose-test"
	composeMetricsRef = "https://metrics.example.test/api/v1/query_range"
	composeLogsRef    = "https://logs.example.test/loki/api/v1/query_range"
)

type replicaExit struct {
	Exit    int64  `json:"exit_ms"`
	Message string `json:"message"`
}

func TestComposeRuntimeLifecycle(t *testing.T) {
	dir := os.Getenv("RELYTHRA_RUNTIME_CAPTURE")
	if dir == "" || strings.TrimSpace(os.Getenv("RELYTHRA_TEST_DATABASE_URL")) == "" {
		t.Fatal("run make runtime-smoke with a PostgreSQL test database")
	}
	target, peer, log := readReplicaCapture(t, dir)

	db := openDiagnosisTestDB(t)
	investigation, service := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	exit := time.UnixMilli(log.Exit).UTC()
	// The fixture uses the isolated Docker hostname as its exact mapping key.
	// Do not infer service membership from an exporter or an arbitrary log ID.
	collect := func(version int, a, b []replicaSample) runtimeconnector.Container {
		t.Helper()
		collector := composeCollector(t, version, a, b, log)
		end := time.UnixMilli(b[len(b)-1].Time).UTC()
		result, err := collector.Query(t.Context(), runtimeconnector.Target{}, runtimeconnector.Request{
			Runtime: datasource.RuntimeDockerCompose, Service: "checkout-api", Environment: "prod", HostID: composeHost,
			Start: time.UnixMilli(a[0].Time).UTC(), End: end, Step: 5 * time.Second, MappingVersion: version,
			ContainerMappings: []datasource.RuntimeContainerMapping{
				{HostID: composeHost, CgroupID: a[0].ID, ReadinessBinding: &datasource.ReadinessBinding{Container: "target", Release: "test"}},
				{HostID: composeHost, CgroupID: b[0].ID, ReadinessBinding: &datasource.ReadinessBinding{Container: "peer", Release: "test"}},
			},
		})
		if err != nil || len(result.Containers) != 2 || len(result.Hosts) != 1 || len(result.Hosts[0].MemoryAvailable.Samples) != len(b) {
			t.Fatalf("incomplete host or replica observations: %v", err)
		}
		c, p := result.Containers[0], result.Containers[1]
		if c.ReadinessBinding != nil && c.ReadinessBinding.Container == "peer" {
			c, p = p, c
		}
		if c.ReadinessBinding == nil || p.ReadinessBinding == nil || c.ReadinessBinding.Container != "target" || p.ReadinessBinding.Container != "peer" ||
			!slices.Equal(c.PeerContainerIDs, []string{p.ID}) || !slices.Equal(p.PeerContainerIDs, []string{c.ID}) || p.InstanceID == "" ||
			len(c.Memory.Samples) != len(a) || len(p.Memory.Samples) != len(b) {
			t.Fatal("lost explicit peer or memory evidence")
		}
		for i := range a {
			if c.Memory.Samples[i].Value != float64(a[i].Memory) || p.Memory.Samples[i].Value != float64(b[i].Memory) ||
				result.Hosts[0].MemoryAvailable.Samples[i].Value != float64(b[i].Available) {
				t.Fatal("merged or swapped replica measurements")
			}
		}
		if version == 1 && (c.InstanceID != "" || !slices.Contains(result.Gaps, "container_incarnation_ambiguous") ||
			len(result.Events) != 1 || result.Events[0].ContainerID != c.ID || !result.Events[0].Timestamp.Equal(exit) ||
			result.Events[0].Classification != "unverified_log_match" || result.Events[0].SourceReference != composeLogsRef) {
			t.Fatal("restart must preserve the exit log without assigning the whole window to one incarnation")
		}
		items, _, err := repository.PersistRuntimeEvidence(t.Context(), result, store.RuntimeEvidencePersistenceContext{
			InvestigationID: investigation, ServiceID: service, CollectedAt: end,
		}, filter)
		if err != nil {
			t.Fatal(err)
		}
		if version == 1 {
			var events []runtimeconnector.Event
			for _, item := range items {
				if item.RawReference == composeLogsRef {
					var summary struct {
						Events []runtimeconnector.Event `json:"events"`
					}
					if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
						t.Fatal(err)
					}
					events = append(events, summary.Events...)
				}
			}
			if len(events) != 1 || events[0].ContainerID != c.ID || !events[0].Timestamp.Equal(exit) {
				t.Fatal("lost the exit time or mapped identity in persisted log evidence")
			}
		}
		return c
	}
	old := collect(1, target[:4], peer[:4])
	replacement := collect(2, target[4:], peer[4:])
	if old.ID == replacement.ID || replacement.InstanceID == "" {
		t.Fatal("replacement identity not separated")
	}
	for _, c := range []runtimeconnector.Container{old, replacement} {
		path := "/api/v1/investigations/" + investigation + "/timeline?source_type=RUNTIME&container_id=" + c.ID
		response := serve(NewHandler(repository, discardLogger()), http.MethodGet, path)
		var page struct {
			Data store.InvestigationTimeline `json:"data"`
		}
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &page) != nil || page.Data.HasMore ||
			strings.Contains(response.Body.String(), target[0].ID) || strings.Contains(response.Body.String(), target[4].ID) ||
			strings.Contains(response.Body.String(), peer[0].ID) {
			t.Fatal("timeline unavailable or raw identity exposed")
		}
		found := 0
		for _, item := range page.Data.Items {
			if item.IndependenceGroup == "prometheus:prometheus.runtime.container.memory.v1:v1" {
				found++
				if item.RawReference != composeMetricsRef || !item.ObservedStart.Equal(c.Memory.Samples[0].Timestamp) {
					t.Fatal("timeline crossed the replacement boundary or lost the source")
				}
			}
		}
		if found != 1 {
			t.Fatalf("got %d memory windows, want one", found)
		}
	}
}

func readReplicaCapture(t *testing.T, dir string) (target, peer [5]replicaSample, log replicaExit) {
	t.Helper()
	read := func(file string, dst any) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, file+".json"))
		if err != nil || json.Unmarshal(data, dst) != nil {
			t.Fatalf("missing or malformed %s capture", file)
		}
	}

	for name, samples := range map[string]*[5]replicaSample{"target": &target, "peer": &peer} {
		for i := range samples {
			read(fmt.Sprintf("%s-%d", name, i), &samples[i])
			s := samples[i]
			if s.ID == "" || s.Started <= 0 || s.Started > s.Time || s.Memory <= 0 || s.Available <= 0 ||
				s.OOMKills == nil || *s.OOMKills != 0 || (i > 0 && s.Time <= samples[i-1].Time) {
				t.Fatalf("invalid %s sample %d", name, i)
			}
		}
	}
	// Allow for cgroup accounting noise and the transient loopback probe.
	const margin = 6 << 20
	for i, s := range peer {
		if s.ID != peer[0].ID || s.Started != peer[0].Started || s.Increments != 0 || s.ID == target[i].ID ||
			s.Memory > peer[0].Memory+margin || s.Memory < peer[0].Memory-margin {
			t.Fatalf("peer did not remain a stable control at sample %d", i)
		}
	}
	for i, s := range target[:3] {
		if s.ID != target[0].ID || s.Started != target[0].Started || s.Increments != i ||
			(i > 0 && s.Memory-target[i-1].Memory < margin) {
			t.Fatalf("missing isolated target growth at sample %d", i)
		}
	}

	read("exit", &log)
	if log.Message != "process exiting on SIGTERM" || log.Exit < target[2].Time || log.Exit >= target[3].Started || target[3].ID != target[0].ID ||
		target[4].ID == target[0].ID || target[4].Started <= target[3].Time {
		t.Fatal("invalid exit, restart or replacement sequence")
	}
	for _, s := range target[3:] {
		if s.Increments != 0 || s.Memory > target[0].Memory+margin {
			t.Fatal("target did not return to baseline")
		}
	}
	t.Logf("target bytes %d -> %d -> %d, restarted %d, replacement %d, peer baseline %d",
		target[0].Memory, target[1].Memory, target[2].Memory, target[3].Memory, target[4].Memory, peer[0].Memory)

	return target, peer, log
}

// Adapt the captured fields to the two source interfaces without inventing
// CPU rates, five-minute OOM estimates or a continuous scrape grid.
func composeCollector(t *testing.T, version int, a, b []replicaSample, log replicaExit) *runtimeconnector.Collector {
	t.Helper()
	series := make(map[string][]prometheus.Series)
	add := func(template, id string, rows []replicaSample, value func(replicaSample) float64) {
		s := prometheus.Series{Labels: map[string]string{"host_id": composeHost, "id": id, "instance": "fixture"}}
		for _, row := range rows {
			s.Samples = append(s.Samples, prometheus.Sample{Timestamp: time.UnixMilli(row.Time).UTC(), Value: value(row)})
		}
		series[template] = append(series[template], s)
	}
	for _, rows := range [][]replicaSample{a, b} {
		add("prometheus.runtime.container.memory.v1", rows[0].ID, rows, func(s replicaSample) float64 { return float64(s.Memory) })
		// Model a missing pre-restart start series. Keep all actual
		// memory samples so a single late start cannot relabel them.
		starts := rows
		if version == 1 && rows[0].ID == a[0].ID {
			starts = rows[len(rows)-1:]
		}
		add("prometheus.runtime.container.start_time.v1", rows[0].ID, starts, func(s replicaSample) float64 { return float64(s.Started) / 1000 })
	}
	add("prometheus.runtime.host.memory_available.v1", "", b, func(s replicaSample) float64 { return float64(s.Available) })
	metrics := diagnosisRuntimeMetrics(func(q datasource.NormalizedQuery) prometheus.Result {
		rows := series[q.TemplateID]
		return prometheus.Result{SourceReference: composeMetricsRef, Series: rows, Empty: len(rows) == 0}
	})
	logs := loki.Result{SourceReference: composeLogsRef, Empty: version != 1}
	if version == 1 {
		line := log.Message
		logs.Entries = []loki.Entry{{Timestamp: time.UnixMilli(log.Exit).UTC(), Labels: map[string]string{
			"host_id": composeHost, "cgroup_id": a[0].ID, "service": "checkout-api", "env": "prod",
		}, Line: redact.UntrustedData{Source: "loki", Trust: "untrusted_data", Content: line, OriginalBytes: len(line)}}}
	}

	collector, err := runtimeconnector.NewCollector(metrics, diagnosisRuntimeLogClient{result: logs})
	if err != nil {
		t.Fatal(err)
	}
	return collector
}
