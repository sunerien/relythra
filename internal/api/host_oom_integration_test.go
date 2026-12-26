package api

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

func TestDiagnosisPersistedHostOOM(t *testing.T) {
	const host = "checkout-host"
	for _, tc := range []struct {
		name            string
		positive        int
		matched         bool
		scopeStatus     string
		timingReason    string
		logHost         string
		wantConflict    bool
		failedContainer string
		restartLog      string
		wantRestart     bool
		clockDelta      float64
		clockConflict   bool
		aligned         bool
		heap            bool
		freshContainers bool
		addConfig       bool
	}{
		{name: "verified redeployment with competing config", freshContainers: true, positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true, clockDelta: -0.25, aligned: true, failedContainer: "private-target", addConfig: true},
		{name: "verified redeployment", freshContainers: true, positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true, clockDelta: -0.25, aligned: true, failedContainer: "private-target"},
		{name: "verified group", freshContainers: true, positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true, clockDelta: -0.25, aligned: true},
		{name: "verified group single source", freshContainers: true, positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied},
		{name: "verified peer HTTP conflict", freshContainers: true, positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, failedContainer: "private-peer"},
		{name: "aligned clocks", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true, clockDelta: -0.25, aligned: true},
		{name: "aligned HTTP witness", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true, clockDelta: -1, aligned: true, failedContainer: "private-target"},
		{name: "HTTP can shift past OOM", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true, clockDelta: -1.001, failedContainer: "private-target"},
		{name: "peer HTTP conflict", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true, clockDelta: -0.25, failedContainer: "private-peer"},
		{name: "outside alignment budget", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true, clockDelta: 15},
		{name: "heap growth", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true},
		{name: "heap and HTTP share Loki", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, heap: true, failedContainer: "private-target"},
		{name: "slow application clock", heap: true, positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, clockDelta: -300.25, clockConflict: true},
		{name: "app clock within tolerance", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, clockDelta: 300},
		{name: "mapped restart", restartLog: "container restarted", wantRestart: true},
		{name: "negated restart", restartLog: "container restart failed"},
		{name: "after growth", positive: 5, matched: true}, {name: "overlaps growth", positive: 4},
		{name: "target request failed", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, failedContainer: "private-target"},
		{name: "peer request failed", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, failedContainer: "private-peer"},
		{name: "target not ready", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied},
		{name: "all not ready", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusContradicted},
		{name: "before rollout with group failure", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusContradicted, timingReason: "host_pressure_predates_deployment"},
		{name: "after rollout without OOM match", positive: 4, timingReason: "host_pressure_sampled_after_deployment"},
		{name: "touching rollout", positive: 5, matched: true, scopeStatus: diagnosis.ProofStatusSatisfied, timingReason: "host_pressure_overlaps_deployment"},
		{name: "mapped log beyond tolerance", positive: 5, logHost: host, wantConflict: true, timingReason: "host_pressure_predates_deployment"},
		{name: "skew on another host", positive: 5, logHost: "other-host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openDiagnosisTestDB(t)
			id, serviceID := insertDiagnosisFixture(t, db)
			repo := store.NewPostgres(db)
			filter, err := redact.NewFilter()
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			start := time.Date(2026, 12, 15, 0, 0, 0, 500000000, time.UTC)
			end := start.Add(10 * time.Minute)
			const raw = "/system.slice/docker-sensitive.scope"
			const peerRaw = "/system.slice/docker-peer.scope"
			mappings := []datasource.RuntimeContainerMapping{{HostID: host, CgroupID: raw}}
			if tc.scopeStatus != "" {
				mappings[0].ReadinessBinding = &datasource.ReadinessBinding{Container: "private-target", Release: "private-release"}
				mappings = append(mappings, datasource.RuntimeContainerMapping{HostID: host, CgroupID: peerRaw, ReadinessBinding: &datasource.ReadinessBinding{Container: "private-peer", Release: "private-release"}})
			}
			logs := loki.Result{SourceReference: "https://logs.example.test/private-query", Empty: true}
			if tc.restartLog != "" {
				logs.Empty = false
				logs.Entries = []loki.Entry{{
					Timestamp: start.Add(5*time.Minute + 30*time.Second),
					Labels:    map[string]string{"cgroup_id": raw, "host_id": host, "service": "checkout-api", "env": "prod"},
					Line:      redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: tc.restartLog, OriginalBytes: len(tc.restartLog)},
				}}
			}
			if tc.logHost != "" {
				logs.Empty = false
				logs.TimeSkew = true
				logs.Entries = []loki.Entry{{
					Timestamp: end.Add(5*time.Minute + time.Millisecond), OutsideTimeWindow: true,
					Labels: map[string]string{"cgroup_id": raw, "host_id": tc.logHost, "service": "checkout-api", "env": "prod"},
					Line:   redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: "private-restart", OriginalBytes: len("private-restart")},
				}}
				if tc.logHost != host {
					// The remote entry sets the query-wide skew flag. A local
					// entry can be outside the query but still within tolerance.
					logs.Entries = append(logs.Entries, loki.Entry{
						Timestamp: end.Add(time.Minute),
						Labels:    map[string]string{"cgroup_id": raw, "host_id": host, "service": "checkout-api", "env": "prod"},
						Line:      logs.Entries[0].Line,
					})
				}
			}
			collector, err := runtimeconnector.NewCollector(diagnosisRuntimeMetrics(func(q datasource.NormalizedQuery) prometheus.Result {
				labels := map[string]string{"host_id": host, "id": raw}
				if q.Service == "host" {
					labels = map[string]string{"host_id": host, "instance": "node:9100"}
				}
				var points []prometheus.Sample
				for i := 0; i < 6; i++ {
					v := float64(min(i, 2) + 1)
					switch q.TemplateID {
					case "prometheus.runtime.host.memory_available.v1":
						v = 10 - v
					case "prometheus.runtime.container.start_time.v1":
						v = float64(start.Add(-time.Hour).Unix())
						if tc.restartLog != "" && i >= 3 {
							v = float64(start.Add(5 * time.Minute).Unix())
						}
					case "prometheus.runtime.container.oom_events.v1":
						v = 0
						if tc.restartLog == "" && i == tc.positive {
							v = 0.75
						}
					}
					points = append(points, prometheus.Sample{Timestamp: start.Add(time.Duration(i) * q.Step), Value: v})
				}
				series := []prometheus.Series{{Labels: labels, Samples: points}}
				if tc.scopeStatus != "" && q.Service != "host" {
					peer := slices.Clone(points)
					for j := range peer {
						if q.TemplateID == "prometheus.runtime.container.memory.v1" {
							peer[j].Value = 100
						}
						if q.TemplateID == "prometheus.runtime.container.oom_events.v1" {
							peer[j].Value = 0
						}
					}
					series = append(series, prometheus.Series{Labels: map[string]string{"host_id": host, "id": peerRaw}, Samples: peer})
				}
				checked := tc.freshContainers && q.Service == "runtime" && q.TemplateID != "prometheus.runtime.container.cpu.v1"
				if checked {
					for _, s := range series {
						s.Labels["instance"] = "private-cadvisor:8080"
					}
				}
				return prometheus.Result{ContainerScrapesChecked: checked, TemplateID: q.TemplateID, TemplateVersion: q.Version, Service: q.Service, Environment: q.Environment,
					QueryType: datasource.QueryTypeRange, Start: q.Start, End: q.End, Step: q.Step, HostScrapesChecked: q.Service == "host",
					SourceReference: "https://metrics.example.test/private-query", Series: series}
			}), diagnosisRuntimeLogClient{result: logs})
			if err != nil {
				t.Fatal(err)
			}
			batch, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
				Runtime: datasource.RuntimeDockerCompose, Service: "checkout-api", Environment: "prod", HostID: host,
				Start: start, End: end, Step: 2 * time.Minute, MappingVersion: 3,
				ContainerMappings: mappings,
			})
			if err != nil || !batch.Partial || !batch.CompleteHostGrid(end) || batch.CompleteContainerGrid(end) != tc.freshContainers || len(batch.Containers) != len(mappings) {
				t.Fatalf("runtime gaps %v: %v", batch.Gaps, err)
			}
			if tc.logHost != "" && (len(batch.Events) != 1 || batch.Events[0].ContainerID == "" || !batch.Events[0].OutsideTimeWindow ||
				!slices.Contains(batch.Gaps, "container_lifecycle_events_time_skewed") || !slices.Contains(batch.Gaps, "container_lifecycle_events_outside_window")) {
				t.Fatalf("expected mapped out-of-window event and both time flags, gaps %v", batch.Gaps)
			}
			records, _, err := repo.PersistRuntimeEvidence(ctx, batch, store.RuntimeEvidencePersistenceContext{InvestigationID: id, ServiceID: serviceID, CollectedAt: end}, filter)
			if err != nil || len(records) != 8 {
				t.Fatalf("runtime persistence %d: %v", len(records), err)
			}
			var logID string
			var want []string
			for _, item := range records {
				if item.IndependenceGroup == "loki:loki.container.restarts.v1:v1" {
					logID = item.ID
				}
				if tc.wantRestart && (strings.Contains(item.IndependenceGroup, ".runtime.container.memory.") ||
					strings.Contains(item.IndependenceGroup, ".runtime.container.start_time.") || item.ID == logID) {
					want = append(want, item.ID)
				}
				if strings.Contains(item.IndependenceGroup, ".runtime.host.") || tc.matched && strings.Contains(item.IndependenceGroup, ".runtime.container.") && !strings.Contains(item.IndependenceGroup, ".cpu.") {
					want = append(want, item.ID)
				}
			}
			var counter []string
			if tc.wantConflict {
				if logID == "" {
					t.Fatal("missing persisted Loki record")
				}
				counter = []string{logID}
			}
			var clockID string
			if tc.clockDelta != 0 {
				clockID = persistHostClock(t, repo, filter, id, serviceID, host, start, end, tc.clockDelta)
				if tc.clockConflict {
					counter = append(counter, clockID)
				} else if tc.aligned {
					want = append(want, clockID)
				}
			}
			var readinessID string
			if tc.scopeStatus != "" {
				readinessID = persistHostReadiness(t, repo, filter, id, serviceID, host, start, end, tc.scopeStatus == diagnosis.ProofStatusContradicted)
				if tc.clockConflict {
					persistHostRequest(t, repo, filter, id, serviceID, host, "private-target", start, end)
				} else if tc.scopeStatus == diagnosis.ProofStatusSatisfied {
					want = append(want, readinessID)
				} else {
					counter = append(counter, readinessID)
				}
			}
			var requestID string
			groups := 1
			if tc.wantRestart {
				groups = 2
			}
			if tc.failedContainer != "" {
				requestID = persistHostRequest(t, repo, filter, id, serviceID, host, tc.failedContainer, start, end)
				if tc.failedContainer == "private-target" {
					want = append(want, requestID)
					groups = 2
				} else {
					counter = append(counter, requestID)
				}
			}
			var heapID string
			if tc.heap {
				heapID = persistHostHeap(t, repo, filter, id, serviceID, host, start, end)
				if !tc.clockConflict {
					want = append(want, heapID)
					groups = 2
				}
			}
			var deploymentID string
			if tc.timingReason != "" {
				// The selected pressure samples are at minutes 0, 2 and 4.
				rolloutStart := start.Add(4 * time.Minute)
				switch tc.timingReason {
				case "host_pressure_predates_deployment":
					rolloutStart = rolloutStart.Add(time.Millisecond)
				case "host_pressure_sampled_after_deployment":
					rolloutStart = start.Add(-2 * time.Minute)
				}
				deploymentID = persistHostDeployment(t, repo, filter, id, serviceID, rolloutStart, end)
			}
			slices.Sort(want)
			slices.Sort(counter)
			response := serve(NewHandler(repo, discardLogger()), http.MethodGet, "/api/v1/investigations/"+id+"/diagnosis")
			var envelope struct {
				Data investigationDiagnosis `json:"data"`
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil {
				t.Fatalf("diagnosis: %s", response.Body.String())
			}
			for _, secret := range []string{raw, peerRaw, "node:9100", "private-", "container restarted", batch.Containers[0].InstanceID} {
				if secret == "" {
					continue
				}
				if strings.Contains(response.Body.String(), secret) {
					t.Fatalf("private detail %q leaked", secret)
				}
			}
			for _, c := range envelope.Data.Candidates {
				if c.RuleID != diagnosis.RuleHostResourcePressure {
					continue
				}
				confidence := diagnosis.ConfidenceLow
				if tc.freshContainers && groups == 2 {
					confidence = diagnosis.ConfidenceMedium
				}
				if c.Proof == nil || c.Confidence != confidence || c.Proof.Confidence != confidence || c.Proof.IndependentSourceGroupCount != groups ||
					!slices.Equal(c.SupportEvidenceIDs, want) || !slices.Equal(c.Proof.SupportEvidenceIDs, want) ||
					slices.Contains(c.Proof.Reasons, "host_pressure_followed_by_oom_window") != tc.matched {
					t.Fatalf("unexpected host proof %+v, want %v", c.Proof, want)
				}
				if slices.Contains(c.Proof.Reasons, "host_pressure_followed_by_restart_signal") != tc.wantRestart || strings.Contains(response.Body.String(), `"host_restart_signals"`) != tc.wantRestart {
					t.Fatal("wrong restart association")
				}
				if tc.wantRestart {
					if len(c.HostRestartSignals) != 1 || batch.Containers[0].InstanceID != "" {
						t.Fatal("wrong restart count or stable instance")
					}
					signal := c.HostRestartSignals[0]
					if signal.ContainerID != batch.Containers[0].ID || signal.LogEvidenceID != logID ||
						!signal.ReportedStart.Equal(start.Add(5*time.Minute).Truncate(time.Second)) || !signal.LoggedAt.Equal(logs.Entries[0].Timestamp) {
						t.Fatalf("wrong restart signal: %+v", signal)
					}
				}
				if tc.failedContainer != "" {
					failure := c.HostRequestFailure
					mapped := slices.IndexFunc(batch.Containers, func(container runtimeconnector.Container) bool {
						return container.ReadinessBinding != nil && container.ReadinessBinding.Container == tc.failedContainer
					})
					if failure == nil || mapped < 0 || failure.ContainerID != batch.Containers[mapped].ID || failure.Status != 503 || !failure.CompletedAt.Equal(end.Add(-time.Second)) || failure.EvidenceID != requestID {
						t.Fatalf("wrong persisted request failure %+v", failure)
					}
				} else if c.HostRequestFailure != nil {
					t.Fatal("unexpected request failure")
				}
				if tc.heap && !tc.clockConflict {
					growth := c.HostHeapGrowth
					if growth == nil || len(c.HostOOMWindows) != 1 || growth.ContainerID != c.HostOOMWindows[0].ContainerID || growth.EvidenceID != heapID || len(growth.Samples) != 3 {
						t.Fatalf("wrong persisted heap growth %+v", growth)
					}
					for i, sample := range growth.Samples {
						if !sample.ObservedAt.Equal(start.Add(time.Duration(10+110*i)*time.Second)) || sample.HeapObjectsBytes != uint64(1024+i) {
							t.Fatalf("unexpected heap sample %+v", sample)
						}
					}
				} else if c.HostHeapGrowth != nil {
					t.Fatal("unexpected heap support")
				}
				status := diagnosis.ProofStatusMissing
				var clockIDs []string
				if tc.aligned {
					status = diagnosis.ProofStatusSatisfied
					clockIDs = want
					a := c.HostClockAlignment
					if a == nil || a.EvidenceID != clockID || a.SampleCount != 12 || a.InstanceCount != 2 || a.MinDifferenceSeconds != tc.clockDelta || a.MaxDifferenceSeconds != 0.125 {
						t.Fatalf("unexpected persisted clock range %+v", a)
					}
				}
				if strings.Contains(response.Body.String(), `"host_clock_alignment"`) != tc.aligned || slices.Contains(c.Proof.Reasons, "sampled_host_clock_alignment") != tc.aligned {
					t.Fatal("unexpected clock alignment")
				}
				if tc.wantConflict {
					status = diagnosis.ProofStatusContradicted
					clockIDs = []string{logID}
				}
				if tc.clockConflict {
					status = diagnosis.ProofStatusContradicted
					clockIDs = []string{clockID}
					conflict := c.HostClockConflict
					target := slices.IndexFunc(batch.Containers, func(x runtimeconnector.Container) bool {
						return x.ReadinessBinding != nil && x.ReadinessBinding.Container == "private-target"
					})
					if conflict == nil || target < 0 || conflict.ContainerID != batch.Containers[target].ID || conflict.EvidenceID != clockID ||
						conflict.DifferenceSeconds != tc.clockDelta || !conflict.SampledAt.Equal(end) {
						t.Fatalf("wrong clock conflict %+v", conflict)
					}
				} else if c.HostClockConflict != nil {
					t.Fatal("unexpected application clock conflict")
				}
				index := slices.IndexFunc(c.Proof.Assessments, func(a diagnosis.ProofAssessment) bool { return a.ObligationID == "clock_skew_checked" })
				if index < 0 || c.Proof.Assessments[index].Status != status || !slices.Equal(c.Proof.Assessments[index].EvidenceIDs, clockIDs) ||
					!slices.Equal(c.ContradictEvidenceIDs, counter) || !slices.Equal(c.Proof.ContradictEvidenceIDs, counter) ||
					slices.Contains(c.Proof.Reasons, "runtime_log_timestamp_out_of_bounds") != tc.wantConflict {
					t.Fatalf("counterevidence %v, want %v", c.ContradictEvidenceIDs, counter)
				}
				if tc.timingReason != "" {
					if !slices.Contains(c.Proof.Reasons, tc.timingReason) || c.HostDeploymentTiming == nil || c.HostDeploymentTiming.DeploymentEvidenceID != deploymentID ||
						c.TriggerChange != "" {
						t.Fatalf("wrong persisted timing: %+v", c.Proof)
					}
				} else if strings.Contains(response.Body.String(), `"host_deployment_timing"`) {
					t.Fatal("unexpected deployment timing")
				}
				if strings.Contains(response.Body.String(), `"host_oom_windows"`) != tc.matched {
					t.Fatal("wrong window presence")
				}
				if tc.scopeStatus != "" && !tc.clockConflict {
					if !slices.Contains(c.Proof.Reasons, "readiness_scrape_timing_checked") {
						t.Fatal("missing persisted scrape timing")
					}
					comparison := c.HostReadinessComparison
					failed := 1
					if tc.scopeStatus == diagnosis.ProofStatusContradicted {
						failed = 2
					}
					wantAge := 0
					if tc.freshContainers {
						wantAge = 15
					}
					if comparison == nil || !comparison.SameReleaseLabel || comparison.ContainerScrapeMaxAgeSeconds != wantAge ||
						comparison.ScrapeMaxAgeSeconds != 15 || !comparison.SampledAt.Equal(end) ||
						comparison.ReadinessEvidenceID != readinessID || len(comparison.NotReadyContainerIDs) != failed ||
						len(comparison.ReadyContainerIDs) != 2-failed {
						t.Fatalf("unexpected persisted comparison: %+v, counter %v", comparison, c.ContradictEvidenceIDs)
					}
					peerStatus := diagnosis.ProofStatusMissing
					switch {
					case tc.failedContainer == "private-peer":
						peerStatus = diagnosis.ProofStatusContradicted
					case tc.freshContainers:
						peerStatus = diagnosis.ProofStatusSatisfied
					}
					peer := slices.IndexFunc(c.Proof.Assessments, func(a diagnosis.ProofAssessment) bool { return a.ObligationID == "healthy_peer_comparison" })
					if peer < 0 || c.Proof.Assessments[peer].Status != peerStatus ||
						slices.Contains(c.Proof.Reasons, "sampled_host_peer_control") != (peerStatus == diagnosis.ProofStatusSatisfied) ||
						slices.Contains(c.Proof.Reasons, "container_scrape_timing_checked") != tc.freshContainers {
						t.Fatalf("wrong peer assessment: %+v", c.Proof)
					}
					if tc.freshContainers && tc.aligned {
						if len(c.Proof.Assessments) != 6 || !slices.Contains(c.Proof.Reasons, "high_confidence_obligations_missing") {
							t.Fatalf("unexpected proof: %+v", c.Proof)
						}
						for _, a := range c.Proof.Assessments {
							expected := diagnosis.ProofStatusSatisfied
							if a.ObligationID == "stronger_code_alternatives_checked" {
								expected = diagnosis.ProofStatusMissing
							}
							if a.Status != expected {
								t.Fatalf("unexpected persisted assessment: %+v", a)
							}
						}
					}
					var status string
					for _, a := range c.Proof.Assessments {
						if a.ObligationID == "affected_scope_confirmed" {
							status = a.Status
						}
					}
					if status != tc.scopeStatus {
						t.Fatalf("scope %q, want %q", status, tc.scopeStatus)
					}
				} else if c.HostReadinessComparison != nil {
					t.Fatal("unexpected comparison without readiness")
				}
				if tc.matched {
					target := slices.IndexFunc(batch.Containers, func(container runtimeconnector.Container) bool { return container.Memory.Samples[0].Value == 1 })
					if target < 0 || len(c.HostOOMWindows) != 1 || c.HostOOMWindows[0].ContainerID != batch.Containers[target].ID ||
						!c.HostOOMWindows[0].StartExclusive.Equal(end.Add(-5*time.Minute)) || !c.HostOOMWindows[0].EndInclusive.Equal(end) {
						t.Fatalf("wrong persisted interval: %+v", c.HostOOMWindows)
					}
				}
				if tc.freshContainers && tc.aligned {
					checkHostRedeployment(t, db, repo, filter, id, serviceID, start, end, c, tc.failedContainer == "private-target", tc.addConfig)
				}
				return
			}
			t.Fatal("host candidate missing")
		})
	}
}

func persistHostHeap(t *testing.T, repo *store.Postgres, filter *redact.Filter, id, serviceID, host string, start, end time.Time) string {
	t.Helper()
	labels := map[string]string{"project": "diagnosis", "service": "checkout-api", "env": "prod", "host": host, "runtime_type": "docker-compose", "container": "private-target", "release": "private-release"}
	page := loki.Result{TemplateID: "loki.service.heap_samples.v1", TemplateVersion: 1, FirstPage: true, Direction: "backward", Limit: 20, Query: "fixed heap query", SourceReference: "https://logs.example.test/private-heap", Start: start, End: end}
	for i := 2; i >= 0; i-- {
		at := start.Add(time.Duration(10+110*i) * time.Second)
		fields := map[string]any{"time": at, "msg": "heap sample", "observer_started_at": start.Add(-time.Minute), "heap_objects_bytes": 1024 + i}
		for key, value := range labels {
			fields[key] = value
		}
		line, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		page.Entries = append(page.Entries, loki.Entry{Timestamp: at, Labels: labels, Line: redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: string(line), OriginalBytes: len(line)}})
	}
	record, created, err := repo.PersistLokiEvidence(context.Background(), page, evidence.LokiEvidenceContext{InvestigationID: id, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter)
	if err != nil || !created {
		t.Fatalf("persist heap: %v", err)
	}
	return record.ID
}

func persistHostRequest(t *testing.T, repo *store.Postgres, filter *redact.Filter, id, serviceID, host, container string, start, end time.Time) string {
	t.Helper()
	at := end.Add(-time.Second)
	labels := map[string]string{"project": "diagnosis", "service": "checkout-api", "env": "prod", "host": host, "runtime_type": "docker-compose", "container": container, "release": "private-release"}
	fields := map[string]any{"time": at, "msg": "request completed", "duration_ms": 230, "route": "/stock", "status": 503}
	for key, value := range labels {
		fields[key] = value
	}
	line, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	page := loki.Result{TemplateID: "loki.service.slow_queries.v1", TemplateVersion: 1, FirstPage: true, Direction: "backward", Limit: 20,
		Query: "fixed duration query", SourceReference: "https://logs.example.test/private-request", Start: start, End: end,
		Entries: []loki.Entry{{Timestamp: at, Labels: labels, Line: redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: string(line), OriginalBytes: len(line)}}}}
	record, created, err := repo.PersistLokiEvidence(context.Background(), page, evidence.LokiEvidenceContext{InvestigationID: id, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter)
	if err != nil || !created {
		t.Fatalf("persist request: %v", err)
	}
	return record.ID
}

func persistHostDeployment(t *testing.T, repo *store.Postgres, filter *redact.Filter, id, serviceID string, rolloutStart, end time.Time) string {
	t.Helper()
	ctx := context.Background()
	finished := rolloutStart.Add(time.Minute)
	registration, err := repo.GetInvestigationContext(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	record, err := store.DeploymentEvidence(ctx, store.DeploymentEvent{
		ID: "99999999-9999-4999-8999-999999999999", ProjectID: registration.Project.ID, ServiceID: serviceID,
		ReleaseID: "11111111-1111-4111-8111-111111111112", Environment: "prod",
		SourceSystem: "ci", SourceReference: "https://deploy.example.test/private-release", SourceConsistency: "MATCHED", SourceConflicts: json.RawMessage(`[]`),
		Status: "SUCCEEDED", EventVersion: 1, StartedAt: rolloutStart, FinishedAt: &finished,
	}, store.DeploymentEvidenceContext{InvestigationID: id, CollectedAt: end}, filter)
	if err != nil {
		t.Fatal(err)
	}
	deployment, created, err := repo.PersistEvidence(ctx, record)
	if err != nil || !created {
		t.Fatalf("persist deployment: %v", err)
	}
	return deployment.ID
}

func persistHostClock(t *testing.T, repo *store.Postgres, filter *redact.Filter, id, serviceID, host string, start, end time.Time, delta float64) string {
	t.Helper()
	metric := prometheus.Result{TemplateID: "prometheus.service.clock_difference.v1", TemplateVersion: 1, Service: "checkout-api", Environment: "prod", QueryType: "range", Unit: "seconds",
		Query: "fixed clock query", SourceReference: "https://metrics.example.test/private-query", Start: start, End: end, Step: 2 * time.Minute}
	series := prometheus.Series{Labels: map[string]string{"project": "diagnosis", "service": "checkout-api", "env": "prod", "runtime_type": "docker-compose", "host_id": host, "container": "private-target", "release": "private-release"}}
	for at := start; !at.After(end); at = at.Add(metric.Step) {
		value := 0.125
		if at.Equal(end) {
			value = delta
		}
		series.Samples = append(series.Samples, prometheus.Sample{Timestamp: at, Value: value})
	}
	peer := series
	peer.Labels = maps.Clone(series.Labels)
	peer.Labels["container"] = "private-peer"
	peer.Samples = slices.Clone(series.Samples)
	peer.Samples[len(peer.Samples)-1].Value = 0
	metric.Series = []prometheus.Series{series, peer}
	record, created, err := repo.PersistPrometheusEvidence(context.Background(), metric, evidence.PrometheusEvidenceContext{InvestigationID: id, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter)
	if err != nil || !created {
		t.Fatalf("persist application clock: %v", err)
	}
	return record.ID
}

func persistHostReadiness(t *testing.T, repo *store.Postgres, filter *redact.Filter, id, serviceID, host string, start, end time.Time, uniform bool) string {
	t.Helper()
	metric := prometheus.Result{TemplateID: "prometheus.service.readiness.v1", TemplateVersion: 1, Service: "checkout-api", Environment: "prod", QueryType: "range", Unit: "boolean",
		ReadinessScrapesChecked: true, Query: "fixed readiness query", SourceReference: "https://metrics.example.test/private-query", Start: start, End: end, Step: 2 * time.Minute}
	// Readiness is queried service-wide, while Runtime maps just one host.
	for _, instance := range []struct{ host, name string }{
		{host, "private-peer"}, {host, "private-target"}, {"other-host", "private-peer"},
	} {
		series := prometheus.Series{Labels: map[string]string{"project": "diagnosis", "service": "checkout-api", "env": "prod", "runtime_type": "docker-compose", "host_id": instance.host, "container": instance.name, "release": "private-release"}}
		for at := start; !at.After(end); at = at.Add(metric.Step) {
			value := 1.0
			if at.Equal(end) && instance.host == host && (uniform || instance.name == "private-target") {
				value = 0
			}
			series.Samples = append(series.Samples, prometheus.Sample{Timestamp: at, Value: value})
		}
		metric.Series = append(metric.Series, series)
	}
	record, created, err := repo.PersistPrometheusEvidence(context.Background(), metric, evidence.PrometheusEvidenceContext{InvestigationID: id, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end}, filter)
	if err != nil || !created {
		t.Fatalf("persist readiness: %v", err)
	}
	return record.ID
}
