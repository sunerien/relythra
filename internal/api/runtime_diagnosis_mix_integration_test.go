package api

import (
	"context"
	"encoding/json"
	"fmt"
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

func TestDiagnosisFromPersistedMixedRuntimePressureMemoryAndRestartEvidence(t *testing.T) {
	runMixedRuntimeDiagnosis(t, mixedRestart)
}

func TestDiagnosisFromPersistedConcurrentDeployments(t *testing.T) {
	runMixedRuntimeDiagnosis(t, concurrentGrowth)
}

func TestDiagnosisFromPersistedIsolatedRelease(t *testing.T) {
	runMixedRuntimeDiagnosis(t, isolatedGrowth)
}

func TestDiagnosisFromPersistedTimedRelease(t *testing.T) {
	runMixedRuntimeDiagnosis(t, timedRelease)
}

func TestDiagnosisFromPersistedHostControl(t *testing.T) {
	runMixedRuntimeDiagnosis(t, controlledRelease)
}

func TestDiagnosisFromPersistedMemoryControl(t *testing.T) {
	t.Run("verified", func(t *testing.T) { runMixedRuntimeDiagnosis(t, verifiedRelease) })
	t.Run("legacy readiness", func(t *testing.T) { runMixedRuntimeDiagnosis(t, legacyReadiness) })
}

type runtimeScenario int

const (
	mixedRestart runtimeScenario = iota
	concurrentGrowth
	isolatedGrowth
	timedRelease
	controlledRelease
	verifiedRelease
	legacyReadiness
)

func runMixedRuntimeDiagnosis(t *testing.T, scenario runtimeScenario) {
	t.Helper()
	db := openDiagnosisTestDB(t)
	ctx := context.Background()
	investigationID, serviceID := insertDiagnosisFixture(t, db)
	repository := store.NewPostgres(db)
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	completeRuntime := scenario == verifiedRelease || scenario == legacyReadiness
	controlled := scenario == controlledRelease || completeRuntime
	timed := scenario == timedRelease || controlled
	start := time.Date(2026, 11, 24, 5, 0, 0, 0, time.UTC)
	if timed {
		start = start.Add(500 * time.Millisecond)
	}
	end := start.Add(5 * time.Minute)
	if completeRuntime {
		end = start.Add(10 * time.Minute)
	}
	restartAt := start.Add(2*time.Minute + 30*time.Second)
	oldStart, newStart := start.Add(-time.Hour), start.Add(2*time.Minute)
	peerStart := float64(start.Add(-30 * time.Minute).Unix())
	const hostID = "host-mixed-runtime-1"
	const targetCgroup = "/system.slice/docker-checkout-target.scope"
	const peerCgroup = "/system.slice/docker-checkout-peer.scope"
	const prometheusReference = "https://prometheus.example.test/api/v1/query_range"
	const lokiReference = "https://loki.example.test/loki/api/v1/query_range"
	mappings := []datasource.RuntimeContainerMapping{
		{HostID: hostID, CgroupID: targetCgroup, ReadinessBinding: &datasource.ReadinessBinding{Container: "checkout-target-1", Release: "release-43"}},
		{HostID: hostID, CgroupID: peerCgroup, ReadinessBinding: &datasource.ReadinessBinding{Container: "checkout-peer-1", Release: "release-42"}},
	}
	makeSamples := func(values []float64) []prometheus.Sample {
		samples := make([]prometheus.Sample, len(values))
		for index, value := range values {
			samples[index] = prometheus.Sample{Timestamp: start.Add(time.Duration(index+1) * time.Minute), Value: value}
		}
		return samples
	}
	fullSamples := func(values []float64) []prometheus.Sample {
		// Extend steady controls to cover the full OOM lookback after growth.
		for len(values) < int(end.Sub(start)/time.Minute) {
			values = append(values, values[len(values)-1])
		}
		points := makeSamples(values)
		return append([]prometheus.Sample{{Timestamp: start, Value: values[0]}}, points...)
	}
	targetStarts := []prometheus.Sample{
		{Timestamp: start.Add(time.Minute), Value: float64(oldStart.Unix())},
		{Timestamp: end, Value: float64(newStart.Unix())},
	}
	isolated := scenario == isolatedGrowth || timed
	targetMemory := []float64{100, 120, 140, 140, 140}
	if timed {
		targetMemory = []float64{100, 100, 110, 120, 130}
	}
	peerMemory := []float64{200, 200, 200, 200, 200}
	peerReadiness := []float64{1, 1, 0, 1, 1}
	peerOOM := []float64{0, 0, 0, 0, 0.75}
	if scenario != mixedRestart {
		// The release comparison needs an unambiguous container incarnation.
		first := float64(oldStart.Unix())
		if timed {
			// Startup, rollout completion and the first sample share a second.
			first = float64(start.Add(-250*time.Millisecond).UnixMilli()) / 1000
		}
		if completeRuntime {
			first = float64(start.Add(-6 * time.Minute).Unix())
			targetMemory = []float64{100, 100, 110, 120, 130, 140, 150, 160, 170, 180}
		}
		targetStarts = fullSamples([]float64{first, first, first, first, first})
		if scenario == concurrentGrowth {
			peerMemory = []float64{200, 220, 240, 240, 240}
		} else {
			peerReadiness[2] = 1
			peerOOM[4] = 0
		}
	}
	cpu := makeSamples([]float64{0.4, 0.7, 0.95})
	available := fullSamples([]float64{1024, 900, 700, 700, 700})
	load := makeSamples([]float64{1, 2, 4})
	if controlled {
		cpu = fullSamples([]float64{0.4, 0.4, 0.3, 0.3, 0.2})
		available = fullSamples([]float64{1024, 1024, 1050, 1050, 1100})
		load = fullSamples([]float64{0.5, 0.5, 0.5, 0.5, 0.5})
	}
	targetCPU := makeSamples([]float64{0.2, 0.3, 0.4})
	peerCPU := makeSamples([]float64{0.1, 0.1, 0.1})
	targetOOM := makeSamples([]float64{0, 0, 0})
	if completeRuntime {
		targetCPU = fullSamples([]float64{0.2})
		peerCPU = fullSamples([]float64{0.1})
		targetOOM = fullSamples([]float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	}
	logs := loki.Result{
		SourceReference: lokiReference,
		Entries: []loki.Entry{{
			Timestamp: restartAt,
			Labels: map[string]string{
				"cgroup_id": targetCgroup, "host_id": hostID, "service": "checkout-api", "env": "prod",
			},
			Line: redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: "container restarted", OriginalBytes: len("container restarted")},
		}},
	}
	if completeRuntime {
		logs.Entries = nil
		logs.Empty = true
	}
	collector, err := runtimeconnector.NewCollector(
		diagnosisRuntimeMetrics(func(query datasource.NormalizedQuery) prometheus.Result {
			result := prometheus.Result{SourceReference: prometheusReference, Empty: true}
			switch query.TemplateID {
			case "prometheus.runtime.host.cpu.v1":
				result.Empty = false
				result.Series = []prometheus.Series{{Labels: map[string]string{"host_id": hostID, "instance": "node:9100"}, Samples: cpu}}
			case "prometheus.runtime.host.memory_available.v1":
				result.Empty = false
				result.Series = []prometheus.Series{{Labels: map[string]string{"host_id": hostID, "instance": "node:9100"}, Samples: available}}
			case "prometheus.runtime.host.load.v1":
				result.Empty = false
				result.Series = []prometheus.Series{{Labels: map[string]string{"host_id": hostID, "instance": "node:9100"}, Samples: load}}
			case "prometheus.runtime.container.cpu.v1":
				result.Empty = false
				result.Series = []prometheus.Series{
					{Labels: map[string]string{"id": targetCgroup, "host_id": hostID}, Samples: targetCPU},
					{Labels: map[string]string{"id": peerCgroup, "host_id": hostID}, Samples: peerCPU},
				}
			case "prometheus.runtime.container.memory.v1":
				result.Empty = false
				result.Series = []prometheus.Series{
					{Labels: map[string]string{"id": targetCgroup, "host_id": hostID}, Samples: fullSamples(targetMemory)},
					{Labels: map[string]string{"id": peerCgroup, "host_id": hostID}, Samples: fullSamples(peerMemory)},
				}
			case "prometheus.runtime.container.oom_events.v1":
				result.Empty = false
				result.Series = []prometheus.Series{
					{Labels: map[string]string{"id": targetCgroup, "host_id": hostID}, Samples: targetOOM},
					{Labels: map[string]string{"id": peerCgroup, "host_id": hostID}, Samples: fullSamples(peerOOM)},
				}
			case "prometheus.runtime.container.start_time.v1":
				result.Empty = false
				result.Series = []prometheus.Series{
					{Labels: map[string]string{"id": targetCgroup, "host_id": hostID}, Samples: targetStarts},
					{Labels: map[string]string{"id": peerCgroup, "host_id": hostID}, Samples: fullSamples([]float64{peerStart, peerStart, peerStart, peerStart, peerStart})},
				}
			}
			if completeRuntime {
				result.TemplateID, result.TemplateVersion = query.TemplateID, query.Version
				result.Start, result.End, result.Step = query.Start, query.End, query.Step
				result.Service, result.Environment, result.QueryType = query.Service, query.Environment, datasource.QueryTypeRange
				result.HostScrapesChecked = query.Service == "host"
				result.ContainerScrapesChecked = query.Service == "runtime" && query.TemplateID != "prometheus.runtime.container.cpu.v1"
				if result.ContainerScrapesChecked {
					for _, series := range result.Series {
						series.Labels["instance"] = "private-cadvisor:8080"
					}
				}
			}
			return result
		}), diagnosisRuntimeLogClient{result: logs},
	)
	if err != nil {
		t.Fatal(err)
	}
	runtimeResult, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
		Runtime: datasource.RuntimeDockerCompose, Service: "checkout-api", Environment: "prod", HostID: hostID,
		MappingVersion: 9, Start: start, End: end, Step: time.Minute, ContainerMappings: mappings,
	})
	if err != nil {
		t.Fatalf("collect mixed Runtime evidence: %v", err)
	}
	if completeRuntime && (!runtimeResult.CompleteContainerGrid(end) || !runtimeResult.CompleteHostGrid(end)) {
		t.Fatalf("incomplete control grids: %v", runtimeResult.Gaps)
	}
	if len(runtimeResult.Containers) != 2 || len(runtimeResult.Events) != len(logs.Entries) {
		t.Fatalf("collector lost the mapped target, peer, or lifecycle event: %+v", runtimeResult)
	}
	var targetContainerID, peerContainerID string
	for _, container := range runtimeResult.Containers {
		if container.ID == targetCgroup || container.ID == peerCgroup || strings.Contains(container.ID, targetCgroup) || strings.Contains(container.ID, peerCgroup) {
			t.Fatalf("collector exposed raw cgroup identity: %+v", container)
		}
		if len(container.Memory.Samples) == 0 {
			t.Fatalf("collector returned no memory samples: %+v", container)
		}
		if container.Memory.Samples[0].Value == 100 {
			targetContainerID = container.ID
		} else if container.Memory.Samples[0].Value == 200 {
			peerContainerID = container.ID
		}
	}
	if targetContainerID == "" || peerContainerID == "" || targetContainerID == peerContainerID || (!completeRuntime && runtimeResult.Events[0].ContainerID != targetContainerID) {
		t.Fatalf("collector mapped target/peer/restart incorrectly: target=%s peer=%s event=%+v", targetContainerID, peerContainerID, runtimeResult.Events)
	}

	persisted, created, err := repository.PersistRuntimeEvidence(ctx, runtimeResult, store.RuntimeEvidencePersistenceContext{
		InvestigationID: investigationID, ServiceID: serviceID, CollectedAt: end.Add(time.Minute),
	}, filter)
	if err != nil {
		t.Fatalf("persist mixed Runtime evidence: %v", err)
	}
	if len(persisted) != 8 || len(created) != len(persisted) {
		t.Fatalf("persisted Runtime evidence count=%d created=%d, want 8", len(persisted), len(created))
	}
	evidenceIDsByTemplate := make(map[string]string, len(persisted))
	for index, item := range persisted {
		if !created[index] {
			t.Fatalf("Runtime evidence %s was unexpectedly treated as a replay", item.ID)
		}
		var parameters struct {
			TemplateID string `json:"template_id"`
		}
		if err := json.Unmarshal(item.QueryParameters, &parameters); err != nil {
			t.Fatalf("decode Runtime query parameters: %v", err)
		}
		evidenceIDsByTemplate[parameters.TemplateID] = item.ID
	}

	readiness, inserted, err := repository.PersistPrometheusEvidence(ctx, prometheus.Result{
		TemplateID: "prometheus.service.readiness.v1", TemplateVersion: 1,
		Service: "checkout-api", Environment: "prod", QueryType: "range", Unit: "boolean",
		ReadinessScrapesChecked: scenario == verifiedRelease, Query: "fixed readiness query", SourceReference: prometheusReference,
		Start: start, End: end, Step: time.Minute,
		Series: []prometheus.Series{{
			Labels: map[string]string{"project": "diagnosis", "service": "checkout-api", "env": "prod", "runtime_type": "docker-compose",
				"host_id": hostID, "container": "checkout-peer-1", "release": "release-42"},
			Samples: fullSamples(peerReadiness),
		}, {
			Labels: map[string]string{"project": "diagnosis", "service": "checkout-api", "env": "prod", "runtime_type": "docker-compose",
				"host_id": hostID, "container": "checkout-target-1", "release": "release-43"},
			Samples: fullSamples([]float64{1, 1, 1, 1, 1}),
		}},
	}, evidence.PrometheusEvidenceContext{
		InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end.Add(time.Minute),
	}, filter)
	if err != nil || !inserted {
		t.Fatalf("persist readiness: %v, inserted=%v", err, inserted)
	}

	var trafficID, targetDeploymentID string
	if timed {
		traffic, created, err := repository.PersistPrometheusEvidence(ctx, prometheus.Result{
			TemplateID: "prometheus.service.request_rate.v1", TemplateVersion: 1,
			Service: "checkout-api", Environment: "prod", QueryType: "range", Unit: "requests_per_second",
			Query: "fixed request rate query", SourceReference: prometheusReference,
			Start: start, End: end, Step: time.Minute,
			Series: []prometheus.Series{{Labels: map[string]string{"route": "/checkout"}, Samples: fullSamples([]float64{10, 10, 10, 10, 10})}},
		}, evidence.PrometheusEvidenceContext{
			InvestigationID: investigationID, EntityType: "SERVICE", EntityID: serviceID, CollectedAt: end.Add(time.Minute),
		}, filter)
		if err != nil || !created {
			t.Fatalf("persist traffic: %v, created=%v", err, created)
		}
		trafficID = traffic.ID
	}

	var deploymentIDs []string
	if scenario != mixedRestart {
		registration, err := repository.GetInvestigationContext(ctx, investigationID)
		if err != nil {
			t.Fatal(err)
		}
		commits := []string{strings.Repeat("1", 40), strings.Repeat("2", 64)}
		for j, version := range []string{"release-42", "release-43"} {
			finished := start.Add(-time.Duration(2-j) * time.Hour)
			if timed && version == "release-43" {
				finished = start.Add(-time.Millisecond)
				if completeRuntime {
					finished = start.Add(-6*time.Minute + time.Second)
				}
			}
			record, err := store.DeploymentEvidence(ctx, store.DeploymentEvent{
				ID:        fmt.Sprintf("10000000-1111-4111-8111-%012d", j),
				ReleaseID: fmt.Sprintf("20000000-1111-4111-8111-%012d", j),
				ProjectID: registration.Project.ID, ServiceID: serviceID, Environment: "prod",
				Version: version, CommitSHA: commits[j],
				ImageDigest: "sha256:" + strings.Repeat(fmt.Sprint(j+1), 64), InstanceCount: 1,
				SourceSystem: "ci", SourceReference: "https://deploy.example.test/" + version,
				Status: "SUCCEEDED", EventVersion: 1, SourceConsistency: "MATCHED", SourceConflicts: json.RawMessage(`[]`),
				StartedAt: finished.Add(-time.Minute), FinishedAt: &finished,
			}, store.DeploymentEvidenceContext{InvestigationID: investigationID, CollectedAt: end}, filter)
			if err != nil {
				t.Fatal(err)
			}
			item, created, err := repository.PersistEvidence(ctx, record)
			if err != nil || !created {
				t.Fatalf("persist deployment: %v, created=%v", err, created)
			}
			if version == "release-43" {
				targetDeploymentID = item.ID
			}
			deploymentIDs = append(deploymentIDs, item.ID)
		}
		slices.Sort(deploymentIDs)
	}
	response := serve(NewHandler(repository, discardLogger()), http.MethodGet,
		"/api/v1/investigations/"+investigationID+"/diagnosis")
	if response.Code != http.StatusOK {
		t.Fatalf("diagnosis status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data investigationDiagnosis `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	wantCandidates := 3
	if controlled {
		wantCandidates = 1
	} else if isolated {
		wantCandidates = 2
	}
	if envelope.Data.Status != diagnosis.StatusCandidatesFound || len(envelope.Data.Candidates) != wantCandidates {
		t.Fatalf("mixed Runtime candidates = %+v", envelope.Data)
	}
	findCandidate := func(ruleID, entityID string) *diagnosis.Candidate {
		t.Helper()
		for index := range envelope.Data.Candidates {
			candidate := &envelope.Data.Candidates[index]
			if candidate.RuleID == ruleID && candidate.EntityID == entityID {
				return candidate
			}
		}
		return nil
	}
	hostCandidate := findCandidate(diagnosis.RuleHostResourcePressure, hostID)
	expectedHostIDs := []string{
		evidenceIDsByTemplate["prometheus.runtime.host.cpu.v1"],
		evidenceIDsByTemplate["prometheus.runtime.host.memory_available.v1"],
		evidenceIDsByTemplate["prometheus.runtime.host.load.v1"],
	}
	slices.Sort(expectedHostIDs)
	if controlled {
		if hostCandidate != nil {
			t.Fatal("control was also classified as pressure")
		}
	} else {
		if hostCandidate == nil || hostCandidate.EntityType != "HOST" || hostCandidate.Confidence != diagnosis.ConfidenceLow ||
			!slices.Contains(hostCandidate.MissingRequirements, "host_pressure_causality_unproven") {
			t.Fatalf("host pressure candidate exceeded its scope or evidence: %+v", envelope.Data.Candidates)
		}
		if !slices.Equal(hostCandidate.SupportEvidenceIDs, expectedHostIDs) {
			t.Fatalf("host pressure Evidence IDs = %v, want %v", hostCandidate.SupportEvidenceIDs, expectedHostIDs)
		}

	}
	wantControl := controlled && scenario != legacyReadiness
	wantSupport := []string{evidenceIDsByTemplate["prometheus.runtime.container.memory.v1"]}
	controlIDs := []string{evidenceIDsByTemplate["prometheus.runtime.container.start_time.v1"], evidenceIDsByTemplate["prometheus.runtime.container.oom_events.v1"]}
	slices.Sort(controlIDs)
	if isolated {
		if wantControl {
			wantSupport = append(wantSupport, expectedHostIDs...)
		}
		wantSupport = append(wantSupport, controlIDs...)
		if timed {
			wantSupport = append(wantSupport, trafficID)
		}
		wantSupport = append(wantSupport, readiness.ID)
		wantSupport = append(wantSupport, deploymentIDs...)
		slices.Sort(wantSupport)
	}
	wantConfidence := diagnosis.ConfidenceLow
	if scenario == verifiedRelease {
		wantConfidence = diagnosis.ConfidenceHigh
	} else if scenario == legacyReadiness {
		wantConfidence = diagnosis.ConfidenceMedium
	}
	memoryCandidate := findCandidate(diagnosis.RuleContainerMemoryGrowth, targetContainerID)
	if memoryCandidate == nil || memoryCandidate.EntityType != "CONTAINER" || memoryCandidate.Confidence != wantConfidence ||
		!slices.Contains(memoryCandidate.MissingRequirements, "memory_leak_causality_unproven") ||
		!slices.Contains(memoryCandidate.MissingRequirements, "peer_health_not_established") ||
		!slices.Equal(memoryCandidate.SupportEvidenceIDs, wantSupport) ||
		memoryCandidate.PeerComparison == nil || len(memoryCandidate.PeerComparison.Snapshots) != 1 {
		t.Fatalf("want %s with %v, got %+v", wantConfidence, wantSupport, memoryCandidate)
	}
	if completeRuntime {
		sealDiagnosisFixture(t, db, repository, envelope.Data)
		if scenario == verifiedRelease {
			verifyHighReport(t, db, repository, investigationID, diagnosis.ProofFaultMemoryLeak)
		}
		response := serve(NewHandler(repository, discardLogger()), http.MethodGet,
			"/api/v1/investigations/"+investigationID+"/diagnosis/report")
		var report struct {
			Data investigationDiagnosis `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		data := report.Data
		if response.Code != http.StatusOK || len(data.Candidates) != 1 || data.Candidates[0].Confidence != wantConfidence ||
			data.Candidates[0].Proof == nil || !slices.Equal(data.Candidates[0].Proof.SupportEvidenceIDs, wantSupport) ||
			!slices.Equal(data.InputEvidence, envelope.Data.InputEvidence) ||
			!slices.Contains(data.InputEvidence, diagnosis.InputEvidence{EvidenceID: evidenceIDsByTemplate["prometheus.runtime.container.memory.v1"], RuntimeMappingVersion: 9}) {
			t.Fatalf("report lost memory control confidence or mapping version: %s", response.Body)
		}
	}
	peerSnapshot := memoryCandidate.PeerComparison.Snapshots[0]
	cross := peerSnapshot.CrossReleaseGrowth
	if isolated {
		if cross.TargetLabelDeploymentEvidenceID != targetDeploymentID || cross.AllLabelsConcurrent == nil || *cross.AllLabelsConcurrent || !slices.Equal(cross.DeploymentEvidenceIDs, deploymentIDs) ||
			!slices.Equal(cross.ControlMetricEvidenceIDs, controlIDs) || len(memoryCandidate.ContradictEvidenceIDs) != 0 || memoryCandidate.Proof == nil ||
			!slices.Equal(memoryCandidate.Proof.SupportEvidenceIDs, wantSupport) || memoryCandidate.Proof.IndependentSourceGroupCount != 2 ||
			!slices.Contains(memoryCandidate.Proof.Reasons, "growth_observed_on_one_release_label") ||
			slices.Contains(memoryCandidate.Proof.Reasons, "partial_evidence") == completeRuntime {
			t.Fatalf("lost scoped release support: %+v, %+v", cross, memoryCandidate.Proof)
		}
		proof := memoryCandidate.Proof
		if completeRuntime {
			oomIDs := append(slices.Clone(controlIDs), evidenceIDsByTemplate["prometheus.runtime.container.memory.v1"])
			slices.Sort(oomIDs)
			if proof.Confidence != wantConfidence || !slices.Equal(proof.IndependentSourceGroups, []string{"deployment", "prometheus"}) ||
				slices.Contains(proof.Reasons, "memory_control_scrape_timing_unverified") != (scenario == legacyReadiness) ||
				!slices.ContainsFunc(proof.Assessments, func(a diagnosis.ProofAssessment) bool {
					return a.ObligationID == "oom_or_restart_after_growth" && a.Status == diagnosis.ProofStatusSatisfied && slices.Equal(a.EvidenceIDs, oomIDs)
				}) {
				t.Fatalf("unexpected persisted memory proof: %+v", proof)
			}
		}
		if slices.Contains(proof.Reasons, "sampled_host_and_peer_control") != wantControl {
			t.Fatalf("unexpected control reason: %+v", proof)
		}
		if wantControl {
			ids := append(slices.Clone(expectedHostIDs), controlIDs...)
			ids = append(ids, readiness.ID, evidenceIDsByTemplate["prometheus.runtime.container.memory.v1"])
			slices.Sort(ids)
			if !slices.ContainsFunc(proof.Assessments, func(a diagnosis.ProofAssessment) bool {
				return a.ObligationID == "healthy_peer_or_host_comparison" && a.Status == diagnosis.ProofStatusSatisfied && slices.Equal(a.EvidenceIDs, ids)
			}) {
				t.Fatalf("missing host control references: %+v", proof)
			}
		}
		if slices.Contains(proof.Reasons, "growth_after_matched_rollout") != timed {
			t.Fatalf("unexpected timing explanation: %+v", proof)
		}
		if timed {
			wantTiming := []string{targetDeploymentID, readiness.ID, evidenceIDsByTemplate["prometheus.runtime.container.memory.v1"], evidenceIDsByTemplate["prometheus.runtime.container.start_time.v1"]}
			slices.Sort(wantTiming)
			for name, ids := range map[string][]string{"growth_started_after_deployment": wantTiming, "traffic_spike_checked": {trafficID}} {
				if !slices.ContainsFunc(proof.Assessments, func(a diagnosis.ProofAssessment) bool {
					return a.ObligationID == name && a.Status == diagnosis.ProofStatusSatisfied && slices.Equal(a.EvidenceIDs, ids)
				}) {
					t.Fatalf("missing %s evidence: %+v", name, proof)
				}
			}
		}
	}
	if scenario == concurrentGrowth {
		if findCandidate(diagnosis.RuleContainerMemoryGrowth, peerContainerID) == nil {
			t.Fatal("missing peer growth candidate")
		}
		want := append(slices.Clone(deploymentIDs), readiness.ID)
		slices.Sort(want)
		if cross.TargetLabelDeploymentEvidenceID != "" || cross.AllLabelsConcurrent == nil || !*cross.AllLabelsConcurrent || !slices.Equal(cross.DeploymentEvidenceIDs, deploymentIDs) ||
			!slices.Equal(memoryCandidate.ContradictEvidenceIDs, want) || memoryCandidate.Proof == nil ||
			!slices.Contains(memoryCandidate.Proof.Reasons, "concurrent_growth_across_deployed_releases") {
			t.Fatalf("lost deploy counterevidence: %+v, %+v", cross, memoryCandidate.Proof)
		}
	}
	if scenario != mixedRestart {
		for _, private := range []string{targetCgroup, peerCgroup, "private-cadvisor", "node:9100", "release-42", "release-43", "sha256:", strings.Repeat("1", 40), strings.Repeat("2", 64)} {
			if strings.Contains(response.Body.String(), private) {
				t.Fatalf("diagnosis leaked %q", private)
			}
		}
		return
	}
	if cross.AllLabelsConcurrent == nil || *cross.AllLabelsConcurrent || cross.LabelCount != 2 ||
		cross.ReadinessEvidenceID != readiness.ID || cross.Missing != "" || cross.Start != nil || cross.End != nil || len(cross.GrowingContainerIDs) != 0 {
		t.Fatalf("expected two release labels and no shared growth: %+v", cross)
	}
	if len(peerSnapshot.PeerRuntime) != 1 {
		t.Fatalf("expected one observed peer: %+v", peerSnapshot)
	}
	peer := peerSnapshot.PeerRuntime[0]
	control := peer.SampledControl
	if control.Status != "excluded" || control.SameReleaseLabel == nil || *control.SameReleaseLabel ||
		!slices.Equal(control.Exclusions, []string{"not_ready", "positive_oom_window"}) || len(control.Missing) != 0 {
		t.Fatalf("expected both exclusions across distinct release labels: %+v", control)
	}
	if peer.ContainerID != peerContainerID || peer.StartTimeChanged == nil || *peer.StartTimeChanged ||
		peer.ReadyAtAllSamples == nil || *peer.ReadyAtAllSamples || peer.ReadinessEvidenceID != readiness.ID ||
		peer.PositiveOOMWindow == nil || !*peer.PositiveOOMWindow ||
		peer.StartTimeEvidenceID != evidenceIDsByTemplate["prometheus.runtime.container.start_time.v1"] ||
		peer.OOMEvidenceID != evidenceIDsByTemplate["prometheus.runtime.container.oom_events.v1"] {
		t.Fatalf("lost peer runtime context: %+v", peer)
	}
	hostComparison := peerSnapshot.HostMemoryComparison
	if hostComparison == nil || hostComparison.HostID != hostID ||
		hostComparison.EvidenceID != evidenceIDsByTemplate["prometheus.runtime.host.memory_available.v1"] ||
		hostComparison.ConcurrentDecline == nil || !hostComparison.ConcurrentDecline.Start.Equal(start.Add(time.Minute)) ||
		!hostComparison.ConcurrentDecline.End.Equal(start.Add(3*time.Minute)) {
		t.Fatalf("incorrect host comparison from persisted metrics: %+v", hostComparison)
	}
	if peerSnapshot.EvidenceID != evidenceIDsByTemplate["prometheus.runtime.container.memory.v1"] ||
		!peerSnapshot.ObservedStart.Equal(start) || !peerSnapshot.ObservedEnd.Equal(end) ||
		!slices.Contains(peerSnapshot.NoIncreasingTrendContainerIDs, peerContainerID) ||
		!slices.Contains(peerSnapshot.ObservedContainerIDs, peerContainerID) {
		t.Fatalf("peer comparison lost scoped trend evidence: %+v", peerSnapshot)
	}

	restartCandidate := findCandidate(diagnosis.RuleContainerRestartSignal, targetContainerID)
	if restartCandidate == nil || restartCandidate.EntityType != "CONTAINER" || restartCandidate.Confidence != diagnosis.ConfidenceLow ||
		!slices.Contains(restartCandidate.MissingRequirements, "restart_causality_unproven") ||
		!slices.Contains(restartCandidate.MissingRequirements, "lifecycle_log_unverified") {
		t.Fatalf("container restart candidate exceeded its evidence: %+v", envelope.Data.Candidates)
	}
	expectedRestartIDs := []string{
		evidenceIDsByTemplate["prometheus.runtime.container.start_time.v1"],
		evidenceIDsByTemplate["loki.container.restarts.v1"],
	}
	slices.Sort(expectedRestartIDs)
	if !slices.Equal(restartCandidate.SupportEvidenceIDs, expectedRestartIDs) {
		t.Fatalf("restart Evidence IDs = %v, want %v", restartCandidate.SupportEvidenceIDs, expectedRestartIDs)
	}
	for _, private := range []string{prometheusReference, lokiReference, targetCgroup, peerCgroup, "checkout-peer-1", "release-42", "checkout-target-1", "release-43"} {
		if strings.Contains(response.Body.String(), private) {
			t.Fatalf("diagnosis leaked %q", private)
		}
	}
	if strings.Contains(response.Body.String(), `"healthy":true`) {
		t.Fatalf("peer trend was overstated as health: %s", response.Body.String())
	}
}
