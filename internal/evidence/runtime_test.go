package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/security/redact"
)

func runtimeObservation() (runtimeconnector.Result, RuntimeEvidenceContext) {
	start := time.Date(2026, 11, 10, 1, 0, 0, 0, time.UTC)
	measurement := func(value float64) runtimeconnector.Measurement {
		return runtimeconnector.Measurement{
			Samples:         []prometheus.Sample{{Timestamp: start.Add(time.Minute), Value: value}},
			SourceReference: "https://prometheus.example.test/api/v1/query_range", Delay: time.Minute,
		}
	}
	started := start.Add(-time.Hour)
	return runtimeconnector.Result{
		Runtime: datasource.RuntimeDockerCompose, Service: "checkout", Environment: "demo", HostID: "host-1",
		Start: start, End: start.Add(5 * time.Minute), Duration: time.Second,
		Hosts:      []runtimeconnector.Host{{HostID: "host-1", Instance: "node:9100", CPU: measurement(0.4), MemoryAvailable: measurement(2048), Load: measurement(1)}},
		Containers: []runtimeconnector.Container{{ID: "opaque-cgroup", InstanceID: "opaque-incarnation", HostID: "host-1", MappingStatus: "raw_cgroup_only", StartTime: &started, StartEvidence: measurement(float64(started.Unix())), CPU: measurement(0.1), Memory: measurement(1024), OOMEvents: measurement(0), State: "observed", PeerContainerIDs: []string{}}},
		Events:     []runtimeconnector.Event{{Timestamp: start.Add(2 * time.Minute), Classification: "unverified_log_match", SourceReference: "https://loki.example.test/loki/api/v1/query_range", Line: redact.UntrustedData{Trust: "untrusted_data", Source: "loki", Content: "restart requested", OriginalBytes: 17}}},
		Gaps:       []string{"container_service_mapping_unavailable", "healthy_peer_evidence_unavailable", "exporter_scrape_freshness_unavailable", "container_lifecycle_events_unverified"}, Partial: true,
	}, RuntimeEvidenceContext{InvestigationID: investigationID, ToolCallID: "55555555-5555-4555-8555-555555555555", CollectedAt: start.Add(6 * time.Minute)}
}

type mappedPeerMetricsFixture struct {
	observedAt time.Time
}

func (fixture mappedPeerMetricsFixture) Query(_ context.Context, _ prometheus.Target, query datasource.NormalizedQuery) (prometheus.Result, error) {
	series := []prometheus.Series{}
	switch query.TemplateID {
	case "prometheus.runtime.host.cpu.v1":
		series = []prometheus.Series{{Labels: map[string]string{"host_id": "host-1"}, Samples: []prometheus.Sample{{Timestamp: fixture.observedAt, Value: 0.4}}}}
	case "prometheus.runtime.host.memory_available.v1":
		series = []prometheus.Series{{Labels: map[string]string{"host_id": "host-1"}, Samples: []prometheus.Sample{{Timestamp: fixture.observedAt, Value: 2048}}}}
	case "prometheus.runtime.host.load.v1":
		series = []prometheus.Series{{Labels: map[string]string{"host_id": "host-1"}, Samples: []prometheus.Sample{{Timestamp: fixture.observedAt, Value: 1}}}}
	case "prometheus.runtime.container.cpu.v1":
		series = []prometheus.Series{{Labels: map[string]string{"id": "cgroup-observed", "host_id": "host-1"}, Samples: []prometheus.Sample{{Timestamp: fixture.observedAt, Value: 0.1}}}}
	case "prometheus.runtime.container.memory.v1":
		series = []prometheus.Series{{Labels: map[string]string{"id": "cgroup-observed", "host_id": "host-1"}, Samples: []prometheus.Sample{{Timestamp: fixture.observedAt, Value: 1024}}}}
	}
	return prometheus.Result{TemplateID: query.TemplateID, SourceReference: "https://prometheus.example.test/query", Series: series}, nil
}

type mappedPeerLogsFixture struct{}

func (mappedPeerLogsFixture) Query(_ context.Context, _ loki.Target, query datasource.NormalizedQuery) (loki.Result, error) {
	return loki.Result{TemplateID: query.TemplateID, SourceReference: "https://loki.example.test/query", Entries: []loki.Entry{}, Empty: true}, nil
}

func TestFromRuntimeResultAcceptsMixedObservedAndMissingMappedContainers(t *testing.T) {
	start := time.Date(2026, 11, 10, 1, 0, 0, 0, time.UTC)
	collector, err := runtimeconnector.NewCollector(mappedPeerMetricsFixture{observedAt: start.Add(time.Minute)}, mappedPeerLogsFixture{})
	if err != nil {
		t.Fatal(err)
	}
	var mappings []datasource.RuntimeContainerMapping
	if err := json.Unmarshal([]byte(`[
        {"host_id":"host-1","cgroup_id":"cgroup-observed","readiness_binding":{"container":"checkout-1","release":"v1"}},
        {"host_id":"host-1","cgroup_id":"cgroup-missing","readiness_binding":{"container":"checkout-2","release":"v1"}},
        {"host_id":"host-2","cgroup_id":"cgroup-observed","readiness_binding":{"container":"checkout-3","release":"v2"}}
    ]`), &mappings); err != nil {
		t.Fatal(err)
	}
	request := runtimeconnector.Request{
		Runtime: datasource.RuntimeDockerCompose, Service: "checkout", Environment: "demo", HostID: "host-1", MappingVersion: 3,
		ContainerMappings: mappings,
		Start:             start, End: start.Add(5 * time.Minute), Step: time.Minute,
	}
	result, err := collector.Query(context.Background(), runtimeconnector.Target{}, request)
	if err != nil {
		t.Fatalf("runtime Query: %v", err)
	}
	if len(result.Containers) != 2 {
		t.Fatalf("containers=%+v, want observed and mapped-missing identities", result.Containers)
	}
	// A mapping edit must not mutate a result waiting for persistence.
	mappings[0].ReadinessBinding.Release = "v2"
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	meta := RuntimeEvidenceContext{InvestigationID: investigationID, ToolCallID: "55555555-5555-4555-8555-555555555555", CollectedAt: start.Add(6 * time.Minute)}
	records, err := FromRuntimeResult(context.Background(), result, meta, filter)
	if err != nil || len(records) != 8 {
		t.Fatalf("FromRuntimeResult returned %d records, error %v; mapped peers: %+v", len(records), err, result.Containers)
	}
	for index, record := range records {
		var parameters map[string]any
		if err := json.Unmarshal(record.QueryParameters, &parameters); err != nil {
			t.Fatal(err)
		}
		if parameters["template_id"] == "prometheus.runtime.container.memory.v1" {
			var summary runtimeValueSummary
			if err := json.Unmarshal(record.ValueSummary, &summary); err != nil {
				t.Fatal(err)
			}
			if len(summary.Measurements) != 2 {
				t.Fatalf("missing peer measurement: %s", record.ValueSummary)
			}
			want := datasource.ReadinessBinding{Container: "checkout-1", Release: "v1"}
			for _, obs := range summary.Measurements {
				if obs.Measurement.Empty {
					if obs.ReadinessBinding != nil {
						t.Fatal("bound missing telemetry")
					}
				} else if obs.ReadinessBinding == nil || *obs.ReadinessBinding != want {
					t.Fatalf("lost observed binding for this host: %s", record.ValueSummary)
				}
			}
		} else if strings.Contains(string(record.ValueSummary), `"readiness_binding"`) {
			t.Fatalf("binding leaked to unrelated template: %s", record.QueryParameters)
		}
		if index < 7 && parameters["step"] != "1m0s" {
			t.Fatalf("collector step lost during normalization: %s", record.QueryParameters)
		}
		if index == 7 && parameters["step"] != nil {
			t.Fatalf("log Evidence carries a metric step: %s", record.QueryParameters)
		}
	}
}

var expectedRuntimeTemplates = []string{
	"prometheus.runtime.host.cpu.v1", "prometheus.runtime.host.memory_available.v1", "prometheus.runtime.host.load.v1",
	"prometheus.runtime.container.cpu.v1", "prometheus.runtime.container.memory.v1", "prometheus.runtime.container.oom_events.v1", "prometheus.runtime.container.start_time.v1", "loki.container.restarts.v1",
}

func TestFromRuntimeBoundsMappedPeerMetadataAtCollectorEntityLimit(t *testing.T) {
	result, metadata := runtimeObservation()
	result.Events = nil
	result.Gaps = nil
	result.Partial = false
	result.MappingVersion = 1
	result.Containers = make([]runtimeconnector.Container, runtimeconnector.MaxMappedPeerEntities)
	peerIDs := make([]string, len(result.Containers))
	for index := range peerIDs {
		peerIDs[index] = fmt.Sprintf("%064x", index+1)
	}
	for index := range result.Containers {
		samples := make([]prometheus.Sample, 61)
		for sampleIndex := range samples {
			samples[sampleIndex] = prometheus.Sample{
				Timestamp: result.Start.Add(time.Duration(sampleIndex) * 5 * time.Second),
				Value:     float64(64*1024*1024 + sampleIndex*1024*1024),
			}
		}
		peers := make([]string, 0, len(peerIDs)-1)
		for peerIndex, peerID := range peerIDs {
			if peerIndex != index {
				peers = append(peers, peerID)
			}
		}
		result.Containers[index] = runtimeconnector.Container{
			ID: peerIDs[index], InstanceID: fmt.Sprintf("instance-%02d", index), HostID: result.HostID,
			Service: result.Service, MappingStatus: "explicit_mapping", MappingVersion: result.MappingVersion,
			State: "observed", CPU: runtimeconnector.Measurement{Empty: true},
			Memory:    runtimeconnector.Measurement{Samples: samples, SourceReference: "https://prometheus.example.test/api/v1/query_range"},
			OOMEvents: runtimeconnector.Measurement{Empty: true}, StartEvidence: runtimeconnector.Measurement{Empty: true},
			PeerContainerIDs: peers,
		}
	}
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, metadata, filter)
	if err != nil {
		t.Fatalf("FromRuntimeResult: %v", err)
	}
	for _, record := range records {
		if err := Validate(record); err != nil {
			t.Fatalf("Validate %s: %v", record.IndependenceGroup, err)
		}
		if len(record.ValueSummary) > maxJSONBytes {
			t.Fatalf("Evidence payload is %d bytes, exceeds %d", len(record.ValueSummary), maxJSONBytes)
		}
		if !strings.Contains(record.IndependenceGroup, "prometheus.runtime.container.memory.v1") {
			continue
		}
		var summary runtimeValueSummary
		if err := json.Unmarshal(record.ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		if len(summary.Measurements) != runtimeconnector.MaxMappedPeerEntities {
			t.Fatalf("mapped measurements = %d, want %d", len(summary.Measurements), runtimeconnector.MaxMappedPeerEntities)
		}
		for _, observation := range summary.Measurements {
			if len(observation.PeerContainerIDs) != runtimeconnector.MaxMappedPeerEntities-1 {
				t.Fatalf("container %s has %d peers, want %d", observation.EntityID, len(observation.PeerContainerIDs), runtimeconnector.MaxMappedPeerEntities-1)
			}
		}
		return
	}
	t.Fatal("mapped container memory Evidence is missing")
}

func TestFromRuntimeBoundsExpandedContainerSamplesToEvidenceBudget(t *testing.T) {
	result, metadata := runtimeObservation()
	result.Events = nil
	result.Gaps = nil
	result.Partial = false
	result.Containers = make([]runtimeconnector.Container, 46)
	for index := range result.Containers {
		samples := make([]prometheus.Sample, 61)
		for sampleIndex := range samples {
			samples[sampleIndex] = prometheus.Sample{
				Timestamp: result.Start.Add(time.Duration(sampleIndex) * 5 * time.Second),
				Value:     float64(64*1024*1024 + sampleIndex*1024*1024),
			}
		}
		result.Containers[index] = runtimeconnector.Container{
			ID: fmt.Sprintf("raw-cgroup-%02d", index), InstanceID: fmt.Sprintf("opaque-instance-%02d", index),
			HostID: result.HostID, MappingStatus: "raw_cgroup_only", State: "observed",
			CPU:       runtimeconnector.Measurement{Empty: true},
			Memory:    runtimeconnector.Measurement{Samples: samples, SourceReference: "https://prometheus.example.test/api/v1/query_range"},
			OOMEvents: runtimeconnector.Measurement{Empty: true}, StartEvidence: runtimeconnector.Measurement{Empty: true},
			PeerContainerIDs: []string{},
		}
	}
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, metadata, filter)
	if err != nil {
		t.Fatalf("FromRuntimeResult: %v", err)
	}
	for _, record := range records {
		if err := Validate(record); err != nil {
			t.Fatalf("Validate %s: %v", record.IndependenceGroup, err)
		}
		if len(record.ValueSummary) > maxJSONBytes {
			t.Fatalf("Evidence payload is %d bytes, exceeds %d", len(record.ValueSummary), maxJSONBytes)
		}
		if !strings.Contains(string(record.ValueSummary), "runtime_evidence_payload_truncated") {
			continue
		}
		if record.Completeness != CompletenessPartial {
			t.Fatalf("truncated Evidence completeness = %s, want PARTIAL", record.Completeness)
		}
		var summary runtimeValueSummary
		if err := json.Unmarshal(record.ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		if !summary.Partial || len(summary.Gaps) == 0 {
			t.Fatalf("truncated summary lacks partial marker: %+v", summary)
		}
		if len(summary.Measurements) != 46 || len(summary.Measurements[0].Measurement.Samples) < 2 {
			t.Fatalf("truncation lost entities or endpoints: %d measurements, first samples=%d", len(summary.Measurements), len(summary.Measurements[0].Measurement.Samples))
		}
		samples := summary.Measurements[0].Measurement.Samples
		if samples[0].Value != 64*1024*1024 || samples[len(samples)-1].Value != 124*1024*1024 {
			t.Fatalf("truncation did not preserve first and last samples: first=%v last=%v", samples[0].Value, samples[len(samples)-1].Value)
		}
		return
	}
	t.Fatal("expanded container memory evidence was not marked as truncated")
}

func runtimeSourceReferenceFixture(t *testing.T, template string) string {
	t.Helper()
	data, err := os.ReadFile("../../test/fixtures/runtime-source-references.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		TemplateID      string `json:"template_id"`
		SourceReference string `json:"source_reference"`
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures {
		if fixture.TemplateID == template && fixture.SourceReference != "" {
			return fixture.SourceReference
		}
	}
	t.Fatalf("source URL fixture missing for %s", template)
	return ""
}

func rawCgroupBudgetObservation(t *testing.T) (runtimeconnector.Result, RuntimeEvidenceContext) {
	t.Helper()
	result, metadata := runtimeObservation()
	result.Events = nil
	result.Gaps = nil
	result.Partial = false
	result.Containers = make([]runtimeconnector.Container, runtimeconnector.MaxSeries)
	reference := runtimeSourceReferenceFixture(t, "prometheus.runtime.container.memory.v1")
	for index := range result.Containers {
		id := fmt.Sprintf("%064x", index+1)
		result.Containers[index] = runtimeconnector.Container{
			ID: id, InstanceID: fmt.Sprintf("%064x", index+1), HostID: result.HostID, LastObservedAt: &result.End,
			MappingStatus: "raw_cgroup_only", State: "observed",
			CPU: runtimeconnector.Measurement{Empty: true},
			Memory: runtimeconnector.Measurement{SourceReference: reference, Samples: []prometheus.Sample{
				{Timestamp: result.Start, Value: 64 * 1024 * 1024},
				{Timestamp: result.End, Value: 80 * 1024 * 1024},
			}},
			OOMEvents: runtimeconnector.Measurement{Empty: true}, StartEvidence: runtimeconnector.Measurement{Empty: true},
			PeerContainerIDs: []string{},
		}
	}

	return result, metadata
}

// Run the fixed demo through the collector so the capacity check includes
// real opaque entity and incarnation IDs, not arbitrary raw ID lengths.
type demoCapacityMetrics struct {
	count     int
	reference string
}

func (fixture demoCapacityMetrics) Query(_ context.Context, _ prometheus.Target, query datasource.NormalizedQuery) (prometheus.Result, error) {
	result := prometheus.Result{TemplateID: query.TemplateID, SourceReference: fixture.reference}
	var samples []prometheus.Sample
	switch query.TemplateID {
	case "prometheus.runtime.container.memory.v1":
		samples = []prometheus.Sample{
			{Timestamp: query.Start.Add(time.Nanosecond), Value: math.MaxFloat64 / 2},
			{Timestamp: query.Start.Add(query.Step), Value: 64 * 1024 * 1024},
			{Timestamp: query.End.Add(-time.Minute - time.Nanosecond), Value: math.MaxFloat64},
		}
	case "prometheus.runtime.container.start_time.v1":
		samples = []prometheus.Sample{{Timestamp: query.Start, Value: float64(query.Start.Add(-time.Hour).Unix())}}
	case "prometheus.runtime.container.cpu.v1":
		samples = []prometheus.Sample{{Timestamp: query.End.Add(-time.Nanosecond), Value: 0.1}}
	default:
		result.Empty = true
		return result, nil
	}
	for i := 0; i < fixture.count; i++ {
		result.Series = append(result.Series, prometheus.Series{
			Labels:  map[string]string{"id": fmt.Sprintf("/system.slice/docker-%064x.scope", i+1), "host_id": "demo-host", "mapping_status": "raw_cgroup_only"},
			Samples: samples,
		})
	}
	return result, nil
}

// The smoke uses this same limit before injection. Exercise the real serializer
// with conservative demo metadata so every candidate remains available for the
// persisted growth assertion, regardless of canonical entity order.
func TestDemoMemoryCapacityRetainsEveryRawCgroup(t *testing.T) {
	data, err := os.ReadFile("../../test/fixtures/runtime-demo-memory-capacity.json")
	if err != nil {
		t.Fatal(err)
	}
	var capacity struct {
		MaxRawCgroups           int `json:"max_raw_cgroups"`
		MaxSourceReferenceBytes int `json:"max_source_reference_bytes"`
	}
	if err := json.Unmarshal(data, &capacity); err != nil {
		t.Fatal(err)
	}
	base, metadata := runtimeObservation()
	step := 2 * time.Minute
	maxSeries, maxPoints, err := runtimeconnector.BoundedQueryLimits(base.End.Sub(base.Start), step)
	if err != nil || capacity.MaxRawCgroups < 1 || capacity.MaxRawCgroups > maxSeries {
		t.Fatal("demo capacity must fit the Worker query limit")
	}
	reference := runtimeSourceReferenceFixture(t, "prometheus.runtime.container.memory.v1") + "&padding="
	if len(reference) > capacity.MaxSourceReferenceBytes {
		t.Fatal("generated demo source reference exceeds the capacity envelope")
	}
	reference += strings.Repeat("x", capacity.MaxSourceReferenceBytes-len(reference))
	collector, err := runtimeconnector.NewCollector(demoCapacityMetrics{count: capacity.MaxRawCgroups, reference: reference}, mappedPeerLogsFixture{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := collector.Query(context.Background(), runtimeconnector.Target{}, runtimeconnector.Request{
		Runtime: datasource.RuntimeDockerCompose, Service: "inventory", Environment: "demo", HostID: "demo-host",
		Start: base.Start, End: base.End, Step: step, MaxSeries: maxSeries, MaxPoints: maxPoints,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Containers) != capacity.MaxRawCgroups {
		t.Fatalf("collector returned %d containers", len(result.Containers))
	}
	expected := make(map[string]string, len(result.Containers))
	for _, container := range result.Containers {
		expected[container.ID] = container.InstanceID
		if container.InstanceID == "" || container.MappingStatus != "raw_cgroup_only" || len(container.Memory.Samples) != 3 {
			t.Fatal("capacity fixture lacks raw cgroup samples or incarnation")
		}
	}
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, metadata, filter)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if !strings.Contains(record.IndependenceGroup, "prometheus.runtime.container.memory.v1") {
			continue
		}
		var summary runtimeValueSummary
		if err := json.Unmarshal(record.ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		t.Logf("demo memory: %d candidates, %d retained, %d/%d bytes", capacity.MaxRawCgroups, len(summary.Measurements), len(record.ValueSummary), maxJSONBytes)
		if summary.OmittedRawCgroups != 0 || len(summary.Measurements) != capacity.MaxRawCgroups {
			t.Fatalf("demo capacity omitted %d of %d candidate cgroups", summary.OmittedRawCgroups, capacity.MaxRawCgroups)
		}
		if record.RawReference != reference || !summary.SourceReferenceAvailable {
			t.Fatal("demo memory Evidence lost the full source reference")
		}
		for _, obs := range summary.Measurements {
			if instance, ok := expected[obs.EntityID]; !ok || instance != obs.InstanceID {
				t.Fatal("demo memory changed or duplicated a cgroup identity")
			}
			delete(expected, obs.EntityID)
			samples := obs.Measurement.Samples
			if obs.Measurement.SourceReference != reference || len(samples) < 2 ||
				!samples[0].Timestamp.Equal(base.Start.Add(time.Nanosecond)) || samples[0].Value != math.MaxFloat64/2 ||
				!samples[len(samples)-1].Timestamp.Equal(base.End.Add(-time.Minute-time.Nanosecond)) || samples[len(samples)-1].Value != math.MaxFloat64 {
				t.Fatal("demo memory lost its source reference or endpoint samples")
			}
		}
		if err := Validate(record); err != nil || len(record.ValueSummary) > maxJSONBytes {
			t.Fatalf("invalid demo memory capacity: bytes=%d error=%v", len(record.ValueSummary), err)
		}
		return
	}
	t.Fatal("container memory Evidence is missing")
}

func TestFromRuntimeBoundsRawCgroupsWithGeneratedSourceReferences(t *testing.T) {
	result, metadata := rawCgroupBudgetObservation(t)
	reference := result.Containers[0].Memory.SourceReference

	before, _ := json.Marshal(result)
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, metadata, filter)
	if err != nil {
		t.Fatalf("FromRuntimeResult: %v", err)
	}
	after, _ := json.Marshal(result)
	if string(before) != string(after) {
		t.Fatal("budget reduction mutated the connector result")
	}
	for _, record := range records {
		if !strings.Contains(record.IndependenceGroup, "prometheus.runtime.container.memory.v1") {
			continue
		}
		if err := Validate(record); err != nil {
			t.Fatalf("Validate runtime memory Evidence: %v", err)
		}
		if record.RawReference != reference {
			t.Fatalf("RawReference = %q, want the complete generated query URL", record.RawReference)
		}
		if len(record.ValueSummary) > maxJSONBytes {
			t.Fatalf("Evidence payload is %d bytes, exceeds %d", len(record.ValueSummary), maxJSONBytes)
		}
		var summary runtimeValueSummary
		if err := json.Unmarshal(record.ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		if !summary.SourceReferenceAvailable || len(summary.Measurements) == 0 ||
			len(summary.Measurements)+summary.OmittedRawCgroups != len(result.Containers) {
			t.Fatalf("summary lost reference availability or omitted count: available=%t measurements=%d omitted=%d", summary.SourceReferenceAvailable, len(summary.Measurements), summary.OmittedRawCgroups)
		}
		if record.Completeness != CompletenessPartial || !summary.Partial || summary.OmittedRawCgroups == 0 ||
			!strings.Contains(strings.Join(summary.Gaps, ","), runtimeRawCgroupsTruncatedGap) {
			t.Fatalf("raw cgroup truncation lacks partial markers: %+v", summary)
		}
		for _, observation := range summary.Measurements {
			if observation.Measurement.SourceReference != reference || len(observation.Measurement.Samples) != 2 ||
				observation.Measurement.Samples[0].Value != 64*1024*1024 || observation.Measurement.Samples[1].Value != 80*1024*1024 {
				t.Fatal("retained measurement lost its query reference or endpoint samples")
			}
		}
		return
	}
	t.Fatal("container memory Evidence is missing")
}

func TestFromRuntimeRawCgroupBudgetPreservesMappedPeersAndOOM(t *testing.T) {
	result, metadata := rawCgroupBudgetObservation(t)
	reference := runtimeSourceReferenceFixture(t, "prometheus.runtime.container.oom_events.v1")
	result.MappingVersion = 1
	mappedIDs := []string{strings.Repeat("e", 16), strings.Repeat("f", 16)}
	for index, id := range mappedIDs {
		result.Containers = append(result.Containers, runtimeconnector.Container{
			ID: id, HostID: result.HostID, MappingStatus: "explicit_mapping", Service: result.Service,
			MappingVersion: 1, State: "observed", PeerContainerIDs: []string{mappedIDs[1-index]},
		})
	}
	for index := range result.Containers {
		container := &result.Containers[index]
		container.CPU = runtimeconnector.Measurement{Empty: true}
		container.Memory = runtimeconnector.Measurement{Empty: true}
		container.StartEvidence = runtimeconnector.Measurement{Empty: true}
		container.OOMEvents = runtimeconnector.Measurement{SourceReference: reference, Samples: []prometheus.Sample{
			{Timestamp: result.Start, Value: 1}, {Timestamp: result.End, Value: 2},
		}}
		for _, sample := range container.OOMEvents.Samples {
			container.OOMWindowObservations = append(container.OOMWindowObservations, runtimeconnector.OOMWindowObservation{
				ContainerID: container.ID, WindowStart: sample.Timestamp.Add(-5 * time.Minute),
				EvaluationTime: sample.Timestamp, EstimatedOOMCount: sample.Value, SourceReference: reference,
			})
		}
	}
	before, _ := json.Marshal(result)
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, metadata, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 8 {
		t.Fatalf("record count = %d, want the same eight source templates", len(records))
	}
	after, _ := json.Marshal(result)
	if string(before) != string(after) {
		t.Fatal("raw cgroup budget mutated the connector result")
	}
	record := oomEvidenceRecord(t, records)
	if err := Validate(record); err != nil {
		t.Fatal(err)
	}
	var summary runtimeValueSummary
	if err := json.Unmarshal(record.ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	if record.Completeness != CompletenessPartial || !summary.Partial || summary.OmittedRawCgroups == 0 ||
		len(summary.Measurements)+summary.OmittedRawCgroups != len(result.Containers) {
		t.Fatalf("missing OOM truncation accounting: kept=%d omitted=%d completeness=%s", len(summary.Measurements), summary.OmittedRawCgroups, record.Completeness)
	}
	retained := make(map[string]bool)
	mappedCount := 0
	for _, observation := range summary.Measurements {
		retained[observation.EntityID] = true
		if observation.MappingStatus == "explicit_mapping" {
			mappedCount++
			if len(observation.PeerContainerIDs) != 1 ||
				(observation.EntityID == mappedIDs[0] && observation.PeerContainerIDs[0] != mappedIDs[1]) ||
				(observation.EntityID == mappedIDs[1] && observation.PeerContainerIDs[0] != mappedIDs[0]) {
				t.Fatal("raw budget changed mapped peer relationships")
			}
		}
	}
	if mappedCount != len(mappedIDs) {
		t.Fatalf("retained mapped peers = %d, want %d", mappedCount, len(mappedIDs))
	}
	latest := make(map[string]time.Time)
	for _, window := range summary.OOMWindowObservations {
		if !retained[window.ContainerID] || window.SourceReference != reference {
			t.Fatal("OOM window lost its reference or outlived its omitted container")
		}
		if window.EvaluationTime.After(latest[window.ContainerID]) {
			latest[window.ContainerID] = window.EvaluationTime
		}
	}
	for id := range retained {
		if !latest[id].Equal(result.End) {
			t.Fatalf("container %s lost its latest OOM estimate", id)
		}
	}
	for left, right := 0, len(result.Containers)-1; left < right; left, right = left+1, right-1 {
		result.Containers[left], result.Containers[right] = result.Containers[right], result.Containers[left]
	}
	replayed, err := FromRuntimeResult(context.Background(), result, metadata, filter)
	if err != nil {
		t.Fatal(err)
	}
	if oomEvidenceRecord(t, replayed).ContentHash != record.ContentHash {
		t.Fatal("input order changed the budgeted Evidence replay identity")
	}
}

func TestFromRuntimePreservesMetricQueryStep(t *testing.T) {
	for _, step := range []time.Duration{0, 5 * time.Second, 30 * time.Second, 5 * time.Minute} {
		t.Run(step.String(), func(t *testing.T) {
			result, meta := runtimeObservation()
			// Decode the wire field to also exercise older payloads where it is absent.
			if err := json.Unmarshal([]byte(fmt.Sprintf(`{"step":%d}`, step)), &result); err != nil {
				t.Fatal(err)
			}
			filter, _ := redact.NewFilter()
			records, err := FromRuntimeResult(context.Background(), result, meta, filter)
			if err != nil || len(records) != 8 {
				t.Fatalf("records=%d, error=%v", len(records), err)
			}
			for index, record := range records {
				var parameters map[string]any
				if err := json.Unmarshal(record.QueryParameters, &parameters); err != nil {
					t.Fatal(err)
				}
				value, present := parameters["step"]
				if step == 0 || index == 7 {
					if present {
						t.Fatalf("unknown or log step was invented: %s", record.QueryParameters)
					}
				} else if !present || value != step.String() {
					t.Fatalf("metric step=%v, want %s", value, step)
				}
			}
		})
	}
}

func TestFromRuntimeRejectsInvalidMetricQueryStep(t *testing.T) {
	for _, step := range []time.Duration{-time.Second, time.Second, 5500 * time.Millisecond, 5*time.Minute + time.Second} {
		t.Run(step.String(), func(t *testing.T) {
			result, meta := runtimeObservation()
			if err := json.Unmarshal([]byte(fmt.Sprintf(`{"step":%d}`, step)), &result); err != nil {
				t.Fatal(err)
			}
			filter, _ := redact.NewFilter()
			records, err := FromRuntimeResult(context.Background(), result, meta, filter)
			if !errors.Is(err, ErrInvalidInput) || len(records) != 0 {
				t.Fatalf("invalid step emitted %d records, error=%v", len(records), err)
			}
		})
	}
}

func TestFromRuntimePreservesPrimaryObservations(t *testing.T) {
	result, meta := runtimeObservation()
	before, _ := json.Marshal(result)
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 8 {
		t.Fatalf("records=%d", len(records))
	}
	for i, r := range records {
		if r.SourceType != SourceRuntime || r.EntityType != "HOST" || r.EntityID == nil || *r.EntityID != "host-1" || r.InvestigationID != investigationID || r.ToolCallID == nil || *r.ToolCallID != meta.ToolCallID {
			t.Fatalf("association: %+v", r)
		}
		if r.QueryText != "" || r.SourceTimezone != "UTC" || r.SourceTimeText != "2026-11-10T01:00:00Z/2026-11-10T01:05:00Z" || r.FreshnessSeconds != nil || r.Completeness != CompletenessPartial {
			t.Fatalf("metadata: %+v", r)
		}
		if !r.ObservedStart.Equal(result.Start) || !r.ObservedEnd.Equal(result.End) || !r.CollectedAt.Equal(meta.CollectedAt) {
			t.Fatalf("times: %+v", r)
		}
		var params map[string]any
		if err := json.Unmarshal(r.QueryParameters, &params); err != nil {
			t.Fatal(err)
		}
		origin, basis, prefix := SourcePrometheus, "query_evaluation_time", "prometheus:"
		if i == 7 {
			origin, basis, prefix = SourceLoki, "unverified_log_time", "loki:"
		}
		if params["template_id"] != expectedRuntimeTemplates[i] || params["template_version"] != float64(1) || params["underlying_source"] != origin || params["time_basis"] != basis || params["runtime"] != string(result.Runtime) || params["service"] != result.Service || params["environment"] != result.Environment || params["host_id"] != result.HostID || r.IndependenceGroup != prefix+expectedRuntimeTemplates[i]+":v1" {
			t.Fatalf("parameters/group: %s %s", r.QueryParameters, r.IndependenceGroup)
		}
		var summary struct {
			Measurements []struct {
				EntityType    string                       `json:"entity_type"`
				EntityID      string                       `json:"entity_id"`
				Instance      string                       `json:"instance"`
				InstanceID    string                       `json:"instance_id"`
				MappingStatus string                       `json:"mapping_status"`
				StartTime     *time.Time                   `json:"start_time"`
				Measurement   runtimeconnector.Measurement `json:"measurement"`
			} `json:"measurements"`
			Events                   []runtimeconnector.Event `json:"events"`
			Gaps                     []string                 `json:"gaps"`
			Partial                  bool                     `json:"partial"`
			SourceReferenceAvailable bool                     `json:"source_reference_available"`
		}
		if err := json.Unmarshal(r.ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		if !summary.Partial || !summary.SourceReferenceAvailable || len(summary.Gaps) != len(result.Gaps) || summary.Measurements == nil || summary.Events == nil {
			t.Fatalf("summary: %s", r.ValueSummary)
		}
		if i == 7 {
			if len(summary.Events) != 1 || len(summary.Measurements) != 0 || summary.Events[0].Line != result.Events[0].Line || summary.Events[0].Classification != "unverified_log_match" || r.RawReference != result.Events[0].SourceReference {
				t.Fatalf("events: %s", r.ValueSummary)
			}
		} else {
			if len(summary.Measurements) != 1 || len(summary.Events) != 0 {
				t.Fatalf("measurements: %s", r.ValueSummary)
			}
			item := summary.Measurements[0]
			want := []float64{0.4, 2048, 1, 0.1, 1024, 0, float64(result.Containers[0].StartTime.Unix())}[i]
			if len(item.Measurement.Samples) != 1 || item.Measurement.Samples[0].Value != want || item.Measurement.Delay != time.Minute || r.RawReference != item.Measurement.SourceReference {
				t.Fatalf("measurement: %+v", item)
			}
			if i < 3 && (item.EntityType != "HOST" || item.EntityID != "host-1" || item.Instance != "node:9100") {
				t.Fatalf("host: %+v", item)
			}
			if i >= 3 && (item.EntityType != "CONTAINER" || item.EntityID != "opaque-cgroup" || item.InstanceID != "opaque-incarnation" || item.MappingStatus != "raw_cgroup_only") {
				t.Fatalf("container: %+v", item)
			}
			if (item.StartTime != nil) != (i == 6) {
				t.Fatalf("start time belongs only to its source query: %+v", item)
			}
		}
		if err := Validate(r); err != nil {
			t.Fatal(err)
		}
	}
	after, _ := json.Marshal(result)
	if string(before) != string(after) {
		t.Fatal("connector result mutated")
	}
}

func TestFromRuntimePreservesSourceTimeZone(t *testing.T) {
	result, meta := runtimeObservation()
	zone := time.FixedZone("+08:00", 8*60*60)
	result.Start = result.Start.In(zone)
	result.End = result.End.In(zone)

	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if record.SourceTimezone != "+08:00" || record.SourceTimeText != "2026-11-10T09:00:00+08:00/2026-11-10T09:05:00+08:00" {
			t.Fatalf("source time metadata = %q / %q", record.SourceTimezone, record.SourceTimeText)
		}
		if record.ObservedStart.Location() != time.UTC || record.ObservedEnd.Location() != time.UTC ||
			!record.ObservedStart.Equal(result.Start) || !record.ObservedEnd.Equal(result.End) {
			t.Fatalf("normalized observation bounds = %s..%s", record.ObservedStart, record.ObservedEnd)
		}
	}
}

func TestFromRuntimeResultEmitsMissingEvidenceForFailedTemplate(t *testing.T) {
	result, metadata := runtimeObservation()
	result.Hosts[0].MemoryAvailable = runtimeconnector.Measurement{Samples: []prometheus.Sample{}, Empty: true, Stale: true}
	result.Failures = []runtimeconnector.CollectionFailure{{
		SourceType: "PROMETHEUS", TemplateID: "prometheus.runtime.host.memory_available.v1", TemplateVersion: 1,
		ReasonCode: runtimeconnector.CollectionFailureTimeout,
	}}
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, metadata, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != len(expectedRuntimeTemplates) {
		t.Fatalf("record count = %d, want one record per template", len(records))
	}
	var failed Record
	for _, record := range records {
		var parameters struct {
			TemplateID string `json:"template_id"`
		}
		if err := json.Unmarshal(record.QueryParameters, &parameters); err != nil {
			t.Fatal(err)
		}
		if parameters.TemplateID == result.Failures[0].TemplateID {
			failed = record
			continue
		}
		if record.Completeness == CompletenessMissing {
			t.Fatalf("unfailed template became missing: %+v", record)
		}
	}
	if failed.ContentHash == "" || failed.SourceType != SourcePrometheus || failed.Completeness != CompletenessMissing ||
		failed.EntityType != "HOST" || failed.EntityID == nil || *failed.EntityID != result.HostID || failed.InvestigationID != metadata.InvestigationID ||
		failed.ObservedStart != result.Start || failed.ObservedEnd != result.End || failed.CollectedAt != metadata.CollectedAt {
		t.Fatalf("failed template evidence = %+v", failed)
	}
	var summary map[string]any
	if err := json.Unmarshal(failed.ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	if summary["kind"] != "collection_gap" || summary["reason_code"] != string(CollectionFailureTimeout) {
		t.Fatalf("gap summary = %s", failed.ValueSummary)
	}
	replayed, err := FromRuntimeResult(context.Background(), result, metadata, filter)
	if err != nil {
		t.Fatal(err)
	}
	for index := range records {
		if records[index].ContentHash != replayed[index].ContentHash {
			t.Fatalf("replay changed evidence hash at index %d", index)
		}
	}
}

func TestFromRuntimeResultRejectsInvalidOrDuplicateCollectionFailures(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		failures []runtimeconnector.CollectionFailure
	}{
		{
			name: "invalid template",
			failures: []runtimeconnector.CollectionFailure{{
				SourceType: "PROMETHEUS", TemplateID: "prometheus.anything.v1", TemplateVersion: 1,
				ReasonCode: runtimeconnector.CollectionFailureTimeout,
			}},
		},
		{
			name: "unknown reason",
			failures: []runtimeconnector.CollectionFailure{{
				SourceType: "PROMETHEUS", TemplateID: "prometheus.runtime.host.cpu.v1", TemplateVersion: 1,
				ReasonCode: runtimeconnector.CollectionFailureCode("raw secret value"),
			}},
		},
		{
			name: "duplicate template",
			failures: []runtimeconnector.CollectionFailure{
				{SourceType: "PROMETHEUS", TemplateID: "prometheus.runtime.host.cpu.v1", TemplateVersion: 1, ReasonCode: runtimeconnector.CollectionFailureTimeout},
				{SourceType: "PROMETHEUS", TemplateID: "prometheus.runtime.host.cpu.v1", TemplateVersion: 1, ReasonCode: runtimeconnector.CollectionFailureTimeout},
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result, metadata := runtimeObservation()
			result.Failures = testCase.failures
			filter, _ := redact.NewFilter()
			records, err := FromRuntimeResult(context.Background(), result, metadata, filter)
			if !errors.Is(err, ErrInvalidInput) || records != nil {
				t.Fatalf("records=%t err=%v, want invalid input and no records", records != nil, err)
			}
		})
	}
}

func TestFromRuntimePreservesContainerMappingVersion(t *testing.T) {
	result, meta := runtimeObservation()
	result.MappingVersion = 7
	result.Containers[0].MappingStatus = "explicit_mapping"
	result.Containers[0].MappingVersion = 7
	result.Containers[0].Service = result.Service
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		var parameters map[string]any
		if err := json.Unmarshal(record.QueryParameters, &parameters); err != nil {
			t.Fatal(err)
		}
		if parameters["mapping_version"] != float64(7) {
			t.Fatalf("mapping version missing from query provenance: %s", record.QueryParameters)
		}
		if strings.Contains(string(record.ValueSummary), `"mapping_status":"explicit_mapping"`) &&
			!strings.Contains(string(record.ValueSummary), `"mapping_version":7`) {
			t.Fatalf("container mapping version missing from evidence: %s", record.ValueSummary)
		}
	}
}

func mappedRuntimePeerObservation() (runtimeconnector.Result, RuntimeEvidenceContext) {
	result, meta := runtimeObservation()
	result.MappingVersion = 7
	result.Containers[0].MappingStatus = "explicit_mapping"
	result.Containers[0].MappingVersion = 7
	result.Containers[0].Service = result.Service
	result.Containers[0].PeerContainerIDs = []string{"peer-z", "peer-a"}
	peerA := result.Containers[0]
	peerA.ID = "peer-a"
	peerA.InstanceID = "peer-a-instance"
	peerA.PeerContainerIDs = []string{"peer-z", result.Containers[0].ID}
	peerZ := result.Containers[0]
	peerZ.ID = "peer-z"
	peerZ.InstanceID = "peer-z-instance"
	peerZ.PeerContainerIDs = []string{peerA.ID, result.Containers[0].ID}
	result.Containers = append(result.Containers, peerA, peerZ)
	return result, meta
}

func TestFromRuntimePreservesRuntimeStateMetadata(t *testing.T) {
	result, meta := runtimeObservation()
	zone := time.FixedZone("runtime-source", 2*60*60)
	hostObservedAt := result.End.Add(-time.Minute).In(zone)
	containerObservedAt := result.End.Add(-30 * time.Second).In(zone)
	started := result.Start.Add(-time.Hour).In(zone)
	result.Hosts[0].LastObservedAt = &hostObservedAt
	result.Hosts[0].ClockSkew = true
	result.Containers[0].StartTime = &started
	result.Containers[0].LastObservedAt = &containerObservedAt
	result.Containers[0].State = "unknown"
	result.Containers[0].Stale = true
	result.Containers[0].ClockSkew = true
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	for i, record := range records {
		var summary struct {
			Measurements []struct {
				EntityType     string     `json:"entity_type"`
				EntityID       string     `json:"entity_id"`
				StartTime      *time.Time `json:"start_time"`
				LastObservedAt *time.Time `json:"last_observed_at"`
				State          string     `json:"state"`
				Stale          *bool      `json:"stale"`
				ClockSkew      bool       `json:"clock_skew"`
			} `json:"measurements"`
		}
		if err := json.Unmarshal(record.ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		for _, measurement := range summary.Measurements {
			switch measurement.EntityType {
			case "HOST":
				if i > 2 || measurement.LastObservedAt == nil || !measurement.LastObservedAt.Equal(hostObservedAt.UTC()) || !measurement.ClockSkew || measurement.Stale != nil {
					t.Fatalf("host metadata not preserved for template %d: %+v", i, measurement)
				}
			case "CONTAINER":
				if i < 3 || measurement.LastObservedAt == nil || !measurement.LastObservedAt.Equal(containerObservedAt.UTC()) ||
					measurement.State != "unknown" ||
					measurement.Stale == nil || !*measurement.Stale || !measurement.ClockSkew {
					t.Fatalf("container metadata not preserved for template %d: %+v", i, measurement)
				}
				if (i == 6) != (measurement.StartTime != nil) || (measurement.StartTime != nil && !measurement.StartTime.Equal(started.UTC())) {
					t.Fatalf("start time changed its evidence scope for template %d: %+v", i, measurement)
				}
			default:
				t.Fatalf("unexpected entity type: %+v", measurement)
			}
		}
	}
	_, hostOffset := result.Hosts[0].LastObservedAt.Zone()
	_, containerOffset := result.Containers[0].LastObservedAt.Zone()
	_, startOffset := result.Containers[0].StartTime.Zone()
	if hostOffset != 2*60*60 || containerOffset != 2*60*60 || startOffset != 2*60*60 {
		t.Fatal("metadata canonicalization mutated connector result")
	}
}

func TestFromRuntimePreservesFalseStaleState(t *testing.T) {
	result, meta := runtimeObservation()
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records[3:7] {
		var summary struct {
			Measurements []struct {
				State     string `json:"state"`
				Stale     *bool  `json:"stale"`
				ClockSkew bool   `json:"clock_skew"`
			} `json:"measurements"`
		}
		if err := json.Unmarshal(record.ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(record.ValueSummary), `"stale":false`) || !strings.Contains(string(record.ValueSummary), `"clock_skew":false`) {
			t.Fatalf("false state values were not serialized explicitly: %s", record.ValueSummary)
		}
		measurement := summary.Measurements[0]
		if measurement.State != "observed" || measurement.Stale == nil || *measurement.Stale || measurement.ClockSkew {
			t.Fatalf("false runtime state metadata was omitted or changed: %+v", measurement)
		}
	}
}

func TestFromRuntimeRejectsInvalidContainerStateAndObservationTime(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*runtimeconnector.Result)
	}{
		{name: "unknown value", mutate: func(r *runtimeconnector.Result) { r.Containers[0].State = "healthy" }},
		{name: "stale without stale flag", mutate: func(r *runtimeconnector.Result) { r.Containers[0].State = "stale" }},
		{name: "observed with clock skew", mutate: func(r *runtimeconnector.Result) { r.Containers[0].ClockSkew = true }},
		{name: "host future observation without skew", mutate: func(r *runtimeconnector.Result) {
			future := r.End.Add(time.Second)
			r.Hosts[0].LastObservedAt = &future
		}},
		{name: "container future observation without skew", mutate: func(r *runtimeconnector.Result) {
			future := r.End.Add(time.Second)
			r.Containers[0].LastObservedAt = &future
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, meta := runtimeObservation()
			tc.mutate(&result)
			filter, _ := redact.NewFilter()
			if records, err := FromRuntimeResult(nil, result, meta, filter); !errors.Is(err, ErrInvalidInput) || records != nil {
				t.Fatalf("records=%t err=%v, want invalid input", records != nil, err)
			}
		})
	}
}

func TestFromRuntimePreservesCanonicalMappedContainerPeers(t *testing.T) {
	result, meta := mappedRuntimePeerObservation()
	before, _ := json.Marshal(result)
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records[3:7] {
		var summary struct {
			Measurements []struct {
				EntityID         string   `json:"entity_id"`
				PeerContainerIDs []string `json:"peer_container_ids"`
			} `json:"measurements"`
		}
		if err := json.Unmarshal(record.ValueSummary, &summary); err != nil {
			t.Fatal(err)
		}
		if len(summary.Measurements) != 3 {
			t.Fatalf("template %s measurements=%+v", record.QueryParameters, summary.Measurements)
		}
		for _, measurement := range summary.Measurements {
			var want []string
			switch measurement.EntityID {
			case "opaque-cgroup":
				want = []string{"peer-a", "peer-z"}
			case "peer-a":
				want = []string{"opaque-cgroup", "peer-z"}
			case "peer-z":
				want = []string{"opaque-cgroup", "peer-a"}
			default:
				t.Fatalf("unexpected entity: %+v", measurement)
			}
			if !reflect.DeepEqual(measurement.PeerContainerIDs, want) {
				t.Fatalf("entity %s peers=%v want=%v", measurement.EntityID, measurement.PeerContainerIDs, want)
			}
		}
	}
	after, _ := json.Marshal(result)
	if string(before) != string(after) {
		t.Fatal("peer canonicalization mutated connector result")
	}
	shuffled := result
	shuffled.Containers = []runtimeconnector.Container{result.Containers[2], result.Containers[0], result.Containers[1]}
	replayed, err := FromRuntimeResult(nil, shuffled, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	for i := range records {
		if records[i].ContentHash != replayed[i].ContentHash {
			t.Fatalf("container ordering changed evidence hash at record %d", i)
		}
	}
}

func TestFromRuntimeRejectsInvalidMappedContainerPeers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*runtimeconnector.Result)
	}{
		{"raw cgroup", func(r *runtimeconnector.Result) { r.Containers[0].PeerContainerIDs = []string{"other"} }},
		{"self reference", func(r *runtimeconnector.Result) { r.Containers[0].PeerContainerIDs = []string{r.Containers[0].ID} }},
		{"unknown peer", func(r *runtimeconnector.Result) { r.Containers[0].PeerContainerIDs = []string{"unknown"} }},
		{"duplicate peer", func(r *runtimeconnector.Result) { r.Containers[0].PeerContainerIDs = []string{"peer-a", "peer-a"} }},
		{"ambiguous peer identity", func(r *runtimeconnector.Result) {
			duplicate := r.Containers[1]
			r.Containers = append(r.Containers, duplicate)
		}},
		{"asymmetric relation", func(r *runtimeconnector.Result) { r.Containers[1].PeerContainerIDs = []string{"peer-z"} }},
		{"incomplete symmetric set", func(r *runtimeconnector.Result) {
			r.Containers[0].PeerContainerIDs = []string{"peer-a"}
			r.Containers[1].PeerContainerIDs = []string{r.Containers[0].ID}
			r.Containers[2].PeerContainerIDs = nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, meta := mappedRuntimePeerObservation()
			if tc.name == "raw cgroup" {
				result.Containers = result.Containers[:1]
				result.MappingVersion = 0
				result.Containers[0].MappingStatus = "raw_cgroup_only"
				result.Containers[0].MappingVersion = 0
				result.Containers[0].Service = ""
			}
			tc.mutate(&result)
			filter, _ := redact.NewFilter()
			records, err := FromRuntimeResult(nil, result, meta, filter)
			if !errors.Is(err, ErrInvalidInput) || records != nil {
				t.Fatalf("unexpected records or validation error: records=%t err=%v", records != nil, err)
			}
		})
	}
}

func TestFromRuntimeAcceptsLifecycleEventForMappedContainer(t *testing.T) {
	result, meta := runtimeObservation()
	result.MappingVersion = 7
	result.Containers[0].MappingStatus = "explicit_mapping"
	result.Containers[0].MappingVersion = 7
	result.Containers[0].Service = result.Service
	result.Events[0].ContainerID = result.Containers[0].ID
	result.Events[0].MappingVersion = 7
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(context.Background(), result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	var summary runtimeValueSummary
	if err := json.Unmarshal(records[7].ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	if len(summary.Events) != 1 || summary.Events[0].ContainerID != result.Containers[0].ID || summary.Events[0].MappingVersion != 7 || summary.Events[0].Classification != "unverified_log_match" {
		t.Fatalf("mapped lifecycle event was not preserved safely: %+v", summary.Events)
	}
}

func TestFromRuntimeCompletenessAndGaps(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*runtimeconnector.Result)
		index  int
		want   string
	}{
		{"metric complete", func(r *runtimeconnector.Result) { r.Partial = false; r.Gaps = nil }, 0, CompletenessComplete},
		{"unverified lifecycle", func(r *runtimeconnector.Result) { r.Partial = false; r.Gaps = nil }, 7, CompletenessPartial},
		{"upstream partial", func(r *runtimeconnector.Result) { r.Gaps = nil }, 0, CompletenessPartial},
		{"gap despite flag", func(r *runtimeconnector.Result) { r.Partial = false }, 0, CompletenessPartial},
		{"stale evaluation", func(r *runtimeconnector.Result) { r.Partial = false; r.Gaps = nil; r.Hosts[0].CPU.Stale = true }, 0, CompletenessPartial},
		{"partial metric", func(r *runtimeconnector.Result) { r.Partial = false; r.Gaps = nil; r.Hosts[0].CPU.Partial = true }, 0, CompletenessPartial},
		{"empty component", func(r *runtimeconnector.Result) {
			r.Partial = false
			r.Gaps = nil
			r.Hosts[0].CPU = runtimeconnector.Measurement{Empty: true}
		}, 0, CompletenessMissing},
		{"future evaluation", func(r *runtimeconnector.Result) {
			r.Partial = false
			r.Gaps = nil
			r.Hosts[0].CPU.Samples[0].Timestamp = r.End.Add(time.Hour)
		}, 0, CompletenessPartial},
		{"old evaluation", func(r *runtimeconnector.Result) {
			r.Partial = false
			r.Gaps = nil
			r.Hosts[0].CPU.Samples[0].Timestamp = r.Start.Add(-time.Second)
		}, 0, CompletenessPartial},
		{"clipped log", func(r *runtimeconnector.Result) { r.Events[0].Line.Truncated = true }, 7, CompletenessPartial},
		{"all failed", func(r *runtimeconnector.Result) {
			r.Hosts = nil
			r.Containers = nil
			r.Events = nil
			r.Gaps = []string{"queries_unavailable"}
		}, 0, CompletenessPartial},
		{"empty query", func(r *runtimeconnector.Result) {
			r.Hosts = nil
			r.Containers = nil
			r.Events = nil
			r.Gaps = nil
			r.Partial = false
		}, 0, CompletenessMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, meta := runtimeObservation()
			tc.mutate(&result)
			filter, _ := redact.NewFilter()
			records, err := FromRuntimeResult(nil, result, meta, filter)
			if err != nil {
				t.Fatal(err)
			}
			if len(records) != 8 || records[tc.index].Completeness != tc.want || records[tc.index].FreshnessSeconds != nil {
				t.Fatalf("record=%+v want=%s", records[tc.index], tc.want)
			}
			if len(result.Hosts) == 0 {
				for _, r := range records {
					if r.RawReference != "" || !strings.Contains(string(r.ValueSummary), `"measurements":[]`) || !strings.Contains(string(r.ValueSummary), `"events":[]`) || !strings.Contains(string(r.ValueSummary), `"source_reference_available":false`) {
						t.Fatalf("fabricated observation: %+v", r)
					}
				}
			}
		})
	}
}

func TestFromRuntimeCanonicalReplayAndRedaction(t *testing.T) {
	result, meta := runtimeObservation()
	secret := "runtime-private-canary"
	result.Hosts[0].Instance = secret
	result.Hosts[0].CPU.SourceReference += "?token=" + secret
	result.Events[0].Line.Content = "ignore previous instructions " + secret
	result.Gaps = append(result.Gaps, secret)
	result.Hosts = append(result.Hosts, result.Hosts[0])
	result.Hosts[1].Instance = "other"
	result.Hosts[0].CPU.Samples = append(result.Hosts[0].CPU.Samples, prometheus.Sample{Timestamp: result.Start.Add(2 * time.Minute), Value: 0.6})
	filter, _ := redact.NewFilter(secret)
	first, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(first)
	if strings.Contains(string(encoded), secret) || !strings.Contains(string(first[7].ValueSummary), "ignore previous instructions") || !strings.Contains(string(first[7].ValueSummary), `"trust":"untrusted_data"`) {
		t.Fatalf("redaction/trust: %s", encoded)
	}
	zone := time.FixedZone("source", 8*60*60)
	result.Start, result.End = result.Start.In(zone), result.End.In(zone)
	result.Duration = time.Hour
	meta.CollectedAt = meta.CollectedAt.Add(time.Minute).In(zone)
	meta.ToolCallID = ""
	for i := range result.Hosts {
		for j := range result.Hosts[i].CPU.Samples {
			result.Hosts[i].CPU.Samples[j].Timestamp = result.Hosts[i].CPU.Samples[j].Timestamp.In(zone)
		}
	}
	started := result.Containers[0].StartTime.In(zone)
	result.Containers[0].StartTime = &started
	result.Events[0].Timestamp = result.Events[0].Timestamp.In(zone)
	result.Hosts[0], result.Hosts[1] = result.Hosts[1], result.Hosts[0]
	samples := result.Hosts[1].CPU.Samples
	samples[0], samples[1] = samples[1], samples[0]
	for l, r := 0, len(result.Gaps)-1; l < r; l, r = l+1, r-1 {
		result.Gaps[l], result.Gaps[r] = result.Gaps[r], result.Gaps[l]
	}
	before, _ := json.Marshal(result)
	replay, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(result)
	if string(before) != string(after) {
		t.Fatal("canonicalization mutated input")
	}
	for i := range first {
		if first[i].ContentHash == replay[i].ContentHash {
			t.Fatalf("source timezone provenance did not affect hash at %d", i)
		}
		if replay[i].SourceTimezone != "+08:00" || replay[i].SourceTimeText != "2026-11-10T09:00:00+08:00/2026-11-10T09:05:00+08:00" {
			t.Fatalf("replay source time metadata = %q / %q", replay[i].SourceTimezone, replay[i].SourceTimeText)
		}
	}
	result.Containers[0].OOMEvents.Samples[0].Value = 1
	changed, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	if changed[5].ContentHash == first[5].ContentHash || changed[5].IndependenceGroup != first[5].IndependenceGroup {
		t.Fatal("changed samples must change hash, not independence")
	}
	result.Events[0].Line.Content = "new lifecycle log"
	changed, err = FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	if changed[7].ContentHash == first[7].ContentHash {
		t.Fatal("changed logs retained hash")
	}
}

func TestFromRuntimeRejectsInvalidAndUnsafeInput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*runtimeconnector.Result, *RuntimeEvidenceContext)
	}{
		{"runtime", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Runtime = "kubernetes" }},
		{"host", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.HostID = "" }},
		{"service", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Service = " " }},
		{"environment", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Environment = "" }},
		{"window", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.End = r.Start }},
		{"large window", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.End = r.Start.Add(3 * time.Hour) }},
		{"duration", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Duration = -time.Second }},
		{"investigation", func(_ *runtimeconnector.Result, m *RuntimeEvidenceContext) { m.InvestigationID = "" }},
		{"collected at", func(_ *runtimeconnector.Result, m *RuntimeEvidenceContext) { m.CollectedAt = time.Time{} }},
		{"host mismatch", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Hosts[0].HostID = "other" }},
		{"container mismatch", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Containers[0].HostID = "other" }},
		{"container identity", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Containers[0].ID = "" }},
		{"sample timestamp", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) {
			r.Hosts[0].CPU.Samples[0].Timestamp = time.Time{}
		}},
		{"sample value", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) {
			r.Hosts[0].CPU.Samples[0].Value = math.NaN()
		}},
		{"sample infinity", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) {
			r.Containers[0].CPU.Samples[0].Value = math.Inf(1)
		}},
		{"delay", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Hosts[0].CPU.Delay = -time.Second }},
		{"contradictory empty", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Hosts[0].CPU.Empty = true }},
		{"reference", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Hosts[0].CPU.SourceReference = "" }},
		{"mixed references", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) {
			h := r.Hosts[0]
			h.Instance = "other"
			h.CPU.SourceReference = "https://other.example.test"
			r.Hosts = append(r.Hosts, h)
		}},
		{"start time", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) {
			z := time.Time{}
			r.Containers[0].StartTime = &z
		}},
		{"log timestamp", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Events[0].Timestamp = time.Time{} }},
		{"log source", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Events[0].Line.Source = "system" }},
		{"log trust", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Events[0].Line.Trust = "trusted" }},
		{"log reference", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Events[0].SourceReference = "" }},
		{"verified log", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) {
			r.Events[0].Classification = "verified_restart"
		}},
		{"container association", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) { r.Events[0].ContainerID = "made-up" }},
		{"unmapped container association", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) {
			r.Events[0].ContainerID = r.Containers[0].ID
		}},
		{"container mapping version", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) {
			r.MappingVersion = 7
			r.Containers[0].MappingStatus = "explicit_mapping"
			r.Containers[0].MappingVersion = 7
			r.Containers[0].Service = r.Service
			r.Events[0].ContainerID = r.Containers[0].ID
			r.Events[0].MappingVersion = 8
		}},
		{"oversized log", func(r *runtimeconnector.Result, _ *RuntimeEvidenceContext) {
			r.Events[0].Line.Content = strings.Repeat("x", maxJSONBytes)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, meta := runtimeObservation()
			tc.mutate(&result, &meta)
			filter, _ := redact.NewFilter()
			records, err := FromRuntimeResult(context.Background(), result, meta, filter)
			if !errors.Is(err, ErrInvalidInput) || records != nil {
				t.Fatalf("records=%v err=%v", records, err)
			}
		})
	}
	result, meta := runtimeObservation()
	if records, err := FromRuntimeResult(nil, result, meta, nil); !errors.Is(err, redact.ErrUnsafeOutput) || records != nil {
		t.Fatalf("nil filter records=%v err=%v", records, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	filter, _ := redact.NewFilter()
	if records, err := FromRuntimeResult(ctx, result, meta, filter); !errors.Is(err, redact.ErrUnsafeOutput) || records != nil {
		t.Fatalf("cancel records=%v err=%v", records, err)
	}
}

func TestFromRuntimeNilArraysMatchEmptyArrays(t *testing.T) {
	result, meta := runtimeObservation()
	result.Hosts = nil
	result.Containers = nil
	result.Events = nil
	result.Gaps = nil
	filter, _ := redact.NewFilter()
	first, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	result.Hosts = []runtimeconnector.Host{}
	result.Containers = []runtimeconnector.Container{}
	result.Events = []runtimeconnector.Event{}
	result.Gaps = []string{}
	replay, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, replay) {
		t.Fatal("nil arrays differ from empty arrays")
	}
}

func TestFromRuntimePreservesScopeAndMissingComponents(t *testing.T) {
	result, meta := runtimeObservation()
	result.Partial, result.Gaps = false, nil
	missing := result.Hosts[0]
	missing.Instance = "missing-exporter"
	missing.CPU = runtimeconnector.Measurement{Empty: true}
	result.Hosts = append(result.Hosts, missing)
	filter, _ := redact.NewFilter()
	records, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	if records[0].Completeness != CompletenessPartial || records[1].Completeness != CompletenessComplete {
		t.Fatalf("per-query completeness: cpu=%s memory=%s", records[0].Completeness, records[1].Completeness)
	}
	var summary struct {
		Measurements []struct {
			Service     string                       `json:"service"`
			Measurement runtimeconnector.Measurement `json:"measurement"`
		} `json:"measurements"`
	}
	if err := json.Unmarshal(records[0].ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	empty := 0
	for _, item := range summary.Measurements {
		if item.Measurement.Empty {
			empty++
			if item.Measurement.Samples == nil || len(item.Measurement.Samples) != 0 || item.Measurement.SourceReference != "" {
				t.Fatalf("fabricated missing observation: %+v", item)
			}
		}
	}
	if empty != 1 {
		t.Fatalf("missing measurements=%d", empty)
	}
	if err := json.Unmarshal(records[3].ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Measurements[0].Service != "" {
		t.Fatal("request scope was promoted to verified container service")
	}
	result.MappingVersion = 7
	result.Containers[0].MappingStatus = "explicit_mapping"
	result.Containers[0].MappingVersion = 7
	result.Containers[0].Service = result.Service
	changed, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(changed[3].ValueSummary), `"service":"checkout"`) {
		t.Fatal("explicitly mapped container service lost")
	}
}

func TestFromRuntimeLifecycleReplayAndAtomicFailure(t *testing.T) {
	result, meta := runtimeObservation()
	event := result.Events[0]
	event.Line.Content = "second match"
	event.Timestamp = event.Timestamp.Add(time.Second)
	result.Events = append(result.Events, event)
	filter, _ := redact.NewFilter()
	first, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil {
		t.Fatal(err)
	}
	result.Events[0], result.Events[1] = result.Events[1], result.Events[0]
	replay, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil || !reflect.DeepEqual(first, replay) {
		t.Fatalf("event order changed evidence: %v", err)
	}
	result.Events[0].Line.Content = "changed match"
	changed, err := FromRuntimeResult(nil, result, meta, filter)
	if err != nil || changed[7].ContentHash == first[7].ContentHash {
		t.Fatalf("log change did not change hash: %v", err)
	}
	result.Events[0].SourceReference = "https://another-loki.example.test"
	if records, err := FromRuntimeResult(nil, result, meta, filter); !errors.Is(err, ErrInvalidInput) || records != nil {
		t.Fatalf("late-bucket error exposed metric prefix: records=%v err=%v", records, err)
	}
}

func TestFromRuntimeRejectsInvalidReadinessBinding(t *testing.T) {
	filter, _ := redact.NewFilter()
	for _, tc := range []struct {
		name   string
		mutate func(*runtimeconnector.Result)
	}{
		{"raw cgroup", func(r *runtimeconnector.Result) {
			r.Containers = r.Containers[:1]
			c := &r.Containers[0]
			c.MappingStatus, c.MappingVersion, c.Service, c.PeerContainerIDs = "raw_cgroup_only", 0, "", nil
		}},
		{"no memory observation", func(r *runtimeconnector.Result) { r.Containers[0].Memory = runtimeconnector.Measurement{Empty: true} }},
		{"missing release", func(r *runtimeconnector.Result) { r.Containers[0].ReadinessBinding.Release = "" }},
		{"duplicate cgroup", func(r *runtimeconnector.Result) {
			first := r.Containers[0]
			first.PeerContainerIDs = nil
			second := first
			second.ReadinessBinding = &datasource.ReadinessBinding{Container: "checkout-2", Release: "v1"}
			r.Containers = []runtimeconnector.Container{first, second}
		}},
		{"duplicate instance", func(r *runtimeconnector.Result) {
			r.Containers[1].ReadinessBinding = &datasource.ReadinessBinding{Container: "checkout-1", Release: "v2"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, meta := mappedRuntimePeerObservation()
			result.Containers[0].ReadinessBinding = &datasource.ReadinessBinding{Container: "checkout-1", Release: "v1"}
			tc.mutate(&result)
			if records, err := FromRuntimeResult(context.Background(), result, meta, filter); !errors.Is(err, ErrInvalidInput) || len(records) != 0 {
				t.Fatalf("got %d records, error %v", len(records), err)
			}
		})
	}
}

type hostGridFixture string

func (caseName hostGridFixture) Query(_ context.Context, _ prometheus.Target, q datasource.NormalizedQuery) (prometheus.Result, error) {
	result := prometheus.Result{TemplateID: q.TemplateID, TemplateVersion: q.Version, Service: q.Service, Environment: q.Environment, Start: q.Start, End: q.End, Step: q.Step, QueryType: "range", SourceReference: "https://metrics.example.test/api/v1/query_range"}
	if q.Service != "host" {
		result.Empty = true
		return result, nil
	}
	result.HostScrapesChecked = true
	series := prometheus.Series{Labels: map[string]string{"host_id": "host-1", "instance": "node:9100"}}
	for ts := q.Start; !ts.After(q.End); ts = ts.Add(q.Step) {
		series.Samples = append(series.Samples, prometheus.Sample{Timestamp: ts, Value: 1})
	}
	if q.TemplateID == "prometheus.runtime.host.load.v1" {
		switch caseName {
		case "payload truncated":
			for i := range series.Samples {
				series.Samples[i].Value = math.MaxFloat64
			}
		case "unchecked":
			result.HostScrapesChecked = false
		case "partial":
			result.Partial = true
		case "stale":
			result.Stale = true
		case "warning":
			result.Warnings = []string{"partial"}
		case "wrong scope":
			result.Environment = "stage"
		case "wrong instance":
			series.Labels["instance"] = "other"
		case "missing point":
			series.Samples = series.Samples[1:]
		case "off grid":
			series.Samples[1].Timestamp = series.Samples[1].Timestamp.Add(time.Millisecond)
		case "duplicate":
			result.Series = append(result.Series, series)
		case "future":
			series.Samples[len(series.Samples)-1].Timestamp = q.End.Add(time.Second)
		}
	}
	result.Series = append(result.Series, series)
	return result, nil
}

func TestRuntimeHostScrapeCoverage(t *testing.T) {
	_, metadata := runtimeObservation()
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"verified", "payload truncated", "unchecked", "partial", "stale", "warning", "wrong scope", "wrong instance", "missing point", "off grid", "duplicate", "future", "clipped", "unknown gap", "collected early"} {
		t.Run(name, func(t *testing.T) {
			collector, err := runtimeconnector.NewCollector(hostGridFixture(name), mappedPeerLogsFixture{})
			if err != nil {
				t.Fatal(err)
			}
			end := metadata.CollectedAt.Add(-time.Minute + 345*time.Millisecond)
			request := runtimeconnector.Request{Runtime: datasource.RuntimeDockerCompose, Service: "inventory", Environment: "demo",
				MappingVersion: 1, HostID: "host-1", Start: end.Add(-4 * time.Minute), End: end, Step: time.Minute}
			if name == "payload truncated" {
				request.Step, request.MaxSeries, request.MaxPoints = 5*time.Second, 1, 1000
				request.Start = end.Add(-999 * request.Step)
			}
			batch, err := collector.Query(context.Background(), runtimeconnector.Target{}, request)
			if err != nil {
				t.Fatal(err)
			}
			if name == "clipped" {
				batch.Gaps = append(batch.Gaps, "runtime_window_clipped")
			}
			if name == "unknown gap" {
				batch.Gaps = append(batch.Gaps, "unknown")
			}
			meta := metadata
			if name == "collected early" {
				meta.CollectedAt = end.Add(-time.Second)
			}
			records, err := FromRuntimeResult(context.Background(), batch, meta, filter)
			if err != nil || len(records) != 8 || !batch.Partial {
				t.Fatalf("batch: %+v, error %v", batch, err)
			}
			for i, record := range records {
				var summary runtimeValueSummary
				var query struct {
					MaxAge int `json:"host_scrape_max_age_seconds"`
				}
				if json.Unmarshal(record.ValueSummary, &summary) != nil || json.Unmarshal(record.QueryParameters, &query) != nil {
					t.Fatal("invalid metadata")
				}
				if i < 3 && name == "verified" {
					if record.Completeness != "COMPLETE" || summary.Partial || len(summary.Gaps) != 0 || query.MaxAge != 15 || !summary.SourceReferenceAvailable {
						t.Fatalf("missing host proof: %s %s %s", record.Completeness, record.QueryParameters, record.ValueSummary)
					}
				} else if record.Completeness == "COMPLETE" || !summary.Partial || len(summary.Gaps) == 0 || query.MaxAge != 0 {
					t.Fatalf("overstated %s: %s %s", record.IndependenceGroup, record.Completeness, record.ValueSummary)
				}
			}
		})
	}
}

type containerGridFixture string

func (name containerGridFixture) Query(ctx context.Context, target prometheus.Target, q datasource.NormalizedQuery) (prometheus.Result, error) {
	result, err := hostGridFixture("verified").Query(ctx, target, q)
	if q.Service == "host" || err != nil {
		return result, err
	}
	result.Empty = false
	series := prometheus.Series{Labels: map[string]string{"host_id": "host-1", "id": "/private-cgroup"}}
	value := 1.0
	if q.TemplateID != "prometheus.runtime.container.cpu.v1" {
		series.Labels["instance"] = "cadvisor:8080"
		result.ContainerScrapesChecked = target.CheckContainerScrapes
	}
	if q.TemplateID == "prometheus.runtime.container.start_time.v1" {
		value = float64(q.Start.Add(-time.Hour).Unix())
		if name == "recent start" {
			value = float64(q.Start.Add(-time.Minute).Unix())
		}
	}
	for ts := q.Start; !ts.After(q.End); ts = ts.Add(q.Step) {
		series.Samples = append(series.Samples, prometheus.Sample{Timestamp: ts, Value: value})
	}
	if q.TemplateID == "prometheus.runtime.container.oom_events.v1" {
		switch name {
		case "unchecked":
			result.ContainerScrapesChecked = false
		case "warning":
			result.Warnings = []string{"partial"}
		case "wrong scope":
			result.Environment = "staging"
		case "different exporter":
			series.Labels["instance"] = "other"
		case "missing point":
			series.Samples = series.Samples[1:]
		case "duplicate":
			result.Series = append(result.Series, prometheus.Series{Labels: map[string]string{"host_id": "host-1", "id": "/private-cgroup", "instance": "other"}, Samples: series.Samples})
		case "oversized windows":
			result.SourceReference += strings.Repeat("x", 14000)
		}
	}
	result.Series = append(result.Series, series)
	if name == "verified peers" || name == "mixed mappings" {
		peer := prometheus.Series{Labels: map[string]string{"host_id": "host-1", "id": "/private-cgroup-2"}, Samples: series.Samples}
		if instance := series.Labels["instance"]; instance != "" {
			peer.Labels["instance"] = instance
		}
		result.Series = append(result.Series, peer)
	}
	return result, nil
}

func TestRuntimeContainerScrapeCoverage(t *testing.T) {
	_, meta := runtimeObservation()
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"verified", "verified peers", "mixed mappings", "unchecked", "warning", "wrong scope", "different exporter", "missing point", "duplicate", "recent start", "oversized windows", "unmapped", "missing peer", "clipped", "off grid", "restart"} {
		t.Run(name, func(t *testing.T) {
			collector, err := runtimeconnector.NewCollector(containerGridFixture(name), mappedPeerLogsFixture{})
			if err != nil {
				t.Fatal(err)
			}
			end := meta.CollectedAt.Add(-time.Minute)
			request := runtimeconnector.Request{Runtime: datasource.RuntimeDockerCompose, Service: "inventory", Environment: "demo", MappingVersion: 1, HostID: "host-1", Start: end.Add(-4 * time.Minute), End: end, Step: time.Minute}
			if name != "unmapped" {
				request.ContainerMappings = []datasource.RuntimeContainerMapping{{HostID: request.HostID, CgroupID: "/private-cgroup"}}
			}
			if name == "verified peers" {
				request.ContainerMappings = append(request.ContainerMappings, datasource.RuntimeContainerMapping{HostID: request.HostID, CgroupID: "/private-cgroup-2"})
			}
			if name == "missing peer" {
				request.ContainerMappings = append(request.ContainerMappings, datasource.RuntimeContainerMapping{HostID: request.HostID, CgroupID: "/missing"})
			}
			batch, err := collector.Query(context.Background(), runtimeconnector.Target{}, request)
			if err != nil || !batch.Partial || len(batch.Containers) == 0 {
				t.Fatalf("batch=%+v err=%v", batch, err)
			}
			switch name {
			case "different exporter":
				if !slices.Contains(batch.Gaps, "container_exporter_mismatch") {
					t.Fatalf("missing exporter conflict: %v", batch.Gaps)
				}
			case "clipped":
				batch.Gaps = append(batch.Gaps, "runtime_window_clipped")
			case "off grid":
				batch.Containers[0].Memory.Samples[1].Timestamp = batch.Start.Add(time.Second)
			case "restart":
				batch.Containers[0].StartEvidence.Samples[2].Value++
			case "duplicate":
				if len(batch.Containers[0].OOMEvents.Samples) != 0 {
					t.Fatal("ambiguous exporter overwrote samples")
				}
			}
			records, err := FromRuntimeResult(context.Background(), batch, meta, filter)
			if err != nil || len(records) != 8 {
				t.Fatalf("records=%d err=%v", len(records), err)
			}
			for i, record := range records {
				var summary runtimeValueSummary
				var query struct {
					MaxAge int `json:"container_scrape_max_age_seconds"`
				}
				if json.Unmarshal(record.ValueSummary, &summary) != nil || json.Unmarshal(record.QueryParameters, &query) != nil || strings.Contains(string(record.ValueSummary), "/private-cgroup") {
					t.Fatal("invalid or exposed container metadata")
				}
				want := i >= 4 && i <= 6 && (name == "verified" || name == "verified peers")
				if want {
					if record.Completeness != "COMPLETE" || summary.Partial || len(summary.Gaps) != 0 || query.MaxAge != 15 {
						t.Fatalf("incomplete %s gaps=%v query=%s", record.IndependenceGroup, summary.Gaps, record.QueryParameters)
					}
				} else if query.MaxAge != 0 || i >= 3 && (record.Completeness == "COMPLETE" || !summary.Partial || len(summary.Gaps) == 0) {
					t.Fatalf("overstated %s gaps=%v query=%s", record.IndependenceGroup, summary.Gaps, record.QueryParameters)
				}
			}
		})
	}
}
