package diagnosis

import (
	"bytes"
	"context"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

const queryProbeID = "99999999-9999-4999-8999-999999999991"

func TestSlowQueryDependencyProbes(t *testing.T) {
	start := time.Date(2026, 11, 18, 2, 0, 0, 123000000, time.UTC)
	type fixture struct {
		input   AnalysisInput
		entries []loki.Entry
		series  []prometheus.Series
	}
	const ready, failed, missing = ProofStatusSatisfied, ProofStatusContradicted, ProofStatusMissing
	for _, tc := range []struct {
		name string
		edit func(*fixture)
		want string
	}{
		{"ready throughout rise", nil, ready},
		{"failure outside rise", func(f *fixture) { f.series[0].Samples[3].Value = 0 }, ready},
		{"failed at event", func(f *fixture) { f.series[0].Samples[1].Value = 0 }, failed},
		{"failed on both sides", func(f *fixture) {
			f.entries[0].Timestamp = start.Add(75 * time.Second)
			f.series[0].Samples[1].Value = 0
			f.series[0].Samples[2].Value = 0
		}, failed},
		{"only one side failed", func(f *fixture) {
			f.entries[0].Timestamp = start.Add(time.Minute + time.Nanosecond)
			f.series[0].Samples[1].Value = 0
		}, missing},
		{"mixed during rise", func(f *fixture) { f.series[0].Samples[0].Value = 0 }, missing},
		{"other replica failed", func(f *fixture) {
			peer := prometheus.Series{Labels: maps.Clone(f.series[0].Labels), Samples: slowQuerySamples(start, 0, 0, 0, 0)}
			peer.Labels["container"] = "other"
			f.series = append([]prometheus.Series{peer}, f.series...)
		}, ready},
		{"wrong host", func(f *fixture) { f.series[0].Labels["host_id"] = "other" }, missing},
		{"wrong container", func(f *fixture) { f.series[0].Labels["container"] = "other" }, missing},
		{"wrong release", func(f *fixture) { f.series[0].Labels["release"] = "v2" }, missing},
		{"wrong project", func(f *fixture) { f.series[0].Labels["project"] = "other" }, missing},
		{"wrong environment", func(f *fixture) { f.series[0].Labels["env"] = "test" }, missing},
		{"unregistered", func(f *fixture) { f.input.Scope = nil }, missing},
		{"unknown instance", func(f *fixture) { delete(f.entries[0].Labels, "container") }, missing},
		{"body disagrees", func(f *fixture) {
			e := &f.entries[0]
			e.Line = slowQueryLine(strings.Replace(e.Line.Content, "app-1", "app-2", 1))
		}, missing},
		{"body missing release", func(f *fixture) {
			e := &f.entries[0]
			e.Line = slowQueryLine(strings.Replace(e.Line.Content, `"release":"v1",`, "", 1))
		}, missing},
		{"stale snapshot", func(f *fixture) { f.input.Evidence[3].Completeness = "EXPIRED" }, missing},
		{"partial log", func(f *fixture) { f.input.Evidence[1].Completeness = "PARTIAL" }, missing},
		{"partial probes", func(f *fixture) { f.input.Evidence[3].Completeness = "PARTIAL" }, missing},
		{"wrong group", func(f *fixture) { f.input.Evidence[3].IndependenceGroup = "prometheus:not-readiness" }, missing},
		{"wrong unit", func(f *fixture) {
			editMemoryTrafficMetadata(t, &f.input, func(q map[string]any) { q["unit"] = "seconds" })
		}, missing},
		{"shifted grid", func(f *fixture) { f.series[0].Samples[1].Timestamp = start.Add(time.Minute + time.Millisecond) }, missing},
		{"short window", func(f *fixture) {
			f.input.Evidence[3].ObservedEnd = start.Add(2 * time.Minute)
			f.series[0].Samples = f.series[0].Samples[:3]
		}, missing},
		{"gap", func(f *fixture) { f.series[0].Samples = f.series[0].Samples[:3] }, missing},
		{"invalid boolean", func(f *fixture) { f.series[0].Samples[2].Value = 2 }, missing},
		{"null probe", func(f *fixture) {
			f.input.Evidence[3].ValueSummary = bytes.ReplaceAll(f.input.Evidence[3].ValueSummary, []byte(`"value":1`), []byte(`"value":null`))
			f.series = nil
		}, missing},
		{"duplicate series", func(f *fixture) { f.series = append(f.series, f.series[0]) }, missing},
		{"competing releases", func(f *fixture) {
			other := f.series[0]
			other.Labels = maps.Clone(other.Labels)
			other.Labels["release"] = "v2"
			f.series = append(f.series, other)
		}, missing},
		{"ambiguous correction", func(f *fixture) {
			other := f.input.Evidence[3]
			other.ID = secondMemoryEvidenceID
			other.Completeness = "PARTIAL"
			f.input.Evidence = append(f.input.Evidence, other)
		}, missing},
		{"another event lacks identity", func(f *fixture) {
			f.entries = append(f.entries, loki.Entry{Timestamp: start.Add(90 * time.Second), Line: slowQueryLine(slowQueryMessage)})
		}, missing},
		{"later rise lacks identity", func(f *fixture) {
			samples := slowQuerySamples(start, .1, .2, .3, .4)
			f.input.Evidence[0].ValueSummary = mustPrometheusSummary(t, samples, "operation", "SELECT")
			f.input.Evidence[2].ValueSummary = mustPrometheusSummary(t, samples, "route", "/stock")
			f.entries = append(f.entries, loki.Entry{Timestamp: start.Add(3 * time.Minute), Line: slowQueryLine(slowQueryMessage)})
		}, missing},
		{"failed event overrides ready", func(f *fixture) {
			another := f.entries[0]
			another.Timestamp = start.Add(2 * time.Minute)
			another.Labels = maps.Clone(another.Labels)
			another.Labels["container"] = "app-2"
			another.Line = slowQueryLine(strings.Replace(another.Line.Content, "app-1", "app-2", 1))
			f.entries = append(f.entries, another)
			peer := prometheus.Series{Labels: maps.Clone(f.series[0].Labels), Samples: slowQuerySamples(start, 1, 1, 0, 1)}
			peer.Labels["container"] = "app-2"
			f.series = append(f.series, peer)
		}, failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input, entry, series := slowQueryInstanceFixture(t, start, readinessTemplateID, "boolean")
			f := fixture{input, []loki.Entry{entry}, series}
			if tc.edit != nil {
				tc.edit(&f)
			}
			if f.series != nil {
				f.input.Evidence[3].ValueSummary = marshalMemoryRestart(t, prometheusSummary{Series: f.series})
			}
			f.input.Evidence[1].ValueSummary = marshalMemoryRestart(t, lokiSummary{Entries: f.entries})
			result, err := Analyze(context.Background(), f.input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("unexpected diagnosis %+v: %v", result, err)
			}
			c := result.Candidates[0]
			a := memoryRestartAssessment(t, c, "dependency_probes_ready")
			var ids []string
			if tc.want != missing {
				ids = []string{queryProbeID}
			}
			if a.Status != tc.want || !slices.Equal(a.EvidenceIDs, ids) || c.Confidence == ConfidenceHigh || c.Proof.IndependentSourceGroupCount != 2 ||
				slices.Contains(c.SupportEvidenceIDs, queryProbeID) != (tc.want == ready) || !slices.Equal(c.SupportEvidenceIDs, c.Proof.SupportEvidenceIDs) ||
				slices.Contains(c.ContradictEvidenceIDs, queryProbeID) != (tc.want == failed) || !slices.Equal(c.ContradictEvidenceIDs, c.Proof.ContradictEvidenceIDs) ||
				slices.Contains(c.Proof.Reasons, "slow_query_dependency_probes_ready") != (tc.want == ready) ||
				slices.Contains(c.Proof.Reasons, "slow_query_dependency_probe_failed") != (tc.want == failed) ||
				slices.Contains(c.Proof.Reasons, "significant_contradiction") != (tc.want == failed) {
				t.Fatalf("assessment=%+v proof=%+v", a, c.Proof)
			}
			slices.Reverse(f.input.Evidence)
			again, err := Analyze(context.Background(), f.input)
			if err != nil || !reflect.DeepEqual(again, result) {
				t.Fatalf("order changed result: %+v %v", again, err)
			}
		})
	}
}

func slowQueryInstanceFixture(t *testing.T, start time.Time, template, unit string) (AnalysisInput, loki.Entry, []prometheus.Series) {
	t.Helper()
	input := slowQueryAlternativeFixture(t, start)
	entry := loki.Entry{Timestamp: start.Add(time.Minute), Labels: map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "host": "node-a", "container": "app-1", "release": "v1", "runtime_type": "docker-compose"},
		Line: slowQueryLine(`{"host":"node-a","container":"app-1","release":"v1","runtime_type":"docker-compose",` + slowQueryMessage[1:])}
	series := []prometheus.Series{{Labels: maps.Clone(entry.Labels), Samples: slowQuerySamples(start, 1, 1, 1, 1)}}
	delete(series[0].Labels, "host")
	series[0].Labels["host_id"] = "node-a"
	probe := &input.Evidence[3]
	probe.ID = queryProbeID
	probe.IndependenceGroup = "prometheus:" + template + ":v1"
	probe.QueryParameters = marshalMemoryRestart(t, serviceMetricParameters{TemplateID: template, TemplateVersion: 1, Service: "checkout-api", Environment: "prod", QueryType: "range", Unit: unit, Step: "1m"})
	probe.ValueSummary = marshalMemoryRestart(t, prometheusSummary{Series: series})
	return input, entry, series
}
