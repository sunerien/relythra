package diagnosis

import (
	"bytes"
	"context"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
)

func peerReadinessFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := peerRuntimeFixture(t)
	input.Scope.ProjectSlug = "shop"
	memory := &input.Evidence[0]
	editMemoryRestartSummary(t, memory, func(s *runtimeSummary) {
		s.Measurements[1].ReadinessBinding = marshalMemoryRestart(t, datasource.ReadinessBinding{Container: "peer-1", Release: "v1"})
	})
	series := prometheus.Series{Labels: map[string]string{
		"project": "shop", "service": "checkout-api", "env": "prod", "host_id": ruleTestHostID,
		"runtime_type": "docker-compose", "container": "peer-1", "release": "v1",
	}}
	for ts := memory.ObservedStart; !ts.After(memory.ObservedEnd); ts = ts.Add(time.Minute) {
		series.Samples = append(series.Samples, prometheus.Sample{Timestamp: ts, Value: 1})
	}
	input.Evidence = append(input.Evidence, Evidence{
		ID: memoryRestartLogID, InvestigationID: input.InvestigationID,
		SourceType: "PROMETHEUS", EntityType: "SERVICE", EntityID: &input.Scope.ServiceID,
		ObservedStart: memory.ObservedStart, ObservedEnd: memory.ObservedEnd, Completeness: "COMPLETE",
		IndependenceGroup: "prometheus:prometheus.service.readiness.v1:v1",
		QueryParameters: marshalMemoryRestart(t, serviceMetricParameters{TemplateID: readinessTemplateID, TemplateVersion: 1,
			Service: "checkout-api", Environment: "prod", QueryType: "range", Unit: "boolean", Step: "60s"}),
		ValueSummary: marshalMemoryRestart(t, prometheusSummary{Series: []prometheus.Series{series}}),
	})
	return input
}

func TestAnalyzePeerReadiness(t *testing.T) {
	type edit func(*testing.T, *AnalysisInput)
	series := func(fn func(*prometheus.Series)) edit {
		return func(t *testing.T, i *AnalysisInput) {
			editMemoryTrafficSummary(t, i, func(ss *[]prometheus.Series, _ *[]string) { fn(&(*ss)[0]) })
		}
	}
	metadata := func(k string, v any) edit {
		return func(t *testing.T, i *AnalysisInput) {
			editMemoryTrafficMetadata(t, i, func(m map[string]any) { m[k] = v })
		}
	}
	memory := func(fn func(*runtimeSummary)) edit {
		return func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], fn)
		}
	}
	yes, no := true, false
	type testCase struct {
		name   string
		change edit
		want   *bool
	}
	cases := []testCase{
		{"all ready", nil, &yes},
		{"other host reuses name", func(t *testing.T, i *AnalysisInput) {
			editMemoryTrafficSummary(t, i, func(ss *[]prometheus.Series, _ *[]string) {
				other := (*ss)[0]
				other.Labels = maps.Clone(other.Labels)
				other.Labels["host_id"] = "host-b"
				other.Samples = nil
				*ss = append(*ss, other)
			})
		}, &yes},
		{"other window ignored", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[3]
			other.ID = memoryDeploymentID
			other.ObservedStart = other.ObservedStart.Add(-time.Minute)
			i.Evidence = append(i.Evidence, other)
		}, &yes},
		{"single failure", series(func(s *prometheus.Series) { s.Samples[3].Value = 0 }), &no},
		{"no registered context", func(_ *testing.T, i *AnalysisInput) { i.Scope = nil }, nil},
		{"other investigation scope", func(_ *testing.T, i *AnalysisInput) { i.Scope.InvestigationID = ruleTestServiceID }, nil},
		{"other service ID", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[3].EntityID = stringPointer(memoryDeploymentProjectID)
		}, nil},
		{"unbound", memory(func(s *runtimeSummary) { s.Measurements[1].ReadinessBinding = nil }), nil},
		{"malformed binding", memory(func(s *runtimeSummary) { s.Measurements[1].ReadinessBinding = []byte(`42`) }), nil},
		{"duplicate binding", memory(func(s *runtimeSummary) { s.Measurements[0].ReadinessBinding = s.Measurements[1].ReadinessBinding }), nil},
		{"truncated memory", memory(func(s *runtimeSummary) { s.Gaps = []string{"runtime_entities_truncated"} }), nil},
		{"partial", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].Completeness = "PARTIAL" }, nil},
		{"expired", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].Completeness = "EXPIRED" }, nil},
		{"wrong group", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].IndependenceGroup = "prometheus:other:v1" }, nil},
		{"wrong step", metadata("step", "30s"), nil},
		{"wrong unit", metadata("unit", "bytes"), nil},
		{"instant", metadata("query_type", "instant"), nil},
		{"other service", metadata("service", "orders"), nil},
		{"other environment", metadata("environment", "dev"), nil},
		{"other version", metadata("template_version", 2), nil},
		{"other window", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[3].ObservedEnd = i.Evidence[3].ObservedEnd.Add(time.Millisecond)
		}, nil},
		{"ambiguous snapshot", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[3]
			other.ID = memoryDeploymentID
			other.Completeness = "EXPIRED"
			i.Evidence = append(i.Evidence, other)
		}, nil},
		{"ambiguous release", func(t *testing.T, i *AnalysisInput) {
			editMemoryTrafficSummary(t, i, func(ss *[]prometheus.Series, _ *[]string) {
				other := (*ss)[0]
				other.Labels = maps.Clone(other.Labels)
				other.Labels["release"] = "v2"
				*ss = append(*ss, other)
			})
		}, nil},
		{"warning", func(t *testing.T, i *AnalysisInput) {
			editMemoryTrafficSummary(t, i, func(_ *[]prometheus.Series, w *[]string) { *w = []string{"partial"} })
		}, nil},
		{"missing point", series(func(s *prometheus.Series) { s.Samples = s.Samples[1:] }), nil},
		{"duplicate point", series(func(s *prometheus.Series) { s.Samples[1] = s.Samples[0] }), nil},
		{"off grid", series(func(s *prometheus.Series) { s.Samples[1].Timestamp = s.Samples[1].Timestamp.Add(time.Millisecond) }), nil},
		{"invalid value after failure", series(func(s *prometheus.Series) { s.Samples[0].Value = 0; s.Samples[1].Value = 0.5 }), nil},
		{"null sample", func(_ *testing.T, i *AnalysisInput) {
			r := &i.Evidence[3]
			r.ValueSummary = bytes.Replace(r.ValueSummary, []byte(`"value":1`), []byte(`"value":null`), 1)
		}, nil},
	}
	for _, key := range []string{"project", "service", "env", "runtime_type", "host_id", "container", "release", "unexpected"} {
		cases = append(cases, testCase{"mismatched " + key, series(func(s *prometheus.Series) { s.Labels[key] = "other" }), nil})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := peerReadinessFixture(t)
			if tc.change != nil {
				tc.change(t, &input)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("lost growth candidate: %+v, %v", result, err)
			}
			candidate := result.Candidates[0]
			peer := candidate.PeerComparison.Snapshots[0].PeerRuntime[0]
			wantID := ""
			if tc.want != nil {
				wantID = input.Evidence[3].ID
			}
			if !reflect.DeepEqual(peer.ReadyAtAllSamples, tc.want) || peer.ReadinessEvidenceID != wantID ||
				peer.StartTimeChanged == nil || peer.PositiveOOMWindow == nil {
				t.Fatalf("unexpected peer facts: %s", marshalMemoryRestart(t, peer))
			}
			if tc.want == nil {
				body := marshalMemoryRestart(t, peer)
				if !bytes.Contains(body, []byte(`"ready_at_all_samples":null`)) || bytes.Contains(body, []byte(`"readiness_evidence_id"`)) {
					t.Fatalf("unknown readiness must be null without reference: %s", body)
				}
			}
			if candidate.Confidence != ConfidenceLow || !slices.Equal(candidate.SupportEvidenceIDs, []string{memoryEvidenceID}) ||
				memoryRestartAssessment(t, candidate, "healthy_peer_or_host_comparison").Status != ProofStatusMissing {
				t.Fatalf("readiness changed proof: %+v", candidate)
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("unstable analysis: %v", err)
			}
		})
	}
}
