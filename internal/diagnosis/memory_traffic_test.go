package diagnosis

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
)

func memoryTrafficFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := memoryDeploymentFixture(t)
	start := input.Evidence[0].ObservedStart
	samples := []prometheusconnector.Sample{}
	for minute := 0; minute <= 10; minute++ {
		samples = append(samples, prometheusconnector.Sample{Timestamp: start.Add(time.Duration(minute) * time.Minute), Value: 10})
	}
	result := prometheusconnector.Result{
		TemplateID: "prometheus.service.request_rate.v1", TemplateVersion: 1,
		Service: input.Scope.ServiceSlug, Environment: input.Scope.Environment,
		QueryType: "range", Query: "fixed request rate query", Unit: "requests_per_second",
		Start: start, End: start.Add(10 * time.Minute), Step: time.Minute,
		Series: []prometheusconnector.Series{{Labels: map[string]string{"route": "/checkout"}, Samples: samples}},
	}
	filter, _ := redact.NewFilter()
	record, err := evidence.FromPrometheusResult(context.Background(), result, evidence.PrometheusEvidenceContext{
		InvestigationID: input.InvestigationID, EntityType: "SERVICE", EntityID: input.Scope.ServiceID, CollectedAt: result.End,
	}, filter)
	if err != nil {
		t.Fatal(err)
	}
	input.Evidence = append(input.Evidence, Evidence{
		ID: fmt.Sprintf("%08x-1111-4111-8111-111111111111", 200), InvestigationID: record.InvestigationID,
		SourceType: string(record.SourceType), EntityType: record.EntityType, EntityID: record.EntityID,
		ObservedStart: record.ObservedStart, ObservedEnd: record.ObservedEnd, Completeness: string(record.Completeness),
		IndependenceGroup: record.IndependenceGroup, QueryParameters: record.QueryParameters, ValueSummary: record.ValueSummary,
	})
	return input
}

func editMemoryTrafficMetadata(t *testing.T, input *AnalysisInput, edit func(map[string]any)) {
	t.Helper()
	var metadata map[string]any
	if err := json.Unmarshal(input.Evidence[3].QueryParameters, &metadata); err != nil {
		t.Fatal(err)
	}
	edit(metadata)
	input.Evidence[3].QueryParameters = marshalMemoryRestart(t, metadata)
}

func editMemoryTrafficSummary(t *testing.T, input *AnalysisInput, edit func(*[]prometheusconnector.Series, *[]string)) {
	t.Helper()
	var summary struct {
		Series   []prometheusconnector.Series `json:"series"`
		Warnings []string                     `json:"warnings"`
	}
	if err := json.Unmarshal(input.Evidence[3].ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	edit(&summary.Series, &summary.Warnings)
	input.Evidence[3].ValueSummary = marshalMemoryRestart(t, summary)
}

func TestAnalyzeMemoryTrafficWitness(t *testing.T) {
	input := memoryTrafficFixture(t)
	result, err := Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 {
		t.Fatalf("candidates = %+v", result.Candidates)
	}
	candidate := result.Candidates[0]
	assessment := memoryRestartAssessment(t, candidate, "traffic_spike_checked")
	want := []string{input.Evidence[3].ID}
	if assessment.Status != ProofStatusSatisfied || !reflect.DeepEqual(assessment.EvidenceIDs, want) ||
		!slices.Contains(candidate.SupportEvidenceIDs, want[0]) || !slices.Contains(candidate.Proof.SupportEvidenceIDs, want[0]) ||
		candidate.Proof.IndependentSourceGroupCount != 2 || candidate.Confidence != ConfidenceMedium {
		t.Fatalf("candidate = %+v, proof = %+v, assessment = %+v", candidate, candidate.Proof, assessment)
	}
	if memoryRestartAssessment(t, candidate, "healthy_peer_or_host_comparison").Status != ProofStatusMissing {
		t.Fatal("traffic must leave healthy comparison unresolved")
	}
	slices.Reverse(input.Evidence)
	reordered, err := Analyze(context.Background(), input)
	if err != nil || !reflect.DeepEqual(result, reordered) {
		t.Fatalf("unstable result: %+v, %v", reordered, err)
	}
}

func TestAnalyzeMemoryTrafficWithFractionalCollectionWindow(t *testing.T) {
	for _, offset := range []time.Duration{2 * time.Millisecond, 2700 * time.Microsecond, 123456789 * time.Nanosecond} {
		t.Run(offset.String(), func(t *testing.T) {
			input := memoryTrafficFixture(t)
			for index := range input.Evidence {
				item := &input.Evidence[index]
				item.ObservedStart = item.ObservedStart.Add(offset).Round(time.Millisecond)
				item.ObservedEnd = item.ObservedEnd.Add(offset).Round(time.Millisecond)
			}
			// Use the effective millisecond bounds and samples emitted by the
			// Prometheus connector and Runtime collector.
			shiftSample := func(sample *prometheusconnector.Sample) {
				sample.Timestamp = sample.Timestamp.Add(offset).Round(time.Millisecond)
			}
			for index := 0; index < 2; index++ {
				editMemoryRestartSummary(t, &input.Evidence[index], func(s *runtimeSummary) {
					for i := range s.Measurements[0].Measurement.Samples {
						shiftSample(&s.Measurements[0].Measurement.Samples[i])
					}
				})
			}
			editMemoryTrafficSummary(t, &input, func(s *[]prometheusconnector.Series, _ *[]string) {
				for index := range (*s)[0].Samples {
					shiftSample(&(*s)[0].Samples[index])
				}
			})
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 1 || memoryRestartAssessment(t, result.Candidates[0], "traffic_spike_checked").Status != ProofStatusSatisfied {
				t.Fatalf("fractional query grid rejected: %+v", result.Candidates)
			}
		})
	}
}

func TestAnalyzeMemoryTrafficRequiresCompleteScopedCoverage(t *testing.T) {
	type proofCase struct {
		name string
		edit func(*testing.T, *AnalysisInput)
	}
	tests := []proofCase{
		{"no trusted scope", func(_ *testing.T, i *AnalysisInput) { i.Scope = nil }},
		{"no deployment witness", func(_ *testing.T, i *AnalysisInput) { i.Evidence[2].Completeness = "PARTIAL" }},
		{"wrong entity type", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].EntityType = "HOST" }},
		{"wrong service UUID", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[3].EntityID = stringPointer(memoryDeploymentProjectID)
		}},
		{"missing service UUID", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].EntityID = nil }},
		{"wrong source", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].SourceType = "GRAFANA" }},
		{"wrong independence", func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].IndependenceGroup = "prometheus:other:v1" }},
		{"too short bounds", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[3].ObservedStart = i.Evidence[3].ObservedStart.Add(time.Minute)
		}},
		{"conflicting slug for same UUID", func(t *testing.T, i *AnalysisInput) {
			other := i.Evidence[3]
			other.ID = fmt.Sprintf("%08x-1111-4111-8111-111111111111", 201)
			var m map[string]any
			if err := json.Unmarshal(other.QueryParameters, &m); err != nil {
				t.Fatal(err)
			}
			m["service"] = "renamed-service"
			other.QueryParameters = marshalMemoryRestart(t, m)
			i.Evidence = append(i.Evidence, other)
		}},
		{"unscoped correction", func(t *testing.T, i *AnalysisInput) {
			other := i.Evidence[3]
			other.ID = fmt.Sprintf("%08x-1111-4111-8111-111111111111", 201)
			var m map[string]any
			if err := json.Unmarshal(other.QueryParameters, &m); err != nil {
				t.Fatal(err)
			}
			delete(m, "environment")
			other.QueryParameters = marshalMemoryRestart(t, m)
			i.Evidence = append(i.Evidence, other)
		}},
		{"duplicate snapshot", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[3]
			other.ID = fmt.Sprintf("%08x-1111-4111-8111-111111111111", 201)
			other.Completeness = "PARTIAL"
			i.Evidence = append(i.Evidence, other)
		}},
	}
	for key, value := range map[string]any{
		"service": "other", "environment": "stage", "template_id": "prometheus.service.latency.v1", "template_version": 2,
		"unit": "seconds", "query_type": "instant", "step": "2m",
	} {
		tests = append(tests, proofCase{"wrong " + key, func(t *testing.T, i *AnalysisInput) {
			editMemoryTrafficMetadata(t, i, func(m map[string]any) { m[key] = value })
		}})
	}
	for _, key := range []string{"service", "environment", "step"} {
		tests = append(tests, proofCase{"missing " + key, func(t *testing.T, i *AnalysisInput) {
			editMemoryTrafficMetadata(t, i, func(m map[string]any) { delete(m, key) })
		}})
	}
	for _, state := range []string{"PARTIAL", "MISSING", "EXPIRED"} {
		tests = append(tests, proofCase{state, func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].Completeness = state }})
	}
	summaryCases := []struct {
		name string
		edit func(*[]prometheusconnector.Series, *[]string)
	}{
		{"warning", func(_ *[]prometheusconnector.Series, w *[]string) { *w = []string{"remote warning"} }},
		{"no series", func(s *[]prometheusconnector.Series, _ *[]string) { *s = nil }},
		{"no route", func(s *[]prometheusconnector.Series, _ *[]string) { (*s)[0].Labels = nil }},
		{"duplicate route", func(s *[]prometheusconnector.Series, _ *[]string) { *s = append(*s, (*s)[0]) }},
		{"unknown label", func(s *[]prometheusconnector.Series, _ *[]string) { (*s)[0].Labels["instance"] = "unknown" }},
		{"missing first sample", func(s *[]prometheusconnector.Series, _ *[]string) { (*s)[0].Samples = (*s)[0].Samples[1:] }},
		{"gap during growth", func(s *[]prometheusconnector.Series, _ *[]string) {
			(*s)[0].Samples = append((*s)[0].Samples[:6], (*s)[0].Samples[7:]...)
		}},
		{"duplicate timestamp", func(s *[]prometheusconnector.Series, _ *[]string) {
			(*s)[0].Samples[4].Timestamp = (*s)[0].Samples[3].Timestamp
		}},
		{"off grid", func(s *[]prometheusconnector.Series, _ *[]string) {
			(*s)[0].Samples[4].Timestamp = (*s)[0].Samples[4].Timestamp.Add(time.Second)
		}},
		{"negative value", func(s *[]prometheusconnector.Series, _ *[]string) { (*s)[0].Samples[4].Value = -1 }},
		{"baseline varies", func(s *[]prometheusconnector.Series, _ *[]string) { (*s)[0].Samples[1].Value = 9 }},
		{"traffic increases with memory", func(s *[]prometheusconnector.Series, _ *[]string) { (*s)[0].Samples[6].Value = 11 }},
		{"traffic increases before memory", func(s *[]prometheusconnector.Series, _ *[]string) { (*s)[0].Samples[5].Value = 11 }},
		{"second route increases", func(s *[]prometheusconnector.Series, _ *[]string) {
			other := prometheusconnector.Series{Labels: map[string]string{"route": "/cart"}, Samples: append([]prometheusconnector.Sample(nil), (*s)[0].Samples...)}
			other.Samples[6].Value = 11
			*s = append(*s, other)
		}},
	}
	for _, c := range summaryCases {
		tests = append(tests, proofCase{c.name, func(t *testing.T, i *AnalysisInput) { editMemoryTrafficSummary(t, i, c.edit) }})
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := memoryTrafficFixture(t)
			test.edit(t, &input)
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 1 {
				t.Fatalf("candidates = %+v", result.Candidates)
			}
			assessment := memoryRestartAssessment(t, result.Candidates[0], "traffic_spike_checked")
			if assessment.Status != ProofStatusMissing || len(assessment.EvidenceIDs) != 0 || slices.Contains(result.Candidates[0].SupportEvidenceIDs, input.Evidence[3].ID) {
				t.Fatalf("unresolved traffic supplied proof: %+v", assessment)
			}
			slices.Reverse(input.Evidence)
			reordered, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reordered) {
				t.Fatalf("unstable unresolved traffic: %+v, %v", reordered, err)
			}
		})
	}
}

func TestAnalyzeMemoryTrafficAcceptsStableObservedRates(t *testing.T) {
	for _, kind := range []string{"zero", "decreasing", "multiple routes", "shuffled samples", "unrelated environment", "spike after memory window"} {
		t.Run(kind, func(t *testing.T) {
			input := memoryTrafficFixture(t)
			editMemoryTrafficSummary(t, &input, func(s *[]prometheusconnector.Series, _ *[]string) {
				switch kind {
				case "zero":
					for index := range (*s)[0].Samples {
						(*s)[0].Samples[index].Value = 0
					}
				case "decreasing":
					for index := 6; index < len((*s)[0].Samples); index++ {
						(*s)[0].Samples[index].Value = 5
					}
				case "multiple routes":
					other := prometheusconnector.Series{Labels: map[string]string{"route": "/cart"}, Samples: append([]prometheusconnector.Sample(nil), (*s)[0].Samples...)}
					for index := range other.Samples {
						other.Samples[index].Value = 20
					}
					*s = append(*s, other)
				case "shuffled samples":
					slices.Reverse((*s)[0].Samples)
				case "spike after memory window":
					(*s)[0].Samples[8].Value = 20
				}
			})
			if kind == "unrelated environment" {
				other := input.Evidence[3]
				other.ID = fmt.Sprintf("%08x-1111-4111-8111-111111111111", 201)
				var metadata map[string]any
				if err := json.Unmarshal(other.QueryParameters, &metadata); err != nil {
					t.Fatal(err)
				}
				metadata["environment"] = "stage"
				other.QueryParameters = marshalMemoryRestart(t, metadata)
				input.Evidence = append(input.Evidence, other)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 1 || memoryRestartAssessment(t, result.Candidates[0], "traffic_spike_checked").Status != ProofStatusSatisfied {
				t.Fatalf("stable traffic missing: %+v", result.Candidates)
			}
		})
	}
}
