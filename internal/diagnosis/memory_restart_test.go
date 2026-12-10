package diagnosis

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/security/redact"
)

const (
	memoryRestartStartID = "77777777-7777-4777-8777-777777777777"
	memoryRestartLogID   = "99999999-9999-4999-8999-999999999999"
)

func memoryRestartFixture(t *testing.T) []Evidence {
	t.Helper()
	start := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
	stale := false
	observation := runtimeMeasurementObservation{
		EntityType: "CONTAINER", EntityID: "0123456789abcdef", HostID: ruleTestHostID,
		Service: "checkout-api", MappingStatus: "explicit_mapping", MappingVersion: 1,
		State: "observed", Stale: &stale,
	}
	memory := observation
	memory.Measurement.Samples = []prometheusconnector.Sample{
		{Timestamp: start.Add(time.Minute), Value: 100},
		{Timestamp: start.Add(2 * time.Minute), Value: 120},
		{Timestamp: start.Add(3 * time.Minute), Value: 140},
	}
	metric := observation
	metric.Measurement.Samples = []prometheusconnector.Sample{
		{Timestamp: start.Add(3 * time.Minute), Value: float64(start.Add(-time.Hour).Unix())},
		{Timestamp: start.Add(5 * time.Minute), Value: float64(start.Add(4 * time.Minute).Unix())},
	}
	templates := []string{"prometheus.runtime.container.memory.v1", containerStartTimeTemplateID, containerRestartTemplateID}
	ids := []string{memoryEvidenceID, memoryRestartStartID, memoryRestartLogID}
	summaries := []runtimeSummary{
		{Measurements: []runtimeMeasurementObservation{memory}},
		{Measurements: []runtimeMeasurementObservation{metric}},
		{Events: []runtimeconnector.Event{{Timestamp: start.Add(4*time.Minute + 30*time.Second),
			ContainerID: observation.EntityID, MappingVersion: 1, Classification: "unverified_log_match",
			SourceReference: "https://loki.example.test/query", Line: redact.UntrustedData{
				Trust: "untrusted_data", Source: "loki", Content: "container restarted",
			}}}},
	}
	items := make([]Evidence, 0, 3)
	for index, template := range templates {
		family, source := "prometheus", "PROMETHEUS"
		if index == 2 {
			family, source = "loki", "LOKI"
		}
		items = append(items, Evidence{ID: ids[index], InvestigationID: ruleTestInvestigationID,
			SourceType: "RUNTIME", EntityType: "HOST", EntityID: stringPointer(ruleTestHostID),
			ObservedStart: start, ObservedEnd: start.Add(10 * time.Minute), Completeness: "COMPLETE",
			IndependenceGroup: family + ":" + template + ":v1",
			QueryParameters: marshalMemoryRestart(t, queryMetadata{TemplateID: template, TemplateVersion: 1,
				Runtime: "docker-compose", Service: "checkout-api", Environment: "prod", HostID: ruleTestHostID,
				MappingVersion: 1, UnderlyingSource: source}),
			ValueSummary: marshalMemoryRestart(t, summaries[index]),
		})
	}
	return items
}

func marshalMemoryRestart(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func editMemoryRestartSummary(t *testing.T, item *Evidence, edit func(*runtimeSummary)) {
	t.Helper()
	var summary runtimeSummary
	if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	edit(&summary)
	item.ValueSummary = marshalMemoryRestart(t, summary)
}

func editMemoryRestartMetadata(t *testing.T, item *Evidence, edit func(*queryMetadata)) {
	t.Helper()
	var metadata queryMetadata
	if err := json.Unmarshal(item.QueryParameters, &metadata); err != nil {
		t.Fatal(err)
	}
	edit(&metadata)
	item.QueryParameters = marshalMemoryRestart(t, metadata)
}

func analyzeMemoryRestart(t *testing.T, items []Evidence) []Candidate {
	t.Helper()
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
	if err != nil {
		t.Fatal(err)
	}
	candidates := []Candidate{}
	for _, candidate := range result.Candidates {
		if candidate.RuleID == RuleContainerMemoryGrowth {
			candidates = append(candidates, candidate)
		}
	}
	return candidates
}

func memoryRestartAssessment(t *testing.T, candidate Candidate, id string) ProofAssessment {
	t.Helper()
	if candidate.Proof == nil {
		t.Fatal("missing proof")
	}
	for _, assessment := range candidate.Proof.Assessments {
		if assessment.ObligationID == id {
			return assessment
		}
	}
	t.Fatalf("missing assessment %s", id)
	return ProofAssessment{}
}

func TestAnalyzeMemoryRestartWitness(t *testing.T) {
	for _, partialIndex := range []int{-1, 0, 1, 2} {
		name := "complete"
		if partialIndex >= 0 {
			name = []string{"partial memory", "partial start metric", "partial lifecycle"}[partialIndex]
		}
		t.Run(name, func(t *testing.T) {
			items := memoryRestartFixture(t)
			wantConfidence := ConfidenceMedium
			if partialIndex >= 0 {
				items[partialIndex].Completeness = "PARTIAL"
				wantConfidence = ConfidenceLow
			}
			candidates := analyzeMemoryRestart(t, items)
			if len(candidates) != 1 {
				t.Fatalf("candidates = %+v", candidates)
			}
			candidate := candidates[0]
			assessment := memoryRestartAssessment(t, candidate, "oom_or_restart_after_growth")
			wantIDs := uniqueSorted([]string{memoryEvidenceID, memoryRestartStartID, memoryRestartLogID})
			if assessment.Status != ProofStatusSatisfied || !reflect.DeepEqual(assessment.EvidenceIDs, wantIDs) ||
				!reflect.DeepEqual(candidate.SupportEvidenceIDs, wantIDs) || candidate.Confidence != wantConfidence {
				t.Fatalf("candidate = %+v, assessment = %+v", candidate, assessment)
			}
			minimum := memoryRestartAssessment(t, candidate, "same_container_memory_growth")
			if !reflect.DeepEqual(minimum.EvidenceIDs, []string{memoryEvidenceID}) {
				t.Fatalf("minimum proof = %+v", minimum)
			}
			for _, id := range []string{"growth_started_after_deployment", "healthy_peer_or_host_comparison", "traffic_spike_checked"} {
				if memoryRestartAssessment(t, candidate, id).Status != ProofStatusMissing {
					t.Fatalf("unexpectedly satisfied %s", id)
				}
			}
			if !contains(candidate.MissingRequirements, "memory_leak_causality_unproven") {
				t.Fatal("lost causality uncertainty")
			}
		})
	}
}

func TestAnalyzeMemoryRestartRejectsUncorrelatedEvidence(t *testing.T) {
	tests := []struct {
		name string
		edit func(*testing.T, []Evidence) []Evidence
	}{
		{"missing metric", func(_ *testing.T, e []Evidence) []Evidence { return []Evidence{e[0], e[2]} }},
		{"missing log", func(_ *testing.T, e []Evidence) []Evidence { return e[:2] }},
	}
	for _, completeness := range []string{"MISSING", "EXPIRED"} {
		for _, index := range []int{1, 2} {
			tests = append(tests, struct {
				name string
				edit func(*testing.T, []Evidence) []Evidence
			}{completeness + []string{"", " metric", " log"}[index], func(_ *testing.T, e []Evidence) []Evidence {
				e[index].Completeness = completeness
				return e
			}})
		}
	}
	for _, index := range []int{1, 2} {
		for _, dimension := range []string{"host", "service", "environment", "mapping", "container"} {
			tests = append(tests, struct {
				name string
				edit func(*testing.T, []Evidence) []Evidence
			}{[]string{"", "metric ", "log "}[index] + dimension, func(t *testing.T, e []Evidence) []Evidence {
				editMemoryRestartMetadata(t, &e[index], func(m *queryMetadata) {
					switch dimension {
					case "host":
						m.HostID = "other-host"
						e[index].EntityID = stringPointer(m.HostID)
					case "service":
						m.Service = "other-service"
					case "environment":
						m.Environment = "staging"
					case "mapping":
						m.MappingVersion = 2
					}
				})
				editMemoryRestartSummary(t, &e[index], func(s *runtimeSummary) {
					if index == 1 {
						switch dimension {
						case "host":
							s.Measurements[0].HostID = "other-host"
						case "service":
							s.Measurements[0].Service = "other-service"
						case "mapping":
							s.Measurements[0].MappingVersion = 2
						case "container":
							s.Measurements[0].EntityID = "fedcba9876543210"
						}
					} else {
						if dimension == "mapping" {
							s.Events[0].MappingVersion = 2
						}
						if dimension == "container" {
							s.Events[0].ContainerID = "fedcba9876543210"
						}
					}
				})
				return e
			}})
		}
	}
	for _, timing := range []string{"growth crosses restart", "growth equals restart", "growth after restart", "growth after log", "earlier incarnation", "future previous start", "outside common window", "disjoint windows", "log too late", "duplicate memory timestamps", "stale metric"} {
		tests = append(tests, struct {
			name string
			edit func(*testing.T, []Evidence) []Evidence
		}{timing, func(t *testing.T, e []Evidence) []Evidence {
			start := e[0].ObservedStart
			switch timing {
			case "growth crosses restart", "growth equals restart", "growth after restart":
				editMemoryRestartSummary(t, &e[0], func(s *runtimeSummary) {
					if timing == "growth after restart" {
						for i := range s.Measurements[0].Measurement.Samples {
							s.Measurements[0].Measurement.Samples[i].Timestamp = start.Add(time.Duration(i+5) * time.Minute)
						}
					} else {
						last := start.Add(4 * time.Minute)
						if timing == "growth crosses restart" {
							last = last.Add(30 * time.Second)
						}
						s.Measurements[0].Measurement.Samples[2].Timestamp = last
					}
				})
			case "growth after log":
				editMemoryRestartSummary(t, &e[2], func(s *runtimeSummary) { s.Events[0].Timestamp = start.Add(2 * time.Minute) })
			case "earlier incarnation":
				editMemoryRestartSummary(t, &e[1], func(s *runtimeSummary) {
					s.Measurements[0].Measurement.Samples[0].Value = float64(start.Add(150 * time.Second).Unix())
				})
			case "future previous start":
				editMemoryRestartSummary(t, &e[1], func(s *runtimeSummary) {
					sample := &s.Measurements[0].Measurement.Samples[0]
					sample.Timestamp = start.Add(30 * time.Second)
					sample.Value = float64(start.Add(45 * time.Second).Unix())
				})
			case "outside common window":
				e[2].ObservedStart = start.Add(2 * time.Minute)
			case "disjoint windows":
				e[0].ObservedEnd = start.Add(3 * time.Minute)
				e[1].ObservedStart = start.Add(3 * time.Minute)
			case "log too late":
				editMemoryRestartSummary(t, &e[2], func(s *runtimeSummary) { s.Events[0].Timestamp = start.Add(10 * time.Minute) })
			case "duplicate memory timestamps":
				editMemoryRestartSummary(t, &e[0], func(s *runtimeSummary) {
					m := &s.Measurements[0].Measurement
					m.Samples = append(m.Samples, prometheusconnector.Sample{Timestamp: start.Add(time.Minute), Value: 99})
				})
			case "stale metric":
				editMemoryRestartSummary(t, &e[1], func(s *runtimeSummary) { *s.Measurements[0].Stale = true })
			}
			return e
		}})
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidates := analyzeMemoryRestart(t, test.edit(t, memoryRestartFixture(t)))
			if len(candidates) != 1 {
				t.Fatalf("candidates = %+v", candidates)
			}
			assessment := memoryRestartAssessment(t, candidates[0], "oom_or_restart_after_growth")
			if assessment.Status != ProofStatusMissing || len(assessment.EvidenceIDs) != 0 || candidates[0].Confidence != ConfidenceLow {
				t.Fatalf("unexpected restart proof %+v, candidate %+v", assessment, candidates[0])
			}
		})
	}
}

func TestAnalyzeMemoryRestartKeepsEnvironmentsSeparate(t *testing.T) {
	items := memoryRestartFixture(t)
	other := memoryRestartFixture(t)[0]
	other.ID = secondMemoryEvidenceID
	editMemoryRestartMetadata(t, &other, func(m *queryMetadata) { m.Environment = "staging" })
	items = append(items, other)
	candidates := analyzeMemoryRestart(t, items)
	if len(candidates) != 2 {
		t.Fatalf("candidates = %+v", candidates)
	}
	for _, candidate := range candidates {
		proof := memoryRestartAssessment(t, candidate, "oom_or_restart_after_growth")
		if contains(candidate.SupportEvidenceIDs, secondMemoryEvidenceID) && proof.Status != ProofStatusMissing {
			t.Fatal("restart proof crossed environments")
		}
	}
	reversed := []Evidence{items[3], items[2], items[1], items[0]}
	if !reflect.DeepEqual(marshalMemoryRestart(t, candidates), marshalMemoryRestart(t, analyzeMemoryRestart(t, reversed))) {
		t.Fatal("input order changed result")
	}
}

func TestAnalyzeMemoryRestartSelectsWholeWitnesses(t *testing.T) {
	for _, fragmentsOnly := range []bool{false, true} {
		name := "prefer complete witness"
		if fragmentsOnly {
			name = "partial fragments stay partial"
		}
		t.Run(name, func(t *testing.T) {
			first, second := memoryRestartFixture(t), memoryRestartFixture(t)
			secondIDs := []string{secondMemoryEvidenceID, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
			for index := range second {
				second[index].ID = secondIDs[index]
				second[index].ObservedStart = second[index].ObservedStart.Add(20 * time.Minute)
				second[index].ObservedEnd = second[index].ObservedEnd.Add(20 * time.Minute)
				editMemoryRestartSummary(t, &second[index], func(s *runtimeSummary) {
					for i := range s.Measurements {
						for j := range s.Measurements[i].Measurement.Samples {
							sample := &s.Measurements[i].Measurement.Samples[j]
							sample.Timestamp = sample.Timestamp.Add(20 * time.Minute)
							if index == 1 {
								sample.Value += (20 * time.Minute).Seconds()
							}
						}
					}
					for i := range s.Events {
						s.Events[i].Timestamp = s.Events[i].Timestamp.Add(20 * time.Minute)
					}
				})
			}
			second[0].Completeness = "PARTIAL"
			wantIDs := []string{memoryEvidenceID, memoryRestartStartID, memoryRestartLogID}
			wantConfidence := ConfidenceMedium
			if fragmentsOnly {
				first[2].Completeness = "PARTIAL"
				wantIDs = append(wantIDs, secondIDs...)
				wantConfidence = ConfidenceLow
			}
			items := append(first, second...)
			candidates := analyzeMemoryRestart(t, items)
			if len(candidates) != 1 {
				t.Fatalf("candidates = %+v", candidates)
			}
			assessment := memoryRestartAssessment(t, candidates[0], "oom_or_restart_after_growth")
			if assessment.Status != ProofStatusSatisfied || !reflect.DeepEqual(assessment.EvidenceIDs, uniqueSorted(wantIDs)) || candidates[0].Confidence != wantConfidence {
				t.Fatalf("assessment = %+v, candidate = %+v", assessment, candidates[0])
			}
			for left, right := 0, len(items)-1; left < right; left, right = left+1, right-1 {
				items[left], items[right] = items[right], items[left]
			}
			if !reflect.DeepEqual(marshalMemoryRestart(t, candidates), marshalMemoryRestart(t, analyzeMemoryRestart(t, items))) {
				t.Fatal("input order changed witness selection")
			}
		})
	}
}

func TestAnalyzeMemoryRestartRequiresMappedContainerMemory(t *testing.T) {
	for _, state := range []string{"MISSING", "EXPIRED", "unmapped"} {
		t.Run(state, func(t *testing.T) {
			items := memoryRestartFixture(t)
			if state == "unmapped" {
				editMemoryRestartSummary(t, &items[0], func(s *runtimeSummary) { s.Measurements[0].MappingStatus = "unmapped" })
			} else {
				items[0].Completeness = state
			}
			if candidates := analyzeMemoryRestart(t, items); len(candidates) != 0 {
				t.Fatalf("unavailable memory produced candidates %+v", candidates)
			}
		})
	}
}

func TestAnalyzeMemoryRestartDoesNotAttributeServiceMemory(t *testing.T) {
	items := memoryRestartFixture(t)
	start := items[0].ObservedStart
	items[0] = ruleContainerMemoryEvidence(t, memoryEvidenceID, "COMPLETE", start, items[0].ObservedEnd,
		[]prometheusconnector.Series{{Samples: []prometheusconnector.Sample{
			{Timestamp: start.Add(time.Minute), Value: 100},
			{Timestamp: start.Add(2 * time.Minute), Value: 120},
			{Timestamp: start.Add(3 * time.Minute), Value: 140},
		}}})
	candidates := analyzeMemoryRestart(t, items)
	if len(candidates) != 1 || candidates[0].EntityType != "SERVICE" {
		t.Fatalf("candidates = %+v", candidates)
	}
	assessment := memoryRestartAssessment(t, candidates[0], "oom_or_restart_after_growth")
	if assessment.Status != ProofStatusMissing || candidates[0].Confidence != ConfidenceLow {
		t.Fatalf("service memory received container proof %+v", candidates[0])
	}
}
