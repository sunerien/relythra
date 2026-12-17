package diagnosis

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
)

const oomEvidenceID = "a0134567-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func memoryOOMFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := memoryDeploymentFixture(t)
	memory := &input.Evidence[0]
	editMemoryRestartSummary(t, memory, func(s *runtimeSummary) {
		for i := range s.Measurements[0].Measurement.Samples {
			s.Measurements[0].Measurement.Samples[i].Value = float64(100 + i)
		}
	})
	oom := *memory
	oom.ID = oomEvidenceID
	oom.IndependenceGroup = "prometheus:prometheus.runtime.container.oom_events.v1:v1"
	editMemoryRestartMetadata(t, &oom, func(q *queryMetadata) { q.TemplateID = "prometheus.runtime.container.oom_events.v1" })
	setRuntimeStep(t, &oom, "60s")
	editMemoryRestartSummary(t, &oom, func(s *runtimeSummary) {
		m := &s.Measurements[0].Measurement
		m.SourceReference = "https://metrics.example.test/api/v1/query_range"
		for i := range m.Samples {
			m.Samples[i].Value = 0
		}
		m.Samples[7].Value = 0.75
	})
	input.Evidence[2] = oom
	return input
}

func TestAnalyzeMemoryOOMWindow(t *testing.T) {
	type edit func(*testing.T, *AnalysisInput)
	changeOOM := func(fn func(*runtimeSummary)) edit {
		return func(t *testing.T, i *AnalysisInput) { editMemoryRestartSummary(t, &i.Evidence[2], fn) }
	}
	for _, tc := range []struct {
		name      string
		change    edit
		satisfied bool
	}{
		{"growth ends at exclusive window start", nil, true},
		{"unsorted", changeOOM(func(s *runtimeSummary) { slices.Reverse(s.Measurements[0].Measurement.Samples) }), true},
		{"growth only inside estimate window", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[0], func(s *runtimeSummary) {
				points := s.Measurements[0].Measurement.Samples
				points[1].Value = points[0].Value
			})
		}, false},
		{"overlapping estimates count once", changeOOM(func(s *runtimeSummary) { s.Measurements[0].Measurement.Samples[6].Value = 1.5 }), true},
		{"window overlaps growth", changeOOM(func(s *runtimeSummary) {
			points := s.Measurements[0].Measurement.Samples
			points[6].Value, points[7].Value = 1, 0
		}), false},
		{"derivative alone", changeOOM(func(s *runtimeSummary) {
			obs := s.Measurements[0]
			point := &obs.Measurement.Samples[7]
			point.Value = 0
			s.OOMWindowObservations = []runtimeconnector.OOMWindowObservation{{ContainerID: obs.EntityID, WindowStart: point.Timestamp.Add(-5 * time.Minute), EvaluationTime: point.Timestamp, EstimatedOOMCount: 1, SourceReference: obs.Measurement.SourceReference}}
		}), false},
		{"missing source", changeOOM(func(s *runtimeSummary) { s.Measurements[0].Measurement.SourceReference = "" }), false},
		{"wrong container", changeOOM(func(s *runtimeSummary) { s.Measurements[0].EntityID = "fedcba9876543210" }), false},
		{"duplicate measurement", changeOOM(func(s *runtimeSummary) { s.Measurements = append(s.Measurements, s.Measurements[0]) }), false},
		{"partial series", changeOOM(func(s *runtimeSummary) { s.Measurements[0].Measurement.Partial = true }), false},
		{"stale", changeOOM(func(s *runtimeSummary) { s.Measurements[0].Measurement.Stale = true }), false},
		{"missing point", changeOOM(func(s *runtimeSummary) {
			m := &s.Measurements[0].Measurement
			m.Samples = m.Samples[1:]
		}), false},
		{"different environment", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartMetadata(t, &i.Evidence[2], func(m *queryMetadata) { m.Environment = "stage" })
			setRuntimeStep(t, &i.Evidence[2], "1m")
		}, false},
		{"wrong source group", func(_ *testing.T, i *AnalysisInput) { i.Evidence[2].IndependenceGroup = "prometheus:other:v1" }, false},
		{"different step", func(t *testing.T, i *AnalysisInput) { setRuntimeStep(t, &i.Evidence[2], "30s") }, false},
		{"different window", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[2].ObservedEnd = i.Evidence[2].ObservedEnd.Add(time.Second)
		}, false},
		{"expired", func(_ *testing.T, i *AnalysisInput) { i.Evidence[2].Completeness = "EXPIRED" }, false},
		{"untrusted scope", func(_ *testing.T, i *AnalysisInput) { i.Scope = nil }, false},
		{"ambiguous correction", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[2]
			other.ID = memoryRestartLogID
			other.Completeness = "EXPIRED"
			i.Evidence = append(i.Evidence, other)
		}, false},
		{"restart inside window", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[1], func(s *runtimeSummary) { s.Measurements[0].Measurement.Samples[4].Value++ })
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := memoryOOMFixture(t)
			if tc.change != nil {
				tc.change(t, &input)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("growth signal lost: %+v, %v", result, err)
			}
			c := result.Candidates[0]
			a := memoryRestartAssessment(t, c, "oom_or_restart_after_growth")
			wantIDs := []string{memoryEvidenceID}
			if tc.satisfied {
				wantIDs = uniqueSorted([]string{memoryEvidenceID, memoryRestartStartID, oomEvidenceID})
				if !slices.Contains(c.Proof.Reasons, "oom_window_after_memory_growth") ||
					!strings.Contains(c.Proof.Explanation, "(2026-12-10T01:02:00Z, 2026-12-10T01:07:00Z]") {
					t.Fatalf("missing five-minute estimate interval: %s", c.Proof.Explanation)
				}
				if a.Status != ProofStatusSatisfied || !slices.Equal(a.EvidenceIDs, wantIDs) {
					t.Fatalf("missing OOM witness: %+v", a)
				}
			} else if a.Status != ProofStatusMissing || len(a.EvidenceIDs) != 0 || slices.Contains(c.Proof.Reasons, "oom_window_after_memory_growth") {
				t.Fatalf("unexpected proof: %+v", a)
			}
			if !slices.Equal(c.SupportEvidenceIDs, wantIDs) || c.Confidence != ConfidenceLow || c.Proof.IndependentSourceGroupCount != 1 {
				t.Fatalf("unexpected evidence or confidence: %+v", c.Proof)
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("order changed proof: %+v, %v", reversed, err)
			}
		})
	}
}

func TestAnalyzeMemoryOOMAfterRelease(t *testing.T) {
	input := memoryOOMFixture(t)
	release := memoryDeploymentFixture(t)
	input.Evidence[0] = release.Evidence[0]
	// With a two-minute step the five-minute window starts between grid points.
	// Grow after deployment, then observe two overlapping positive ranges.
	for index := range input.Evidence {
		item := &input.Evidence[index]
		setRuntimeStep(t, item, "2m")
		item.ObservedEnd = item.ObservedStart.Add(22 * time.Minute)
		editMemoryRestartSummary(t, item, func(s *runtimeSummary) {
			m := &s.Measurements[0].Measurement
			for len(m.Samples) < 12 {
				m.Samples = append(m.Samples, m.Samples[7])
			}
			for j := range m.Samples {
				point := &m.Samples[j]
				point.Timestamp = item.ObservedStart.Add(time.Duration(j) * 2 * time.Minute)
				if index == 0 && j > 7 {
					point.Value = 140 + float64(j-7)*20
				}
				if index == 2 && j < 10 {
					point.Value = 0
				}
			}
		})
	}
	deployment := release.Evidence[2]
	deployment.ObservedStart = input.Evidence[0].ObservedStart.Add(6 * time.Minute)
	deployment.ObservedEnd = deployment.ObservedStart.Add(2 * time.Minute)
	input.Evidence = append(input.Evidence, deployment)
	result, err := Analyze(context.Background(), input)
	if err != nil || len(result.Candidates) != 1 {
		t.Fatalf("unexpected result: %+v, %v", result, err)
	}
	c := result.Candidates[0]
	if memoryRestartAssessment(t, c, "growth_started_after_deployment").Status != ProofStatusSatisfied ||
		memoryRestartAssessment(t, c, "oom_or_restart_after_growth").Status != ProofStatusSatisfied ||
		c.Confidence != ConfidenceMedium || c.Proof.IndependentSourceGroupCount != 2 ||
		!strings.Contains(c.Proof.Explanation, "(2026-12-10T01:15:00Z, 2026-12-10T01:20:00Z]") {
		t.Fatalf("unexpected combined proof: %+v", c.Proof)
	}
}
