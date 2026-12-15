package diagnosis

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
)

func TestAnalyzeHostResourceRejectsUnusableObservations(t *testing.T) {
	qualityProblems := []struct {
		name string
		mark func(*runtimeMeasurementObservation)
	}{
		{"clock_skew", func(observation *runtimeMeasurementObservation) { observation.ClockSkew = true }},
		{"empty", func(observation *runtimeMeasurementObservation) { observation.Measurement.Empty = true }},
		{"stale", func(observation *runtimeMeasurementObservation) { observation.Measurement.Stale = true }},
		{"partial", func(observation *runtimeMeasurementObservation) { observation.Measurement.Partial = true }},
	}
	for _, completeness := range []string{"COMPLETE", "PARTIAL"} {
		for _, template := range []struct{ id, missing string }{
			{hostCPUtemplateID, "host_cpu_metric_trend"},
			{hostMemoryTemplateID, "host_memory_available_metric_trend"},
			{hostLoadTemplateID, "host_load_metric_trend"},
		} {
			for _, problem := range qualityProblems {
				t.Run(completeness+"/"+template.id+"/"+problem.name, func(t *testing.T) {
					items := hostResourceQualityEvidence(t, completeness)
					for index := range items {
						if items[index].ID != idForHostTemplate(template.id) {
							continue
						}
						var summary runtimeSummary
						if err := json.Unmarshal(items[index].ValueSummary, &summary); err != nil {
							t.Fatal(err)
						}
						problem.mark(&summary.Measurements[0])
						// Every observation is unusable. A later matching observation
						// must not rescue the metric merely because it has samples.
						summary.Measurements = append(summary.Measurements, summary.Measurements[0])
						items[index].ValueSummary = marshalMemoryRestart(t, summary)
					}
					result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
					if err != nil {
						t.Fatal(err)
					}
					if result.Status != StatusInconclusive || len(result.Candidates) != 0 || !contains(result.MissingRequirements, template.missing) {
						t.Fatalf("unusable host observation generated a candidate or lost its gap: %+v", result)
					}
				})
			}
		}
	}
}

func TestAnalyzeHostResourcePreservesUsableObservations(t *testing.T) {
	for _, completeness := range []string{"COMPLETE", "PARTIAL"} {
		for _, position := range []string{"before", "after", "legacy"} {
			t.Run(completeness+"/"+position, func(t *testing.T) {
				items := hostResourceQualityEvidence(t, completeness)
				if position != "legacy" {
					for index := range items {
						var summary runtimeSummary
						if err := json.Unmarshal(items[index].ValueSummary, &summary); err != nil {
							t.Fatal(err)
						}
						invalid := summary.Measurements[0]
						invalid.ClockSkew = true
						invalid.Measurement.Empty = true
						invalid.Measurement.Stale = true
						invalid.Measurement.Partial = true
						if position == "before" {
							summary.Measurements = append([]runtimeMeasurementObservation{invalid}, summary.Measurements...)
						} else {
							summary.Measurements = append(summary.Measurements, invalid)
						}
						items[index].ValueSummary = marshalMemoryRestart(t, summary)
					}
				}
				assertHostResourceQualityCandidate(t, items)
			})
		}
	}
}

func TestAnalyzeHostResourceQualityFromRuntimeResult(t *testing.T) {
	for _, quality := range []string{"usable", "stale", "partial", "clock_skew", "unrelated_partial"} {
		t.Run(quality, func(t *testing.T) {
			start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
			measurement := func(values []float64) runtimeconnector.Measurement {
				samples := make([]prometheusconnector.Sample, len(values))
				for index, value := range values {
					samples[index] = prometheusconnector.Sample{Timestamp: start.Add(time.Duration(index) * time.Minute), Value: value}
				}
				return runtimeconnector.Measurement{Samples: samples, SourceReference: "https://prometheus.example.test/api/v1/query_range"}
			}
			host := runtimeconnector.Host{
				HostID: ruleTestHostID, CPU: measurement([]float64{0.4, 0.7, 0.95}),
				MemoryAvailable: measurement([]float64{1024, 900, 700}), Load: measurement([]float64{1, 2, 4}),
			}
			switch quality {
			case "stale":
				host.CPU.Stale = true
			case "partial":
				host.CPU.Partial = true
			case "clock_skew":
				host.ClockSkew = true
			}
			filter, err := redact.NewFilter()
			if err != nil {
				t.Fatal(err)
			}
			records, err := evidence.FromRuntimeResult(context.Background(), runtimeconnector.Result{
				Runtime: datasource.RuntimeDockerCompose, Service: "checkout", Environment: "demo", HostID: ruleTestHostID,
				Start: start, End: start.Add(5 * time.Minute), Hosts: []runtimeconnector.Host{host}, Partial: quality == "unrelated_partial",
			}, evidence.RuntimeEvidenceContext{
				InvestigationID: ruleTestInvestigationID, ToolCallID: "55555555-5555-4555-8555-555555555555", CollectedAt: start.Add(6 * time.Minute),
			}, filter)
			if err != nil {
				t.Fatal(err)
			}
			items := []Evidence{}
			for _, record := range records {
				var metadata queryMetadata
				if err := json.Unmarshal(record.QueryParameters, &metadata); err != nil {
					t.Fatal(err)
				}
				if metadata.TemplateID != hostCPUtemplateID && metadata.TemplateID != hostMemoryTemplateID && metadata.TemplateID != hostLoadTemplateID {
					continue
				}
				items = append(items, Evidence{
					ID: idForHostTemplate(metadata.TemplateID), InvestigationID: record.InvestigationID,
					SourceType: record.SourceType, EntityType: record.EntityType, EntityID: record.EntityID,
					ObservedStart: record.ObservedStart, ObservedEnd: record.ObservedEnd,
					QueryParameters: record.QueryParameters, ValueSummary: record.ValueSummary,
					Completeness: record.Completeness, IndependenceGroup: record.IndependenceGroup,
				})
			}
			if len(items) != 3 {
				t.Fatalf("normalized host Evidence count = %d, want 3", len(items))
			}
			if quality == "usable" || quality == "unrelated_partial" {
				assertHostResourceQualityCandidate(t, items)
				return
			}
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Candidates) != 0 || result.Status != StatusInconclusive || !contains(result.MissingRequirements, "host_cpu_metric_trend") {
				t.Fatalf("normalization allowed unusable host observations: %+v", result)
			}
		})
	}
}

func hostResourceQualityEvidence(t *testing.T, completeness string) []Evidence {
	t.Helper()
	start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	return ruleHostResourceEvidence(t, completeness, start, start.Add(5*time.Minute), map[string][]float64{
		hostCPUtemplateID: {0.4, 0.7, 0.95}, hostMemoryTemplateID: {1024, 900, 700}, hostLoadTemplateID: {1, 2, 4},
	})
}

func assertHostResourceQualityCandidate(t *testing.T, items []Evidence) {
	t.Helper()
	result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != StatusCandidatesFound || len(result.Candidates) != 1 {
		t.Fatalf("usable host observations lost their candidate: %+v", result)
	}
	candidate := result.Candidates[0]
	if candidate.RuleID != RuleHostResourcePressure || candidate.Confidence != ConfidenceLow || len(candidate.SupportEvidenceIDs) != 3 ||
		candidate.Proof == nil || candidate.Proof.Confidence != ConfidenceLow || candidate.Proof.IndependentSourceGroupCount != 1 {
		t.Fatalf("host observations exceeded their proof: %+v", candidate)
	}
}
