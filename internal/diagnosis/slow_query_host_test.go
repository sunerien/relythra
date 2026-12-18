package diagnosis

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
)

func TestSlowQueryHostPressureAlternative(t *testing.T) {
	start := time.Date(2026, 11, 18, 2, 0, 0, 123000000, time.UTC)
	end := start.Add(3 * time.Minute)
	for _, tc := range []struct {
		name          string
		change        func(*AnalysisInput, *loki.Entry)
		want, traffic bool
	}{
		{"concurrent without traffic", nil, true, false},
		{"both alternatives", nil, true, true},
		{"other host", func(_ *AnalysisInput, e *loki.Entry) {
			e.Labels["host"] = "node-b"
			e.Line = slowQueryLine(strings.ReplaceAll(e.Line.Content, ruleTestHostID, "node-b"))
		}, false, false},
		{"conflicting event host", func(_ *AnalysisInput, e *loki.Entry) {
			e.Line = slowQueryLine(strings.ReplaceAll(e.Line.Content, ruleTestHostID, "node-b"))
		}, false, true},
		{"malformed host alias", func(_ *AnalysisInput, e *loki.Entry) {
			e.Line = slowQueryLine(`{"host_id":123,` + e.Line.Content[1:])
		}, false, true},
		{"missing host", func(_ *AnalysisInput, e *loki.Entry) { delete(e.Labels, "host") }, false, false},
		{"missing project", func(_ *AnalysisInput, e *loki.Entry) { delete(e.Labels, "project") }, false, false},
		{"other runtime", func(_ *AnalysisInput, e *loki.Entry) { e.Labels["runtime_type"] = "other" }, false, false},
		{"missing metric", func(in *AnalysisInput, _ *loki.Entry) { in.Evidence = in.Evidence[:len(in.Evidence)-1] }, false, false},
		{"other mapping version", func(in *AnalysisInput, _ *loki.Entry) {
			setHostResourceScope(t, &in.Evidence[3], "docker-compose", "checkout-api", "prod", 2, "PROMETHEUS")
			setRuntimeStep(t, &in.Evidence[3], "1m")
		}, false, false},
		{"other environment", func(in *AnalysisInput, _ *loki.Entry) {
			setHostResourceScope(t, &in.Evidence[3], "docker-compose", "checkout-api", "stage", 1, "PROMETHEUS")
			setRuntimeStep(t, &in.Evidence[3], "1m")
		}, false, false},
		{"duplicate correction", func(in *AnalysisInput, _ *loki.Entry) {
			dup := in.Evidence[3]
			dup.ID = secondMemoryEvidenceID
			dup.Completeness = "EXPIRED"
			in.Evidence = append(in.Evidence, dup)
		}, false, false},
		{"other instance", func(in *AnalysisInput, _ *loki.Entry) {
			editMemoryRestartSummary(t, &in.Evidence[3], func(s *runtimeSummary) { s.Measurements[0].Instance = "other:9100" })
		}, false, false},
		{"stale", func(in *AnalysisInput, _ *loki.Entry) {
			editMemoryRestartSummary(t, &in.Evidence[3], func(s *runtimeSummary) { s.Measurements[0].Measurement.Stale = true })
		}, false, false},
		{"partial measurement", func(in *AnalysisInput, _ *loki.Entry) {
			editMemoryRestartSummary(t, &in.Evidence[3], func(s *runtimeSummary) { s.Measurements[0].Measurement.Partial = true })
		}, false, false},
		{"truncated grid", func(in *AnalysisInput, _ *loki.Entry) {
			editMemoryRestartSummary(t, &in.Evidence[3], func(s *runtimeSummary) { m := &s.Measurements[0].Measurement; m.Samples = m.Samples[:3] })
		}, false, false},
		{"late rise", func(in *AnalysisInput, _ *loki.Entry) {
			editMemoryRestartSummary(t, &in.Evidence[3], func(s *runtimeSummary) {
				p := s.Measurements[0].Measurement.Samples
				p[0].Value = p[1].Value
				p[3].Value = .99
			})
		}, false, false},
		{"unaligned step", func(in *AnalysisInput, _ *loki.Entry) { setRuntimeStep(t, &in.Evidence[3], "30s") }, false, false},
		{"flat memory", func(in *AnalysisInput, _ *loki.Entry) {
			editMemoryRestartSummary(t, &in.Evidence[4], func(s *runtimeSummary) { p := s.Measurements[0].Measurement.Samples; p[0].Value = p[1].Value })
		}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := slowQueryAlternativeFixture(t, start)
			if !tc.traffic {
				input.Evidence = input.Evidence[:3]
			}
			entry := loki.Entry{Timestamp: start.Add(time.Minute), Labels: map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "host": ruleTestHostID, "runtime_type": "docker-compose"},
				Line: slowQueryLine(`{"host":"` + ruleTestHostID + `","runtime_type":"docker-compose",` + slowQueryMessage[1:])}
			for _, metric := range []struct {
				template string
				values   []float64
			}{
				{hostCPUtemplateID, []float64{.1, .4, .8, .8}}, {hostMemoryTemplateID, []float64{1024, 900, 600, 600}}, {hostLoadTemplateID, []float64{1, 2, 3, 3}},
			} {
				host := ruleHostResourceEvidence(t, "COMPLETE", start, end, map[string][]float64{metric.template: metric.values})[0]
				setHostResourceScope(t, &host, "docker-compose", "checkout-api", "prod", 1, "PROMETHEUS")
				setRuntimeStep(t, &host, "1m")
				editMemoryRestartSummary(t, &host, func(s *runtimeSummary) {
					obs := &s.Measurements[0]
					obs.Instance = "node:9100"
					obs.LastObservedAt = &end
					obs.Measurement.SourceReference = "https://metrics.example.test/api/v1/query_range"
				})
				input.Evidence = append(input.Evidence, host)
			}
			// A later valid event from this host must not supply the identity
			// for an earlier rise witnessed by another host or an unscoped log.
			late := entry
			late.Timestamp = end
			late.Labels = maps.Clone(entry.Labels)
			if tc.change != nil {
				tc.change(&input, &entry)
			}
			input.Evidence[1].ValueSummary = marshalMemoryRestart(t, lokiSummary{Entries: []loki.Entry{late, entry}})
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.FaultType == ProofFaultSlowSQL })
			if i < 0 {
				t.Fatalf("lost SQL candidate %+v", result)
			}
			c := result.Candidates[i]
			assessment := memoryRestartAssessment(t, c, "resource_and_traffic_alternatives_checked")
			var ids []string
			if tc.want {
				ids = []string{idForHostTemplate(hostCPUtemplateID), idForHostTemplate(hostMemoryTemplateID), idForHostTemplate(hostLoadTemplateID)}
			}
			if tc.traffic {
				ids = append(ids, slowTrafficID)
			}
			slices.Sort(ids)
			status := ProofStatusMissing
			if len(ids) > 0 {
				status = ProofStatusContradicted
			}
			if assessment.Status != status || !slices.Equal(assessment.EvidenceIDs, ids) || !slices.Equal(c.ContradictEvidenceIDs, ids) ||
				!slices.Equal(c.Proof.ContradictEvidenceIDs, ids) || c.Confidence != ConfidenceMedium || c.Proof.IndependentSourceGroupCount != 2 ||
				len(c.SupportEvidenceIDs) != 3 || slices.Contains(c.Proof.Reasons, "concurrent_host_resource_pressure") != tc.want ||
				slices.Contains(c.Proof.Reasons, "concurrent_route_traffic_surge") != tc.traffic {
				t.Fatalf("assessment=%+v proof=%+v", assessment, c.Proof)
			}
			slices.Reverse(input.Evidence)
			again, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(again, result) {
				t.Fatalf("order changed diagnosis: %+v, %v", again, err)
			}
		})
	}
}
