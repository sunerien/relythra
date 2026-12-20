package diagnosis

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHostPressureRequiresConcurrentSamples(t *testing.T) {
	start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ name, gap string }{
		{"different instances", "aligned_host_resource_samples"},
		{"no common triple", "aligned_host_resource_samples"},
		{"one unknown instance", "aligned_host_resource_samples"},
		{"missing identity with declared step", "host_cpu_metric_trend"},
		{"legacy conflict", "aligned_host_resource_samples"},
		{"same endpoints different middle", ""},
		{"shared missing point", ""},
		{"off grid", ""},
		{"duplicate time", ""},
		{"invalid step", ""},
		{"omitted reading", ""},
		{"null reading", ""},
		{"conflicting host metadata", ""},
		{"ambiguous instance", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(5*time.Minute), map[string][]float64{
				hostCPUtemplateID: {0, 1, 2}, hostMemoryTemplateID: {30, 20, 10}, hostLoadTemplateID: {1, 2, 3},
			})
			for i := range items {
				item := &items[i]
				cpu := item.ID == idForHostTemplate(hostCPUtemplateID)
				if tc.name != "legacy conflict" && tc.name != "one unknown instance" {
					setRuntimeStep(t, item, "1m")
				}
				editMemoryRestartSummary(t, item, func(s *runtimeSummary) {
					obs := &s.Measurements[0]
					obs.Instance = "private-node:9100"
					points := obs.Measurement.Samples
					switch tc.name {
					case "missing identity with declared step":
						obs.Instance = ""
					case "shared missing point":
						points[2].Timestamp = start.Add(3 * time.Minute)
					case "off grid":
						for j := range points {
							points[j].Timestamp = points[j].Timestamp.Add(time.Second)
						}
					}
					if !cpu {
						return
					}
					switch tc.name {
					case "different instances", "legacy conflict":
						obs.Instance = "other-node:9100"
					case "one unknown instance":
						obs.Instance = ""
					case "no common triple":
						for j := range points {
							points[j].Timestamp = points[j].Timestamp.Add(2 * time.Minute)
						}
					case "same endpoints different middle":
						points[1].Timestamp = points[1].Timestamp.Add(time.Second)
					case "duplicate time":
						obs.Measurement.Samples = append(points, points[2])
					case "ambiguous instance":
						s.Measurements = append(s.Measurements, *obs)
					}
				})
				if cpu {
					switch tc.name {
					case "invalid step":
						setRuntimeStep(t, item, "bad")
					case "omitted reading":
						item.ValueSummary = []byte(strings.Replace(string(item.ValueSummary), `,"value":0`, "", 1))
					case "null reading":
						item.ValueSummary = []byte(strings.Replace(string(item.ValueSummary), `"value":0`, `"value":null`, 1))
					case "conflicting host metadata":
						setHostResourceScope(t, item, "", "", "", 0, "")
						item.QueryParameters = []byte(strings.Replace(string(item.QueryParameters), ruleTestHostID, "different-host", 1))
					}
				}
			}
			result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
			if err != nil || result.Status != StatusInconclusive || len(result.Candidates) != 0 || (tc.gap != "" && !slices.Contains(result.MissingRequirements, tc.gap)) {
				t.Fatalf("unexpected host pressure or gaps: %+v, %v", result, err)
			}
		})
	}
}

func TestHostPressureSelectsEarliestSharedTriple(t *testing.T) {
	start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	items := ruleHostResourceEvidence(t, "COMPLETE", start, start.Add(4*time.Minute), map[string][]float64{
		hostCPUtemplateID: {1, 2, 3, 4, 5}, hostMemoryTemplateID: {30, 40, 30, 20, 10}, hostLoadTemplateID: {1, 2, 3, 4, 5},
	})
	for i := range items {
		setRuntimeStep(t, &items[i], "1m")
		editMemoryRestartSummary(t, &items[i], func(s *runtimeSummary) {
			obs := &s.Measurements[0]
			obs.Instance = "private-node:9100"
			slices.Reverse(obs.Measurement.Samples)
			other := *obs
			other.Instance = "other-node:9100"
			if items[i].ID == idForHostTemplate(hostLoadTemplateID) {
				for j := range obs.Measurement.Samples {
					p := &obs.Measurement.Samples[j]
					p.Timestamp = p.Timestamp.In(time.FixedZone("test", 3600))
				}
				s.Measurements = []runtimeMeasurementObservation{other, *obs}
			}
		})
	}
	var first AnalysisResult
	for pass := 0; pass < 2; pass++ {
		result, err := Analyze(context.Background(), AnalysisInput{InvestigationID: ruleTestInvestigationID, Evidence: items})
		if err != nil || len(result.Candidates) != 1 {
			t.Fatalf("expected one host candidate: %+v, %v", result, err)
		}
		c := result.Candidates[0]
		if c.Confidence != ConfidenceLow || c.Proof == nil || c.Proof.IndependentSourceGroupCount != 1 || len(c.SupportEvidenceIDs) != 3 {
			t.Fatalf("invalid proof: %+v", c)
		}
		raw, err := json.Marshal(c)
		if err != nil || strings.Contains(string(raw), "node:9100") || !strings.Contains(string(raw), `"host_pressure_window"`) {
			t.Fatalf("private instance in result: %s, %v", raw, err)
		}
		w := c.HostPressureWindow
		if w == nil || !w.Start.Equal(start.Add(time.Minute)) || !w.Middle.Equal(start.Add(2*time.Minute)) || !w.End.Equal(start.Add(3*time.Minute)) {
			t.Fatalf("expected first common pressure window, got %+v", w)
		}
		if pass == 1 && !reflect.DeepEqual(first, result) {
			t.Fatal("input order changed pressure selection")
		}
		first = result
		slices.Reverse(items)
	}
}
