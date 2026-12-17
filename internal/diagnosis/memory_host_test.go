package diagnosis

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestAnalyzeMemoryHostComparison(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		comparable, declining bool
	}{
		{"aligned", true, true},
		{"out of order", true, true},
		{"decline only before growth", true, false},
		{"two common points", true, false},
		{"stable", true, false},
		{"other environment also present", true, true},
		{"other window also present", true, true},
		{"missing point", false, false},
		{"off grid", false, false},
		{"container missing point", false, false},
		{"no step", false, false},
		{"different step", false, false},
		{"different host", false, false},
		{"wrong observation host", false, false},
		{"missing evidence", false, false},
		{"ambiguous with expired copy", false, false},
		{"environment", false, false},
		{"mapping_version", false, false},
		{"service", false, false},
		{"stale", false, false},
		{"clock skew", false, false},
		{"partial measurement", false, false},
		{"truncated", false, false},
		{"duplicate observation", false, false},
		{"ambiguous snapshot", false, false},
		{"expired", false, false},
		{"wrong group", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			memory := memoryDeploymentFixture(t).Evidence[0]
			values := []float64{900, 800, 700, 800, 800, 800, 700, 600}
			switch tc.name {
			case "decline only before growth":
				values = []float64{900, 800, 700, 700, 700, 700, 700, 700}
			case "two common points":
				values = []float64{900, 900, 900, 900, 900, 800, 700, 700}
			case "stable":
				values = []float64{900, 900, 900, 900, 900, 900, 900, 900}
			}
			host := ruleHostResourceEvidence(t, "COMPLETE", memory.ObservedStart, memory.ObservedEnd, map[string][]float64{hostMemoryTemplateID: values})[0]
			setHostResourceScope(t, &host, "docker-compose", "checkout-api", "prod", 1, "PROMETHEUS")
			setRuntimeStep(t, &host, "60s")
			editMemoryRestartSummary(t, &host, func(s *runtimeSummary) {
				m := &s.Measurements[0]
				switch tc.name {
				case "out of order":
					slices.Reverse(m.Measurement.Samples)
				case "missing point":
					m.Measurement.Samples = m.Measurement.Samples[1:]
				case "off grid":
					m.Measurement.Samples[4].Timestamp = m.Measurement.Samples[4].Timestamp.Add(time.Millisecond)
				case "stale":
					m.Measurement.Stale = true
				case "wrong observation host":
					m.HostID = "another-host"
				case "clock skew":
					m.ClockSkew = true
				case "partial measurement":
					m.Measurement.Partial = true
				case "truncated":
					s.Gaps = []string{"runtime_entities_truncated"}
				case "duplicate observation":
					s.Measurements = append(s.Measurements, *m)
				}
			})
			var extra []Evidence
			switch tc.name {
			case "container missing point":
				editMemoryRestartSummary(t, &memory, func(s *runtimeSummary) {
					m := &s.Measurements[0].Measurement
					m.Samples = m.Samples[1:]
				})
			case "no step":
				setRuntimeStep(t, &host, "")
			case "different step":
				setRuntimeStep(t, &host, "30s")
			case "different host":
				host.EntityID = stringPointer("another-host")
			case "service", "environment", "mapping_version":
				setHostResourceScopeField(t, &host, tc.name)
				setRuntimeStep(t, &host, "1m")
			case "missing evidence":
				host.Completeness = "MISSING"
			case "expired":
				host.Completeness = "EXPIRED"
			case "wrong group":
				host.IndependenceGroup = "prometheus:other:v1"
			case "ambiguous snapshot", "ambiguous with expired copy", "other environment also present", "other window also present":
				other := host
				other.ID = memoryRestartLogID
				if tc.name == "ambiguous with expired copy" {
					other.Completeness = "EXPIRED"
				}
				if tc.name == "other environment also present" {
					setHostResourceScopeField(t, &other, "environment")
					setRuntimeStep(t, &other, "1m")
				}
				if tc.name == "other window also present" {
					other.ObservedEnd = other.ObservedEnd.Add(time.Minute)
				}
				extra = append(extra, other)
			}
			input := AnalysisInput{InvestigationID: memory.InvestigationID, Evidence: append([]Evidence{memory, host}, extra...)}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("expected memory candidate: %+v, %v", result, err)
			}
			c := result.Candidates[0]
			if c.Confidence != ConfidenceLow || !slices.Equal(c.SupportEvidenceIDs, []string{memory.ID}) ||
				c.Proof.IndependentSourceGroupCount != 1 || memoryRestartAssessment(t, c, "healthy_peer_or_host_comparison").Status != ProofStatusMissing {
				t.Fatalf("host changed proof: %+v", c)
			}
			h := c.PeerComparison.Snapshots[0].HostMemoryComparison
			if (h != nil) != tc.comparable {
				t.Fatalf("host comparison = %+v, want comparable=%t", h, tc.comparable)
			}
			if h != nil && (h.EvidenceID != host.ID || h.HostID != ruleTestHostID || (h.ConcurrentDecline != nil) != tc.declining) {
				t.Fatalf("wrong host comparison: %+v", h)
			}
			if tc.declining && (!h.ConcurrentDecline.Start.Equal(memory.ObservedStart.Add(5*time.Minute)) || !h.ConcurrentDecline.End.Equal(memory.ObservedEnd)) {
				t.Fatalf("wrong decline: %+v", h.ConcurrentDecline)
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(reversed, result) {
				t.Fatalf("order changed result: %+v, %v", reversed, err)
			}
		})
	}
}
