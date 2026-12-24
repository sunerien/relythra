package diagnosis

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

func hostControlFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := rolloutFixture(t)
	start := input.Evidence[0].ObservedStart
	end := start.Add(10 * time.Minute)
	// Extend the grid so a full five-minute OOM window follows the rise.
	points := func(values ...float64) []prometheus.Sample {
		var out []prometheus.Sample
		for i, v := range values {
			out = append(out, prometheus.Sample{Timestamp: start.Add(time.Duration(i) * time.Minute), Value: v})
		}
		return out
	}
	for _, index := range []int{0, 4, 5} {
		item := &input.Evidence[index]
		item.ObservedEnd = end
		editMemoryRestartSummary(t, item, func(s *runtimeSummary) {
			for j := range s.Measurements {
				m := &s.Measurements[j].Measurement
				last := m.Samples[len(m.Samples)-1].Value
				for len(m.Samples) < 11 {
					m.Samples = append(m.Samples, prometheus.Sample{Timestamp: start.Add(time.Duration(len(m.Samples)) * time.Minute), Value: last})
				}
			}
			if index == 0 {
				s.Measurements[0].Measurement.Samples = points(10, 10, 10, 11, 12, 13, 14, 15, 16, 17, 18)
			}
			if index == 5 {
				s.Measurements[0].Measurement.Partial = false
				s.Measurements[0].Measurement.Samples = points(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
			}
		})
	}
	probe := &input.Evidence[1]
	probe.ObservedEnd = end
	var summary prometheusSummary
	if err := json.Unmarshal(probe.ValueSummary, &summary); err != nil {
		t.Fatal(err)
	}
	for i := range summary.Series {
		summary.Series[i].Samples = points(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
	}
	probe.ValueSummary = marshalMemoryRestart(t, summary)

	for _, metric := range []struct {
		template string
		value    float64
	}{
		{hostCPUtemplateID, 0.5}, {hostMemoryTemplateID, 1024}, {hostLoadTemplateID, 0.2},
	} {
		host := ruleHostResourceEvidence(t, "COMPLETE", start, end, map[string][]float64{metric.template: slices.Repeat([]float64{metric.value}, 11)})[0]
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
	for _, index := range []int{0, 4, 5} {
		setHostScrapeAge(t, &input.Evidence[index], "container_scrape_max_age_seconds", 15)
	}
	setHostScrapeAge(t, &input.Evidence[1], "readiness_scrape_max_age_seconds", 15)
	for index := 7; index < len(input.Evidence); index++ {
		setHostScrapeAge(t, &input.Evidence[index], "host_scrape_max_age_seconds", 15)
	}
	return input
}

func TestVerifiedHostControlWithPartialMemory(t *testing.T) {
	input := hostControlFixture(t)
	memory := input.Evidence[0]
	memory.Completeness = "PARTIAL"
	editMemoryRestartSummary(t, &memory, func(s *runtimeSummary) {
		s.Partial = true
		s.Gaps = []string{"exporter_scrape_freshness_unavailable"}
	})
	metadata, _, _ := registeredTemplate(memory)
	for _, tc := range []struct {
		name string
		age  int
		want bool
	}{
		{"verified", 15, true}, {"one unverified", 0, false}, {"looser bound", 30, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metrics := make(map[queryMetadata][]Evidence)
			for _, host := range input.Evidence[len(input.Evidence)-3:] {
				key, _, _ := registeredTemplate(host)
				age := 15
				if key.TemplateID == hostCPUtemplateID {
					age = tc.age
				}
				setHostScrapeAge(t, &host, "host_scrape_max_age_seconds", age)
				metrics[key] = []Evidence{host}
			}
			available := alignedHostMetric(memory, metadata, metrics, hostMemoryTemplateID)
			if ids := available.controlEvidenceIDs(memory, metadata, metrics); (len(ids) == 3) != tc.want {
				t.Fatalf("host control IDs %v", ids)
			}
		})
	}
}

func TestMemoryHostControl(t *testing.T) {
	input := hostControlFixture(t)
	result, err := Analyze(context.Background(), input)
	if err != nil || len(result.Candidates) != 1 {
		t.Fatalf("unexpected candidates: %+v, %v", result, err)
	}
	c := result.Candidates[0]
	check := memoryRestartAssessment(t, c, "healthy_peer_or_host_comparison")
	if check.Status != ProofStatusSatisfied || c.Confidence != ConfidenceHigh {
		t.Fatalf("host comparison: %+v, confidence %s, proof %+v", check, c.Confidence, c.Proof)
	}
	var want, control []string
	for index, item := range input.Evidence {
		want = append(want, item.ID)
		if index != 2 && index != 3 && index != 6 {
			control = append(control, item.ID)
		}
	}
	slices.Sort(want)
	slices.Sort(control)
	if !slices.Equal(check.EvidenceIDs, control) || !slices.Equal(c.SupportEvidenceIDs, want) ||
		!slices.Equal(c.Proof.SupportEvidenceIDs, want) || c.Proof.IndependentSourceGroupCount != 2 ||
		!slices.Contains(c.Proof.Reasons, "sampled_host_and_peer_control") ||
		!slices.Contains(c.MissingRequirements, "memory_leak_causality_unproven") {
		t.Fatalf("unexpected host comparison proof: %+v", c.Proof)
	}
	slices.Reverse(input.Evidence)
	again, err := Analyze(context.Background(), input)
	if err != nil || !reflect.DeepEqual(result, again) {
		t.Fatalf("unstable comparison: %v", err)
	}
}

func TestMemoryHostControlRequiresVerifiedScrapes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		index int
		key   string
		age   int
	}{
		{"memory", 0, "container", 0},
		{"readiness", 1, "readiness", 0},
		{"loose readiness", 1, "readiness", 30},
		{"start", 4, "container", 0},
		{"oom", 5, "container", 30},
		{"cpu", 7, "host", 0},
		{"available", 8, "host", 30},
		{"load", 9, "host", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := hostControlFixture(t)
			setHostScrapeAge(t, &input.Evidence[tc.index], tc.key+"_scrape_max_age_seconds", tc.age)
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("unexpected result: %+v, %v", result, err)
			}
			c := result.Candidates[0]
			check := memoryRestartAssessment(t, c, "healthy_peer_or_host_comparison")
			if c.Confidence != ConfidenceMedium || check.Status != ProofStatusMissing || len(check.EvidenceIDs) != 0 ||
				slices.Contains(c.Proof.Reasons, "sampled_host_and_peer_control") ||
				!slices.Contains(c.Proof.Reasons, "memory_control_scrape_timing_unverified") ||
				c.PeerComparison.Snapshots[0].HostMemoryComparison == nil {
				t.Fatalf("confidence %s, control %s, reasons %v", c.Confidence, check.Status, c.Proof.Reasons)
			}
		})
	}
}

func TestMemoryHostControlGaps(t *testing.T) {
	type change func(*testing.T, *AnalysisInput)
	const cpu, available, load = 7, 8, 9
	metric := func(index int, mutate func(*runtimeMeasurementObservation)) change {
		return func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[index], func(s *runtimeSummary) { mutate(&s.Measurements[0]) })
		}
	}
	for _, tc := range []struct {
		name  string
		apply change
	}{
		{"early CPU increase", metric(cpu, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[1].Value++ })},
		{"one memory drop", metric(available, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[7].Value-- })},
		{"no available memory", metric(available, func(o *runtimeMeasurementObservation) {
			for j := range o.Measurement.Samples {
				o.Measurement.Samples[j].Value = 0
			}
		})},
		{"late load increase", metric(load, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[10].Value++ })},
		{"null load", func(_ *testing.T, i *AnalysisInput) {
			item := &i.Evidence[load]
			item.ValueSummary = bytes.ReplaceAll(item.ValueSummary, []byte(`"value":0.2`), []byte(`"value":null`))
		}},
		{"missing CPU values", func(_ *testing.T, i *AnalysisInput) {
			item := &i.Evidence[cpu]
			item.ValueSummary = bytes.ReplaceAll(item.ValueSummary, []byte(`,"value":0.5`), nil)
		}},
		{"null peer OOM", func(_ *testing.T, i *AnalysisInput) {
			item := &i.Evidence[5]
			item.ValueSummary = bytes.ReplaceAll(item.ValueSummary, []byte(`"value":0`), []byte(`"value":null`))
		}},
		{"missing CPU", func(_ *testing.T, i *AnalysisInput) { i.Evidence[cpu].Completeness = "MISSING" }},
		{"missing instance", metric(cpu, func(o *runtimeMeasurementObservation) { o.Instance = "" })},
		{"different exporter", metric(load, func(o *runtimeMeasurementObservation) { o.Instance = "other:9100" })},
		{"missing source", metric(available, func(o *runtimeMeasurementObservation) { o.Measurement.SourceReference = "" })},
		{"unknown latest time", metric(load, func(o *runtimeMeasurementObservation) { o.LastObservedAt = nil })},
		{"different window", func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[cpu].ObservedEnd = i.Evidence[cpu].ObservedEnd.Add(time.Millisecond)
		}},
		{"off grid", metric(cpu, func(o *runtimeMeasurementObservation) {
			p := &o.Measurement.Samples[4]
			p.Timestamp = p.Timestamp.Add(time.Millisecond)
		})},
		{"stale", metric(load, func(o *runtimeMeasurementObservation) { o.Measurement.Stale = true })},
		{"skew", metric(cpu, func(o *runtimeMeasurementObservation) { o.ClockSkew = true })},
		{"mixed completeness", func(_ *testing.T, i *AnalysisInput) { i.Evidence[available].Completeness = "PARTIAL" }},
		{"wrong mapping", func(t *testing.T, i *AnalysisInput) {
			setHostResourceScope(t, &i.Evidence[load], "docker-compose", "checkout-api", "prod", 2, "PROMETHEUS")
			setRuntimeStep(t, &i.Evidence[load], "1m")
		}},
		{"expired correction", func(_ *testing.T, i *AnalysisInput) {
			other := i.Evidence[cpu]
			other.ID = memoryDeploymentID
			other.Completeness = "EXPIRED"
			i.Evidence = append(i.Evidence, other)
		}},
		{"peer OOM", func(t *testing.T, i *AnalysisInput) {
			editMemoryRestartSummary(t, &i.Evidence[5], func(s *runtimeSummary) { s.Measurements[1].Measurement.Samples[10].Value = 1 })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := hostControlFixture(t)
			tc.apply(t, &input)
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("lost memory signal: %v", err)
			}
			c := result.Candidates[0]
			check := memoryRestartAssessment(t, c, "healthy_peer_or_host_comparison")
			if check.Status != ProofStatusMissing || len(check.EvidenceIDs) > 0 || c.Confidence == ConfidenceHigh ||
				slices.Contains(c.Proof.Reasons, "sampled_host_and_peer_control") {
				t.Fatalf("unsupported control: %+v, confidence %s", check, c.Confidence)
			}
			for _, index := range []int{cpu, available, load} {
				if slices.Contains(c.SupportEvidenceIDs, input.Evidence[index].ID) {
					t.Fatal("incomplete comparison counted as support")
				}
			}
		})
	}
}

func TestMemoryHostControlTrafficValues(t *testing.T) {
	for _, tc := range []struct{ name, value, status, confidence string }{
		{"real zero", "0", ProofStatusSatisfied, ConfidenceHigh},
		{"unknown", "null", ProofStatusMissing, ConfidenceMedium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := hostControlFixture(t)
			traffic := &input.Evidence[6]
			traffic.ValueSummary = bytes.ReplaceAll(traffic.ValueSummary, []byte(`"value":10`), []byte(`"value":`+tc.value))
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("unexpected result: %v", err)
			}
			c := result.Candidates[0]
			if check := memoryRestartAssessment(t, c, "traffic_spike_checked"); check.Status != tc.status || c.Confidence != tc.confidence {
				t.Fatalf("traffic: %+v, confidence %s", check, c.Confidence)
			}
		})
	}
}
