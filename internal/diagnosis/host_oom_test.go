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

func hostOOMFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := memoryOOMFixture(t)
	start, end := input.Evidence[0].ObservedStart, input.Evidence[0].ObservedEnd
	for i := range input.Evidence {
		editMemoryRestartSummary(t, &input.Evidence[i], func(s *runtimeSummary) {
			s.Measurements[0].Measurement.SourceReference = "https://metrics.example.test/private"
			s.Measurements[0].InstanceID = "abcdef0123456789"
			s.Measurements[0].LastObservedAt = &end
		})
	}
	for _, metric := range []struct {
		template string
		values   []float64
	}{
		{hostCPUtemplateID, []float64{1, 2, 3, 3, 3, 3, 3, 3}},
		{hostMemoryTemplateID, []float64{9, 8, 7, 7, 7, 7, 7, 7}},
		{hostLoadTemplateID, []float64{1, 2, 3, 3, 3, 3, 3, 3}},
	} {
		item := ruleHostResourceEvidence(t, "COMPLETE", start, end, map[string][]float64{metric.template: metric.values})[0]
		setHostResourceScope(t, &item, "docker-compose", "checkout-api", "prod", 1, "PROMETHEUS")
		setRuntimeStep(t, &item, "1m")
		var q map[string]any
		if err := json.Unmarshal(item.QueryParameters, &q); err != nil {
			t.Fatal(err)
		}
		q["host_scrape_max_age_seconds"] = 15
		item.QueryParameters = marshalMemoryRestart(t, q)
		editMemoryRestartSummary(t, &item, func(s *runtimeSummary) {
			obs := &s.Measurements[0]
			obs.LastObservedAt = &end
			obs.Instance = "node:9100"
			obs.Measurement.SourceReference = "https://metrics.example.test/private"
		})
		input.Evidence = append(input.Evidence, item)
	}
	return input
}

func TestHostOOMWindow(t *testing.T) {
	for _, name := range []string{
		"aligned", "partial container batch", "multiple containers", "overlapping estimates",
		"missing scope", "other service", "unverified host", "different mapping", "shifted grid", "wrong step",
		"raw cgroup", "different incarnation", "different container", "clock skew", "missing source", "container replaced",
		"late growth", "earlier growth only", "overlaps growth", "no estimate", "missing point", "duplicate measurement",
		"ambiguous start", "ambiguous host", "unknown gap", "mixed quality",
		"missing incarnation", "unexpected delay", "wrong last sample", "shared incarnation", "reordered samples",
	} {
		t.Run(name, func(t *testing.T) {
			input := hostOOMFixture(t)
			items := input.Evidence
			edit := func(i int, fn func(*runtimeMeasurementObservation)) {
				editMemoryRestartSummary(t, &items[i], func(s *runtimeSummary) { fn(&s.Measurements[0]) })
			}
			matched := false
			switch name {
			case "aligned":
				matched = true
			case "partial container batch", "unknown gap", "mixed quality":
				matched = name == "partial container batch"
				for i := 0; i < 3; i++ {
					if name == "mixed quality" && i == 1 {
						continue
					}
					items[i].Completeness = "PARTIAL"
					editMemoryRestartSummary(t, &items[i], func(s *runtimeSummary) {
						s.Partial = true
						s.Gaps = []string{"exporter_scrape_freshness_unavailable", "healthy_peer_evidence_unavailable"}
						if name == "unknown gap" {
							s.Gaps = append(s.Gaps, "unknown")
						}
					})
				}
			case "multiple containers", "shared incarnation":
				matched = name == "multiple containers"
				for i := 0; i < 3; i++ {
					editMemoryRestartSummary(t, &items[i], func(s *runtimeSummary) {
						peer := s.Measurements[0]
						peer.EntityID = "0000000000000001"
						if name == "multiple containers" {
							peer.InstanceID = "0000000000000003"
						}
						s.Measurements = append(s.Measurements, peer)
					})
				}
			case "overlapping estimates":
				matched = true
				edit(2, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[6].Value = 0.5 })
			case "missing scope":
				input.Scope = nil
			case "other service":
				input.Scope.ServiceSlug = "other"
			case "unverified host":
				setHostResourceScope(t, &items[4], "docker-compose", "checkout-api", "prod", 1, "PROMETHEUS")
				setRuntimeStep(t, &items[4], "1m")
			case "different mapping":
				editMemoryRestartMetadata(t, &items[2], func(q *queryMetadata) { q.MappingVersion++ })
				setRuntimeStep(t, &items[2], "1m")
			case "shifted grid":
				items[2].ObservedEnd = items[2].ObservedEnd.Add(time.Second)
			case "wrong step":
				setRuntimeStep(t, &items[2], "30s")
			case "raw cgroup":
				edit(0, func(o *runtimeMeasurementObservation) { o.MappingStatus = "raw_cgroup_only" })
			case "different incarnation":
				edit(2, func(o *runtimeMeasurementObservation) { o.InstanceID = "0000000000000002" })
			case "missing incarnation":
				edit(1, func(o *runtimeMeasurementObservation) { o.InstanceID = "" })
			case "unexpected delay":
				edit(2, func(o *runtimeMeasurementObservation) { o.Measurement.Delay = time.Second })
			case "wrong last sample":
				edit(0, func(o *runtimeMeasurementObservation) { o.LastObservedAt = &items[0].ObservedStart })
			case "reordered samples":
				matched = true
				for i := 0; i < 3; i++ {
					edit(i, func(o *runtimeMeasurementObservation) { slices.Reverse(o.Measurement.Samples) })
				}
			case "different container":
				edit(2, func(o *runtimeMeasurementObservation) { o.EntityID = "fedcba9876543210" })
			case "clock skew":
				edit(2, func(o *runtimeMeasurementObservation) { o.ClockSkew = true })
			case "missing source":
				edit(1, func(o *runtimeMeasurementObservation) { o.Measurement.SourceReference = "" })
			case "container replaced":
				edit(1, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[4].Value++ })
			case "late growth":
				edit(0, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[1].Value = 100 })
			case "earlier growth only":
				for i := 3; i < 6; i++ {
					edit(i, func(o *runtimeMeasurementObservation) {
						p := o.Measurement.Samples
						p[3].Value = p[2].Value + (p[2].Value - p[1].Value)
						p[0].Value = p[1].Value
					})
				}
			case "overlaps growth":
				edit(2, func(o *runtimeMeasurementObservation) {
					o.Measurement.Samples[6].Value = 1
					o.Measurement.Samples[7].Value = 0
				})
			case "no estimate":
				edit(2, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[7].Value = 0 })
			case "missing point":
				edit(2, func(o *runtimeMeasurementObservation) { o.Measurement.Samples = o.Measurement.Samples[1:] })
			case "duplicate measurement":
				editMemoryRestartSummary(t, &items[1], func(s *runtimeSummary) { s.Measurements = append(s.Measurements, s.Measurements[0]) })
			case "ambiguous start", "ambiguous host":
				other := items[1]
				if name == "ambiguous host" {
					other = items[4]
				}
				other.ID = memoryRestartLogID
				other.Completeness = "EXPIRED"
				input.Evidence = append(input.Evidence, other)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.RuleID == RuleHostResourcePressure })
			if i < 0 {
				t.Fatalf("host signal lost: %+v", result)
			}
			c := result.Candidates[i]
			event := memoryRestartAssessment(t, c, "matching_runtime_event")
			pressure := memoryRestartAssessment(t, c, "host_or_container_resource_pressure")
			if c.Confidence != ConfidenceLow || c.Proof.IndependentSourceGroupCount != 1 || len(pressure.EvidenceIDs) != 3 ||
				memoryRestartAssessment(t, c, "affected_scope_confirmed").Status != ProofStatusMissing {
				t.Fatalf("excess proof: %+v", c)
			}
			raw, err := json.Marshal(c)
			if err != nil || strings.Contains(string(raw), "node:9100") || strings.Contains(string(raw), "private") {
				t.Fatalf("unsafe candidate: %s", raw)
			}
			if !matched {
				if event.Status != ProofStatusMissing || len(event.EvidenceIDs) != 0 || len(c.SupportEvidenceIDs) != 3 || len(c.HostOOMWindows) != 0 || slices.Contains(c.Proof.Reasons, "host_pressure_followed_by_oom_window") {
					t.Fatalf("unexpected event: %s", raw)
				}
				return
			}
			want := []string{}
			for _, item := range items {
				want = append(want, item.ID)
			}
			slices.Sort(want)
			if event.Status != ProofStatusSatisfied || !slices.Equal(event.EvidenceIDs, want) || !slices.Equal(c.SupportEvidenceIDs, want) || !slices.Equal(c.Proof.SupportEvidenceIDs, want) ||
				!slices.Contains(c.Proof.Reasons, "host_pressure_followed_by_oom_window") {
				t.Fatalf("missing event proof: %s", raw)
			}
			containers := []string{"0123456789abcdef"}
			if name == "multiple containers" {
				containers = []string{"0000000000000001", "0123456789abcdef"}
			}
			if len(c.HostOOMWindows) != len(containers) {
				t.Fatalf("windows: %s", raw)
			}
			for i, w := range c.HostOOMWindows {
				if w.ContainerID != containers[i] || !w.StartExclusive.Equal(items[0].ObservedStart.Add(2*time.Minute)) || !w.EndInclusive.Equal(items[0].ObservedEnd) {
					t.Fatalf("wrong window: %+v", w)
				}
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("unstable input order: %v", err)
			}
		})
	}
}
