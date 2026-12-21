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

func hostRestartFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := hostOOMFixture(t)
	log := memoryRestartFixture(t)[2]
	log.ObservedEnd = input.Evidence[0].ObservedEnd
	var params map[string]any
	if err := json.Unmarshal(log.QueryParameters, &params); err != nil {
		t.Fatal(err)
	}
	params["time_basis"] = "unverified_log_time"
	log.QueryParameters = marshalMemoryRestart(t, params)
	input.Evidence[2] = log
	for i := range 3 {
		item := &input.Evidence[i]
		item.Completeness = "PARTIAL"
		editMemoryRestartSummary(t, item, func(s *runtimeSummary) {
			s.Partial = true
			s.Gaps = []string{"container_incarnation_ambiguous", "container_lifecycle_events_unverified", "container_start_time_missing_or_ambiguous", "exporter_scrape_freshness_unavailable", "healthy_peer_evidence_unavailable"}
			if i == 2 {
				s.Events[0].Timestamp = log.ObservedStart.Add(165 * time.Second)
				s.Events[0].Line.OriginalBytes = len(s.Events[0].Line.Content)
				return
			}
			o := &s.Measurements[0]
			o.InstanceID = ""
			if i == 1 {
				for j := 3; j < len(o.Measurement.Samples); j++ {
					o.Measurement.Samples[j].Value = float64(log.ObservedStart.Add(150 * time.Second).Unix())
				}
			}
		})
	}
	return input
}

func TestHostPressureRestart(t *testing.T) {
	for _, name := range []string{
		"aligned", "at start", "at next sample", "two logs", "two containers", "before start", "late log", "wrong container", "wrong mapping", "untrusted phrase", "truncated line", "unverified origin", "out of window", "missing log", "duplicate log", "different window", "clock gap", "missing gap", "truncated page", "mixed batch", "outlier without flags", "wrong bytes", "unexpected gap",
		"flat memory", "incomplete grid", "duplicate observation", "instance present", "wrong host", "stale", "no jump", "jump during pressure", "second jump", "future start", "backdated start", "fractional start", "missing source", "other step", "duplicate metric",
	} {
		t.Run(name, func(t *testing.T) {
			input := hostRestartFixture(t)
			items := input.Evidence
			at := items[0].ObservedStart
			matched := false
			editMemoryRestartSummary(t, &items[2], func(s *runtimeSummary) {
				e := &s.Events[0]
				switch name {
				case "aligned", "two containers":
					matched = true
				case "at start":
					matched = true
					e.Timestamp = at.Add(150 * time.Second)
				case "at next sample":
					matched = true
					e.Timestamp = at.Add(3 * time.Minute)
				case "two logs":
					matched = true
					other := *e
					other.Timestamp = at.Add(170 * time.Second)
					s.Events = append(s.Events, other)
					slices.Reverse(s.Events)
				case "outlier without flags":
					other := *e
					other.Timestamp = at.Add(-time.Second)
					s.Events = append(s.Events, other)
				case "wrong bytes":
					e.Line.OriginalBytes++
				case "before start":
					e.Timestamp = at.Add(150*time.Second - time.Nanosecond)
				case "late log":
					e.Timestamp = at.Add(3*time.Minute + time.Nanosecond)
				case "wrong container":
					e.ContainerID = "0000000000000000"
				case "wrong mapping":
					e.MappingVersion++
				case "untrusted phrase":
					e.Line.Content = "container restarted unsuccessfully"
					e.Line.OriginalBytes = len(e.Line.Content)
				case "truncated line":
					e.Line.Truncated = true
				case "unverified origin":
					e.Line.Source = "other"
				case "out of window":
					e.OutsideTimeWindow = true
				case "missing log":
					s.Events = nil
				}
				if name == "two containers" {
					other := *e
					other.ContainerID = "0000000000000001"
					s.Events = append(s.Events, other)
				}
			})
			for i := range 3 {
				editMemoryRestartSummary(t, &items[i], func(s *runtimeSummary) {
					switch name {
					case "mixed batch":
						if i == 1 {
							s.Gaps = s.Gaps[:3]
						}
					case "unexpected gap":
						s.Gaps = append(s.Gaps, "unknown")
					case "clock gap":
						s.Gaps = append(s.Gaps, "container_lifecycle_events_time_skewed")
					case "missing gap":
						s.Gaps = s.Gaps[1:]
					case "truncated page":
						s.Gaps = append(s.Gaps, "container_lifecycle_events_truncated")
					}
					if i == 2 {
						return
					}
					o := &s.Measurements[0]
					samples := o.Measurement.Samples
					if name == "two containers" {
						other := *o
						other.EntityID = "0000000000000001"
						s.Measurements = append(s.Measurements, other)
					}
					if i == 0 {
						switch name {
						case "flat memory":
							samples[1].Value = samples[0].Value
						case "incomplete grid":
							o.Measurement.Samples = samples[1:]
						case "duplicate observation":
							s.Measurements = append(s.Measurements, *o)
						case "instance present":
							o.InstanceID = "0123456789abcdef"
						case "wrong host":
							o.HostID = "other"
						case "stale":
							o.Measurement.Stale = true
						}
						return
					}
					switch name {
					case "no jump":
						for j := 3; j < len(samples); j++ {
							samples[j].Value = samples[0].Value
						}
					case "jump during pressure":
						samples[2].Value = float64(at.Add(100 * time.Second).Unix())
					case "second jump":
						samples[7].Value = float64(at.Add(7 * time.Minute).Unix())
					case "future start":
						for j := 3; j < len(samples); j++ {
							samples[j].Value = float64(at.Add(181 * time.Second).Unix())
						}
					case "backdated start":
						for j := 3; j < len(samples); j++ {
							samples[j].Value = float64(at.Add(120 * time.Second).Unix())
						}
					case "fractional start":
						for j := 3; j < len(samples); j++ {
							samples[j].Value += 0.5
						}
					case "missing source":
						o.Measurement.SourceReference = ""
					}
				})
			}
			switch name {
			case "different window":
				items[2].ObservedEnd = at.Add(6 * time.Minute)
			case "other step":
				setRuntimeStep(t, &items[1], "30s")
			case "duplicate log", "duplicate metric":
				other := items[2]
				if name == "duplicate metric" {
					other = items[0]
				}
				other.ID = oomEvidenceID
				other.Completeness = "EXPIRED"
				input.Evidence = append(input.Evidence, other)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			index := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.RuleID == RuleHostResourcePressure })
			if index < 0 {
				t.Fatal("lost pressure")
			}
			c := result.Candidates[index]
			a := memoryRestartAssessment(t, c, "matching_runtime_event")
			if c.Confidence != ConfidenceLow || len(c.HostOOMWindows) > 0 || c.HostReadinessComparison != nil ||
				memoryRestartAssessment(t, c, "affected_scope_confirmed").Status != ProofStatusMissing || memoryRestartAssessment(t, c, "clock_skew_checked").Status != ProofStatusMissing {
				t.Fatalf("overstated proof %+v", c)
			}
			raw := string(marshalMemoryRestart(t, c))
			if strings.Contains(raw, "container restarted") || strings.Contains(raw, "example.test") {
				t.Fatal("log or reference leaked")
			}
			if !matched {
				if a.Status != ProofStatusMissing || len(c.SupportEvidenceIDs) != 3 || strings.Contains(raw, "host_restart_signals") || c.Proof.IndependentSourceGroupCount != 1 {
					t.Fatalf("false restart: %+v", a)
				}
				return
			}
			ids := []string{"0123456789abcdef"}
			if name == "two containers" {
				ids = []string{"0000000000000001", "0123456789abcdef"}
			}
			logged := at.Add(165 * time.Second)
			switch name {
			case "at start":
				logged = at.Add(150 * time.Second)
			case "at next sample":
				logged = at.Add(3 * time.Minute)
			}
			if len(c.HostRestartSignals) != len(ids) || !slices.Contains(c.MissingRequirements, "lifecycle_log_unverified") || !slices.Contains(c.MissingRequirements, "independent_resource_corroboration") {
				t.Fatalf("signals or gaps: %+v", c)
			}
			for i, signal := range c.HostRestartSignals {
				if signal.ContainerID != ids[i] || signal.LogEvidenceID != memoryRestartLogID ||
					!signal.ReportedStart.Equal(at.Add(150*time.Second)) || !signal.LoggedAt.Equal(logged) {
					t.Fatalf("wrong signal: %+v", signal)
				}
			}
			var want []string
			for _, item := range items {
				want = append(want, item.ID)
			}
			slices.Sort(want)
			if a.Status != ProofStatusSatisfied || !slices.Equal(a.EvidenceIDs, want) ||
				!slices.Equal(c.SupportEvidenceIDs, want) || !slices.Equal(c.Proof.SupportEvidenceIDs, want) ||
				c.Proof.IndependentSourceGroupCount != 2 || !slices.Contains(c.Proof.Reasons, "host_pressure_followed_by_restart_signal") {
				t.Fatalf("missing restart: %+v", a)
			}
			slices.Reverse(input.Evidence)
			again, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(again, result) {
				t.Fatalf("unstable: %v", err)
			}
		})
	}
}
