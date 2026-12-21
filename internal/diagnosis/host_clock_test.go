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

func TestHostPressureClockSkew(t *testing.T) {
	for _, tc := range []struct {
		name     string
		conflict bool
	}{
		{"early", true}, {"late", true}, {"host only", true}, {"truncated page", true}, {"mixed events", true}, {"group failure", true},
		{"at lower bound", false}, {"at upper bound", false}, {"inside tolerance", false}, {"in range", false}, {"zero time", false},
		{"no skew flag", false}, {"no event flag", false}, {"no outside gap", false}, {"no events", false},
		{"unmapped", false}, {"invalid ID", false}, {"wrong event version", false}, {"wrong host", false}, {"wrong mapping", false},
		{"wrong service", false}, {"wrong environment", false}, {"wrong basis", false}, {"wrong group", false},
		{"different window", false}, {"expired", false}, {"duplicate snapshot", false}, {"no reference", false},
		{"unverified host", false}, {"wrong source", false}, {"wrong classification", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := hostScopeFixture(t)
			log := memoryRestartFixture(t)[2]
			log.ID = "d5555555-5555-4555-8555-555555555555"
			log.Completeness = "PARTIAL"
			log.ObservedEnd = input.Evidence[3].ObservedEnd
			var params map[string]any
			if err := json.Unmarshal(log.QueryParameters, &params); err != nil {
				t.Fatal(err)
			}
			params["time_basis"] = "unverified_log_time"
			var summary runtimeSummary
			if err := json.Unmarshal(log.ValueSummary, &summary); err != nil {
				t.Fatal(err)
			}
			summary.Partial = true
			summary.Gaps = []string{"container_lifecycle_events_unverified", "container_lifecycle_events_outside_window", "container_lifecycle_events_time_skewed"}
			event := &summary.Events[0]
			event.Timestamp = log.ObservedEnd.Add(5*time.Minute + time.Nanosecond)
			event.OutsideTimeWindow = true
			event.Line.Content = "private-content"
			event.SourceReference = "https://loki.example.test/private-query"
			var counter []string
			switch tc.name {
			case "early":
				event.Timestamp = log.ObservedStart.Add(-5*time.Minute - time.Nanosecond)
			case "host only":
				input.Evidence = input.Evidence[3:6]
			case "truncated page":
				summary.Gaps = append(summary.Gaps, "container_lifecycle_events_truncated")
			case "mixed events":
				other := *event
				other.Timestamp = log.ObservedStart
				other.OutsideTimeWindow = false
				summary.Events = append(summary.Events, other)
				slices.Reverse(summary.Events)
			case "group failure":
				item := &input.Evidence[6]
				var probes prometheusSummary
				if err := json.Unmarshal(item.ValueSummary, &probes); err != nil {
					t.Fatal(err)
				}
				probes.Series[1].Samples[7].Value = 0
				item.ValueSummary = marshalMemoryRestart(t, probes)
				counter = []string{item.ID}
			case "at lower bound":
				event.Timestamp = log.ObservedStart.Add(-5 * time.Minute)
			case "at upper bound":
				event.Timestamp = log.ObservedEnd.Add(5 * time.Minute)
			case "inside tolerance":
				event.Timestamp = log.ObservedEnd.Add(time.Minute)
			case "in range":
				event.Timestamp = log.ObservedStart
				event.OutsideTimeWindow = false
			case "zero time":
				event.Timestamp = time.Time{}
			case "no skew flag":
				summary.Gaps = summary.Gaps[:2]
			case "no event flag":
				event.OutsideTimeWindow = false
			case "no outside gap":
				summary.Gaps = slices.Delete(summary.Gaps, 1, 2)
			case "no events":
				summary.Events = nil
			case "unmapped":
				event.ContainerID = ""
				event.MappingVersion = 0
			case "invalid ID":
				event.ContainerID = "cgroup"
			case "wrong event version":
				event.MappingVersion++
			case "wrong host":
				log.EntityID = stringPointer("other-host")
			case "wrong mapping":
				params["mapping_version"] = 2
				event.MappingVersion = 2
			case "wrong service":
				params["service"] = "other"
			case "wrong environment":
				params["environment"] = "other"
			case "wrong basis":
				params["time_basis"] = "query_evaluation_time"
			case "wrong group":
				log.IndependenceGroup = "loki:other:v1"
			case "different window":
				log.ObservedStart = log.ObservedStart.Add(time.Minute)
			case "expired":
				log.Completeness = "EXPIRED"
			case "no reference":
				event.SourceReference = " "
			case "unverified host":
				input.Evidence[3].Completeness = "PARTIAL"
			case "wrong source":
				event.Line.Source = "other"
			case "wrong classification":
				event.Classification = "verified"
			}
			log.QueryParameters = marshalMemoryRestart(t, params)
			log.ValueSummary = marshalMemoryRestart(t, summary)
			if tc.name == "duplicate snapshot" {
				other := log
				other.ID = memoryDeploymentID
				other.Completeness = "EXPIRED"
				input.Evidence = append(input.Evidence, other)
			}
			input.Evidence = append(input.Evidence, log)
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.RuleID == RuleHostResourcePressure })
			if i < 0 {
				t.Fatal("lost pressure signal")
			}
			c := result.Candidates[i]
			check := memoryRestartAssessment(t, c, "clock_skew_checked")
			status := ProofStatusMissing
			var ids []string
			if tc.conflict {
				status = ProofStatusContradicted
				ids = []string{log.ID}
				counter = append(counter, log.ID)
				slices.Sort(counter)
			}
			if check.Status != status || !slices.Equal(check.EvidenceIDs, ids) || !slices.Equal(c.ContradictEvidenceIDs, counter) ||
				!slices.Equal(c.Proof.ContradictEvidenceIDs, counter) || slices.Contains(c.Proof.Reasons, "runtime_log_timestamp_out_of_bounds") != tc.conflict {
				t.Fatalf("want %s, got %+v counter %v", status, check, c.ContradictEvidenceIDs)
			}
			if c.Confidence != ConfidenceLow || !slices.Equal(c.Proof.IndependentSourceGroups, []string{"prometheus"}) ||
				slices.Contains(c.SupportEvidenceIDs, log.ID) || !slices.Equal(c.SupportEvidenceIDs, c.Proof.SupportEvidenceIDs) || !slices.IsSorted(c.Proof.Reasons) {
				t.Fatalf("unexpected clock support: %+v", c.Proof)
			}
			if strings.Contains(string(marshalMemoryRestart(t, c)), "private-") {
				t.Fatal("leaked log data")
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("unstable result: %v", err)
			}
		})
	}
}

func TestHostPressureServiceClock(t *testing.T) {
	const clockID = "b5555555-5555-4555-8555-555555555555"
	const target = "0123456789abcdef"
	for _, tc := range []struct{ name, want string }{
		{"both clocks", target}, {"ahead", target}, {"behind", target}, {"peer", scopePeerID}, {"tie", scopePeerID}, {"earliest", target}, {"at window end", target},
		{"at tolerance", ""}, {"negative tolerance", ""}, {"other host", ""}, {"unmapped", ""}, {"wrong release", ""}, {"wrong project", ""}, {"wrong service", ""}, {"wrong environment", ""},
		{"missing point", ""}, {"duplicate", ""}, {"expired correction", ""}, {"partial", ""}, {"wrong step", ""}, {"wrong unit", ""}, {"shifted window", ""}, {"wrong group", ""}, {"no binding", ""}, {"no OOM", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := hostScopeFixture(t)
			item := input.Evidence[6]
			item.ID = clockID
			const template = "prometheus.service.clock_difference.v1"
			item.IndependenceGroup = "prometheus:" + template + ":v1"
			var query serviceMetricParameters
			var summary prometheusSummary
			if json.Unmarshal(item.QueryParameters, &query) != nil || json.Unmarshal(item.ValueSummary, &summary) != nil {
				t.Fatal("clock fixture")
			}
			query.TemplateID, query.Unit = template, "seconds"
			for _, series := range summary.Series {
				for i := range series.Samples {
					series.Samples[i].Value = 0.15
				}
			}
			first, peer := summary.Series[0].Samples, summary.Series[1].Samples
			first[1].Value = 300.125
			switch tc.name {
			case "both clocks":
				conflict := memoryRestartFixture(t)[2]
				conflict.ID = memoryDeploymentID
				conflict.ObservedEnd = item.ObservedEnd
				conflict.Completeness = "PARTIAL"
				var params map[string]any
				if err := json.Unmarshal(conflict.QueryParameters, &params); err != nil {
					t.Fatal(err)
				}
				params["time_basis"] = "unverified_log_time"
				conflict.QueryParameters = marshalMemoryRestart(t, params)
				editMemoryRestartSummary(t, &conflict, func(s *runtimeSummary) {
					s.Partial = true
					s.Gaps = []string{"container_lifecycle_events_time_skewed", "container_lifecycle_events_outside_window", "container_lifecycle_events_unverified"}
					s.Events[0].Timestamp = item.ObservedEnd.Add(6 * time.Minute)
					s.Events[0].OutsideTimeWindow = true
				})
				input.Evidence = append(input.Evidence, conflict)
			case "behind":
				first[1].Value = -300.125
			case "peer":
				first[1].Value, peer[1].Value = 0, 301
			case "tie":
				peer[1].Value = -301
			case "earliest":
				peer[2].Value = -601
			case "at window end":
				first[1].Value, first[7].Value = 0, 301
			case "at tolerance":
				first[1].Value = 300
			case "negative tolerance":
				first[1].Value = -300
			case "other host":
				summary.Series[0].Labels["host_id"] = "other-host"
			case "unmapped":
				summary.Series[0].Labels["container"] = "other"
			case "wrong release":
				summary.Series[0].Labels["release"] = "other"
			case "wrong project":
				summary.Series[0].Labels["project"] = "other"
			case "wrong service":
				query.Service = "other"
			case "wrong environment":
				query.Environment = "other"
			case "missing point":
				summary.Series[0].Samples = first[:7]
			case "duplicate":
				summary.Series = append(summary.Series, summary.Series[0])
			case "expired correction":
				copy := item
				copy.ID = memoryDeploymentID
				copy.Completeness = "EXPIRED"
				copy.QueryParameters = marshalMemoryRestart(t, query)
				input.Evidence = append(input.Evidence, copy)
			case "partial":
				item.Completeness = "PARTIAL"
			case "wrong step":
				query.Step = "30s"
			case "wrong unit":
				query.Unit = "milliseconds"
			case "shifted window":
				item.ObservedEnd = item.ObservedEnd.Add(time.Second)
			case "wrong group":
				item.IndependenceGroup = "prometheus:other:v1"
			case "no binding":
				editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) { s.Measurements[0].ReadinessBinding = nil })
			case "no OOM":
				input.Evidence = append(input.Evidence[:2:2], input.Evidence[3:]...)
			}
			item.QueryParameters = marshalMemoryRestart(t, query)
			item.ValueSummary = marshalMemoryRestart(t, summary)
			input.Evidence = append(input.Evidence, item)
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.RuleID == RuleHostResourcePressure })
			if i < 0 {
				t.Fatal("lost host signal")
			}
			c := result.Candidates[i]
			check := memoryRestartAssessment(t, c, "clock_skew_checked")
			if c.Confidence != ConfidenceLow || c.Proof.IndependentSourceGroupCount != 1 || slices.Contains(c.SupportEvidenceIDs, clockID) {
				t.Fatal("clock counted as support")
			}
			raw := string(marshalMemoryRestart(t, c))
			if strings.Contains(raw, "private-") {
				t.Fatal("private identity leaked")
			}
			if tc.want == "" {
				if check.Status != ProofStatusMissing || len(c.ContradictEvidenceIDs) != 0 || strings.Contains(raw, "host_clock_conflict") {
					t.Fatalf("false conflict: %+v", check)
				}
				return
			}
			conflict := c.HostClockConflict
			if conflict == nil || conflict.ContainerID != tc.want || conflict.EvidenceID != clockID {
				t.Fatalf("wrong mapped conflict %+v", conflict)
			}
			wantIDs := []string{clockID}
			if tc.name == "both clocks" {
				wantIDs = uniqueSorted(append(wantIDs, memoryDeploymentID))
			}
			if check.Status != ProofStatusContradicted || !slices.Equal(check.EvidenceIDs, wantIDs) || !slices.Equal(c.ContradictEvidenceIDs, check.EvidenceIDs) ||
				!slices.Contains(c.Proof.Reasons, "service_clock_difference_out_of_bounds") || len(c.HostOOMWindows) != 1 || c.HostReadinessComparison != nil || c.HostRequestFailure != nil {
				t.Fatalf("wrong clock evidence: %+v", check)
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(reversed, result) {
				t.Fatal("unstable")
			}
		})
	}
}
