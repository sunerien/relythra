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
