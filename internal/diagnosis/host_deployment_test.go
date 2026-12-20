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

func TestHostPressureDeploymentTiming(t *testing.T) {
	for _, tc := range []struct{ name, relation string }{
		{"before", "before"}, {"after", "after"}, {"during", "overlap"},
		{"touch start", "overlap"}, {"touch end", "overlap"}, {"instant", "overlap"},
		{"host only", "before"}, {"different offset", "before"},
		{"no scope", ""}, {"other service", ""}, {"other project", ""}, {"other environment", ""},
		{"wrong investigation", ""}, {"missing deployment", ""}, {"ambiguous deployments", ""},
		{"expired correction", ""}, {"partial deployment", ""}, {"failed deployment", ""}, {"source conflict", ""},
		{"wrong service ID", ""}, {"mismatched container step", "before"}, {"mismatched host grid", ""},
		{"unverified scrapes", ""}, {"partial metric", ""}, {"duplicate host snapshot", ""}, {"incomplete grid", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := hostScopeFixture(t)
			release := memoryDeploymentFixture(t)
			switch tc.name {
			case "failed deployment":
				editMemoryDeployment(t, &release, func(s map[string]any) { s["status"] = "FAILED" })
			case "source conflict":
				editMemoryDeployment(t, &release, func(s map[string]any) { s["source_conflicts"] = []string{"version"} })
			}
			event := release.Evidence[2]
			start := input.Evidence[3].ObservedStart
			end := start.Add(2 * time.Minute)
			switch tc.name {
			case "before":
				event.ObservedStart = end.Add(time.Millisecond)
			case "after":
				event.ObservedEnd = start.Add(-time.Millisecond)
				event.ObservedStart = start.Add(-time.Minute)
			case "during":
				event.ObservedStart = start.Add(time.Minute)
			case "touch start":
				event.ObservedStart = end
			case "touch end":
				event.ObservedStart = start.Add(-time.Minute)
				event.ObservedEnd = start
			case "instant":
				event.ObservedStart = start.Add(time.Minute)
				event.ObservedEnd = event.ObservedStart
			case "host only":
				input.Evidence = input.Evidence[3:6]
			case "different offset":
				zone := time.FixedZone("test", 8*3600)
				event.ObservedStart = event.ObservedStart.In(zone)
				event.ObservedEnd = event.ObservedEnd.In(zone)
			case "no scope":
				input.Scope = nil
			case "other service":
				input.Scope.ServiceSlug = "other"
			case "other project":
				input.Scope.ProjectID = memoryDeploymentID
			case "other environment":
				input.Scope.Environment = "staging"
			case "wrong investigation":
				input.Scope.InvestigationID = memoryDeploymentID
			case "ambiguous deployments", "expired correction":
				other := event
				other.ID = "e2222222-2222-4222-8222-222222222222"
				if tc.name == "expired correction" {
					other.Completeness = "EXPIRED"
				} else {
					other.IndependenceGroup = "deployment:" + other.ID
					other.QueryParameters = marshalMemoryRestart(t, configurationDeploymentQueryParameters{DeploymentEventID: other.ID})
				}
				input.Evidence = append(input.Evidence, other)
			case "partial deployment":
				event.Completeness = "PARTIAL"
			case "wrong service ID":
				event.EntityID = stringPointer(memoryDeploymentID)
			case "mismatched container step":
				setRuntimeStep(t, &input.Evidence[0], "2m")
			case "mismatched host grid":
				input.Evidence[3].ObservedEnd = input.Evidence[3].ObservedEnd.Add(time.Second)
				editMemoryRestartSummary(t, &input.Evidence[3], func(s *runtimeSummary) {
					s.Measurements[0].Measurement.Delay = time.Second
				})
			case "unverified scrapes":
				var params map[string]any
				if err := json.Unmarshal(input.Evidence[3].QueryParameters, &params); err != nil {
					t.Fatal(err)
				}
				delete(params, "host_scrape_max_age_seconds")
				input.Evidence[3].QueryParameters = marshalMemoryRestart(t, params)
			case "partial metric":
				input.Evidence[3].Completeness = "PARTIAL"
			case "duplicate host snapshot":
				other := input.Evidence[3]
				other.ID = "e2222222-2222-4222-8222-222222222222"
				other.Completeness = "EXPIRED"
				input.Evidence = append(input.Evidence, other)
			case "incomplete grid":
				editMemoryRestartSummary(t, &input.Evidence[3], func(s *runtimeSummary) {
					m := &s.Measurements[0].Measurement
					m.Samples = slices.Delete(m.Samples, 4, 5)
				})
			}
			if tc.name != "missing deployment" {
				input.Evidence = append(input.Evidence, event)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.RuleID == RuleHostResourcePressure })
			if i < 0 {
				t.Fatal("host pressure signal lost")
			}
			c := result.Candidates[i]
			if c.Proof == nil || c.Confidence != ConfidenceLow || c.TriggerChange != "" || !slices.Equal(c.Proof.IndependentSourceGroups, []string{"prometheus"}) ||
				slices.Contains(c.SupportEvidenceIDs, event.ID) || slices.Contains(c.ContradictEvidenceIDs, event.ID) ||
				!slices.Equal(c.SupportEvidenceIDs, c.Proof.SupportEvidenceIDs) || !slices.Equal(c.ContradictEvidenceIDs, c.Proof.ContradictEvidenceIDs) ||
				memoryRestartAssessment(t, c, "clock_skew_checked").Status != ProofStatusMissing {
				t.Fatalf("deployment changed pressure proof: %+v", c)
			}
			raw, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				Timing *struct {
					Relation string    `json:"relation"`
					ID       string    `json:"deployment_evidence_id"`
					Start    time.Time `json:"deployment_start"`
					End      time.Time `json:"deployment_end"`
				} `json:"host_deployment_timing"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			got := out.Timing
			reasons := map[string]string{"before": "host_pressure_predates_deployment", "after": "host_pressure_sampled_after_deployment", "overlap": "host_pressure_overlaps_deployment"}
			for relation, reason := range reasons {
				if slices.Contains(c.Proof.Reasons, reason) != (relation == tc.relation) {
					t.Fatalf("want %q, got %v", tc.relation, c.Proof.Reasons)
				}
			}
			if tc.relation == "" {
				if strings.Contains(string(raw), "host_deployment_timing") {
					t.Fatalf("unexpected timing: %+v", got)
				}
			} else {
				if got == nil || got.Relation != tc.relation || got.ID != event.ID || got.Start != event.ObservedStart.UTC() || got.End != event.ObservedEnd.UTC() || !slices.IsSorted(c.Proof.Reasons) {
					t.Fatalf("wrong comparison: %+v", got)
				}
				if tc.name == "host only" || tc.name == "mismatched container step" {
					if len(c.HostOOMWindows) != 0 || c.HostReadinessComparison != nil || len(c.SupportEvidenceIDs) != 3 {
						t.Fatalf("unexpected runtime proof: %+v", c)
					}
				} else if len(c.HostOOMWindows) != 1 || c.HostReadinessComparison == nil || len(c.SupportEvidenceIDs) != 7 {
					t.Fatalf("lost runtime proof: %+v", c)
				}
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("unstable result: %v", err)
			}
		})
	}
}
