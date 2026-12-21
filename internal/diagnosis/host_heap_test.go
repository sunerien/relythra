package diagnosis

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
)

func TestHostPressureHeap(t *testing.T) {
	for _, name := range []string{
		"aligned", "off grid", "without probes", "midpoint ties", "flat", "interior drop", "duplicate time", "no middle", "late",
		"restart", "late observer", "before container", "zero", "fractional", "duplicate field", "wrong message", "other instance",
		"other release", "stream mismatch", "time mismatch", "truncated", "partial", "more pages", "wrong window", "ambiguous page", "unbound",
	} {
		t.Run(name, func(t *testing.T) {
			input := hostScopeFixture(t)
			base := input.Evidence[0]
			start := base.ObservedStart
			const template = "loki.service.heap_samples.v1"
			page := Evidence{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa21", InvestigationID: input.InvestigationID, EntityType: "SERVICE", EntityID: &input.Scope.ServiceID, SourceType: "LOKI", ObservedStart: start, ObservedEnd: base.ObservedEnd, Completeness: "COMPLETE", IndependenceGroup: "loki:" + template + ":v1"}
			page.QueryParameters = marshalMemoryRestart(t, map[string]any{"template_id": template, "template_version": 1, "first_page": true, "limit": 20, "severity": "", "direction": "backward"})
			if name == "without probes" {
				input.Evidence = input.Evidence[:6]
			}
			if name == "unbound" {
				editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) { s.Measurements[0].ReadinessBinding = nil })
			}
			if name == "partial" {
				page.Completeness = "PARTIAL"
			}
			if name == "wrong window" {
				page.ObservedEnd = page.ObservedEnd.Add(time.Second)
			}
			times := []int{0, 60, 120}
			switch name {
			case "midpoint ties":
				times = []int{0, 30, 90}
			case "off grid":
				times = []int{2, 59, 118}
			case "late":
				times = []int{59, 60, 120}
			case "interior drop":
				times = []int{0, 60, 90, 120}
			case "duplicate time":
				times = []int{0, 60, 60, 120}
			case "no middle":
				times = []int{0, 5, 120}
			}
			var entries []loki.Entry
			for i, sec := range times {
				at := start.Add(time.Duration(sec) * time.Second)
				labels := map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "host": ruleTestHostID, "container": "private-target", "release": "private-release", "runtime_type": "docker-compose"}
				if i == 1 && name == "other instance" {
					labels["container"] = "private-peer"
				}
				if i == 1 && name == "other release" {
					labels["release"] = "v2"
				}
				fields := map[string]any{"time": at, "msg": "heap sample", "observer_started_at": start.Add(-time.Minute), "heap_objects_bytes": 100 + i}
				for k, v := range labels {
					fields[k] = v
				}
				if name == "before container" {
					fields["observer_started_at"] = start.Add(-2 * time.Hour)
				}
				if name == "late observer" {
					fields["observer_started_at"] = start.Add(time.Second)
				}
				if i == 1 {
					switch name {
					case "flat":
						fields["heap_objects_bytes"] = 100
					case "interior drop":
						fields["heap_objects_bytes"] = 110
					case "zero":
						fields["heap_objects_bytes"] = 0
					case "fractional":
						fields["heap_objects_bytes"] = 101.5
					case "wrong message":
						fields["msg"] = "request completed"
					case "time mismatch":
						fields["time"] = start
					case "stream mismatch":
						fields["container"] = "private-peer"
					case "restart":
						fields["observer_started_at"] = start
					}
				}
				content := string(marshalMemoryRestart(t, fields))
				if i == 1 && name == "duplicate field" {
					content = `{"heap_objects_bytes":9,` + content[1:]
				}
				line := slowQueryLine(content)
				line.Truncated = i == 1 && name == "truncated"
				entries = append(entries, loki.Entry{Timestamp: at, Labels: labels, Line: line})
			}
			slices.Reverse(entries)
			page.ValueSummary = marshalMemoryRestart(t, map[string]any{"entries": entries, "has_more": name == "more pages", "empty": false, "partial": false, "time_skew": false})
			if name == "ambiguous page" {
				other := page
				other.ID = memoryDeploymentID
				input.Evidence = append(input.Evidence, other)
			}
			input.Evidence = append(input.Evidence, page)
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.RuleID == RuleHostResourcePressure })
			if i < 0 {
				t.Fatal("missing host")
			}
			c := result.Candidates[i]
			want := name == "aligned" || name == "off grid" || name == "without probes" || name == "midpoint ties"
			event := memoryRestartAssessment(t, c, "matching_runtime_event")
			if (c.HostHeapGrowth != nil) != want || !slices.Contains(c.MissingRequirements, "host_pressure_causality_unproven") || slices.Contains(c.MissingRequirements, "independent_resource_corroboration") == want ||
				slices.Contains(c.SupportEvidenceIDs, page.ID) != want || slices.Contains(event.EvidenceIDs, page.ID) != want || slices.Contains(c.Proof.Reasons, "mapped_heap_growth") != want {
				t.Fatalf("want heap support %v, got %+v gaps %v", want, event, c.MissingRequirements)
			}
			for _, id := range []string{"affected_scope_confirmed", "healthy_peer_comparison", "clock_skew_checked"} {
				if slices.Contains(memoryRestartAssessment(t, c, id).EvidenceIDs, page.ID) {
					t.Fatal(id)
				}
			}
			if strings.Contains(string(marshalMemoryRestart(t, c)), "private-") {
				t.Fatal("leaked labels")
			}
		})
	}
}
