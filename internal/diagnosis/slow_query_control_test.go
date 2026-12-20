package diagnosis

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
)

func TestSlowQueryResourceControls(t *testing.T) {
	start := time.Date(2026, 12, 10, 0, 0, 0, 123000000, time.UTC)
	end := start.Add(3 * time.Minute)
	for _, name := range []string{
		"complete", "two events", "missing host metric", "mixed mapping", "partial batch", "stale host", "low memory", "memory falls", "load rises", "busy CPU", "high load",
		"wrong route", "zero traffic", "traffic rises once", "traffic doubles", "missing pool", "pool grows once", "lock grows twice", "IO reset",
		"CPU rises", "IO reaches threshold", "high CPU pressure", "peer pressure", "ambiguous pressure", "partial pressure", "missing fingerprint",
		"unrelated SQL", "continued page", "second log snapshot", "other window", "misaligned wait", "other release",
		"two routes", "two operations", "ambiguous rise", "shifted log", "later rise", "out of window pressure",
	} {
		t.Run(name, func(t *testing.T) {
			input := slowQueryAlternativeFixture(t, start)
			log := &input.Evidence[1]
			_, entry, _ := slowQueryInstanceFixture(t, start, cpuPressureTemplateID, "percent")
			entry.Labels["host"] = ruleTestHostID
			fingerprint := strings.Repeat("a", 64)
			if name == "missing fingerprint" {
				fingerprint = ""
			}
			entry.Line = slowQueryLine(`{"query_sha256":"` + fingerprint + `",` + strings.Replace(entry.Line.Content[1:], "node-a", ruleTestHostID, 1))
			entries := []loki.Entry{entry}
			if name == "unrelated SQL" || name == "two events" || name == "other window" {
				other := entry
				other.Timestamp = start.Add(90 * time.Second)
				if name == "unrelated SQL" {
					other.Line = slowQueryLine(strings.Replace(entry.Line.Content, fingerprint, strings.Repeat("c", 64), 1))
				}
				if name == "other window" {
					other.Timestamp = end
				}
				entries = []loki.Entry{other, entry}
			}
			if name == "later rise" || name == "ambiguous rise" {
				input.Evidence[0].ValueSummary = mustPrometheusSummary(t, slowQuerySamples(start, .05, .1, .2, .3), "operation", "SELECT")
				input.Evidence[2].ValueSummary = mustPrometheusSummary(t, slowQuerySamples(start, .05, .1, .2, .3), "route", "/stock")
				entries[0].Timestamp = start.Add(90 * time.Second)
				if name == "later rise" {
					entries[0].Timestamp = end
				}
			}
			if name == "shifted log" {
				log.ObservedStart = start.Add(-time.Minute)
			}
			if name == "two routes" || name == "two operations" {
				index, label, value := 2, "route", "/other"
				if name == "two operations" {
					index, label, value = 0, "operation", "UPDATE"
				}
				var grid prometheusSummary
				if err := json.Unmarshal(input.Evidence[index].ValueSummary, &grid); err != nil {
					t.Fatal(err)
				}
				peer := grid.Series[0]
				peer.Labels = map[string]string{label: value}
				grid.Series = append(grid.Series, peer)
				input.Evidence[index].ValueSummary = marshalMemoryRestart(t, grid)
			}
			log.QueryParameters = marshalMemoryRestart(t, map[string]any{"template_id": slowQueryTemplateID, "template_version": 1, "first_page": name != "continued page", "direction": "backward", "limit": 20, "severity": ""})
			log.ValueSummary = marshalMemoryRestart(t, map[string]any{"entries": entries, "has_more": false, "empty": false, "partial": false, "time_skew": false})
			route := "/stock"
			rate := []float64{10, 10, 9, 9}
			switch name {
			case "wrong route":
				route = "/other"
			case "zero traffic":
				rate[2] = 0
			case "traffic rises once":
				rate[1] = 11
			case "traffic doubles":
				rate = []float64{10, 15, 20, 20}
			}
			input.Evidence[3].ValueSummary = mustPrometheusSummary(t, slowQuerySamples(start, rate...), "route", route)
			if name == "second log snapshot" {
				dup := *log
				dup.ID = secondMemoryEvidenceID
				dup.Completeness = "EXPIRED"
				input.Evidence = append(input.Evidence, dup)
			}
			hostValues := map[string][]float64{
				hostCPUtemplateID: {.4, .3, .2, .2}, hostLoadTemplateID: {.2, .2, .2, .2}, hostMemoryTemplateID: {1 << 30, 1 << 30, 2 << 30, 2 << 30},
			}
			switch name {
			case "missing host metric":
				delete(hostValues, hostLoadTemplateID)
			case "low memory":
				hostValues[hostMemoryTemplateID][0] = 1
			case "memory falls":
				hostValues[hostMemoryTemplateID][0] = 2 << 30
			case "load rises":
				hostValues[hostLoadTemplateID][1] = .3
			case "busy CPU":
				hostValues[hostCPUtemplateID][0] = 1
			case "high load":
				hostValues[hostLoadTemplateID][0] = 1
			}
			ids := []string{slowTrafficID}
			for _, host := range ruleHostResourceEvidence(t, "COMPLETE", start, end, hostValues) {
				version := 1
				if name == "mixed mapping" && host.ID == idForHostTemplate(hostCPUtemplateID) {
					version = 2
				}
				setHostResourceScope(t, &host, "docker-compose", "checkout-api", "prod", version, "PROMETHEUS")
				setRuntimeStep(t, &host, "1m")
				editMemoryRestartSummary(t, &host, func(s *runtimeSummary) {
					obs := &s.Measurements[0]
					obs.Instance = "node:9100"
					obs.LastObservedAt = &end
					obs.Measurement.SourceReference = "https://metrics.example.test/graph"
					obs.Measurement.Stale = name == "stale host"
					if name == "partial batch" {
						host.Completeness = "PARTIAL"
						s.Partial = true
						s.Gaps = []string{"healthy_peer_evidence_unavailable"}
					}
				})
				input.Evidence = append(input.Evidence, host)
				ids = append(ids, host.ID)
			}
			for i, template := range []string{poolWaitsTemplateID, lockWaitsTemplateID, ioWaitsTemplateID, cpuPressureTemplateID, ioPressureTemplateID} {
				unit := "waits"
				if i >= 3 {
					unit = "percent"
				}
				fixture, _, series := slowQueryInstanceFixture(t, start, template, unit)
				item := fixture.Evidence[3]
				item.ID = fmt.Sprintf("12345678-1234-4123-8123-%012d", i)
				labels := series[0].Labels
				labels["host_id"] = ruleTestHostID
				values := []float64{1, 1, 1, 1}
				switch template {
				case poolWaitsTemplateID:
					if name == "missing pool" {
						continue
					}
					if name == "pool grows once" {
						values = []float64{1, 2, 2, 2}
					}
					if name == "misaligned wait" {
						item.ObservedStart = start.Add(time.Second)
					}
				case lockWaitsTemplateID:
					if name == "lock grows twice" {
						values = []float64{1, 2, 3, 3}
					}
					if name == "other release" {
						labels["release"] = "v2"
					}
				case ioWaitsTemplateID:
					if name == "IO reset" {
						values[2] = 0
					}
				case cpuPressureTemplateID:
					if name == "CPU rises" {
						values[1] = 2
					}
					if name == "high CPU pressure" {
						values = []float64{11, 11, 11, 0}
					}
					if name == "peer pressure" {
						labels["container"] = "peer"
					}
				case ioPressureTemplateID:
					if name == "out of window pressure" {
						values[3] = 87
					}
					if name == "later rise" {
						values[0] = 18
					}
					if name == "IO reaches threshold" {
						values[0] = 10
					}
					if name == "partial pressure" {
						item.Completeness = "PARTIAL"
					}
					if name == "ambiguous pressure" {
						dup := item
						dup.ID = secondMemoryEvidenceID
						input.Evidence = append(input.Evidence, dup)
					}
				}
				series[0].Samples = slowQuerySamples(start, values...)
				item.ValueSummary = marshalMemoryRestart(t, prometheusSummary{Series: series})
				input.Evidence = append(input.Evidence, item)
				ids = append(ids, item.ID)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("%+v %v", result, err)
			}
			c := result.Candidates[0]
			a := memoryRestartAssessment(t, c, "resource_and_traffic_alternatives_checked")
			status := ProofStatusMissing
			var want []string
			switch name {
			case "complete", "two events", "out of window pressure", "later rise":
				status = ProofStatusSatisfied
				want = ids
				slices.Sort(want)
			case "traffic doubles":
				status = ProofStatusContradicted
				want = []string{slowTrafficID}
			case "lock grows twice":
				status = ProofStatusContradicted
				want = []string{"12345678-1234-4123-8123-000000000001"}
			case "high CPU pressure":
				status = ProofStatusContradicted
				want = []string{"12345678-1234-4123-8123-000000000003"}
			}
			if a.Status != status || !slices.Equal(a.EvidenceIDs, want) || c.Proof.IndependentSourceGroupCount != 2 || c.Confidence != ConfidenceMedium ||
				slices.Contains(c.Proof.Reasons, "sampled_slow_query_resource_controls") != (status == ProofStatusSatisfied) {
				t.Fatalf("assessment=%+v proof=%+v", a, c.Proof)
			}
			slices.Reverse(input.Evidence)
			if reversed, err := Analyze(context.Background(), input); err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("order changed: %+v %v", reversed, err)
			}
		})
	}
}
