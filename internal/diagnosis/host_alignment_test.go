package diagnosis

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
)

func TestHostPressureClockAlignment(t *testing.T) {
	for _, name := range []string{
		"aligned", "zero", "all negative", "at start", "at first midpoint", "at second midpoint", "at end", "just inside budget",
		"at budget", "opposite extremes", "cross start", "cross first midpoint", "cross second midpoint", "cross end", "outside enters", "order overlap", "observer crosses start", "peer can enter OOM", "target can leave OOM",
		"missing peer", "extra instance", "other host", "peer release", "duplicate peer", "missing sample", "legacy probes", "group failure", "no heap", "partial clock", "conflict",
	} {
		t.Run(name, func(t *testing.T) {
			input := hostScopeFixture(t)
			probe := &input.Evidence[6]
			start := probe.ObservedStart
			var query map[string]any
			var summary prometheusSummary
			if json.Unmarshal(probe.QueryParameters, &query) != nil || json.Unmarshal(probe.ValueSummary, &summary) != nil {
				t.Fatal("fixture")
			}
			if name != "legacy probes" {
				query["readiness_scrape_max_age_seconds"] = 15
			}
			probe.QueryParameters = marshalMemoryRestart(t, query)
			if name == "group failure" {
				summary.Series[1].Samples[7].Value = 0
				probe.ValueSummary = marshalMemoryRestart(t, summary)
			}
			clock := *probe
			clock.ID = "b5555555-5555-4555-8555-555555555555"
			clock.IndependenceGroup = "prometheus:prometheus.service.clock_difference.v1:v1"
			query["template_id"], query["unit"] = "prometheus.service.clock_difference.v1", "seconds"
			delete(query, "readiness_scrape_max_age_seconds")
			clock.QueryParameters = marshalMemoryRestart(t, query)
			for _, s := range summary.Series {
				for i := range s.Samples {
					s.Samples[i].Value = 0
				}
			}
			target, peer := &summary.Series[0], &summary.Series[1]
			target.Samples[0].Value = 0.25
			peer.Samples[7].Value = -0.5
			times := []int{16, 60, 110}
			want := false
			switch name {
			case "aligned":
				want = true
			case "zero":
				target.Samples[0].Value = 0
				peer.Samples[7].Value = 0
				want = true
			case "all negative":
				for _, s := range summary.Series {
					for i := range s.Samples {
						s.Samples[i].Value = -0.25
					}
				}
				want = true
			case "at start":
				times[0] = 1
				target.Samples[0].Value = 1
				want = true
			case "at first midpoint":
				times[1] = 31
				target.Samples[0].Value = 1
				want = true
			case "at second midpoint":
				times[2] = 91
				target.Samples[0].Value = 1
				want = true
			case "at end":
				times[2] = 119
				peer.Samples[7].Value = -1
				want = true
			case "just inside budget":
				target.Samples[0].Value = 14.499
				want = true
			case "at budget":
				target.Samples[0].Value = 14.5
			case "opposite extremes":
				target.Samples[0].Value = 8
				peer.Samples[7].Value = -8
			case "cross start":
				times[0] = 0
			case "cross first midpoint":
				times[1] = 30
			case "cross second midpoint":
				times[2] = 90
			case "cross end":
				times[2] = 120
			case "outside enters":
				times = append(times, 121)
				target.Samples[0].Value = 1
			case "order overlap":
				times = []int{16, 60, 61, 100}
				peer.Samples[7].Value = -0.75
			case "missing peer":
				summary.Series = summary.Series[:1]
			case "extra instance", "other host", "duplicate peer":
				extra := *peer
				extra.Labels = maps.Clone(peer.Labels)
				if name == "other host" {
					extra.Labels["host_id"] = "other-host"
					want = true
				}
				if name == "extra instance" {
					extra.Labels["container"] = "unknown"
				}
				summary.Series = append(summary.Series, extra)
			case "peer release":
				peer.Labels["release"] = "v2"
			case "missing sample":
				peer.Samples = peer.Samples[:7]
			case "partial clock":
				clock.Completeness = "PARTIAL"
			case "conflict":
				peer.Samples[7].Value = -301
			}
			clock.ValueSummary = marshalMemoryRestart(t, summary)
			page := Evidence{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa21", InvestigationID: input.InvestigationID, EntityType: "SERVICE", EntityID: &input.Scope.ServiceID, SourceType: "LOKI", ObservedStart: start, ObservedEnd: probe.ObservedEnd, Completeness: "COMPLETE", IndependenceGroup: "loki:loki.service.heap_samples.v1:v1"}
			page.QueryParameters = marshalMemoryRestart(t, map[string]any{"template_id": "loki.service.heap_samples.v1", "template_version": 1, "first_page": true, "limit": 20, "severity": "", "direction": "backward"})
			var entries []loki.Entry
			for i, sec := range times {
				at := start.Add(time.Duration(sec) * time.Second)
				labels := map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "host": ruleTestHostID, "container": "private-target", "release": "private-release", "runtime_type": "docker-compose"}
				fields := map[string]any{"time": at, "msg": "heap sample", "observer_started_at": start.Add(-time.Minute), "heap_objects_bytes": 100 + i}
				if name == "observer crosses start" {
					fields["observer_started_at"] = start
				}
				for k, v := range labels {
					fields[k] = v
				}
				entries = append(entries, loki.Entry{Timestamp: at, Labels: labels, Line: slowQueryLine(string(marshalMemoryRestart(t, fields)))})
			}
			slices.Reverse(entries)
			page.ValueSummary = marshalMemoryRestart(t, map[string]any{"entries": entries, "has_more": false, "empty": false, "partial": false, "time_skew": false})
			input.Evidence = append(input.Evidence, clock)
			if name != "no heap" {
				input.Evidence = append(input.Evidence, page)
			}
			if name == "peer can enter OOM" || name == "target can leave OOM" {
				// Reuse the same service window. The left boundary of the OOM estimate is exclusive.
				request := page
				request.ID = memoryDeploymentID
				request.IndependenceGroup = "loki:loki.service.slow_queries.v1:v1"
				request.QueryParameters = marshalMemoryRestart(t, map[string]any{"template_id": "loki.service.slow_queries.v1", "template_version": 1, "first_page": true, "limit": 20, "severity": "", "direction": "backward"})
				at := page.ObservedEnd.Add(-5 * time.Minute)
				labels := maps.Clone(entries[0].Labels)
				if name == "peer can enter OOM" {
					labels["container"] = "private-peer"
				} else {
					at = at.Add(250 * time.Millisecond)
				}
				fields := map[string]any{"time": at, "msg": "request completed", "status": 503, "duration_ms": 10, "route": "/stock"}
				for key, value := range labels {
					fields[key] = value
				}
				failure := loki.Entry{Timestamp: at, Labels: labels, Line: slowQueryLine(string(marshalMemoryRestart(t, fields)))}
				request.ValueSummary = marshalMemoryRestart(t, map[string]any{"entries": []loki.Entry{failure}, "has_more": false, "empty": false, "partial": false, "time_skew": false})
				input.Evidence = append(input.Evidence, request)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.RuleID == RuleHostResourcePressure })
			if i < 0 {
				t.Fatal("missing pressure signal")
			}
			c := result.Candidates[i]
			check := memoryRestartAssessment(t, c, "clock_skew_checked")
			status := ProofStatusMissing
			var ids []string
			if want {
				status = ProofStatusSatisfied
				for _, item := range input.Evidence {
					ids = append(ids, item.ID)
				}
				slices.Sort(ids)
			}
			if name == "conflict" {
				status = ProofStatusContradicted
				ids = []string{clock.ID}
			}
			if check.Status != status || !slices.Equal(check.EvidenceIDs, ids) || slices.Contains(c.SupportEvidenceIDs, clock.ID) != want || slices.Contains(c.Proof.Reasons, "sampled_host_clock_alignment") != want {
				t.Fatalf("want %s, got %+v", status, check)
			}
			if name != "no heap" && name != "conflict" && (c.HostHeapGrowth == nil || c.Proof.IndependentSourceGroupCount != 2 || c.Confidence != ConfidenceMedium) {
				t.Fatalf("unexpected support %+v", c.Proof)
			}
			if want && memoryRestartAssessment(t, c, "stronger_code_alternatives_checked").Status != ProofStatusMissing {
				t.Fatal("unverified code alternative")
			}
			if want {
				a := c.HostClockAlignment
				if a == nil || a.EvidenceID != clock.ID || a.InstanceCount != 2 || a.SampleCount != 16 {
					t.Fatalf("wrong coverage: %+v", a)
				}
				if name == "aligned" && (a.MinDifferenceSeconds != -0.5 || a.MaxDifferenceSeconds != 0.25) {
					t.Fatalf("wrong clock range: %+v", a)
				}
				if name == "all negative" && (a.MinDifferenceSeconds != -0.25 || a.MaxDifferenceSeconds != -0.25) {
					t.Fatal("range included unsampled zero")
				}
			}
			raw := string(marshalMemoryRestart(t, c))
			if strings.Contains(raw, "private-") || strings.Contains(raw, `"host_clock_alignment"`) != want {
				t.Fatal("unexpected public fields")
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatal("unstable result")
			}
		})
	}
}
