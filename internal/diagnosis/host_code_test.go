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
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
)

func hostConfigurationFixture(t *testing.T, scenario string) AnalysisInput {
	t.Helper()
	input := hostOOMFixture(t)
	input.Scope.ProjectSlug = "shop"
	memory := input.Evidence[0]
	start, end := memory.ObservedStart, memory.ObservedEnd
	config := configurationDependencyFixture(t).Evidence
	config[0].ID = "11111111-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	config[1].ObservedStart = start.Add(-2 * time.Minute)
	config[1].ObservedEnd = start.Add(-time.Minute)
	var change configurationGitHubSummary
	if err := json.Unmarshal(config[2].ValueSummary, &change); err != nil {
		t.Fatal(err)
	}
	change.PullRequests = []json.RawMessage{json.RawMessage(`{"number":1}`)}
	if scenario == "invalid PR" {
		change.PullRequests = []json.RawMessage{json.RawMessage(`{}`)}
	}
	if scenario == "wrong digest" {
		change.Diff.Content = strings.Replace(change.Diff.Content, "new", "bad", 1)
	}
	if scenario == "partial diff" {
		config[2].Completeness = "PARTIAL"
	}
	config[2].ValueSummary = marshalMemoryRestart(t, change)

	binding := datasource.ReadinessBinding{Container: "app-1", Release: "v1"}
	switch scenario {
	case "wrong container":
		binding.Container = "app-2"
	case "wrong release":
		binding.Release = "v2"
	case "no binding":
		binding = datasource.ReadinessBinding{}
	case "deployment touches pressure":
		config[1].ObservedEnd = start
	}
	editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) {
		if binding.Container != "" {
			s.Measurements[0].ReadinessBinding = marshalMemoryRestart(t, binding)
		}
	})
	editMemoryRestartSummary(t, &input.Evidence[1], func(s *runtimeSummary) {
		at := start.Add(-90 * time.Second)
		if scenario == "before deployment" {
			at = config[1].ObservedStart.Add(-time.Second)
		}
		if scenario == "after deployment" {
			at = config[1].ObservedEnd.Add(time.Second)
		}
		for i := range s.Measurements[0].Measurement.Samples {
			s.Measurements[0].Measurement.Samples[i].Value = unixSeconds(at)
		}
	})
	host := ruleTestHostID
	if scenario == "other host" {
		host = "other-host"
	}
	for _, i := range []int{0, 4} {
		var page map[string]any
		if err := json.Unmarshal(config[i].ValueSummary, &page); err != nil {
			t.Fatal(err)
		}
		config[i].ObservedStart, config[i].ObservedEnd = start, end
		for j, raw := range page["entries"].([]any) {
			entry := raw.(map[string]any)
			labels := entry["labels"].(map[string]any)
			labels["host"] = host
			if scenario == "host alias" {
				labels["host_id"] = "another"
			}
			at := start.Add(time.Duration(90-60*j) * time.Second)
			if scenario == "late error" && j == 0 {
				at = start.Add(121 * time.Second)
			}
			if scenario == "shift out" && j == 0 {
				at = start.Add(120 * time.Second)
			}
			if scenario == "collapsed burst" && j == 0 {
				at = start.Add(30500 * time.Millisecond)
			}
			if scenario == "edge" && j == 0 {
				at = start.Add(120*time.Second - time.Second/2)
			}
			entry["timestamp"] = at
		}
		config[i].ValueSummary = marshalMemoryRestart(t, page)
	}
	probe := &config[3]
	probe.ObservedStart, probe.ObservedEnd = start, end
	var params map[string]any
	var probes prometheusSummary
	if json.Unmarshal(probe.QueryParameters, &params) != nil || json.Unmarshal(probe.ValueSummary, &probes) != nil {
		t.Fatal("probe fixture")
	}
	if scenario != "legacy probes" {
		params["readiness_scrape_max_age_seconds"] = 15
	}
	probe.QueryParameters = marshalMemoryRestart(t, params)
	series := &probes.Series[0]
	series.Labels["host_id"] = host
	series.Samples = nil
	for at := start; !at.After(end); at = at.Add(time.Minute) {
		series.Samples = append(series.Samples, prometheus.Sample{Timestamp: at, Value: 1})
	}
	if scenario == "failed probe" {
		series.Samples[1].Value = 0
	}
	probe.ValueSummary = marshalMemoryRestart(t, probes)
	clock := *probe
	series.Labels["host_id"] = ruleTestHostID
	series.Labels["container"], series.Labels["release"] = binding.Container, binding.Release
	clock.ID = "b5555555-5555-4555-8555-555555555555"
	clock.IndependenceGroup = "prometheus:prometheus.service.clock_difference.v1:v1"
	delete(params, "readiness_scrape_max_age_seconds")
	params["template_id"], params["unit"] = "prometheus.service.clock_difference.v1", "seconds"
	clock.QueryParameters = marshalMemoryRestart(t, params)
	for i := range series.Samples {
		series.Samples[i].Value = -0.5
	}
	if scenario == "wide spread" {
		series.Samples[0].Value = 14.5
	}
	if scenario == "clock conflict" {
		series.Samples[1].Value = 301
	}
	clock.ValueSummary = marshalMemoryRestart(t, probes)
	input.Evidence = append(input.Evidence, config...)
	if scenario != "no clock" {
		input.Evidence = append(input.Evidence, clock)
	}
	if scenario == "duplicate deployment" {
		other := config[1]
		other.ID = memoryDeploymentID
		input.Evidence = append(input.Evidence, other)
	}
	if scenario == "duplicate clock" {
		other := clock
		other.ID = memoryDeploymentID
		input.Evidence = append(input.Evidence, other)
	}
	if scenario == "no OOM" {
		input.Evidence = slices.Delete(input.Evidence, 2, 3)
	}
	return input
}

func TestHostPressureConfigurationAlternative(t *testing.T) {
	for _, name := range []string{
		"conflict", "edge", "other host", "host alias", "wrong release", "wrong container", "no binding",
		"before deployment", "after deployment", "deployment touches pressure", "late error", "shift out", "collapsed burst",
		"legacy probes", "failed probe", "invalid PR", "wrong digest", "partial diff", "no clock", "clock conflict", "wide spread",
		"duplicate clock", "duplicate deployment", "no OOM",
	} {
		t.Run(name, func(t *testing.T) {
			input := hostConfigurationFixture(t, name)
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			find := func(rule string) Candidate {
				for _, c := range result.Candidates {
					if c.RuleID == rule {
						return c
					}
				}
				t.Fatalf("lost %s", rule)
				return Candidate{}
			}
			host := find(RuleHostResourcePressure)
			config := find(RuleConfigurationErrorSignal)
			check := memoryRestartAssessment(t, host, "stronger_code_alternatives_checked")
			want := name == "conflict" || name == "edge"
			if want {
				link := host.HostCodeConflict
				if link == nil || link.RuleID != config.RuleID || link.ServiceID != config.EntityID || len(host.HostOOMWindows) != 1 ||
					link.ContainerID != host.HostOOMWindows[0].ContainerID || link.GitHubEvidenceID != configurationGitHubEvidenceID ||
					link.ClockEvidenceID != "b5555555-5555-4555-8555-555555555555" {
					t.Fatalf("wrong conflict link: %+v", link)
				}
				if config.Confidence != ConfidenceHigh || host.Confidence != ConfidenceInconclusive || check.Status != ProofStatusContradicted || !slices.Equal(check.EvidenceIDs, []string{configurationGitHubEvidenceID}) || !slices.Equal(host.ContradictEvidenceIDs, check.EvidenceIDs) {
					t.Fatalf("config %s host %s assessment %+v", config.Confidence, host.Confidence, check)
				}
			} else if host.Confidence != ConfidenceLow || check.Status != ProofStatusMissing || len(check.EvidenceIDs) != 0 {
				t.Fatalf("false code conflict %+v", check)
			}
			if host.Proof.Confidence != host.Confidence || !slices.Equal(host.SupportEvidenceIDs, host.Proof.SupportEvidenceIDs) || host.Proof.IndependentSourceGroupCount != 1 || slices.Contains(host.SupportEvidenceIDs, configurationGitHubEvidenceID) || host.TriggerChange != "" || slices.Contains(host.Proof.Reasons, "conflicting_candidates") != want || slices.Contains(host.Proof.Reasons, "competing_deployed_configuration_change") != want {
				t.Fatalf("unexpected host %+v", host.Proof)
			}
			raw := string(marshalMemoryRestart(t, host))
			if strings.Contains(raw, `"host_code_conflict"`) != want || strings.Contains(raw, "app-1") || strings.Contains(raw, "DB_HOST") || strings.Contains(raw, configurationCommitSHA) {
				t.Fatal("wrong public fields")
			}
			slices.Reverse(input.Evidence)
			reversed, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(reversed, result) {
				t.Fatal("unstable candidates")
			}
		})
	}
}

// The SQL proof has already verified the deployed fingerprint and quiet
// controls. Exercise the additional join to the selected Runtime evidence.
func TestHostQueryConflict(t *testing.T) {
	for _, name := range []string{
		"matched", "multiple events", "other host", "other release", "other container", "different curves",
		"legacy probes", "gap", "overlapping rise", "inconsistent application time", "clock spread before pressure",
		"shift to start", "shift to pressure", "inside pressure boundary", "second event on boundary", "no clock", "wrong page", "no change", "no binding",
	} {
		t.Run(name, func(t *testing.T) {
			in := hostConfigurationFixture(t, name)
			snapshot := func(e Evidence) *hostContainerSnapshot {
				var summary runtimeSummary
				q, ok, err := registeredTemplate(e)
				if !ok || err != nil || json.Unmarshal(e.ValueSummary, &summary) != nil {
					t.Fatal("invalid Runtime fixture")
				}
				return validatedHostSeries(e, q, summary, false)
			}
			memory, starts := snapshot(in.Evidence[0]), snapshot(in.Evidence[1])
			id := memory.summary.Measurements[0].EntityID
			first := memory.item.ObservedStart
			last := first.Add(2 * time.Minute)
			host := Candidate{EntityID: ruleTestHostID, HostPressureWindow: &HostPressureWindow{Start: last},
				SupportEvidenceIDs: []string{in.Evidence[3].ID, in.Evidence[4].ID, in.Evidence[5].ID}}
			instances := instanceMetrics{}
			var change, log Evidence
			for _, item := range in.Evidence {
				switch item.SourceType {
				case "GITHUB":
					change = item
				case "PROMETHEUS":
					if item.IndependenceGroup == "prometheus:"+serviceClockTemplateID+":v1" {
						instances.clockDifferences = append(instances.clockDifferences, item)
					} else {
						instances.readiness = append(instances.readiness, item)
					}
				case "LOKI":
					log = item
				}
			}
			if name == "clock spread before pressure" || name == "shift to start" {
				clock := &instances.clockDifferences[0]
				var summary prometheusSummary
				if err := json.Unmarshal(clock.ValueSummary, &summary); err != nil {
					t.Fatal(err)
				}
				summary.Series[0].Samples[0].Value = 14.5
				if name == "shift to start" {
					summary.Series[0].Samples[0].Value = .5
				}
				clock.ValueSummary = marshalMemoryRestart(t, summary)
			}
			log.IndependenceGroup = "loki:" + slowQueryTemplateID + ":v1"
			log.QueryParameters = marshalMemoryRestart(t, map[string]any{"template_id": slowQueryTemplateID, "template_version": 1, "first_page": true, "limit": 20, "direction": "backward", "severity": ""})
			at := first.Add(time.Minute)
			switch name {
			case "shift to start":
				at = first.Add(time.Second / 2)
			case "shift to pressure":
				at = last.Add(-time.Second / 2)
			case "inside pressure boundary":
				at = last.Add(-time.Second/2 - time.Nanosecond)
			case "gap":
				host.HostPressureWindow.Start = last.Add(time.Minute)
			}
			times := []time.Time{at}
			if name == "multiple events" {
				times = []time.Time{first.Add(90 * time.Second), at}
			}
			if name == "second event on boundary" {
				times = []time.Time{last.Add(-time.Second / 2), at}
			}
			pair := latencyLogEvidencePair{logID: log.ID, complete: true}
			var entries []loki.Entry
			for _, ts := range times {
				bodyTime := ts
				if name == "inconsistent application time" {
					bodyTime = bodyTime.Add(time.Nanosecond)
				}
				labels := map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "release": "v1", "host": ruleTestHostID, "container": "app-1", "runtime_type": "docker-compose"}
				line := fmt.Sprintf(`{"time":"%s","project":"shop","service":"checkout-api","env":"prod","release":"v1","host":"%s","container":"app-1","runtime_type":"docker-compose",%s`, bodyTime.Format(time.RFC3339Nano), ruleTestHostID, slowQueryMessage[1:])
				entries = append(entries, loki.Entry{Timestamp: ts, Labels: labels, Line: slowQueryLine(line)})
				pair.rises = append(pair.rises, slowQueryRise{first: first, last: last, slowQueryEvent: slowQueryEvent{at: ts, hostID: ruleTestHostID, container: "app-1", release: "v1"}})
			}
			log.ValueSummary = marshalMemoryRestart(t, map[string]any{"entries": entries, "empty": false, "time_skew": false, "partial": false, "has_more": false})
			switch name {
			case "other host":
				pair.rises[0].hostID = "other"
			case "other release":
				pair.rises[0].release = "v2"
			case "other container":
				pair.rises[0].container = "other"
			case "overlapping rise":
				other := pair.rises[0]
				other.first = other.first.Add(time.Minute)
				other.last = other.last.Add(time.Minute)
				pair.rises = append(pair.rises, other)
			}
			support := append(slices.Clone(host.SupportEvidenceIDs), change.ID, instances.readiness[0].ID, log.ID)
			if name == "different curves" {
				support = support[1:]
			}
			if name == "wrong page" {
				pair.logID = "unrelated"
			}
			if name == "no change" {
				support = slices.DeleteFunc(support, func(id string) bool { return id == change.ID })
			}
			sql := Candidate{RuleID: RuleSlowQueryLatency, EntityID: in.Scope.ServiceID, Confidence: ConfidenceHigh, Proof: &ProofEvaluation{SupportEvidenceIDs: support}, latencyLogPairs: []latencyLogEvidencePair{pair}}
			window := HostOOMWindow{ContainerID: id, EndInclusive: memory.item.ObservedEnd}
			got := hostQueryConflict(sql, map[string]Evidence{log.ID: log, change.ID: change}, memory, starts, window, host, *in.Scope, instances)
			want := name == "matched" || name == "multiple events" || name == "inside pressure boundary"
			if (got != nil) != want {
				t.Fatalf("conflict=%+v want %t", got, want)
			}
		})
	}
}
