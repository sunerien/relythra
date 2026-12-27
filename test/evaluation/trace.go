package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

const (
	serviceID        = "10000000-0000-4000-8000-000000000001"
	hostID           = "demo-host"
	containerID      = "0123456789abcdef"
	delayFingerprint = "95fede79bf937c43c3dfd475102d97280c065bf28ecf68bb191144eb50098b58"
)

func uid(i int) string { return fmt.Sprintf("20000000-0000-4000-8000-%012d", i) }

type object = map[string]any

func raw(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(invalid)
	}
	return b
}

func untrusted(source, content string) redact.UntrustedData {
	return redact.UntrustedData{Trust: "untrusted_data", Source: source, Content: content, OriginalBytes: len(content)}
}

// Fixed synthetic measurements, independent of the answer fields. Times are
// offsets from the query start. No case identity is put on the timeline.
type trace struct {
	release       int
	change        string
	status        int
	httpMS, sqlMS []float64
}

const (
	healthyRelease = iota
	hostPressure
	invalidConfig
	memoryGrowth
	multipleReleases
	fixedDelay
	checkout
)
const lookupSQL = "SELECT quantity FROM inventory WHERE lower(sku) = lower($1)"
const durationChange = "-DEMO_STOCK_TIMEOUT=2s\n+DEMO_STOCK_TIMEOUT=2000ms"

var traces = [...]trace{
	healthyRelease:   {104, durationChange, 200, []float64{20, 21, 20, 23}, []float64{6, 7, 6, 7}},
	hostPressure:     {104, durationChange, 200, []float64{20, 210, 230, 250}, []float64{6, 200, 210, 220}},
	invalidConfig:    {103, "-DEMO_STOCK_TIMEOUT=2s\n+DEMO_STOCK_TIMEOUT=invalid", 503, []float64{20, 1, 1, 1}, nil},
	memoryGrowth:     {102, "-DEMO_MEMORY_GROWTH_ENABLED=false\n+DEMO_MEMORY_GROWTH_ENABLED=true", 200, []float64{20, 20, 21, 20}, []float64{6, 6, 7, 6}},
	multipleReleases: {104, durationChange, 503, []float64{12, 11, 10, 10}, []float64{6, 6, 7, 6}},
	fixedDelay:       {101, "-DEMO_ENABLE_FAULTS=false\n+DEMO_ENABLE_FAULTS=true", 200, []float64{20, 215, 225, 235}, []float64{6, 200, 210, 220}},
	checkout:         {101, "-SELECT quantity FROM inventory WHERE sku = $1\n+" + lookupSQL, 200, []float64{20, 210, 250, 300}, []float64{6, 200, 240, 280}},
}

type snapshot struct {
	Registration store.InvestigationContext
	Timeline     store.InvestigationTimeline
}

func replay(slot int, service, environment string, start, end time.Time, gap bool) snapshot {
	const investigation = "30000000-0000-4000-8000-000000000001"
	s := snapshot{Registration: store.InvestigationContext{
		InvestigationID: investigation, MappingStatus: "MATCHED",
		Project: store.ContextEntity{ID: uid(80), Slug: "demo"},
		Service: &store.ContextEntity{ID: serviceID, Slug: service}, Environment: &environment}}
	t := &s.Timeline
	t.InvestigationID = investigation
	at := func(m int) time.Time { return start.Add(time.Duration(m) * time.Minute) }
	add := func(source, group string, from, to time.Time, params, value object) {
		entity, id := "SERVICE", serviceID
		if source == "RUNTIME" {
			entity, id = "HOST", hostID
		}
		t.Total++
		t.Items = append(t.Items, store.InvestigationTimelineItem{Evidence: store.Evidence{
			ID: uid(t.Total), InvestigationID: investigation, SourceType: source, EntityType: entity, EntityID: &id,
			ObservedStart: from, ObservedEnd: to, IndependenceGroup: group, Completeness: "COMPLETE",
			QueryParameters: raw(params), ValueSummary: raw(value),
		}})
	}
	x := traces[slot]
	deploy := func(release, minute int, path, change string) {
		event := uid(release)
		commit := fmt.Sprintf("%040x", release)
		group := "deployment:" + event
		releaseInfo := object{
			"status":             "SUCCEEDED",
			"source_consistency": "MATCHED", "source_conflicts": []string{}, "commit_sha": commit,
			"release_id": uid(release + 100), "version": fmt.Sprintf("release-%d", release)}
		isQuery := strings.HasSuffix(path, ".sql")
		if isQuery {
			releaseInfo["instance_count"], releaseInfo["finished"] = 1, true
			releaseInfo["project_id"], releaseInfo["environment"] = s.Registration.Project.ID, environment
		}
		add("DEPLOYMENT", group, at(minute), at(minute), object{"deployment_event_id": event}, releaseInfo)
		if gap {
			return
		}
		patch := "@@ -1 +1 @@\n" + change
		header := fmt.Sprintf("diff --git a/%[1]s b/%[1]s\n", path)
		summary := object{"omitted_files": []string{}, "pull_requests": []object{{"title": "Update service"}}, "warnings": []string{}}
		if isQuery {
			header += "index 0123456..abcdef0 100644\n"
			summary["pull_requests"] = []github.PullRequest{{Number: 1, Title: untrusted("github", "Update service"), State: "closed"}}
			hunk := untrusted("github", patch)
			summary["changed_files"] = []github.ChangedFile{{Filename: path, Status: "modified", Additions: 1, Deletions: 1, Changes: 2, Patch: &hunk}}
		}
		diff := header + fmt.Sprintf("--- a/%[1]s\n+++ b/%[1]s\n%[2]s\n", path, patch)
		summary["diff"] = untrusted("github", diff)
		add("GITHUB", group, at(minute-1), at(minute-1),
			object{"deployment_event_id": event, "commit_sha": commit, "diff_sha256": hash([]byte(diff))}, summary)
	}
	path := ".env"
	if slot == checkout {
		path = "queries/inventory.sql"
	}
	deploy(x.release, 3, path, x.change)
	if gap {
		return s
	}
	if slot == multipleReleases {
		deploy(105, 6, path, "-DEMO_STOCK_TIMEOUT=2000ms\n+DEMO_STOCK_TIMEOUT=2s")
	}

	template := func(name string) object { return object{"template_id": name, "template_version": 1} }
	times := []int{1, 4, 5, 7}
	if slot == checkout {
		// One baseline and three post-deploy samples on the same range grid.
		times = []int{2, 4, 6, 8}
	}
	metric := func(name, key, value string, values []float64, scale float64) {
		var samples []prometheus.Sample
		for i, v := range values {
			samples = append(samples, prometheus.Sample{Timestamp: at(times[i]), Value: v / scale})
		}
		from, to, params := start, end, template(name)
		if slot == checkout {
			from, to = at(times[0]), at(times[len(times)-1])
			params["service"], params["environment"] = service, environment
			params["query_type"], params["unit"], params["step"] = "range", "seconds", "2m"
		}
		add("PROMETHEUS", "prometheus:"+name+":v1", from, to, params,
			object{"series": []prometheus.Series{{Labels: map[string]string{key: value}, Samples: samples}}})
	}
	route := "/stock"
	if slot == checkout {
		route = "/orders"
	}
	metric("prometheus.service.latency.v1", "route", route, x.httpMS, 1000)
	if len(x.sqlMS) > 0 {
		metric("prometheus.database.query_latency.v1", "operation", "SELECT", x.sqlMS, 1000)
	}
	if slot == memoryGrowth {
		metric("prometheus.service.requests.v1", "status", "200", []float64{1, 1, 1, 1}, 1)
	}
	if slot == invalidConfig {
		metric("prometheus.service.requests.v1", "status", "503", []float64{0, 1, 1, 1}, 1)
		metric("prometheus.service.readiness.v1", "probe", "database", []float64{1, 1, 1, 1}, 1)
	}
	var requests, slow, config []loki.Entry
	for i, m := range times {
		status := x.status
		release := x.release
		if i == 0 {
			release = 100
			if slot != multipleReleases {
				status = 200
			}
		}
		if slot == multipleReleases && m > 6 {
			release = 105
		}
		label := fmt.Sprintf("release-%d", release)
		entry := func(text string) loki.Entry {
			return loki.Entry{Timestamp: at(m), Labels: map[string]string{
				"project": "demo", "service": service, "env": environment, "release": label,
				"host":         hostID,
				"runtime_type": "docker-compose"},
				Line: untrusted("loki", text)}
		}
		requests = append(requests, entry(string(raw(object{"route": route, "status": status, "duration_ms": x.httpMS[i]}))))
		if slot == invalidConfig && i > 0 {
			config = append(config, entry("configuration error: invalid value for key DEMO_STOCK_TIMEOUT"))
		}
		if len(x.sqlMS) > 0 && x.sqlMS[i] >= 150 {
			fp := hash([]byte(x.change))
			if slot == fixedDelay {
				fp = delayFingerprint
			} else if slot == checkout {
				fp = hash([]byte(path + "\n" + lookupSQL + "\n"))
			}
			slow = append(slow, entry(string(raw(object{
				"msg": "slow query observed", "success": true,
				"operation": "SELECT", "duration_ms": x.sqlMS[i],
				"host":         hostID,
				"runtime_type": "docker-compose", "release": label, "query_sha256": fp}))))
		}
	}
	logs := func(name string, entries []loki.Entry) {
		if len(entries) > 0 {
			add("LOKI", "loki:"+name+":v1", start, end, template(name), object{"entries": entries})
		}
	}
	logs("loki.service.requests.v1", requests)
	logs("loki.service.slow_queries.v1", slow)
	logs("loki.service.config_errors.v1", config)
	if slot == hostPressure || slot == memoryGrowth {
		runtime := func(name string, minute int, values ...float64) {
			source, kind, id := "prometheus", "HOST", hostID
			if strings.Contains(name, "container") {
				kind, id = "CONTAINER", containerID
			}
			var samples []prometheus.Sample
			for i, v := range values {
				samples = append(samples, prometheus.Sample{Timestamp: at(minute + i), Value: v})
			}
			sum := object{"measurements": []object{{
				"entity_type": kind, "entity_id": id, "host_id": hostID, "service": service,
				"mapping_status":  "explicit_mapping",
				"mapping_version": 1, "state": "observed", "stale": false, "instance": "node-a",
				"measurement": object{"samples": samples, "source_reference": "https://prometheus.example.test/query"}}}}
			if len(values) == 0 {
				source = "loki"
				sum = object{"partial": true, "events": []object{{
					"timestamp": at(minute), "container_id": containerID,
					"mapping_version": 1,
					"classification":  "unverified_log_match", "source_reference": "https://loki.example.test/query",
					"line": untrusted("loki", "container restarted")}}}
			}
			params := object{
				"template_id": name, "template_version": 1, "service": service, "environment": environment, "runtime": "docker-compose", "host_id": hostID, "step": "1m",
				"mapping_version": 1, "underlying_source": strings.ToUpper(source)}
			add("RUNTIME", source+":"+name+":v1", at(minute), at(minute+max(len(values)-1, 0)), params, sum)
			if source == "loki" {
				t.Items[t.Total-1].Completeness = "PARTIAL"
			}
		}
		if slot == hostPressure {
			runtime("prometheus.runtime.host.cpu.v1", 0, .4, .7, .95)
			runtime("prometheus.runtime.host.memory_available.v1", 0, 1024, 900, 700)
			runtime("prometheus.runtime.host.load.v1", 0, 1, 2, 4)
		} else {
			runtime("prometheus.runtime.container.memory.v1", 4, 20<<20, 32<<20, 44<<20)
			runtime("prometheus.runtime.container.memory.v1", 8, 20<<20)
		}
		runtime("prometheus.runtime.container.start_time.v1", 6, float64(start.Unix()), float64(at(7).Unix()))
		runtime("loki.container.restarts.v1", 7)
	}
	return s
}
