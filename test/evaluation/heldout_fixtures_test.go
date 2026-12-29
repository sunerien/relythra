package main

import (
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/store"
)

// A separate, test-only bank. No slot, case metadata, or target is passed
// into snapshot. Every window uses the same clock, registration and IDs.
const peerID = "fedcba9876543210"

type grid [4]int
type heldOutWindow struct {
	dbMS, residentMiB, peerMiB grid
	configMinutes              []int
	logState                   string
}

type rankingTarget struct {
	kind, entity, mechanism string
}

type rankingSample struct {
	target rankingTarget
	window heldOutWindow
}

type rankingFamily struct {
	name    string
	samples []rankingSample
}

// The labels name only the primary signal in the synthetic scenario.
// Short-lived secondary effects can still satisfy a different proof.
// An empty target has no single supported answer.
var heldOutFamilies = func() []rankingFamily {
	sql := rankingTarget{"SERVICE", serviceID, "slow-query"}
	config := rankingTarget{"SERVICE", serviceID, "Missing or invalid configuration may prevent normal service operation."}
	memory := rankingTarget{"CONTAINER", containerID, "Sustained container memory growth may exhaust available memory."}
	peer := rankingTarget{"CONTAINER", peerID, memory.mechanism}
	none := rankingTarget{}
	return []rankingFamily{
		{"query-primary", []rankingSample{
			{sql, heldOutWindow{grid{9, 180, 340, 520}, grid{40, 42, 44, 41}, grid{35, 34, 35, 34}, nil, "PARTIAL"}},
			{sql, heldOutWindow{grid{240, 310, 276, 400}, grid{51, 50, 51, 49}, grid{52, 50, 49, 49}, []int{0}, "COMPLETE"}},
			{sql, heldOutWindow{grid{12, 162, 233, 410}, grid{18, 20, 21, 19}, grid{60, 61, 63, 60}, []int{0}, "PARTIAL"}},
			{sql, heldOutWindow{grid{15, 20, 350, 460}, grid{36, 35, 36, 36}, grid{33, 35, 37, 34}, []int{1}, "PARTIAL"}},
		}},
		{"config-primary", []rankingSample{
			{config, heldOutWindow{grid{188, 10, 6, 7}, grid{62, 64, 63, 60}, grid{50, 48, 50, 48}, []int{1, 2, 3}, "PARTIAL"}},
			{config, heldOutWindow{grid{10, 9, 8, 9}, grid{75, 79, 80, 78}, grid{45, 44, 43, 44}, []int{0, 1, 2, 3}, "COMPLETE"}},
			{config, heldOutWindow{grid{7, 160, 5, 9}, grid{55, 54, 55, 55}, grid{38, 40, 42, 39}, []int{0, 2, 3}, "PARTIAL"}},
			{config, heldOutWindow{grid{186, 12, 11, 10}, grid{29, 31, 34, 30}, grid{52, 54, 56, 53}, []int{1, 2, 3}, "PARTIAL"}},
		}},
		{"memory-primary", []rankingSample{
			{memory, heldOutWindow{grid{178, 8, 7, 9}, grid{48, 72, 109, 154}, grid{51, 52, 50, 51}, nil, "PARTIAL"}},
			{peer, heldOutWindow{grid{8, 7, 5, 8}, grid{30, 32, 33, 30}, grid{36, 96, 161, 177}, nil, "COMPLETE"}},
			{memory, heldOutWindow{grid{7, 170, 9, 10}, grid{88, 121, 186, 232}, grid{19, 18, 19, 18}, []int{0}, "PARTIAL"}},
			{peer, heldOutWindow{grid{157, 8, 12, 9}, grid{60, 62, 63, 59}, grid{58, 78, 144, 215}, []int{0}, "PARTIAL"}},
		}},
		{"healthy-control", []rankingSample{
			{none, heldOutWindow{grid{7, 9, 8, 10}, grid{42, 42, 42, 42}, grid{45, 45, 45, 45}, nil, "COMPLETE"}},
			{none, heldOutWindow{grid{12, 35, 14, 13}, grid{70, 81, 69, 80}, grid{82, 69, 79, 71}, nil, "COMPLETE"}},
			{none, heldOutWindow{grid{90, 115, 124, 140}, grid{40, 41, 40, 41}, grid{48, 43, 42, 41}, nil, "COMPLETE"}},
			{none, heldOutWindow{grid{30, 24, 12, 7}, grid{95, 70, 58, 51}, grid{28, 39, 34, 32}, nil, "COMPLETE"}},
		}},
		{"ambiguous-control", []rankingSample{
			{none, heldOutWindow{grid{5, 6, 7, 6}, grid{20, 42, 63, 81}, grid{18, 40, 61, 84}, nil, "COMPLETE"}},
			{none, heldOutWindow{grid{11, 174, 218, 244}, grid{41, 42, 41, 42}, grid{21, 21, 22, 21}, []int{1, 2, 3}, "PARTIAL"}},
			{none, heldOutWindow{grid{9, 12, 315, 351}, grid{31, 30, 31, 30}, grid{39, 37, 38, 38}, nil, "MISSING"}},
			{none, heldOutWindow{grid{8, 15, 13, 11}, grid{50, 74, 92, 127}, grid{20, 19, 21, 19}, []int{0, 1, 2, 3}, "COMPLETE"}},
		}},
	}
}()

func (w heldOutWindow) snapshot() snapshot {
	const service = "billing-api"
	env, id, host := "staging", uid(90), "node-b"
	start := time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC)
	at := func(i int) time.Time { return start.Add(time.Duration(i) * time.Minute) }
	s := snapshot{Registration: store.InvestigationContext{
		InvestigationID: id, MappingStatus: "MATCHED", Project: store.ContextEntity{ID: uid(80), Slug: "ledger"},
		Service: &store.ContextEntity{ID: serviceID, Slug: service}, Environment: &env}}
	s.Timeline.InvestigationID = id
	add := func(source, template, state string, params, summary object) {
		kind, entity, group := "SERVICE", serviceID, strings.ToLower(source)
		if source == "RUNTIME" {
			kind, entity, group = "HOST", host, "prometheus"
		}
		params["template_id"], params["template_version"] = template, 1
		s.Timeline.Total++
		s.Timeline.Items = append(s.Timeline.Items, store.InvestigationTimelineItem{Evidence: store.Evidence{
			ID: uid(s.Timeline.Total), InvestigationID: id, EntityType: kind, EntityID: &entity, SourceType: source,
			Completeness: state, ObservedStart: start, ObservedEnd: at(3), IndependenceGroup: group + ":" + template + ":v1",
			QueryParameters: raw(params), ValueSummary: raw(summary),
		}})
	}
	samples := func(values grid, scale float64) []prometheus.Sample {
		var out []prometheus.Sample
		for i, v := range values {
			out = append(out, prometheus.Sample{Timestamp: at(i), Value: float64(v) * scale})
		}
		return out
	}
	add("PROMETHEUS", "prometheus.database.query_latency.v1", "COMPLETE", object{},
		object{"series": []prometheus.Series{{Labels: map[string]string{"operation": "SELECT"}, Samples: samples(w.dbMS, 0.001)}}})
	entry := func(i int, line string) loki.Entry {
		return loki.Entry{Timestamp: at(i), Labels: map[string]string{"project": "ledger", "service": service, "env": env}, Line: untrusted("loki", line)}
	}
	slow, config := []loki.Entry{}, []loki.Entry{}
	for i, ms := range w.dbMS {
		if ms >= 150 && w.logState != "MISSING" {
			slow = append(slow, entry(i, string(raw(object{"msg": "slow query observed", "success": true, "duration_ms": ms, "operation": "SELECT"}))))
		}
	}
	for _, i := range w.configMinutes {
		config = append(config, entry(i, "configuration error: invalid value for key BILLING_RETRY_LIMIT"))
	}
	add("LOKI", "loki.service.slow_queries.v1", w.logState, object{}, object{"entries": slow})
	add("LOKI", "loki.service.config_errors.v1", "COMPLETE", object{}, object{"entries": config})
	container := func(id, peer string, values grid) object {
		return object{"entity_type": "CONTAINER", "entity_id": id, "host_id": host, "service": service, "peer_container_ids": []string{peer},
			"mapping_version": 1, "mapping_status": "explicit_mapping", "stale": false, "state": "observed",
			"measurement": object{"samples": samples(values, 1<<20), "source_reference": "https://prometheus.example.test/query"}}
	}
	add("RUNTIME", "prometheus.runtime.container.memory.v1", "COMPLETE", object{
		"service": service, "environment": env, "runtime": "docker-compose", "host_id": host, "step": "1m", "mapping_version": 1, "underlying_source": "PROMETHEUS"},
		object{"measurements": []object{container(containerID, peerID, w.residentMiB), container(peerID, containerID, w.peerMiB)}})
	return s
}
