package diagnosis

import (
	"bytes"
	"context"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

func TestSlowQueryPoolWaits(t *testing.T) {
	testSlowQueryWaits(t, "prometheus.database.pool_waits.v1", "concurrent_database_pool_waits")
}

func TestSlowQueryIOWaits(t *testing.T) {
	testSlowQueryWaits(t, "prometheus.database.io_waits.v1", "concurrent_database_io_waits")
}

func TestSlowQueryLockWaits(t *testing.T) {
	testSlowQueryWaits(t, "prometheus.database.lock_waits.v1", "concurrent_database_lock_waits")
}

func testSlowQueryWaits(t *testing.T, template, reason string) {
	t.Helper()
	start := time.Date(2026, 11, 18, 2, 0, 0, 123000000, time.UTC)
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"repeated waits", true}, {"ready yet waiting", true}, {"traffic too", true}, {"unrelated peer", true},
		{"flat", false}, {"one interval", false}, {"later waits", false}, {"reset", false},
		{"other replica", false}, {"wrong host", false}, {"other release", false}, {"other project", false},
		{"log mismatch", false}, {"missing instance", false}, {"ambiguous release", false},
		{"partial", false}, {"expired", false}, {"ambiguous snapshot", false}, {"wrong unit", false},
		{"wrong family", false}, {"gap", false}, {"off grid", false}, {"null", false},
		{"fraction", false}, {"negative", false}, {"unsafe integer", false}, {"partial log", false},
		{"no synchronized rise", false}, {"unregistered", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input, entry, series := slowQueryInstanceFixture(t, start, template, "waits")
			item := input.Evidence[3]
			values := func(counts ...float64) { series[0].Samples = slowQuerySamples(start, counts...) }
			values(0, 1, 3, 3)
			labels := series[0].Labels
			switch tc.name {
			case "ready yet waiting":
				ready, _, _ := slowQueryInstanceFixture(t, start, readinessTemplateID, "boolean")
				probe := ready.Evidence[3]
				probe.ID = secondMemoryEvidenceID
				input.Evidence = append(input.Evidence, probe)
			case "traffic too":
				input.Evidence = append(input.Evidence, slowQueryAlternativeFixture(t, start).Evidence[3])
			case "flat":
				values(4, 4, 4, 4)
			case "one interval":
				values(0, 3, 3, 3)
			case "later waits":
				values(0, 0, 1, 2)
			case "reset":
				values(1, 2, 3, 0)
			case "other replica":
				labels["container"] = "other"
			case "wrong host":
				labels["host_id"] = "other"
			case "other release":
				labels["release"] = "v2"
			case "other project":
				labels["project"] = "other"
			case "log mismatch":
				entry.Labels["host"] = "other"
			case "missing instance":
				delete(entry.Labels, "container")
			case "ambiguous release", "unrelated peer":
				peer := prometheus.Series{Labels: maps.Clone(labels), Samples: slowQuerySamples(start, 4, 4, 4, 4)}
				peer.Labels["release"] = "v2"
				if tc.name == "unrelated peer" {
					peer.Labels["container"] = "peer"
				}
				series = append(series, peer)
			case "partial":
				item.Completeness = "PARTIAL"
			case "expired":
				item.Completeness = "EXPIRED"
			case "wrong unit":
				item.QueryParameters = bytes.ReplaceAll(item.QueryParameters, []byte(`"waits"`), []byte(`"seconds"`))
			case "wrong family":
				item.IndependenceGroup = "prometheus:other"
			case "gap":
				values(0, 1, 3)
			case "off grid":
				series[0].Samples[1].Timestamp = start.Add(time.Minute + time.Millisecond)
			case "fraction":
				values(0, .5, 1, 2)
			case "negative":
				values(-1, 0, 1, 2)
			case "unsafe integer":
				values(0, 1, 2, 1<<53)
			case "partial log":
				input.Evidence[1].Completeness = "PARTIAL"
			case "no synchronized rise":
				input.Evidence[2].ValueSummary = mustPrometheusSummary(t, slowQuerySamples(start, .1, .1, .2, .3), "route", "/stock")
			case "unregistered":
				input.Scope = nil
			}
			input.Evidence[1].ValueSummary = marshalMemoryRestart(t, lokiSummary{Entries: []loki.Entry{entry}})
			item.ValueSummary = marshalMemoryRestart(t, prometheusSummary{Series: series})
			if tc.name == "null" {
				item.ValueSummary = bytes.ReplaceAll(item.ValueSummary, []byte(`"value":0`), []byte(`"value":null`))
			}
			input.Evidence[3] = item
			if tc.name == "ambiguous snapshot" {
				other := item
				other.ID = secondMemoryEvidenceID
				other.Completeness = "PARTIAL"
				input.Evidence = append(input.Evidence, other)
			}
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("%+v %v", result, err)
			}
			c := result.Candidates[0]
			a := memoryRestartAssessment(t, c, "resource_and_traffic_alternatives_checked")
			status := ProofStatusMissing
			var ids []string
			if tc.want {
				status = ProofStatusContradicted
				ids = []string{item.ID}
			}
			if tc.name == "traffic too" {
				ids = append(ids, slowTrafficID)
				slices.Sort(ids)
			}
			if tc.name == "ready yet waiting" && (!slices.Contains(c.SupportEvidenceIDs, secondMemoryEvidenceID) || !slices.Contains(c.Proof.Reasons, "slow_query_dependency_probes_ready")) {
				t.Fatalf("readiness must remain independent of wait observations: %+v", c.Proof)
			}
			for _, other := range []string{"concurrent_database_pool_waits", "concurrent_database_lock_waits", "concurrent_database_io_waits"} {
				if other != reason && slices.Contains(c.Proof.Reasons, other) {
					t.Fatalf("unexpected wait reason %q for %s", other, template)
				}
			}
			if a.Status != status || !slices.Equal(a.EvidenceIDs, ids) || !slices.Equal(c.ContradictEvidenceIDs, ids) || !slices.Equal(c.Proof.ContradictEvidenceIDs, ids) ||
				slices.Contains(c.SupportEvidenceIDs, item.ID) || c.Proof.IndependentSourceGroupCount != 2 || c.Confidence == ConfidenceHigh ||
				slices.Contains(c.Proof.Reasons, reason) != tc.want || slices.Contains(c.Proof.Reasons, "significant_contradiction") != tc.want {
				t.Fatalf("assessment=%+v proof=%+v", a, c.Proof)
			}
			slices.Reverse(input.Evidence)
			if again, err := Analyze(context.Background(), input); err != nil || !reflect.DeepEqual(again, result) {
				t.Fatalf("reordered: %+v %v", again, err)
			}
		})
	}
}
