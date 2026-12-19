package diagnosis

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
)

func TestSlowQueryDatabasePressure(t *testing.T) {
	start := time.Date(2026, 11, 18, 2, 0, 0, 123000000, time.UTC)
	for _, resource := range []string{"cpu", "io"} {
		template := "prometheus.database." + resource + "_pressure.v1"
		reason := "concurrent_database_" + resource + "_pressure"
		for _, tc := range []struct {
			name string
			want bool
		}{
			{"threshold", true}, {"falling", true}, {"below", false}, {"later", false}, {"partial", false},
			{"expired", false}, {"conflicting", false}, {"other release", false}, {"other container", false},
			{"other host", false}, {"other project", false}, {"gap", false}, {"off grid", false}, {"out of range", false},
			{"negative", false}, {"wrong unit", false}, {"no synchronized rise", false}, {"unscoped", false},
		} {
			t.Run(resource+"/"+tc.name, func(t *testing.T) {
				unit := "percent"
				if tc.name == "wrong unit" {
					unit = "waits"
				}
				input, entry, series := slowQueryInstanceFixture(t, start, template, unit)
				item := input.Evidence[3]
				values := func(v ...float64) { series[0].Samples = slowQuerySamples(start, v...) }
				values(10, 10, 10, 0)
				labels := series[0].Labels
				switch tc.name {
				case "falling":
					values(100, 50.5, 10, 0)
				case "below":
					values(10, 9.99, 10, 0)
				case "later":
					values(0, 10, 10, 10)
				case "partial":
					item.Completeness = "PARTIAL"
				case "expired":
					item.Completeness = "EXPIRED"
				case "other release":
					labels["release"] = "v2"
				case "other container":
					labels["container"] = "peer"
				case "other host":
					labels["host_id"] = "node-b"
				case "other project":
					labels["project"] = "elsewhere"
				case "gap":
					values(10, 10, 10)
				case "off grid":
					series[0].Samples[1].Timestamp = start.Add(time.Minute + time.Millisecond)
				case "out of range":
					values(10, 10, 10, 100.01)
				case "negative":
					values(10, 10, 10, -1)
				case "no synchronized rise":
					input.Evidence[2].ValueSummary = mustPrometheusSummary(t, slowQuerySamples(start, .1, .1, .2, .3), "route", "/stock")
				case "unscoped":
					delete(entry.Labels, "host")
				}
				input.Evidence[1].ValueSummary = marshalMemoryRestart(t, lokiSummary{Entries: []loki.Entry{entry}})
				item.ValueSummary = marshalMemoryRestart(t, prometheusSummary{Series: series})
				input.Evidence[3] = item
				if tc.name == "conflicting" {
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
				if a.Status != status || !slices.Equal(a.EvidenceIDs, ids) || !slices.Equal(c.ContradictEvidenceIDs, ids) ||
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
}

func TestDatabasePressureSampleSpacing(t *testing.T) {
	start := time.Unix(1700000000, 0)
	var series instanceSeries
	for _, step := range []time.Duration{15*time.Second - time.Millisecond, 15 * time.Second} {
		if err := json.Unmarshal([]byte(`{"samples":[{"value":10},{"value":10},{"value":10}]}`), &series); err != nil {
			t.Fatal(err)
		}
		for i := range series.Samples {
			series.Samples[i].Timestamp = start.Add(time.Duration(i) * step)
		}
		if validPressureSeries(series, start, step, 3) != (step == 15*time.Second) {
			t.Fatalf("unexpected verdict at %v", step)
		}
		series.Samples[2].Value = nil
		if validPressureSeries(series, start, step, 3) {
			t.Fatal("missing sample value")
		}
	}
}
