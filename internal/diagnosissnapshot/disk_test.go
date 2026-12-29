package diagnosissnapshot

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

// Synthetic raw observations only. No host files, filesystem writes, Docker or external accounts.
func TestDiskCapacityReport(t *testing.T) {
	const id = "10000000-0000-4000-8000-000000000001"
	const service = "10000000-0000-4000-8000-000000000002"
	const metricID = "10000000-0000-4000-8000-000000000003"
	const logID = "10000000-0000-4000-8000-000000000004"
	env := "prod"
	reg := store.InvestigationContext{InvestigationID: id, MappingStatus: "MATCHED", Environment: &env,
		Project: store.ContextEntity{ID: "10000000-0000-4000-8000-000000000005", Slug: "store"},
		Service: &store.ContextEntity{ID: service, Slug: "checkout-api"}}
	start := time.Unix(1793772000, 0).UTC()
	end := start.Add(5 * time.Minute)
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	item := func(id string, r evidence.Record) store.InvestigationTimelineItem {
		return store.InvestigationTimelineItem{Evidence: store.Evidence{
			ID: id, InvestigationID: r.InvestigationID, SourceType: r.SourceType, EntityType: r.EntityType, EntityID: r.EntityID,
			ObservedStart: r.ObservedStart, ObservedEnd: r.ObservedEnd, QueryParameters: r.QueryParameters, ValueSummary: r.ValueSummary,
			Completeness: r.Completeness, IndependenceGroup: r.IndependenceGroup}}
	}

	for _, tc := range []struct {
		name      string
		available [3]float64
		want      string
	}{
		{"exhausted", [3]float64{}, "HIGH"},
		{"low space", [3]float64{10, 5, 1}, "MEDIUM"},
		{"healthy", [3]float64{900, 800, 900}, ""},
		{"recovered", [3]float64{0, 0, 900}, ""},
		{"not sustained", [3]float64{11, 0, 0}, ""},
		{"negative bytes", [3]float64{-1, 0, 0}, ""},
		{"missing telemetry", [3]float64{}, ""},
		{"old scrape", [3]float64{}, ""},
		{"incomplete grid", [3]float64{}, ""},
		{"different mount", [3]float64{}, ""},
		{"different host", [3]float64{}, ""},
		{"different project", [3]float64{}, ""},
		{"invalid unit", [3]float64{}, ""},
		{"conflicting writer", [3]float64{}, ""},
		{"single noisy service", [3]float64{}, ""},
		{"only other services", [3]float64{}, ""},
		{"repeated writer", [3]float64{}, ""},
		{"out of window", [3]float64{}, ""},
		{"database IO", [3]float64{}, ""},
		{"memory pressure", [3]float64{}, ""},
		{"incomplete logs", [3]float64{}, ""},
		{"missing registration", [3]float64{}, ""},
		{"ambiguous correction", [3]float64{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metrics := prometheus.Result{TemplateID: "prometheus.host.disk_capacity.v1", TemplateVersion: 1, Query: "fixed", QueryType: "range",
				SourceReference: "https://metrics.invalid/query_range", Service: "checkout-api", Environment: env, HostScrapesChecked: true,
				Start: start, End: end, Step: 2 * time.Minute, Unit: "bytes"}
			for _, kind := range []string{"available", "capacity"} {
				row := prometheus.Series{Labels: map[string]string{"job": "relythra-disk", "project": "store", "service": "checkout-api", "env": "prod", "mount_id": "app-data", "host_id": "host-1", "instance": "disk:9101", "kind": kind}}
				for i, n := range tc.available {
					if kind == "capacity" {
						n = 1000
					}
					row.Samples = append(row.Samples, prometheus.Sample{Timestamp: start.Add(time.Duration(i) * metrics.Step), Value: n})
				}
				metrics.Series = append(metrics.Series, row)
			}
			logs := loki.Result{TemplateID: "loki.host.disk_writes.v1", TemplateVersion: 1, Query: "fixed", Direction: "backward", FirstPage: true,
				SourceReference: "https://logs.invalid/query_range", Start: start, End: end, Limit: 20}
			for _, writer := range []string{"checkout-api", "ledger"} {
				logs.Entries = append(logs.Entries, loki.Entry{Timestamp: start.Add(3 * time.Minute),
					Labels: map[string]string{"job": "relythra-disk-events", "project": "store", "service": "checkout-api", "env": "prod", "mount_id": "app-data", "host_id": "host-1", "writer_service": writer, "writer_instance": writer + "-1"},
					Line:   redact.UntrustedData{Source: "loki", Trust: "untrusted_data", Content: "write failed: ENOSPC", OriginalBytes: 20}})
			}
			registration := reg
			switch tc.name {
			case "missing telemetry":
				metrics.Series = nil
				metrics.Empty = true
			case "old scrape":
				metrics.HostScrapesChecked = false
			case "incomplete grid":
				metrics.Series[1].Samples = metrics.Series[1].Samples[:2]
			case "different mount":
				metrics.Series[1].Labels["mount_id"] = "/"
			case "different host":
				logs.Entries[1].Labels["host_id"] = "host-2"
			case "different project":
				logs.Entries[1].Labels["project"] = "other"
			case "invalid unit":
				metrics.Unit = "ratio"
			case "conflicting writer":
				conflict := logs.Entries[0]
				conflict.Labels = maps.Clone(logs.Entries[0].Labels)
				conflict.Labels["writer_service"] = "spoof"
				logs.Entries = append(logs.Entries, conflict)
			case "single noisy service":
				logs.Entries[1].Labels["writer_service"] = "checkout-api"
			case "only other services":
				logs.Entries[0].Labels["writer_service"] = "worker"
			case "repeated writer":
				logs.Entries[1].Labels["writer_instance"] = "checkout-api-1"
			case "out of window":
				logs.Entries[1].Timestamp = end
			case "database IO":
				logs.Entries[1].Line.Content = "database io wait"
			case "memory pressure":
				logs.Entries[1].Line.Content = "OOM killed"
			case "incomplete logs":
				logs.NextCursor = "next"
			case "missing registration":
				registration.MappingStatus = "UNMATCHED"
			}
			m, err := evidence.FromPrometheusResult(t.Context(), metrics, evidence.PrometheusEvidenceContext{SourceMappingVersion: 3, InvestigationID: id, EntityID: service, EntityType: "SERVICE", CollectedAt: end}, filter)
			if err != nil {
				t.Fatal(err)
			}
			l, err := evidence.FromLokiResult(t.Context(), logs, evidence.LokiEvidenceContext{SourceMappingVersion: 2, InvestigationID: id, EntityID: service, EntityType: "SERVICE", CollectedAt: end}, filter)
			if err != nil {
				t.Fatal(err)
			}
			items := []store.InvestigationTimelineItem{item(metricID, m), item(logID, l)}
			if tc.name == "ambiguous correction" {
				items = append(items, item("10000000-0000-4000-8000-000000000006", m))
			}
			timeline := store.InvestigationTimeline{Total: len(items), Items: items}
			analysis, err := Analyze(t.Context(), id, registration, timeline)
			if err != nil {
				t.Fatal(err)
			}
			report := BuildReport(Result{InvestigationID: id, EvidenceTotal: len(items), EvidenceLimit: EvidenceLimit, AnalysisResult: analysis}, items)
			if tc.want == "" {
				if report.Status != diagnosis.StatusInconclusive || len(report.Candidates) != 0 {
					t.Fatalf("false positive: %+v", report.Candidates)
				}
				return
			}
			if len(report.Candidates) != 1 {
				t.Fatalf("expected one disk hypothesis: %+v", analysis)
			}
			c := report.Candidates[0]
			if c.FaultType != "HOST_DISK_CAPACITY_PRESSURE" || c.EntityID != "host-1" || c.EntityType != "HOST" || c.Confidence != tc.want ||
				c.Hypothesis == nil || c.Hypothesis.AffectedScope != "multi_instance" || c.Hypothesis.TriggerChange != "unknown" || c.Proof.IndependentSourceGroupCount != 2 ||
				!slices.Equal(c.Proof.SupportEvidenceIDs, []string{metricID, logID}) {
				t.Fatalf("candidate=%+v proof=%+v", c, c.Proof)
			}
			disk, err := analyzeVersion(t.Context(), id, registration, timeline, "v0.56.0")
			if err != nil || disk.ProofPolicyVersion != "v1.17.0" || len(disk.Candidates) != 1 || disk.Candidates[0].Confidence != c.Confidence || disk.Candidates[0].RuleID != c.RuleID {
				t.Fatalf("disk replay changed: %+v %v", disk, err)
			}
			for _, version := range []string{"v0.54.0", "v0.55.0"} {
				old, err := analyzeVersion(t.Context(), id, registration, timeline, version)
				if err != nil || len(old.Candidates) != 0 || old.ProofPolicyVersion != "v1.16.0" {
					t.Fatalf("legacy replay changed: %+v %v", old, err)
				}
			}
		})
	}
}
