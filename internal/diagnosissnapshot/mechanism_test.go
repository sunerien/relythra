package diagnosissnapshot

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

// These observations are independent of the locked evaluation cases. The
// statements, key, durations, entity IDs, time grid and runtime values differ.
type mechanismFixture struct {
	reg   store.InvestigationContext
	start time.Time
	items []store.InvestigationTimelineItem
}
type fields = map[string]any

func mechanismID(n int) string { return fmt.Sprintf("bb000000-0000-4000-8000-%012d", n) }
func mechanismJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func mechanismHash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func mechanismText(source, value string) redact.UntrustedData {
	return redact.UntrustedData{Source: source, Trust: "untrusted_data", Content: value, OriginalBytes: len(value)}
}
func newMechanismFixture() *mechanismFixture {
	env := "staging"
	return &mechanismFixture{start: time.Date(2026, 6, 20, 9, 0, 0, 0, time.UTC), reg: store.InvestigationContext{
		InvestigationID: mechanismID(900), MappingStatus: "MATCHED", Project: store.ContextEntity{ID: mechanismID(901), Slug: "tools"},
		Service: &store.ContextEntity{ID: mechanismID(902), Slug: "accounts"}, Environment: &env}}
}
func (f *mechanismFixture) at(i int) time.Time {
	return f.start.Add(time.Duration(i) * 30 * time.Second)
}
func (f *mechanismFixture) add(source, group string, start, end int, q, value fields) {
	entity, id := "SERVICE", f.reg.Service.ID
	if source == "RUNTIME" {
		entity, id = "HOST", "east-1"
	}
	f.items = append(f.items, store.InvestigationTimelineItem{Evidence: store.Evidence{
		ID: mechanismID(len(f.items) + 1), InvestigationID: f.reg.InvestigationID,
		SourceType: source, IndependenceGroup: group, EntityType: entity, EntityID: &id,
		ObservedStart: f.at(start), ObservedEnd: f.at(end), Completeness: "COMPLETE", QueryParameters: mechanismJSON(q), ValueSummary: mechanismJSON(value)}})
}
func (f *mechanismFixture) deploy(path, before, after string) {
	group := "deployment:" + mechanismID(800)
	commit := strings.Repeat("b", 40)
	f.add("DEPLOYMENT", group, 1, 1, fields{"deployment_event_id": mechanismID(800)}, fields{
		"release_id": mechanismID(801), "version": "r7", "status": "SUCCEEDED", "commit_sha": commit, "source_consistency": "MATCHED",
		"project_id": f.reg.Project.ID, "environment": "staging", "instance_count": 1, "finished": true, "source_conflicts": []string{}})
	patch := "@@ -1 +1 @@\n-" + before + "\n+" + after
	diff := fmt.Sprintf("diff --git a/%[1]s b/%[1]s\nindex abcdefa..9876543 100644\n--- a/%[1]s\n+++ b/%[1]s\n%[2]s\n", path, patch)
	f.add("GITHUB", group, 0, 0, fields{"deployment_event_id": mechanismID(800), "commit_sha": commit, "diff_sha256": mechanismHash(diff)}, fields{
		"pull_requests": []fields{{"number": 87}}, "diff": mechanismText("github", diff),
		"changed_files": []fields{{"filename": path, "status": "modified", "additions": 1, "deletions": 1, "changes": 2, "patch": mechanismText("github", patch)}}})
}
func (f *mechanismFixture) logs(template string, msgs []string, env string) {
	var entries []loki.Entry
	for i, line := range msgs {
		entries = append(entries, loki.Entry{Timestamp: f.at(2 * (i + 1)), Labels: map[string]string{"service": "accounts", "env": env, "project": "tools",
			"host": "east-1", "runtime_type": "docker-compose", "release": "r7"}, Line: mechanismText("loki", line)})
	}
	f.add("LOKI", "loki:"+template+":v1", 0, 8, fields{"template_id": template, "template_version": 1}, fields{"entries": entries})
}
func (f *mechanismFixture) latency(template, label, value string, values ...float64) {
	var points []prometheus.Sample
	for i, v := range values {
		points = append(points, prometheus.Sample{Timestamp: f.at(i * 2), Value: v})
	}
	f.add("PROMETHEUS", "prometheus:"+template+":v1", 0, 8, fields{
		"template_id": template, "template_version": 1, "query_type": "range", "step": "1m", "unit": "seconds", "service": "accounts", "environment": "staging"},
		fields{"series": []prometheus.Series{{Labels: map[string]string{label: value}, Samples: points}}})
}
func (f *mechanismFixture) runtime(template string, first int, values ...float64) {
	var points []prometheus.Sample
	for i, v := range values {
		points = append(points, prometheus.Sample{Timestamp: f.at(first + i), Value: v})
	}
	f.add("RUNTIME", "prometheus:"+template+":v1", first, first+len(values)-1, fields{
		"template_id": template, "template_version": 1, "mapping_version": 4, "runtime": "docker-compose", "step": "30s", "host_id": "east-1",
		"underlying_source": "PROMETHEUS", "service": "accounts", "environment": "staging"}, fields{"measurements": []fields{{
		"instance": "exporter-2", "entity_type": "CONTAINER", "entity_id": "ad0123456789abcd", "host_id": "east-1", "service": "accounts", "state": "observed",
		"mapping_status": "explicit_mapping", "mapping_version": 4, "stale": false, "measurement": fields{"samples": points, "source_reference": "https://metrics.invalid/grid"}}}})
}
func (f *mechanismFixture) report(t *testing.T, version string) Report {
	t.Helper()
	timeline := store.InvestigationTimeline{Items: f.items, Total: len(f.items)}
	a, err := analyzeVersion(t.Context(), f.reg.InvestigationID, f.reg, timeline, version)
	if err != nil {
		t.Fatal(err)
	}
	return BuildReport(Result{InvestigationID: f.reg.InvestigationID, EvidenceTotal: timeline.Total, EvidenceLimit: EvidenceLimit, AnalysisResult: a}, timeline.Items)
}
func (f *mechanismFixture) check(t *testing.T, phrase string, want bool, count int) {
	t.Helper()
	report := f.report(t, diagnosis.RuleSetVersion)
	old := f.report(t, "v0.56.0")
	if len(report.Candidates) == 0 {
		if want {
			t.Fatal("missing candidate")
		}
		return
	}
	c := report.Candidates[0]
	if strings.Contains(strings.ToLower(c.Mechanism), phrase) != want {
		t.Fatalf("mechanism %q, want %q=%v", c.Mechanism, phrase, want)
	}
	if len(old.Candidates) != len(report.Candidates) || old.Candidates[0].Confidence != c.Confidence || strings.Contains(strings.ToLower(old.Candidates[0].Mechanism), phrase) {
		t.Fatal("changed legacy mechanism, candidate count or confidence")
	}
	if !want {
		return
	}
	h := c.Hypothesis
	if h == nil || len(h.MechanismEvidenceIDs) != count || c.Review == old.Candidates[0].Review {
		t.Fatalf("incomplete hypothesis %+v", h)
	}
	for _, item := range f.items {
		if !slices.Contains(h.MechanismEvidenceIDs, item.ID) || !slices.Contains(c.Proof.SupportEvidenceIDs, item.ID) {
			t.Fatalf("missing citation for %s", item.ID)
		}
	}
	slices.Reverse(f.items)
	again := f.report(t, diagnosis.RuleSetVersion).Candidates[0]
	if again.Mechanism != c.Mechanism || !slices.Equal(again.Hypothesis.MechanismEvidenceIDs, h.MechanismEvidenceIDs) {
		t.Fatal("depends on input order")
	}
}
func TestInvalidTimeoutHypothesis(t *testing.T) {
	const line = "invalid config: invalid value for key MAIL_TIMEOUT"
	for _, tc := range []struct {
		name, after, env string
		want             bool
	}{
		{"bad duration", "never-a-duration", "staging", true},
		{"valid duration", "2s", "staging", false},
		{"wrong environment", "bad", "prod", false},
		{"release after errors", "bad", "staging", false},
		{"wrong key", "bad", "staging", false},
		{"partial patch", "bad", "staging", false},
		{"wrong query scope", "bad", "staging", false},
		{"unfinished", "bad", "staging", false},
		{"continuation", "bad", "staging", false},
		{"empty page", "bad", "staging", false},
		{"separate files", "bad", "staging", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMechanismFixture()
			f.deploy(".env", "MAIL_TIMEOUT=50ms", "MAIL_TIMEOUT="+tc.after)
			entry := line
			if tc.name == "wrong key" {
				entry = strings.ReplaceAll(entry, "MAIL", "OTHER")
			}
			f.logs("loki.service.config_errors.v1", []string{entry, entry}, tc.env)
			if tc.name == "release after errors" {
				f.items[0].ObservedEnd = f.at(6)
			}
			if tc.name == "partial patch" {
				f.items[1].Completeness = "PARTIAL"
			}
			switch tc.name {
			case "wrong query scope":
				f.items[2].QueryParameters = mechanismJSON(fields{"template_id": "loki.service.config_errors.v1", "template_version": 1, "service": "other"})
			case "unfinished":
				f.items[0].ValueSummary = json.RawMessage(strings.ReplaceAll(string(f.items[0].ValueSummary), `"finished":true`, `"finished":false`))
			case "continuation":
				f.items[2].QueryParameters = mechanismJSON(fields{"template_id": "loki.service.config_errors.v1", "template_version": 1, "first_page": false})
			case "separate files":
				var value, params fields
				if err := json.Unmarshal(f.items[1].ValueSummary, &value); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(f.items[1].QueryParameters, &params); err != nil {
					t.Fatal(err)
				}
				body := "diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +0,0 @@\n-MAIL_TIMEOUT=50ms\ndiff --git a/.env.prod b/.env.prod\n--- a/.env.prod\n+++ b/.env.prod\n@@ -1 +1 @@\n+MAIL_TIMEOUT=bad\n"
				value["diff"] = mechanismText("github", body)
				params["diff_sha256"] = mechanismHash(body)
				f.items[1].QueryParameters, f.items[1].ValueSummary = mechanismJSON(params), mechanismJSON(value)
			case "empty page":
				f.items[2].ValueSummary = json.RawMessage(strings.ReplaceAll(string(f.items[2].ValueSummary), `"entries":`, `"empty":true,"entries":`))
			}
			f.check(t, "invalid timeout", tc.want, 3)
		})
	}
}
func TestQueryPlanHypothesis(t *testing.T) {
	for _, tc := range []string{"changed predicate", "changed projection", "mixed fingerprint", "other release", "mixed host", "before deployment", "no baseline"} {
		t.Run(tc, func(t *testing.T) {
			f := newMechanismFixture()
			path := "billing/queries/person.sql"
			after := "SELECT id FROM users WHERE upper(email) = upper($2)"
			if tc == "changed projection" {
				after = "SELECT name FROM users WHERE email = $2"
			}
			f.deploy(path, "SELECT id FROM users WHERE email = $2", after)
			if tc == "before deployment" {
				f.items[0].ObservedEnd = f.at(3)
			}
			if tc == "no baseline" {
				f.items[0].ObservedStart = f.at(0)
				f.items[0].ObservedEnd = f.at(0)
			}
			f.latency("prometheus.service.latency.v1", "route", "/people", .02, .32, .38, .41, .48)
			f.latency("prometheus.database.query_latency.v1", "operation", "SELECT", .01, .27, .32, .36, .41)
			var messages []string
			for i := range 4 {
				fp, rel, host := mechanismHash(path+"\n"+after+"\n"), "r7", "east-1"
				if i == 0 {
					switch tc {
					case "mixed fingerprint":
						fp = mechanismHash("unrelated")
					case "other release":
						rel = "r8"
					case "mixed host":
						host = "east-2"
					}
				}
				messages = append(messages, string(mechanismJSON(fields{"msg": "slow query observed", "operation": "SELECT", "duration_ms": 270 + i*45,
					"success": true, "host": host, "runtime_type": "docker-compose", "release": rel, "query_sha256": fp})))
			}
			f.logs("loki.service.slow_queries.v1", messages, "staging")
			f.check(t, "query plan regression", tc == "changed predicate", 5)
		})
	}
}
func TestRetainedMemoryHypothesis(t *testing.T) {
	for _, tc := range []string{"post-start reset", "continuous grid", "no reset", "no new start", "late drop", "second start", "ambiguous correction", "wrong host", "partial recovery", "mapping changed", "wrong source version", "prior jump", "fractional start", "wrong incarnation", "conflicting recovery"} {
		t.Run(tc, func(t *testing.T) {
			f := newMechanismFixture()
			const mem = "prometheus.runtime.container.memory.v1"
			const starts = "prometheus.runtime.container.start_time.v1"
			values := []float64{40 << 20, 66 << 20, 92 << 20}
			if tc == "continuous grid" || tc == "conflicting recovery" {
				values = append(values, 31<<20, 33<<20)
			}
			f.runtime(mem, 2, values...)
			start := float64(f.at(5).Unix())
			if tc == "no new start" {
				start = float64(f.at(0).Unix())
			}
			if tc == "fractional start" {
				start += 0.5
			}
			if tc == "prior jump" {
				f.runtime(starts, 3, float64(f.at(0).Unix()-1), float64(f.at(0).Unix()), start)
			} else {
				f.runtime(starts, 4, float64(f.at(0).Unix()), start)
			}
			if tc != "continuous grid" {
				value, at := float64(33<<20), 6
				if tc == "no reset" {
					value = 90 << 20
				}
				if tc == "conflicting recovery" {
					at, value = 7, 95<<20
				}
				if tc == "late drop" {
					at = 12
				}
				f.runtime(mem, at, value)
				switch tc {
				case "second start":
					f.runtime(starts, 5, start, start+30)
				case "ambiguous correction":
					f.runtime(mem, at, value)
				case "wrong host":
					f.items[2].EntityID = new("other")
				case "partial recovery":
					f.items[2].Completeness = "PARTIAL"
				case "wrong source version":
					f.items[2].QueryParameters = json.RawMessage(strings.ReplaceAll(string(f.items[2].QueryParameters), `"mapping_version":4`, `"mapping_version":4,"source_mapping_version":9`))
				case "wrong incarnation":
					f.items[2].ValueSummary = json.RawMessage(strings.ReplaceAll(string(f.items[2].ValueSummary), `"instance":`, `"instance_id":"1234567890abcdef","instance":`))
				case "mapping changed":
					f.items[2].QueryParameters = json.RawMessage(strings.ReplaceAll(string(f.items[2].QueryParameters), `"mapping_version":4`, `"mapping_version":5`))
				}
			}
			f.check(t, "retained memory", tc == "post-start reset" || tc == "continuous grid", len(f.items))
		})
	}
}

// Use real collection, mapping and normalization. A start transition
// intentionally suppresses instance_id for the entire runtime batch.
type retentionMetrics struct{ f *mechanismFixture }

func (m retentionMetrics) Query(_ context.Context, _ prometheus.Target, q datasource.NormalizedQuery) (prometheus.Result, error) {
	labels := map[string]string{"host_id": "east-1", "instance": "east-1:9000"}
	if strings.Contains(q.TemplateID, ".container.") {
		labels["id"] = "app-billing"
	}
	values := []float64{0, 0, 0, 0, 0}
	switch q.TemplateID {
	case "prometheus.runtime.container.memory.v1":
		values = []float64{48 << 20, 86 << 20, 117 << 20, 32 << 20, 31 << 20}
	case "prometheus.runtime.container.start_time.v1":
		first, next := float64(m.f.at(-2).Unix()), float64(m.f.at(3).Unix())
		values = []float64{first, first, first, next, next}
	}
	var points []prometheus.Sample
	for i, v := range values {
		points = append(points, prometheus.Sample{Timestamp: m.f.at(i), Value: v})
	}
	return prometheus.Result{TemplateID: q.TemplateID, SourceReference: "https://metrics.invalid/query", Series: []prometheus.Series{{Labels: labels, Samples: points}}}, nil
}

type retentionLogs struct{}

func (retentionLogs) Query(_ context.Context, _ loki.Target, q datasource.NormalizedQuery) (loki.Result, error) {
	return loki.Result{TemplateID: q.TemplateID, SourceReference: "https://logs.invalid/query", Empty: true}, nil
}

func TestCollectedRetentionHypothesis(t *testing.T) {
	f := newMechanismFixture()
	collector, err := runtimeconnector.NewCollector(retentionMetrics{f}, retentionLogs{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := collector.Query(t.Context(), runtimeconnector.Target{}, runtimeconnector.Request{
		Runtime: datasource.RuntimeDockerCompose, Service: "accounts", Environment: "staging", HostID: "east-1", MappingVersion: 4,
		Start: f.at(0), End: f.at(4), Step: 30 * time.Second,
		ContainerMappings: []datasource.RuntimeContainerMapping{{HostID: "east-1", CgroupID: "app-billing"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	records, err := evidence.FromRuntimeResult(t.Context(), result, evidence.RuntimeEvidenceContext{
		InvestigationID: f.reg.InvestigationID, ToolCallID: mechanismID(950), CollectedAt: f.at(5), PrometheusMappingVersion: 8,
	}, filter)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range records {
		f.items = append(f.items, store.InvestigationTimelineItem{Evidence: store.Evidence{
			ID: mechanismID(i + 1), InvestigationID: r.InvestigationID, SourceType: r.SourceType, EntityType: r.EntityType, EntityID: r.EntityID,
			ObservedStart: r.ObservedStart, ObservedEnd: r.ObservedEnd, QueryParameters: r.QueryParameters, ValueSummary: r.ValueSummary,
			Completeness: r.Completeness, IndependenceGroup: r.IndependenceGroup,
		}})
	}
	for _, tc := range []string{"one change", "truncated", "mixed gaps", "stale", "missing value", "incorrect last point", "missing grid", "unmapped", "other source"} {
		t.Run(tc, func(t *testing.T) {
			copy := *f
			copy.items = slices.Clone(f.items)
			var ids []string
			for i := range copy.items {
				item := &copy.items[i]
				if !strings.Contains(item.IndependenceGroup, ".container.memory.") && !strings.Contains(item.IndependenceGroup, ".container.start_time.") {
					continue
				}
				if item.Completeness != "PARTIAL" {
					t.Fatal("expected partial batch")
				}
				ids = append(ids, item.ID)
				var s fields
				if err := json.Unmarshal(item.ValueSummary, &s); err != nil {
					t.Fatal(err)
				}
				obs := s["measurements"].([]any)[0].(fields)
				m := obs["measurement"].(fields)
				points := m["samples"].([]any)
				switch tc {
				case "truncated":
					s["gaps"] = append(s["gaps"].([]any), "runtime_entities_truncated")
				case "mixed gaps":
					if len(ids) == 1 {
						s["gaps"] = append(s["gaps"].([]any), "container_lifecycle_events_unavailable")
					}
				case "stale":
					obs["stale"] = true
				case "missing value":
					delete(points[3].(fields), "value")
				case "incorrect last point":
					obs["last_observed_at"] = f.at(2)
				case "missing grid":
					m["samples"] = points[:4]
				case "unmapped":
					obs["mapping_status"] = "raw_cgroup_only"
				case "other source":
					if len(ids) == 2 {
						item.QueryParameters = json.RawMessage(strings.ReplaceAll(string(item.QueryParameters), `"source_mapping_version":8`, `"source_mapping_version":9`))
					}
				}
				if tc != "one change" {
					item.ValueSummary = mechanismJSON(s)
				}
			}
			report := copy.report(t, diagnosis.RuleSetVersion)
			if len(report.Candidates) == 0 {
				if tc == "one change" {
					t.Fatalf("missing candidate, gaps %v", result.Gaps)
				}
				return
			}
			c := report.Candidates[0]
			if (c.Mechanism == diagnosis.RetainedMemoryMechanism) != (tc == "one change") {
				t.Fatalf("mechanism %q, gaps %v", c.Mechanism, result.Gaps)
			}
			if tc == "one change" {
				previous := copy.report(t, "v0.56.0").Candidates[0]
				if c.Confidence != diagnosis.ConfidenceLow || previous.Confidence != c.Confidence || previous.Mechanism == c.Mechanism ||
					c.Proof.IndependentSourceGroupCount != 1 || len(ids) != 2 || !slices.Equal(ids, c.Hypothesis.MechanismEvidenceIDs) {
					t.Fatalf("unexpected confidence or proof %+v %+v", c, c.Proof)
				}
			}
		})
	}
}
