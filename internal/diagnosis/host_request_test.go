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

func TestHostPressureRequestFailure(t *testing.T) {
	const target = "0123456789abcdef"
	for _, tc := range []struct{ name, want string }{
		{"tied failures", target}, {"rounded query", target}, {"clock conflict", ""}, {"other runtime", ""}, {"filtered page", ""},
		{"target", target}, {"first interior", target}, {"multiple", target}, {"peer", scopePeerID}, {"both", scopePeerID}, {"partial runtime", target},
		{"left edge", ""}, {"success", ""}, {"client error", ""}, {"invalid status", ""}, {"string status", ""}, {"wrong message", ""},
		{"wrong project", ""}, {"wrong service", ""}, {"wrong env", ""}, {"wrong host", ""}, {"host alias conflict", ""}, {"wrong release", ""},
		{"other instance", ""}, {"stream conflict", ""}, {"missing identity", ""}, {"untrusted source", ""}, {"truncated line", ""},
		{"duplicate key", ""}, {"trailing JSON", ""}, {"missing duration", ""}, {"null duration", ""}, {"negative duration", ""},
		{"wrong time", ""}, {"outside", ""}, {"missing probes", ""}, {"all probes failed", ""}, {"wrong window", ""}, {"other service ID", ""},
		{"partial page", ""}, {"continuation", ""}, {"more pages", ""}, {"skew", ""}, {"duplicate snapshot", ""}, {"wrong group", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := verifiedHostScopeFixture(t)
			base := input.Evidence[0]
			at := base.ObservedEnd
			if tc.name == "left edge" {
				at = at.Add(-5 * time.Minute)
			}
			if tc.name == "first interior" {
				at = at.Add(-5*time.Minute + time.Nanosecond)
			}
			log := Evidence{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa21", InvestigationID: input.InvestigationID, EntityType: "SERVICE", EntityID: &input.Scope.ServiceID, SourceType: "LOKI", ObservedStart: base.ObservedStart, ObservedEnd: base.ObservedEnd, Completeness: "COMPLETE", IndependenceGroup: "loki:" + slowQueryTemplateID + ":v1"}
			params := map[string]any{"template_id": slowQueryTemplateID, "template_version": 1, "limit": 20, "first_page": true, "severity": "", "direction": "backward"}
			labels := map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "host": ruleTestHostID, "container": "private-target", "release": "private-release", "runtime_type": "docker-compose"}
			switch tc.name {
			case "rounded query":
				log.ObservedStart = log.ObservedStart.Add(time.Microsecond)
				log.ObservedEnd = log.ObservedEnd.Add(time.Microsecond)
			case "other runtime":
				labels["runtime_type"] = "other"
			case "filtered page":
				params["severity"] = "info"
			case "clock conflict":
				conflict := memoryRestartFixture(t)[2]
				conflict.ID = memoryDeploymentID
				conflict.ObservedEnd = base.ObservedEnd
				conflict.Completeness = "PARTIAL"
				var q map[string]any
				if err := json.Unmarshal(conflict.QueryParameters, &q); err != nil {
					t.Fatal(err)
				}
				q["time_basis"] = "unverified_log_time"
				conflict.QueryParameters = marshalMemoryRestart(t, q)
				editMemoryRestartSummary(t, &conflict, func(s *runtimeSummary) {
					s.Partial = true
					s.Gaps = []string{"container_lifecycle_events_time_skewed", "container_lifecycle_events_outside_window", "container_lifecycle_events_unverified"}
					s.Events[0].Timestamp = base.ObservedEnd.Add(6 * time.Minute)
					s.Events[0].OutsideTimeWindow = true
				})
				input.Evidence = append(input.Evidence, conflict)
			case "peer":
				labels["container"] = "private-peer"
			case "wrong project":
				labels["project"] = "elsewhere"
			case "wrong service":
				labels["service"] = "other"
			case "wrong env":
				labels["env"] = "other"
			case "wrong host":
				labels["host"] = "wrong-host"
			case "host alias conflict":
				labels["host_id"] = "other"
			case "wrong release":
				labels["release"] = "v0"
			case "other instance":
				labels["container"] = "absent"
			case "missing probes":
				input.Evidence = input.Evidence[:6]
			case "all probes failed":
				item := &input.Evidence[6]
				var probes prometheusSummary
				if err := json.Unmarshal(item.ValueSummary, &probes); err != nil {
					t.Fatal(err)
				}
				probes.Series[1].Samples[7].Value = 0
				item.ValueSummary = marshalMemoryRestart(t, probes)
			case "partial runtime":
				for i := 0; i < 3; i++ {
					input.Evidence[i].Completeness = "PARTIAL"
					editMemoryRestartSummary(t, &input.Evidence[i], func(s *runtimeSummary) { s.Partial = true; s.Gaps = []string{"container_lifecycle_events_unverified"} })
				}
			case "wrong window":
				log.ObservedStart = log.ObservedStart.Add(time.Second)
			case "other service ID":
				log.EntityID = stringPointer(memoryDeploymentID)
			case "partial page":
				log.Completeness = "PARTIAL"
			case "continuation":
				params["first_page"] = false
			case "wrong group":
				log.IndependenceGroup = "loki:wrong:v1"
			}
			fields := map[string]any{"msg": "request completed", "status": 503, "time": at, "route": "/private-route", "duration_ms": 12.5}
			for k, v := range labels {
				fields[k] = v
			}
			switch tc.name {
			case "success":
				fields["status"] = 200
			case "client error":
				fields["status"] = 499
			case "invalid status":
				fields["status"] = 600
			case "string status":
				fields["status"] = "503"
			case "wrong message":
				fields["msg"] = "slow query observed"
			case "wrong time":
				fields["time"] = at.Add(-time.Millisecond)
			case "missing identity":
				delete(fields, "project")
			case "stream conflict":
				fields["container"] = "private-peer"
			case "missing duration":
				delete(fields, "duration_ms")
			case "null duration":
				fields["duration_ms"] = nil
			case "negative duration":
				fields["duration_ms"] = -1
			}
			content := string(marshalMemoryRestart(t, fields))
			if tc.name == "duplicate key" {
				content = `{"st\u0061tus":200,` + content[1:]
			}
			if tc.name == "trailing JSON" {
				content += "{}"
			}
			entry := loki.Entry{Timestamp: at, Labels: labels, Line: slowQueryLine(content)}
			switch tc.name {
			case "untrusted source":
				entry.Line.Source = "user"
			case "truncated line":
				entry.Line.Truncated = true
			case "outside":
				entry.OutsideTimeWindow = true
			}
			entries := []loki.Entry{entry}
			if tc.name == "both" || tc.name == "multiple" || tc.name == "tied failures" {
				next := entry
				next.Labels = maps.Clone(labels)
				if tc.name == "both" {
					next.Labels["container"] = "private-peer"
					fields["container"] = "private-peer"
				} else if tc.name == "tied failures" {
					fields["status"] = 504
				} else {
					at = at.Add(-time.Minute)
					next.Timestamp = at
					fields["time"] = at
				}
				next.Line = slowQueryLine(string(marshalMemoryRestart(t, fields)))
				entries = append(entries, next)
			}
			log.QueryParameters = marshalMemoryRestart(t, params)
			page := map[string]any{"has_more": tc.name == "more pages", "empty": false, "partial": false, "time_skew": tc.name == "skew", "entries": entries}
			log.ValueSummary = marshalMemoryRestart(t, page)
			if tc.name == "duplicate snapshot" {
				duplicate := log
				duplicate.ID = memoryDeploymentID
				duplicate.Completeness = "EXPIRED"
				input.Evidence = append(input.Evidence, duplicate)
			}
			input.Evidence = append(input.Evidence, log)
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.RuleID == RuleHostResourcePressure })
			if i < 0 {
				t.Fatal("lost host pressure")
			}
			c := result.Candidates[i]
			scope := memoryRestartAssessment(t, c, "affected_scope_confirmed")
			control := memoryRestartAssessment(t, c, "healthy_peer_comparison")
			support, peer := tc.want == target, tc.want == scopePeerID
			if slices.Contains(scope.EvidenceIDs, log.ID) != support || slices.Contains(c.SupportEvidenceIDs, log.ID) != support || slices.Contains(c.ContradictEvidenceIDs, log.ID) != peer ||
				(control.Status == ProofStatusContradicted) != peer || slices.Contains(control.EvidenceIDs, log.ID) != peer || !slices.Equal(c.SupportEvidenceIDs, c.Proof.SupportEvidenceIDs) ||
				!slices.Equal(c.ContradictEvidenceIDs, c.Proof.ContradictEvidenceIDs) {
				t.Fatalf("want %q, scope %+v control %+v", tc.want, scope, control)
			}
			groups := []string{"prometheus"}
			confidence := ConfidenceLow
			if support {
				groups = []string{"loki", "prometheus"}
				if tc.name != "partial runtime" {
					confidence = ConfidenceMedium
				}
			}
			clockStatus := ProofStatusMissing
			if tc.name == "clock conflict" {
				clockStatus = ProofStatusContradicted
			}
			if peer && (slices.Contains(c.Proof.Reasons, "sampled_host_peer_control") || !slices.Equal(control.EvidenceIDs, []string{log.ID})) {
				t.Fatalf("peer still counted as healthy: %+v", c.Proof)
			}
			if support && tc.name == "partial runtime" && (control.Status != ProofStatusMissing || len(control.EvidenceIDs) != 0) {
				t.Fatal("partial runtime cited as healthy")
			}
			if support && (len(scope.EvidenceIDs) != 8 || tc.name != "partial runtime" && len(control.EvidenceIDs) != 7 || len(c.SupportEvidenceIDs) != 8) {
				t.Fatal("lost or duplicated references")
			}
			if !slices.Equal(c.Proof.IndependentSourceGroups, groups) || c.Confidence != confidence || !slices.IsSorted(c.Proof.Reasons) ||
				slices.Contains(c.Proof.Reasons, "mapped_target_http_5xx") != support || slices.Contains(c.Proof.Reasons, "mapped_peer_http_5xx") != peer ||
				memoryRestartAssessment(t, c, "clock_skew_checked").Status != clockStatus {
				t.Fatalf("unexpected proof %+v", c.Proof)
			}
			raw := marshalMemoryRestart(t, c)
			var out struct {
				Failure *struct {
					ID     string    `json:"container_id"`
					Status int       `json:"status"`
					At     time.Time `json:"completed_at"`
					Log    string    `json:"evidence_id"`
				} `json:"host_request_failure"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			got := out.Failure
			if strings.Contains(string(raw), "private-") || (got != nil) != (tc.want != "") || got != nil && (got.ID != tc.want || got.Status != 503 || got.At != at.UTC() || got.Log != log.ID) {
				t.Fatalf("unexpected failure %+v", got)
			}
			slices.Reverse(entries)
			input.Evidence[len(input.Evidence)-1].ValueSummary = marshalMemoryRestart(t, page)
			slices.Reverse(input.Evidence)
			other, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, other) {
				t.Fatalf("order dependent: %v", err)
			}
		})
	}
}
