package main

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/diagnosis"
	dc "github.com/Weiki886/relythra/internal/diagnosiscase"
)

// Map only the mechanism the rule actually identified. In particular, a
// correlated slow query is not evidence of a query plan regression.
type pick struct {
	EntityType, EntityID, Mechanism, Confidence string
	Support                                     []string
	Proof                                       *diagnosis.ProofEvaluation
}
type score struct {
	Top1, Top3, FalseHigh, Abstained bool
	Required, Verified               int
	Missing                          []int
}

// Use only the references in the returned candidate. A partial copy of a
// proof must not earn credit by borrowing a different observation.
func (p pick) supported(refs []diagnosis.InputEvidence) bool {
	if len(p.Support) == 0 {
		return false
	}
	for _, id := range p.Support {
		if id == "" || !slices.ContainsFunc(refs, func(r diagnosis.InputEvidence) bool { return r.EvidenceID == id }) {
			return false
		}
	}
	if p.Proof != nil {
		for _, id := range p.Proof.SupportEvidenceIDs {
			if !slices.Contains(p.Support, id) {
				return false
			}
		}
	}
	return true
}

func grade(c dc.Case, gap bool, status string, picks []pick, refs []diagnosis.InputEvidence) score {
	out := score{Required: len(c.RequiredEvidence), Abstained: status == diagnosis.StatusInconclusive && len(picks) == 0}
	kind, id := "SERVICE", serviceID
	switch c.ExpectedRootCause.Category {
	case diagnosis.RuleHostResourcePressure:
		kind, id = "HOST", hostID
	case "runtime.retained-memory":
		kind, id = "CONTAINER", containerID
	}
	for i, p := range picks {
		if p.Confidence == diagnosis.ConfidenceHigh && (gap || c.ScenarioType != "fault") {
			out.FalseHigh = true
		}
		if !gap && status == diagnosis.StatusCandidatesFound && i < 3 && p.EntityType == kind && p.EntityID == id && p.supported(refs) &&
			(p.Mechanism == c.ExpectedRootCause.Category || slices.Contains(c.AllowedVariants, p.Mechanism)) {
			out.Top1 = out.Top1 || i == 0
			out.Top3 = true
		}
	}
	if out.FalseHigh {
		out.Top1, out.Top3 = false, false
	}
	return out
}

func gate(n, d, threshold int, upper bool) bool {
	if d <= 0 {
		return false
	}
	if upper {
		return n*100 <= d*threshold
	}
	return n*100 >= d*threshold
}

// Each pinned case revision binds one predicate per source. Check the
// structured samples in the referenced timeline, not just source presence.
type observation struct {
	Series       []prometheus.Series
	Entries      []loki.Entry
	Measurements []struct {
		Measurement struct{ Samples []prometheus.Sample }
	}
	Events []struct {
		Timestamp time.Time
		Container string `json:"container_id"`
	}
	Diff            struct{ Content string }
	Version, Status string
	Commit          string `json:"commit_sha"`
}

func predicates(c dc.Case, s snapshot, refs []diagnosis.InputEvidence) map[string]bool {
	result := map[string]bool{}
	allowed := map[string]bool{}
	for _, r := range refs {
		allowed[r.EvidenceID] = true
	}
	var deployments []string
	changes := map[string]string{}
	byEvent := map[string]time.Time{}
	var before, after, delay, config int
	var last time.Time
	var readings = map[string][]prometheus.Sample{}
	var restarted time.Time
	for _, item := range s.Timeline.Items {
		if !allowed[item.ID] || item.ObservedStart.Before(c.Window.Start) || item.ObservedEnd.After(c.Window.End) {
			continue
		}
		var q struct {
			Template string `json:"template_id"`
			Event    string `json:"deployment_event_id"`
			Commit   string `json:"commit_sha"`
		}
		var v observation
		if json.Unmarshal(item.QueryParameters, &q) != nil || json.Unmarshal(item.ValueSummary, &v) != nil {
			continue
		}
		if item.Completeness != "COMPLETE" {
			if item.Completeness == "PARTIAL" && q.Template == "loki.container.restarts.v1" && len(v.Events) == 1 && v.Events[0].Container == containerID {
				restarted = v.Events[0].Timestamp
			}
			continue
		}
		switch item.SourceType {
		case "DEPLOYMENT":
			if v.Status == "SUCCEEDED" && v.Commit != "" && q.Event != "" {
				deployments = append(deployments, v.Version)
				byEvent[q.Event+v.Commit] = item.ObservedEnd
				last = item.ObservedEnd
			}
		case "GITHUB":
			key := q.Event + q.Commit
			if item.ObservedEnd.Before(byEvent[key]) {
				changes[key] = v.Diff.Content
			}
		case "PROMETHEUS":
			if len(v.Series) == 1 {
				key := q.Template
				if key == "prometheus.service.requests.v1" {
					key += "/" + v.Series[0].Labels["status"]
				}
				readings[key] = v.Series[0].Samples
			}
		case "RUNTIME":
			if len(v.Measurements) == 1 {
				readings[q.Template] = append(readings[q.Template], v.Measurements[0].Measurement.Samples...)
			}
		case "LOKI":
			for _, e := range v.Entries {
				if e.Timestamp.Before(item.ObservedStart) || e.Timestamp.After(item.ObservedEnd) || e.OutsideTimeWindow || e.Line.Truncated {
					continue
				}
				if e.Line.Content == "configuration error: invalid value for key DEMO_STOCK_TIMEOUT" && e.Timestamp.After(last) {
					config++
				}
				var m struct {
					Status      int
					Operation   string
					Success     bool
					MS          float64 `json:"duration_ms"`
					Fingerprint string  `json:"query_sha256"`
				}
				if json.Unmarshal([]byte(e.Line.Content), &m) != nil {
					continue
				}
				if m.Status == 200 && c.ExpectedRootCause.Category != "inconclusive" || m.Status == 503 && c.ExpectedRootCause.Category == "inconclusive" {
					if e.Timestamp.Before(c.Window.Start.Add(3 * time.Minute)) {
						before++
					}
					if e.Timestamp.After(last) {
						after++
					}
				}
				if m.Operation == "SELECT" && m.Success && m.MS >= 180 && e.Timestamp.After(last) {
					switch c.ExpectedRootCause.Category {
					case "database.slow-query":
						if m.Fingerprint == delayFingerprint {
							delay++
						}
					case diagnosis.RuleHostResourcePressure:
						if e.Labels["host"] == hostID {
							delay++
						}
					default:
						delay++
					}
				}
			}
		}
	}
	versions := []string{c.FaultVersion}
	if c.ScenarioType != "fault" {
		versions = []string{"release-104"}
	}
	if c.ExpectedRootCause.Category == "inconclusive" {
		versions = append(versions, "release-105")
	}
	result["DEPLOYMENT"] = slices.Equal(deployments, versions) && len(byEvent) == len(versions)
	result["GITHUB"] = len(changes) == len(versions)
	for _, diff := range changes {
		var ok bool
		switch c.ExpectedRootCause.Category {
		case "database.slow-query":
			ok = strings.Contains(diff, "\n+DEMO_ENABLE_FAULTS=true\n")
		case "deployment.invalid-timeout":
			ok = strings.Contains(diff, "\n+DEMO_STOCK_TIMEOUT=invalid\n")
		case "runtime.retained-memory":
			ok = strings.Contains(diff, "\n+DEMO_MEMORY_GROWTH_ENABLED=true\n")
		case "database.query-plan-regression":
			ok = strings.Contains(diff, "+++ b/queries/inventory.sql\n") && strings.Contains(diff, "\n+SELECT quantity FROM inventory WHERE lower(sku)")
		default:
			ok = strings.HasSuffix(diff, durationChange+"\n") || strings.HasSuffix(diff, "-DEMO_STOCK_TIMEOUT=2000ms\n+DEMO_STOCK_TIMEOUT=2s\n")
		}
		result["GITHUB"] = result["GITHUB"] && ok
	}
	http, sql := readings["prometheus.service.latency.v1"], readings["prometheus.database.query_latency.v1"]
	all := func(samples []prometheus.Sample, low, high float64) bool {
		if len(samples) != 4 {
			return false
		}
		for _, v := range samples {
			if v.Value < low || v.Value >= high || v.Timestamp.Before(c.Window.Start) || v.Timestamp.After(c.Window.End) {
				return false
			}
		}
		return true
	}
	rise := func(a []prometheus.Sample) bool {
		return all(a, 0, 60) && a[0].Timestamp.Before(last) && a[1].Timestamp.After(last) && a[0].Value < a[1].Value && a[1].Value < a[2].Value && a[2].Value < a[3].Value
	}
	result["LOKI"] = before > 0 && after > 0
	switch c.ExpectedRootCause.Category {
	case "healthy":
		result["PROMETHEUS"] = all(http, 0, .15) && all(sql, 0, .15)
	case "inconclusive":
		result["PROMETHEUS"] = all(sql, 0, .15)
	case "database.slow-query":
		result["PROMETHEUS"] = rise(http) && http[1].Value >= .18
		result["LOKI"] = delay == 3
	case "database.query-plan-regression":
		result["PROMETHEUS"] = rise(http)
		result["LOKI"] = rise(sql) && delay == 3
	case "deployment.invalid-timeout":
		failed := readings["prometheus.service.requests.v1/503"]
		result["PROMETHEUS"] = all(readings["prometheus.service.readiness.v1"], 1, 2) && len(failed) == 4 && failed[1].Value == 1 && failed[2].Value == 1 && failed[3].Value == 1
		result["LOKI"] = config == 3
	case "runtime.retained-memory":
		a := readings["prometheus.runtime.container.memory.v1"]
		result["PROMETHEUS"] = all(readings["prometheus.service.requests.v1/200"], 1, 2)
		result["RUNTIME"] = len(a) == 4 && a[0].Timestamp.After(last) && a[2].Value-a[0].Value >= 16<<20 && a[2].Timestamp.Before(restarted) && a[3].Timestamp.After(restarted) && a[2].Value-a[3].Value >= 16<<20
	case diagnosis.RuleHostResourcePressure:
		result["PROMETHEUS"] = rise(http) && rise(sql)
		result["LOKI"] = delay == 3
		start := readings["prometheus.runtime.container.start_time.v1"]
		result["RUNTIME"] = len(start) == 2 && start[0].Value < start[1].Value && start[1].Timestamp.Equal(restarted)
		for _, key := range []string{"cpu", "load", "memory_available"} {
			a := readings["prometheus.runtime.host."+key+".v1"]
			dir := 1.0
			if key == "memory_available" {
				dir = -1
			}
			if len(a) != 3 || !a[0].Timestamp.Equal(c.Window.Start) || !a[1].Timestamp.Equal(c.Window.Start.Add(time.Minute)) || !a[2].Timestamp.Equal(c.Window.Start.Add(2*time.Minute)) || !a[2].Timestamp.Before(last) || dir*(a[2].Value-a[1].Value) <= 0 || dir*(a[1].Value-a[0].Value) <= 0 {
				result["RUNTIME"] = false
			}
		}
	}
	return result
}
