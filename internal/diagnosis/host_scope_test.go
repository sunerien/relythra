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

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
)

const scopePeerID = "0000000000000001"

func hostScopeFixture(t *testing.T) AnalysisInput {
	t.Helper()
	input := hostOOMFixture(t)
	input.Scope.ProjectSlug = "shop"
	binding := func(name string) json.RawMessage {
		return marshalMemoryRestart(t, datasource.ReadinessBinding{Container: name, Release: "private-release"})
	}
	for i := 0; i < 3; i++ {
		editMemoryRestartSummary(t, &input.Evidence[i], func(s *runtimeSummary) {
			target := &s.Measurements[0]
			peer := *target
			peer.EntityID, peer.InstanceID = scopePeerID, "0000000000000002"
			peer.Measurement.Samples = slices.Clone(target.Measurement.Samples)
			target.PeerContainerIDs = []string{peer.EntityID}
			peer.PeerContainerIDs = []string{target.EntityID}
			if i == 0 {
				target.ReadinessBinding = binding("private-target")
				peer.ReadinessBinding = binding("private-peer")
			}
			for j := range peer.Measurement.Samples {
				if i == 0 {
					peer.Measurement.Samples[j].Value = 90
				}
				if i == 2 {
					peer.Measurement.Samples[j].Value = 0
				}
			}
			s.Measurements = append(s.Measurements, peer)
		})
	}
	memory := input.Evidence[0]
	var probes prometheusSummary
	for _, name := range []string{"private-target", "private-peer"} {
		s := prometheus.Series{Labels: map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "runtime_type": "docker-compose", "host_id": ruleTestHostID, "container": name, "release": "private-release"}}
		for at := memory.ObservedStart; !at.After(memory.ObservedEnd); at = at.Add(time.Minute) {
			s.Samples = append(s.Samples, prometheus.Sample{Timestamp: at, Value: 1})
		}
		probes.Series = append(probes.Series, s)
	}
	probes.Series[0].Samples[7].Value = 0
	input.Evidence = append(input.Evidence, Evidence{ID: memoryRestartLogID, InvestigationID: input.InvestigationID, SourceType: "PROMETHEUS", EntityType: "SERVICE", EntityID: &input.Scope.ServiceID,
		ObservedStart: memory.ObservedStart, ObservedEnd: memory.ObservedEnd, Completeness: "COMPLETE", IndependenceGroup: "prometheus:" + readinessTemplateID + ":v1",
		QueryParameters: marshalMemoryRestart(t, serviceMetricParameters{TemplateID: readinessTemplateID, TemplateVersion: 1, Service: "checkout-api", Environment: "prod", QueryType: "range", Unit: "boolean", Step: "1m"}),
		ValueSummary:    marshalMemoryRestart(t, probes)})
	return input
}

func TestHostPressurePartialGroupFailure(t *testing.T) {
	input := hostScopeFixture(t)
	item := input.Evidence[6]
	var probes struct {
		Series []instanceSeries `json:"series"`
	}
	if err := json.Unmarshal(item.ValueSummary, &probes); err != nil {
		t.Fatal(err)
	}
	target, peer := probes.Series[0], probes.Series[1]
	third := peer
	third.Samples = slices.Clone(peer.Samples)
	group := map[string]instanceSeries{"target": target, "second": peer, "third": third}
	windows := []HostOOMWindow{{ContainerID: "target", StartExclusive: item.ObservedEnd.Add(-5 * time.Minute), EndInclusive: item.ObservedEnd}}
	compare := func() *HostReadinessComparison {
		return compareProbeFailures(windows, group, item.ID)
	}
	if got := compare(); got == nil || !slices.Equal(got.ReadyContainerIDs, []string{"second", "third"}) {
		t.Fatalf("expected two ready peers, got %+v", got)
	}
	last := len(peer.Samples) - 1
	peer.Samples[last].Value = target.Samples[last].Value
	if got := compare(); got != nil {
		t.Fatalf("two of three failures are ambiguous, got %+v", got)
	}
	third.Samples[last].Value = target.Samples[last].Value
	if got := compare(); got == nil || len(got.NotReadyContainerIDs) != 3 || len(got.ReadyContainerIDs) != 0 {
		t.Fatalf("expected group failure, got %+v", got)
	}
	windows[0].EndInclusive = target.Samples[last-1].Timestamp
	windows[0].StartExclusive = windows[0].EndInclusive.Add(-5 * time.Minute)
	if got := compare(); got != nil {
		t.Fatalf("failure after the window must be ignored, got %+v", got)
	}
}

func TestHostPressureReadinessScope(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		control      bool
	}{
		{"verified scrapes", ProofStatusSatisfied, true}, {"other bound", ProofStatusSatisfied, true},
		{"verified uniform", ProofStatusContradicted, false},
		{"isolated", ProofStatusSatisfied, true}, {"first interior point", ProofStatusSatisfied, true},
		{"isolated across hosts", ProofStatusSatisfied, true}, {"uniform across hosts", ProofStatusContradicted, false},
		{"sparse remote grid", ProofStatusSatisfied, true}, {"duplicate remote probe", ProofStatusSatisfied, true},
		{"peer on wrong host", ProofStatusMissing, false}, {"extra local probe", ProofStatusMissing, false},
		{"uniform", ProofStatusContradicted, false}, {"later uniform", ProofStatusContradicted, false},
		{"peer memory rises", ProofStatusSatisfied, false}, {"peer positive OOM", ProofStatusSatisfied, false},
		{"target always ready", ProofStatusMissing, false}, {"left boundary", ProofStatusMissing, false},
		{"peer fails separately", ProofStatusMissing, false}, {"no baseline", ProofStatusMissing, false},
		{"incomplete grid", ProofStatusMissing, false}, {"unmatched release", ProofStatusMissing, false},
		{"wrong project", ProofStatusMissing, false}, {"duplicate series", ProofStatusMissing, false},
		{"extra instance", ProofStatusMissing, false}, {"unbound", ProofStatusMissing, false},
		{"duplicate binding", ProofStatusMissing, false}, {"missing link", ProofStatusMissing, false},
		{"stale peer", ProofStatusMissing, false}, {"peer restarted", ProofStatusMissing, false},
		{"missing peer OOM", ProofStatusMissing, false}, {"partial probes", ProofStatusMissing, false},
		{"duplicate snapshot", ProofStatusMissing, false}, {"wrong window", ProofStatusMissing, false},
		{"missing probe", ProofStatusMissing, false}, {"multiple OOM targets", ProofStatusMissing, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := hostScopeFixture(t)
			item := &input.Evidence[6]
			var probes prometheusSummary
			if err := json.Unmarshal(item.ValueSummary, &probes); err != nil {
				t.Fatal(err)
			}
			target, peer := probes.Series[0].Samples, probes.Series[1].Samples
			edit := func(index int, fn func(*runtimeMeasurementObservation)) {
				editMemoryRestartSummary(t, &input.Evidence[index], func(s *runtimeSummary) { fn(&s.Measurements[1]) })
			}
			switch tc.name {
			case "verified scrapes", "verified uniform", "other bound":
				var q map[string]any
				if err := json.Unmarshal(item.QueryParameters, &q); err != nil {
					t.Fatal(err)
				}
				q["readiness_scrape_max_age_seconds"] = 15
				if tc.name == "other bound" {
					q["readiness_scrape_max_age_seconds"] = 30
				}
				if tc.name == "verified uniform" {
					peer[7].Value = 0
				}
				item.QueryParameters = marshalMemoryRestart(t, q)
			case "isolated across hosts", "uniform across hosts", "extra local probe", "sparse remote grid", "duplicate remote probe":
				// Container names may repeat on different hosts.
				extra := probes.Series[1]
				extra.Labels = maps.Clone(extra.Labels)
				extra.Samples = slices.Clone(peer)
				extra.Labels["host_id"] = "other-host"
				switch tc.name {
				case "isolated across hosts":
					extra.Samples[7].Value = 0
				case "uniform across hosts":
					peer[7].Value = 0
				case "sparse remote grid":
					extra.Samples = extra.Samples[1:]
				case "duplicate remote probe":
					probes.Series = append(probes.Series, extra)
				case "extra local probe":
					extra.Labels["host_id"] = ruleTestHostID
					extra.Labels["container"] = "private-extra"
				}
				probes.Series = append(probes.Series, extra)
			case "peer on wrong host":
				probes.Series[1].Labels["host_id"] = "other-host"
			case "first interior point":
				target[3].Value = 0
			case "uniform":
				peer[7].Value = 0
			case "later uniform":
				target[3].Value = 0
				peer[7].Value = 0
			case "peer memory rises":
				edit(0, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[6].Value++ })
			case "peer positive OOM":
				edit(2, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[7].Value = 1 })
			case "target always ready":
				target[7].Value = 1
			case "left boundary":
				target[2].Value = 0
			case "peer fails separately":
				peer[4].Value = 0
			case "no baseline":
				peer[0].Value = 0
			case "incomplete grid":
				probes.Series[1].Samples = peer[1:]
			case "unmatched release":
				probes.Series[1].Labels["release"] = "other"
			case "wrong project":
				probes.Series[0].Labels["project"] = "elsewhere"
			case "duplicate series":
				probes.Series = append(probes.Series, probes.Series[1])
			case "extra instance":
				probes.Series[1].Labels["container"] = "other"
			case "unbound":
				edit(0, func(o *runtimeMeasurementObservation) { o.ReadinessBinding = nil })
			case "duplicate binding":
				editMemoryRestartSummary(t, &input.Evidence[0], func(s *runtimeSummary) { s.Measurements[1].ReadinessBinding = s.Measurements[0].ReadinessBinding })
			case "missing link":
				edit(0, func(o *runtimeMeasurementObservation) { o.PeerContainerIDs = nil })
			case "stale peer":
				edit(0, func(o *runtimeMeasurementObservation) { o.Measurement.Stale = true })
			case "peer restarted":
				edit(1, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[5].Value++ })
			case "missing peer OOM":
				edit(2, func(o *runtimeMeasurementObservation) { o.Measurement.Samples = o.Measurement.Samples[1:] })
			case "partial probes":
				item.Completeness = "PARTIAL"
			case "duplicate snapshot":
				duplicate := *item
				duplicate.ID = memoryDeploymentID
				duplicate.Completeness = "EXPIRED"
				input.Evidence = append(input.Evidence, duplicate)
			case "wrong window":
				item.ObservedEnd = item.ObservedEnd.Add(time.Second)
			case "missing probe":
				probes.Series = probes.Series[:1]
			case "multiple OOM targets":
				edit(0, func(o *runtimeMeasurementObservation) {
					o.Measurement.Samples[1].Value = 91
					o.Measurement.Samples[2].Value = 92
				})
				edit(2, func(o *runtimeMeasurementObservation) { o.Measurement.Samples[7].Value = 1 })
			}
			item.ValueSummary = marshalMemoryRestart(t, probes)
			result, err := Analyze(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(result.Candidates, func(c Candidate) bool { return c.RuleID == RuleHostResourcePressure })
			if i < 0 {
				t.Fatalf("host signal missing: %+v", result)
			}
			c := result.Candidates[i]
			scope := memoryRestartAssessment(t, c, "affected_scope_confirmed")
			control := memoryRestartAssessment(t, c, "healthy_peer_comparison")
			event := memoryRestartAssessment(t, c, "matching_runtime_event")
			if event.Status != ProofStatusSatisfied || len(event.EvidenceIDs) != 6 || c.Confidence != ConfidenceLow || c.Proof.IndependentSourceGroupCount != 1 {
				t.Fatalf("changed event or source count: %+v", c.Proof)
			}
			wantControl := ProofStatusMissing
			if tc.control {
				wantControl = ProofStatusSatisfied
			}
			if scope.Status != tc.status || control.Status != wantControl || slices.Contains(c.Proof.Reasons, "sampled_host_peer_control") != tc.control {
				t.Fatalf("scope %+v, control %+v", scope, control)
			}
			support := slices.Clone(event.EvidenceIDs)
			var counter []string
			switch tc.status {
			case ProofStatusSatisfied:
				support = uniqueSorted(append(support, memoryRestartLogID))
				if !slices.Equal(scope.EvidenceIDs, support) || tc.control && !slices.Equal(control.EvidenceIDs, support) {
					t.Fatal("incomplete support")
				}
			case ProofStatusContradicted:
				counter = []string{memoryRestartLogID}
				if !slices.Equal(scope.EvidenceIDs, counter) {
					t.Fatal("wrong scope counterevidence")
				}
			}
			if !slices.Equal(c.SupportEvidenceIDs, support) || !slices.Equal(c.Proof.SupportEvidenceIDs, support) || !slices.Equal(c.ContradictEvidenceIDs, counter) {
				t.Fatalf("incorrect evidence roles: %+v", c.Proof)
			}
			if tc.status != ProofStatusMissing {
				at := item.ObservedEnd.UTC()
				if tc.name == "first interior point" {
					at = item.ObservedStart.UTC().Add(3 * time.Minute)
				}
				const targetID = "0123456789abcdef"
				want := &HostReadinessComparison{SampledAt: at, NotReadyContainerIDs: []string{targetID}, ReadyContainerIDs: []string{scopePeerID}, ReadinessEvidenceID: item.ID}
				reason := "isolated_host_probe_failure"
				if tc.status == ProofStatusContradicted {
					want.NotReadyContainerIDs = []string{scopePeerID, targetID}
					want.ReadyContainerIDs = []string{}
					reason = "all_mapped_probes_failed"
				}
				verified := tc.name == "verified scrapes" || tc.name == "verified uniform"
				if verified {
					want.ScrapeMaxAgeSeconds = 15
				}
				if slices.Contains(c.Proof.Reasons, "readiness_scrape_timing_checked") != verified ||
					memoryRestartAssessment(t, c, "clock_skew_checked").Status != ProofStatusMissing {
					t.Fatalf("wrong timing assessment: %+v", c.Proof)
				}
				if !reflect.DeepEqual(c.HostReadinessComparison, want) || !slices.Contains(c.Proof.Reasons, reason) {
					t.Fatalf("comparison %+v, want %+v and reason %s", c.HostReadinessComparison, want, reason)
				}
			}
			raw, _ := json.Marshal(c)
			if strings.Contains(string(raw), "private-") || strings.Contains(string(raw), `"host_readiness_comparison"`) != (tc.status != ProofStatusMissing) {
				t.Fatalf("wrong comparison: %s", raw)
			}
			slices.Reverse(input.Evidence)
			other, err := Analyze(context.Background(), input)
			if err != nil || !reflect.DeepEqual(result, other) {
				t.Fatalf("unstable diagnosis: %v", err)
			}
		})
	}
}
