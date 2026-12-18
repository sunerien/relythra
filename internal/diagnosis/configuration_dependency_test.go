package diagnosis

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

func configurationDependencyFixture(t *testing.T) AnalysisInput {
	t.Helper()
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	end := start.Add(4 * time.Minute)
	scope := &ServiceScope{InvestigationID: ruleTestInvestigationID, ProjectID: memoryDeploymentProjectID, ProjectSlug: "shop", ServiceID: ruleTestServiceID, ServiceSlug: "checkout-api", Environment: "prod"}
	deployment := configurationDeploymentEvidence(start.Add(-time.Minute), start.Add(-30*time.Second), ruleTestServiceID, configurationDeploymentEventID)
	var details map[string]any
	if err := json.Unmarshal(deployment.ValueSummary, &details); err != nil {
		t.Fatal(err)
	}
	details["project_id"], details["environment"], details["finished"] = scope.ProjectID, scope.Environment, true
	details["version"], details["instance_count"], details["release_id"] = "v1", 1, "44444444-4444-4444-8444-444444444448"
	deployment.ValueSummary = marshalMemoryRestart(t, details)
	github := configurationGitHubEvidence(t, start.Add(-time.Minute), ruleTestServiceID, configurationDeploymentEventID,
		"diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-DB_HOST=old\n+DB_HOST=new\n")
	config := ruleConfigurationErrorEvidence(t, configErrorEvidenceID, "COMPLETE", start, end, true)
	setConfigurationErrorLine(t, &config, `configuration error: missing key "DB_HOST"`)
	var logs lokiSummary
	if err := json.Unmarshal(config.ValueSummary, &logs); err != nil {
		t.Fatal(err)
	}
	entry := logs.Entries[0]
	entry.Labels = map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "host": "node-1", "runtime_type": "docker-compose", "container": "app-1", "release": "v1"}
	entry.Timestamp = start.Add(150 * time.Second)
	entries := []loki.Entry{entry, entry}
	entries[1].Timestamp = start.Add(90 * time.Second)
	config.ValueSummary = marshalMemoryRestart(t, map[string]any{"entries": entries, "warnings": []string{}, "has_more": false, "time_skew": false, "partial": false, "empty": false})
	page := func(template string) json.RawMessage {
		return marshalMemoryRestart(t, map[string]any{"template_id": template, "template_version": 1, "direction": "backward", "severity": "", "limit": 20, "first_page": true})
	}
	config.QueryParameters = page(configurationErrorTemplateID)
	general := config
	general.ID = "88888888-8888-4888-8888-888888888881"
	general.QueryParameters = page("loki.service.errors.v1")
	general.IndependenceGroup = "loki:loki.service.errors.v1:v1"
	series := prometheus.Series{Labels: map[string]string{"project": "shop", "service": "checkout-api", "env": "prod", "host_id": "node-1", "runtime_type": "docker-compose", "container": "app-1", "release": "v1"}}
	for ts := start; !ts.After(end); ts = ts.Add(time.Minute) {
		series.Samples = append(series.Samples, prometheus.Sample{Timestamp: ts, Value: 1})
	}
	ready := Evidence{ID: "88888888-8888-4888-8888-888888888882", InvestigationID: scope.InvestigationID, SourceType: "PROMETHEUS", EntityType: "SERVICE", EntityID: &scope.ServiceID,
		ObservedStart: start, ObservedEnd: end, Completeness: "COMPLETE", IndependenceGroup: "prometheus:prometheus.service.readiness.v1:v1",
		QueryParameters: marshalMemoryRestart(t, serviceMetricParameters{TemplateID: readinessTemplateID, TemplateVersion: 1, Service: scope.ServiceSlug, Environment: scope.Environment, QueryType: "range", Unit: "boolean", Step: "1m"}),
		ValueSummary:    marshalMemoryRestart(t, prometheusSummary{Series: []prometheus.Series{series}})}
	return AnalysisInput{InvestigationID: scope.InvestigationID, Scope: scope, Evidence: []Evidence{config, deployment, github, ready, general}}
}

func TestConfigurationDependencyChecks(t *testing.T) {
	input := configurationDependencyFixture(t)
	result, err := Analyze(context.Background(), input)
	if err != nil || len(result.Candidates) != 1 {
		t.Fatalf("analyze: %v, %v", result, err)
	}
	candidate := result.Candidates[0]
	want := []string{configErrorEvidenceID, input.Evidence[4].ID, input.Evidence[3].ID, configurationDeploymentEvidenceID, configurationGitHubEvidenceID}
	if candidate.Confidence != ConfidenceHigh || !slices.Equal(candidate.SupportEvidenceIDs, want) || !slices.Equal(candidate.Proof.SupportEvidenceIDs, want) ||
		len(candidate.ContradictEvidenceIDs) != 0 || !slices.Equal(candidate.MissingRequirements, []string{"configuration_error_causality_unproven"}) ||
		!slices.Equal(candidate.Proof.IndependentSourceGroups, []string{"deployment", "loki", "prometheus"}) || !slices.Contains(candidate.Proof.Reasons, "configuration_dependency_probes_ready") {
		t.Fatalf("incomplete configuration proof: %+v", candidate.Proof)
	}
	if !proofAssessmentHasStatus(candidate.Proof.Assessments, "dependency_network_alternatives_checked", ProofStatusSatisfied) {
		t.Fatal("missing control assessment")
	}
	for _, a := range candidate.Proof.Assessments {
		if a.ObligationID == "dependency_network_alternatives_checked" && (a.Status != ProofStatusSatisfied || !slices.Equal(a.EvidenceIDs, want[:3])) {
			t.Fatalf("control references: %+v", a)
		}
	}
	slices.Reverse(input.Evidence)
	reversed, err := Analyze(context.Background(), input)
	if err != nil || !reflect.DeepEqual(result, reversed) {
		t.Fatalf("unstable proof: %v, %v", reversed, err)
	}
}

func TestConfigurationDependencyChecksWithholdAmbiguousEvidence(t *testing.T) {
	type mutation func(*testing.T, *AnalysisInput)
	replace := func(index int, query bool, old, new string) mutation {
		return func(t *testing.T, input *AnalysisInput) {
			raw := &input.Evidence[index].ValueSummary
			if query {
				raw = &input.Evidence[index].QueryParameters
			}
			if !bytes.Contains(*raw, []byte(old)) {
				t.Fatalf("fixture lacks %q", old)
			}
			*raw = bytes.ReplaceAll(*raw, []byte(old), []byte(new))
		}
	}
	duplicate := func(index int) mutation {
		return func(_ *testing.T, input *AnalysisInput) {
			stale := input.Evidence[index]
			stale.ID, stale.Completeness = "33333333-3333-4333-8333-333333333339", "EXPIRED"
			input.Evidence = append(input.Evidence, stale)
		}
	}
	both := func(old, new string) mutation {
		return func(t *testing.T, input *AnalysisInput) {
			for _, i := range []int{0, 4} {
				replace(i, false, old, new)(t, input)
			}
		}
	}
	cases := map[string]mutation{
		"no registration":     func(_ *testing.T, i *AnalysisInput) { i.Scope = nil },
		"other investigation": func(_ *testing.T, i *AnalysisInput) { i.Scope.InvestigationID = ruleTestServiceID },
		"other project":       func(_ *testing.T, i *AnalysisInput) { i.Scope.ProjectID = ruleTestServiceID },
		"other service": func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[4].EntityID = stringPointer(memoryDeploymentProjectID)
		},
		"deployment incomplete": replace(1, false, `"finished":true`, `"finished":false`),
		"multiple instances":    replace(1, false, `"instance_count":1`, `"instance_count":2`),
		"other release":         replace(1, false, `"version":"v1"`, `"version":"v2"`),
		"during rollout": func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[1].ObservedEnd = i.Evidence[0].ObservedStart.Add(2 * time.Minute)
		},
		"stale rollout": func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[1].ObservedStart = i.Evidence[0].ObservedStart.Add(-4 * time.Hour)
			i.Evidence[1].ObservedEnd = i.Evidence[0].ObservedStart.Add(-3 * time.Hour)
		},
		"unknown pagination":          replace(4, false, `"has_more":false`, `"has_more":null`),
		"unmatched key":               both("DB_HOST", "OTHER_KEY"),
		"corrected deployment":        duplicate(1),
		"corrected diff":              duplicate(2),
		"corrected configuration log": duplicate(0),
		"corrected general log":       duplicate(4),
		"corrected readiness":         duplicate(3),
		"no general log":              func(_ *testing.T, i *AnalysisInput) { i.Evidence = i.Evidence[:4] },
		"partial general log":         func(_ *testing.T, i *AnalysisInput) { i.Evidence[4].Completeness = "PARTIAL" },
		"wrong group": func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[4].IndependenceGroup = i.Evidence[0].IndependenceGroup
		},
		"version drift":  replace(4, true, `"template_version":1`, `"template_version":2`),
		"filtered":       replace(4, true, `"severity":""`, `"severity":"error"`),
		"legacy page":    replace(0, true, `"first_page":true,`, ""),
		"continuation":   replace(4, true, `"first_page":true`, `"first_page":false`),
		"more pages":     replace(4, false, `"has_more":false`, `"has_more":true`),
		"skew":           replace(4, false, `"time_skew":false`, `"time_skew":true`),
		"warnings":       replace(4, false, `"warnings":[]`, `"warnings":["partial"]`),
		"truncated line": replace(4, false, `"truncated":false`, `"truncated":true`),
		"network error": func(t *testing.T, i *AnalysisInput) {
			var page map[string]any
			if err := json.Unmarshal(i.Evidence[4].ValueSummary, &page); err != nil {
				t.Fatal(err)
			}
			entries := page["entries"].([]any)
			entries[0].(map[string]any)["line"].(map[string]any)["content"] = "error: upstream TLS handshake failed"
			i.Evidence[4].ValueSummary = marshalMemoryRestart(t, page)
		},
		"wrong host":            both("node-1", "node-2"),
		"wrong project label":   both("shop", "other"),
		"wrong instance":        replace(3, false, "app-1", "app-2"),
		"timestamp mismatch":    replace(4, false, "00:01:30Z", "00:01:31Z"),
		"same timestamp":        both("00:01:30Z", "00:02:30Z"),
		"spread out":            both("00:01:30Z", "00:00:10Z"),
		"no later probe":        both("00:02:30Z", "00:04:00Z"),
		"probe gap":             replace(3, false, "00:02:00Z", "00:02:01Z"),
		"failed probe":          replace(3, false, `"value":1`, `"value":0`),
		"unknown probe":         replace(3, false, `"value":1`, `"value":null`),
		"different environment": replace(3, true, "prod", "test"),
		"wrong step":            replace(3, true, "1m", "30s"),
		"expired probe":         func(_ *testing.T, i *AnalysisInput) { i.Evidence[3].Completeness = "EXPIRED" },
		"misaligned window": func(_ *testing.T, i *AnalysisInput) {
			i.Evidence[3].ObservedEnd = i.Evidence[3].ObservedEnd.Add(time.Millisecond)
		},
		"extra series": func(t *testing.T, i *AnalysisInput) {
			editMemoryTrafficSummary(t, i, func(ss *[]prometheus.Series, _ *[]string) { *ss = append(*ss, (*ss)[0]) })
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			input := configurationDependencyFixture(t)
			probeID, generalID := input.Evidence[3].ID, input.Evidence[4].ID
			mutate(t, &input)
			result, err := Analyze(context.Background(), input)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("analyze: %v, %v", result, err)
			}
			candidate := result.Candidates[0]
			if candidate.Confidence == ConfidenceHigh || !proofAssessmentHasStatus(candidate.Proof.Assessments, "dependency_network_alternatives_checked", ProofStatusMissing) ||
				slices.Contains(candidate.SupportEvidenceIDs, probeID) || slices.Contains(candidate.SupportEvidenceIDs, generalID) ||
				!slices.Contains(candidate.MissingRequirements, "independent_configuration_corroboration") || len(candidate.ContradictEvidenceIDs) != 0 {
				t.Fatalf("unsafe dependency proof: %+v", candidate.Proof)
			}
		})
	}
}
