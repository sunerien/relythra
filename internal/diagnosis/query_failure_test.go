package diagnosis

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestQueryFailureConfidenceCeiling(t *testing.T) {
	base := configurationDependencyFixture(t)
	gap := func(id, source, template string) Evidence {
		item := base.Evidence[3]
		item.ID, item.SourceType, item.Completeness = id, source, "MISSING"
		item.IndependenceGroup = strings.ToLower(source) + ":" + template + ":v1"
		item.QueryParameters = marshalMemoryRestart(t, map[string]any{"template_id": template, "template_version": 1})
		item.ValueSummary = marshalMemoryRestart(t, map[string]any{"kind": "collection_gap", "reason_code": "timeout", "template_id": template, "template_version": 1})
		return item
	}
	metrics := gap("88888888-8888-4888-8888-888888888883", "PROMETHEUS", serviceLatencyTemplateID)
	logs := gap("88888888-8888-4888-8888-888888888884", "LOKI", slowQueryTemplateID)
	retry := logs
	retry.ID = "88888888-8888-4888-8888-888888888886"
	unknown := gap(retry.ID, "LOKI", "loki.unregistered.v1")
	other := metrics
	otherID := "88888888-8888-4888-8888-888888888885"
	other.EntityID = &otherID
	earlier := logs
	earlier.ObservedStart = logs.ObservedStart.Add(-time.Hour)
	earlier.ObservedEnd = logs.ObservedStart.Add(-time.Second)
	empty := metrics
	empty.ValueSummary = []byte(`{"series":[]}`)
	for _, tc := range []struct {
		name    string
		extra   []Evidence
		want    string
		missing []string
	}{
		{"complete", nil, ConfidenceHigh, nil},
		{"prometheus", []Evidence{metrics}, ConfidenceMedium, []string{serviceLatencyTemplateID}},
		{"loki", []Evidence{logs}, ConfidenceMedium, []string{slowQueryTemplateID}},
		{"both and a retry", []Evidence{metrics, logs, retry}, ConfidenceMedium, []string{slowQueryTemplateID, serviceLatencyTemplateID}},
		{"other service", []Evidence{other}, ConfidenceHigh, nil},
		{"before telemetry", []Evidence{earlier}, ConfidenceHigh, nil},
		{"unknown template", []Evidence{unknown}, ConfidenceHigh, nil},
		{"empty result", []Evidence{empty}, ConfidenceHigh, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			in.Evidence = append(slices.Clone(base.Evidence), tc.extra...)
			result, err := Analyze(t.Context(), in)
			if err != nil || len(result.Candidates) != 1 {
				t.Fatalf("analyze: %v candidates=%d", err, len(result.Candidates))
			}
			c := result.Candidates[0]
			if c.Proof == nil || c.Confidence != tc.want || c.Proof.Confidence != tc.want {
				t.Fatalf("grade=%s, want candidate and proof %s", c.Confidence, tc.want)
			}
			if slices.Contains(c.Proof.Reasons, "source_query_failed") != (len(tc.missing) > 0) {
				t.Fatalf("unexpected reasons %v", c.Proof.Reasons)
			}
			for _, template := range tc.missing {
				if strings.Count(c.Proof.Explanation, template) != 1 || !slices.Contains(c.MissingRequirements, template) {
					t.Errorf("missing signal %s in %q", template, c.Proof.Explanation)
				}
			}
			slices.Reverse(in.Evidence)
			reversed, err := Analyze(t.Context(), in)
			if err != nil || !reflect.DeepEqual(result, reversed) {
				t.Fatalf("input order changed the proof: %v", err)
			}
			for _, item := range tc.extra {
				if slices.Contains(c.Proof.SupportEvidenceIDs, item.ID) || slices.Contains(c.ContradictEvidenceIDs, item.ID) {
					t.Fatal("a failed query cannot support or contradict a cause")
				}
			}
		})
	}
}
