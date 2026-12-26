package diagnosis

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"
)

// Freeze the decisions and their provenance, not the wording of explanations.
// Compare the entire public JSON, including optional details, across input orders.
func TestAnalyzeConfidenceGolden(t *testing.T) {
	input := hostConfigurationFixture(t, "conflict")
	sql := slowQueryAlternativeFixture(t, input.Evidence[0].ObservedStart)
	input.Evidence = append(input.Evidence, sql.Evidence...)
	want, err := os.ReadFile("testdata/confidence.golden")
	if err != nil {
		t.Fatal(err)
	}

	result, err := Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	var summary bytes.Buffer
	fmt.Fprintf(&summary, "%s %s\npolicy %s thresholds %s\ngaps %v\n", result.RuleSetVersion, result.Status, result.ProofPolicyVersion, result.ThresholdVersion, result.MissingRequirements)
	for _, c := range result.Candidates {
		p := c.Proof
		if p == nil || p.PolicyVersion != result.ProofPolicyVersion || p.Confidence != c.Confidence || p.FaultType != c.FaultType || c.TriggerChange != "" ||
			!slices.Equal(c.SupportEvidenceIDs, p.SupportEvidenceIDs) || !slices.Equal(c.ContradictEvidenceIDs, p.ContradictEvidenceIDs) {
			t.Fatalf("candidate and proof disagree or attribute a trigger: %+v", c)
		}
		fmt.Fprintf(&summary, "\n%s %s %s\n", c.RuleID, c.EntityType, c.EntityID)
		fmt.Fprintf(&summary, "%s %s %s\n", p.PolicyVersion, p.FaultType, p.Confidence)
		fmt.Fprintf(&summary, "sources %d %v\nreasons %v\ngaps %v\n", p.IndependentSourceGroupCount, p.IndependentSourceGroups, p.Reasons, c.MissingRequirements)
		fmt.Fprintf(&summary, "support %v\ncounter %v\n", p.SupportEvidenceIDs, p.ContradictEvidenceIDs)
		if link := c.HostCodeConflict; link != nil {
			fmt.Fprintf(&summary, "conflict %s %s %s %s %s\n", link.RuleID, link.ServiceID, link.ContainerID, link.GitHubEvidenceID, link.ClockEvidenceID)
		}
		for _, a := range p.Assessments {
			fmt.Fprintf(&summary, "  %s %s %v\n", a.ObligationID, a.Status, a.EvidenceIDs)
		}
	}
	if !bytes.Equal(summary.Bytes(), want) {
		expected, actual := bytes.Split(want, []byte("\n")), bytes.Split(summary.Bytes(), []byte("\n"))
		for i := 0; i < min(len(expected), len(actual)); i++ {
			if !bytes.Equal(expected[i], actual[i]) {
				t.Fatalf("testdata/confidence.golden line %d\nwant %s\n got %s", i+1, expected[i], actual[i])
			}
		}
		t.Fatalf("testdata/confidence.golden has %d lines, got %d", len(expected), len(actual))
	}
	original, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(input.Evidence)
	reversed, err := Analyze(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, raw) {
		t.Fatal("reversing evidence changed the public diagnosis")
	}
}

func TestDiagnosisInputVersions(t *testing.T) {
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	end := start.Add(5 * time.Minute)
	input := AnalysisInput{InvestigationID: ruleTestInvestigationID}
	for _, tc := range []struct {
		template string
		version  int
		quality  string
	}{
		{hostLoadTemplateID, 0, "MISSING"},
		{hostCPUtemplateID, 4, "EXPIRED"},
		{hostMemoryTemplateID, 7, "PARTIAL"},
	} {
		item := ruleHostResourceEvidence(t, tc.quality, start, end, map[string][]float64{tc.template: {2, 2, 2}})[0]
		setHostResourceScope(t, &item, "docker-compose", "checkout-api", "prod", tc.version, "PROMETHEUS")
		input.Evidence = append(input.Evidence, item)
	}
	other := ruleLatencyEvidence(t, latencyEvidenceID, ruleTestInvestigationID, ruleTestServiceID, "COMPLETE", start, end, start.Add(time.Minute))
	other.QueryParameters = json.RawMessage(`{"template_id":"prometheus.database.query_latency.v1","template_version":1,"mapping_version":99,"source_mapping_version":6}`)
	input.Evidence = append(input.Evidence, other)

	want := []map[string]any{
		{"evidence_id": latencyEvidenceID, "source_mapping_type": "PROMETHEUS", "source_mapping_version": float64(6)},
		{"evidence_id": idForHostTemplate(hostCPUtemplateID), "runtime_mapping_version": float64(4)},
		{"evidence_id": idForHostTemplate(hostMemoryTemplateID), "runtime_mapping_version": float64(7)},
		{"evidence_id": idForHostTemplate(hostLoadTemplateID)},
	}
	for range 2 {
		result, err := Analyze(context.Background(), input)
		if err != nil || result.Status != StatusInconclusive {
			t.Fatalf("unexpected analysis: %v, %s", err, result.Status)
		}
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Inputs []map[string]any `json:"input_evidence"`
		}
		if err := json.Unmarshal(raw, &got); err != nil || !reflect.DeepEqual(got.Inputs, want) {
			t.Fatalf("unexpected evidence versions: %+v, %v", got.Inputs, err)
		}
		slices.Reverse(input.Evidence)
	}
}
