package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/store"
)

// Generate the three captures through the same public handlers as demo_report.py.
func TestReplaySavedDiagnosis(t *testing.T) {
	timeline := diagnosisTimeline()
	env := "prod"
	reader := &fakeReader{timeline: timeline, context: store.InvestigationContext{
		InvestigationID: reportID, Status: "COMPLETED", MappingStatus: "MATCHED", Environment: &env,
		Project: store.ContextEntity{ID: "55555555-5555-4555-8555-555555555555", Slug: "checkout"},
		Service: &store.ContextEntity{ID: *timeline.Items[0].EntityID, Slug: "checkout-api"},
		Alert:   &store.ContextAlert{Status: "RESOLVED"},
	}}
	handler := NewHandler(reader, discardLogger())
	files := map[string][]byte{}
	for suffix, path := range map[string]string{"context": "", "timeline": "/timeline?limit=100", "diagnosis": "/diagnosis"} {
		response := serve(handler, http.MethodGet, "/api/v1/investigations/"+reportID+path)
		if response.Code != http.StatusOK {
			t.Fatal(response.Code)
		}
		files["slow-sql-"+suffix+".json"] = response.Body.Bytes()
	}
	var captured struct {
		Data investigationDiagnosis `json:"data"`
	}
	if err := json.Unmarshal(files["slow-sql-diagnosis.json"], &captured); err != nil {
		t.Fatal(err)
	}
	result := captured.Data
	if len(result.Candidates) != 1 {
		t.Fatal("expected a slow SQL candidate")
	}
	row := map[string]any{
		"id": reportID, "status": "COMPLETED", "alert_status": "RESOLVED", "diagnosis_status": result.Status,
		"rule_set_version": result.RuleSetVersion, "threshold_version": result.ThresholdVersion,
		"proof_policy_version": result.ProofPolicyVersion, "input_evidence": result.InputEvidence,
		"evidence_total": 2, "source_counts": map[string]int{"PROMETHEUS": 1, "LOKI": 1},
	}
	report, err := json.Marshal(map[string]any{
		"schema_version": 2, "scenario": "slow-sql", "result": "smoke_assertions_passed", "source_commit": strings.Repeat("a", 40),
		"investigations": map[string]any{"slow-sql": row},
	})
	if err != nil {
		t.Fatal(err)
	}
	files["report.json"] = report
	for _, tc := range []struct{ name, file, from, to string }{
		{name: "match"},
		{"old schema", "report", `"schema_version":2`, `"schema_version":1`},
		{"other scenario", "report", `"scenario":"slow-sql"`, `"scenario":"runtime"`},
		{"wrong rule set", "report", result.RuleSetVersion, "v0.0.1"},
		{"wrong policy", "report", result.ProofPolicyVersion, "v0.0.1"},
		{"invalid source commit", "report", strings.Repeat("a", 40), "private"},
		{"unexpected mapping", "report", `"evidence_id":`, `"runtime_mapping_version":0,"evidence_id":`},
		{"wrong counts", "report", `"PROMETHEUS":1`, `"PROMETHEUS":2`},
		{"missing scope", "slow-sql-context", `"mapping_status"`, `"private"`},
		{"missing page flag", "slow-sql-timeline", `"has_more"`, `"private"`},
		{"missing offset", "slow-sql-timeline", `"offset"`, `"private"`},
		{"foreign owner", "slow-sql-timeline", `"investigation_id":"` + reportID, `"investigation_id":"` + deploymentID},
		{"wrong input", "report", evidenceID, deploymentID},
		{"foreign registration", "slow-sql-context", reportID, deploymentID},
		{"truncated", "slow-sql-timeline", `"has_more":false`, `"has_more":true`},
		{"different page", "slow-sql-timeline", `"offset":0`, `"offset":1`},
		{"duplicate evidence", "slow-sql-timeline", evidenceID, deploymentID},
		{"changed samples", "slow-sql-timeline", "0.25", "0.01"},
		{"changed confidence", "slow-sql-diagnosis", `"MEDIUM"`, `"LOW"`},
		{"missing field", "slow-sql-diagnosis", `"evidence_truncated":false`, `"private":false`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range files {
				if tc.file+".json" == name {
					if !bytes.Contains(data, []byte(tc.from)) {
						t.Fatal("mutation did not match")
					}
					data = bytes.ReplaceAll(data, []byte(tc.from), []byte(tc.to))
				}
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := diagnosissnapshot.Replay(context.Background(), dir, "slow-sql")
			if (err == nil) != (tc.file == "") || err != nil && strings.Contains(err.Error(), "private") {
				t.Fatalf("unexpected replay result: %v", err)
			}
		})
	}
}
