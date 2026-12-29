package diagnosissnapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

const maxCaptureBytes = 1 << 20 // scripts/demo_artifacts.py

var sourceCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

type demoReport struct {
	SourceCommit   string `json:"source_commit"`
	Schema         int    `json:"schema_version"`
	Result         string `json:"result"`
	Scenario       string `json:"scenario"`
	Investigations map[string]struct {
		ID              string                     `json:"id"`
		Status          domain.InvestigationStatus `json:"status"`
		AlertStatus     string                     `json:"alert_status"`
		EvidenceTotal   *int                       `json:"evidence_total"`
		DiagnosisStatus string                     `json:"diagnosis_status"`
		Rules           string                     `json:"rule_set_version"`
		Thresholds      string                     `json:"threshold_version"`
		Policy          string                     `json:"proof_policy_version"`
		Inputs          []any                      `json:"input_evidence"`
		Sources         map[string]int             `json:"source_counts"`
	} `json:"investigations"`
}

// Only fixed names are supplied by Replay. Never include paths, captured
// values or JSON decoder errors in command output.
func readCapture(root *os.Root, name string, dst any) error {
	invalid := fmt.Errorf("missing or invalid capture: %s", name)
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCaptureBytes {
		return invalid
	}
	f, err := root.Open(name)
	if err != nil {
		return invalid
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCaptureBytes+1))
	if err != nil || len(data) > maxCaptureBytes || !json.Valid(data) {
		return invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if decoder.Decode(dst) != nil {
		return invalid
	}
	return nil
}

// Replay recomputes one scenario from a trusted local demo export. It never
// loads rules from the report or treats saved candidates as analysis inputs.
func Replay(ctx context.Context, directory, scenario string) error {
	if scenario != "runtime" && scenario != "slow-sql" {
		return errors.New("expected runtime or slow-sql scenario")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return errors.New("cannot open report directory")
	}
	defer root.Close()
	var report demoReport
	if err := readCapture(root, "report.json", &report); err != nil {
		return err
	}
	row, ok := report.Investigations[scenario]
	if report.Schema != 2 || !sourceCommit.MatchString(report.SourceCommit) || report.Result != "smoke_assertions_passed" || !ok ||
		(report.Scenario != "all" && report.Scenario != scenario) || !domain.IsID(row.ID) {
		return errors.New("expected a successful version 2 report for this scenario")
	}
	if !diagnosis.SupportsRuleSet(row.Rules) || row.Thresholds != row.Rules || row.Policy != diagnosis.PolicyForRuleSet(row.Rules) {
		return errors.New("report versions differ from the compiled rules, thresholds or proof policy")
	}

	var registration struct {
		Data store.InvestigationContext `json:"data"`
	}
	var page struct {
		Data store.InvestigationTimeline `json:"data"`
	}
	// Missing or null pagination fields must not default to a complete first page.
	page.Data.Offset, page.Data.Total, page.Data.HasMore = -1, -1, true
	var saved struct {
		Data map[string]any `json:"data"`
	}
	if err := readCapture(root, scenario+"-context.json", &registration); err != nil {
		return err
	}
	if err := readCapture(root, scenario+"-timeline.json", &page); err != nil {
		return err
	}
	if err := readCapture(root, scenario+"-diagnosis.json", &saved); err != nil {
		return err
	}

	reg, timeline := registration.Data, page.Data
	if reg.InvestigationID != row.ID || reg.Status != row.Status ||
		(reg.Status != domain.InvestigationCompleted && reg.Status != domain.InvestigationInsufficientEvidence) ||
		reg.Alert == nil || reg.Alert.Status == "" || reg.Alert.Status != row.AlertStatus {
		return errors.New("investigation context does not match the report")
	}
	if reg.MappingStatus != "MATCHED" || !domain.IsID(reg.Project.ID) || reg.Project.Slug == "" ||
		reg.Service == nil || !domain.IsID(reg.Service.ID) || reg.Service.Slug == "" || reg.Environment == nil || *reg.Environment == "" {
		return errors.New("expected a complete matched demo registration")
	}
	if timeline.InvestigationID != row.ID || timeline.Offset != 0 || timeline.Limit != EvidenceLimit ||
		timeline.Items == nil || Truncated(timeline) || timeline.Total != len(timeline.Items) ||
		row.EvidenceTotal == nil || *row.EvidenceTotal != timeline.Total {
		return errors.New("expected one complete timeline matching the report")
	}
	counts := make(map[string]int)
	for _, item := range timeline.Items {
		counts[item.SourceType]++
	}
	if !reflect.DeepEqual(counts, row.Sources) {
		return errors.New("timeline sources differ from the report")
	}
	result, err := analyzeVersion(ctx, row.ID, reg, timeline, row.Rules)
	if err != nil {
		return errors.New("could not analyze captured evidence")
	}
	if result.Status != row.DiagnosisStatus || !reflect.DeepEqual(saved.Data["input_evidence"], row.Inputs) {
		return errors.New("diagnosis status or evidence versions differ from the report")
	}

	// Compare the public JSON, including optional fields and array order.
	// Decoding saved data into a Result would hide missing zero-valued fields.
	filter, err := redact.NewFilter()
	if err != nil {
		return errors.New("cannot initialize response redaction")
	}
	actual, err := filter.JSON(ctx, Result{
		InvestigationID: row.ID, EvidenceTotal: timeline.Total, EvidenceLimit: EvidenceLimit, AnalysisResult: result,
	})
	if err != nil || !reflect.DeepEqual(actual, saved.Data) {
		return errors.New("recomputed diagnosis differs from the saved API response")
	}
	return nil
}
