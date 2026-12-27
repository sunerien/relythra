//go:build evaluation

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/diagnosiscase"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

const (
	healthyControl  = "inventory-healthy-release"
	pressureControl = "inventory-host-pressure"
	multipleControl = "inventory-multiple-releases"
)

type controlReceipt struct {
	Case     string
	Context  store.InvestigationContext
	Verified bool
	Probes   []controlProbe
	Events   []store.DeploymentEvent
	Timeline []store.InvestigationTimelineItem
	Result   investigationDiagnosis
	Report   diagnosis.Report
	Score    controlScore
	Passed   bool
}

func readControl[T any](t *testing.T, h http.Handler, path string, c diagnosiscase.Case) T {
	t.Helper()
	response := serve(h, http.MethodGet, path)
	if response.Code != http.StatusOK {
		t.Fatalf("read %s: HTTP %d", path, response.Code)
	}
	for _, marker := range []string{c.CaseID, c.Injection.StateMarker, c.ExpectedRootCause.Summary, c.ForbiddenConclusions[0], "false_high_confidence"} {
		if strings.Contains(response.Body.String(), marker) {
			t.Fatal("evaluation truth reached runtime response")
		}
	}
	var envelope struct {
		Data T `json:"data"`
	}
	checkControl(t, json.Unmarshal(response.Body.Bytes(), &envelope))
	return envelope.Data
}

func runReleaseControl(t *testing.T, c diagnosiscase.Case, releases []controlRelease, out *controlReceipt) {
	db := openDiagnosisTestDB(t)
	ctx := t.Context()
	repo := store.NewPostgres(db)
	filter, err := redact.NewFilter()
	checkControl(t, err)
	var project, service string
	checkControl(t, db.QueryRow("INSERT INTO projects (slug,name) VALUES ('relythra-demo','Demo') RETURNING id").Scan(&project))
	checkControl(t, db.QueryRow("INSERT INTO services (project_id,slug,name) VALUES ($1,'inventory','Inventory') RETURNING id", project).Scan(&service))

	pressure, multiple := c.CaseID == pressureControl, c.CaseID == multipleControl
	stock := new(controlStock)
	active := launchControl(t, releases[0], stock)
	out.Probes = append(out.Probes, active.probe(t, 200, false))
	status := 200
	if multiple {
		stock.delay.Store(-1)
		status = 503
	}
	if pressure {
		stock.delay.Store(int64(170 * time.Millisecond))
	}
	out.Probes = append(out.Probes, active.probe(t, status, pressure))
	if pressure {
		stock.delay.Store(int64(280 * time.Millisecond))
	}
	var logs []loki.Entry
	if !multiple {
		releases = releases[:2]
	}
	for _, r := range releases[1:] {
		var release string
		checkControl(t, db.QueryRow("INSERT INTO releases (project_id,service_id,version,commit_sha,image_digest) VALUES ($1,$2,$3,$4,$5) RETURNING id", project, service, r.version, r.commit, r.digest).Scan(&release))
		started := time.Now().UTC()
		next := launchControl(t, r, stock)
		if code, _ := next.request(t, "/health/live"); code != 200 {
			t.Fatal("release not live")
		}
		active.server.Close()
		logs = append(logs, controlLogs(t, active)...)
		active = next
		finished := time.Now().UTC()
		event, created, err := repo.CreateDeploymentEvent(ctx, store.CreateDeploymentEventInput{
			ProjectID: project, ServiceID: service, ReleaseID: release, Environment: "demo", SourceSystem: "ci", IdempotencyKey: r.version,
			Status: "SUCCEEDED", StartedAt: started, FinishedAt: &finished, Version: r.version, CommitSHA: r.commit, ImageDigest: r.digest, InstanceCount: 1,
			SourceReference: "https://ci.example.test/" + r.version, SourceTimezone: "UTC", SourceTimeText: started.Format(time.RFC3339Nano)})
		checkControl(t, err)
		if !created || event.SourceConsistency != "MATCHED" {
			t.Fatal("release not matched")
		}
		out.Events = append(out.Events, event)
		out.Probes = append(out.Probes, active.probe(t, status, pressure))
	}
	logs = append(logs, controlLogs(t, active)...)
	end := time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	// Exercise the same matching path for all controls, including a synthetic
	// investigation trigger on a healthy release. Do not disclose its class.
	alerts, err := repo.IngestGrafanaAlerts(ctx, []store.GrafanaAlertInput{{
		ProjectSlug: "relythra-demo", ServiceSlug: "inventory", Environment: "demo", Fingerprint: "stock-probe", FingerprintVersion: "sha256-v1",
		Status: "FIRING", Severity: "ERROR", Summary: "Inventory probe", StartsAt: time.Now().UTC(),
		SourceReference: "https://grafana.example.test/stock",
		Labels:          json.RawMessage(`{"alertname":"InventoryProbe"}`), Annotations: json.RawMessage(`{"summary":"Inventory probe"}`), RedactedPayload: json.RawMessage(`{"alerts":[]}`),
	}}, "inventory-check", filter)
	checkControl(t, err)
	if len(alerts) != 1 || alerts[0].DeploymentCount != len(out.Events) {
		t.Fatal("not all events linked")
	}
	id := alerts[0].InvestigationID
	linked, err := repo.ListInvestigationDeploymentCandidates(ctx, id)
	checkControl(t, err)
	if len(linked) != len(out.Events) {
		t.Fatal("lost deployments")
	}
	for i, event := range linked {
		if event.ID != out.Events[i].ID || event.CommitSHA != releases[i+1].commit || event.StartedAt.Before(out.Probes[i+1].At.Truncate(time.Millisecond)) || event.FinishedAt.After(end) {
			t.Fatal("deployment window or revision mismatch")
		}
		persistControlDiff(t, repo, filter, id, event, releases[i+1])
	}
	persistControlTelemetry(t, repo, filter, id, service, out.Probes, logs, end, pressure)
	stock.delay.Store(0)
	out.Probes = append(out.Probes, active.probe(t, 200, false))
	active.server.Close()
	restored := launchControl(t, releases[0], stock)
	out.Probes = append(out.Probes, restored.probe(t, 200, false))

	h := NewHandler(repo, discardLogger())
	path := "/api/v1/investigations/" + id
	out.Context = readControl[store.InvestigationContext](t, h, path, c)
	deployments := readControl[store.InvestigationTimeline](t, h, path+"/timeline?source_type=DEPLOYMENT&limit=5&offset=0", c)
	if deployments.HasMore || len(deployments.Items) != len(linked) || deployments.Total != len(linked) {
		t.Fatal("incomplete workbench deployment page")
	}
	for _, event := range linked {
		if !slices.ContainsFunc(deployments.Items, func(item store.InvestigationTimelineItem) bool {
			return item.IndependenceGroup == "deployment:"+event.ID
		}) {
			t.Fatal("missing deployment on workbench page")
		}
	}
	timeline := readControl[store.InvestigationTimeline](t, h, path+"/timeline?limit=50", c)
	out.Timeline = timeline.Items
	out.Result = readControl[investigationDiagnosis](t, h, path+"/diagnosis", c)
	out.Report = diagnosissnapshot.BuildReport(out.Result, timeline.Items)
	if timeline.HasMore || timeline.Total != len(timeline.Items) || out.Result.EvidenceTruncated || out.Result.EvidenceTotal != timeline.Total {
		t.Fatal("incomplete diagnosis window")
	}
	pressureIDs := verifyControlEvidence(t, out, releases)
	out.Verified = true
	if !out.grade(c.AllowedVariants[0] == diagnosis.RuleHostResourcePressure, pressureIDs) {
		t.Fatalf("incorrect diagnosis %s %+v", out.Result.Status, out.Score)
	}
	out.Passed = true
}

func verifyControlEvidence(t *testing.T, r *controlReceipt, releases []controlRelease) []string {
	t.Helper()
	sources := map[string]int{}
	var pressureIDs []string
	for _, item := range r.Timeline {
		sources[item.SourceType]++
		if item.SourceType != "RUNTIME" && item.Completeness != "COMPLETE" {
			t.Fatalf("incomplete %s control", item.SourceType)
		}
		if item.SourceType == "LOKI" {
			var page struct{ Entries []loki.Entry }
			checkControl(t, json.Unmarshal(item.ValueSummary, &page))
			var completions []int
			for _, entry := range page.Entries {
				var row struct {
					Msg     string
					Status  int
					Release string
				}
				checkControl(t, json.Unmarshal([]byte(entry.Line.Content), &row))
				if row.Msg != "request completed" {
					continue
				}
				index := len(r.Probes) - 3 - len(completions)
				if index < 0 || row.Release != r.Probes[index].Release || row.Status != r.Probes[index].Status {
					t.Fatal("request does not match deployed version")
				}
				completions = append(completions, row.Status)
			}
			if len(completions) != len(r.Probes)-2 {
				t.Fatal("missing completion across deployment")
			}
		}
		if strings.Contains(item.IndependenceGroup, ".runtime.host.") {
			pressureIDs = append(pressureIDs, item.ID)
		}
	}
	if sources["GRAFANA"] != 1 || sources["LOKI"] != 1 || sources["PROMETHEUS"] != 2 || sources["DEPLOYMENT"] != len(r.Events) || sources["GITHUB"] != len(r.Events) {
		t.Fatalf("evidence counts %v", sources)
	}
	for i, event := range r.Events {
		var deployment, diff bool
		for _, item := range r.Timeline {
			if item.SourceType != "DEPLOYMENT" && item.SourceType != "GITHUB" {
				continue
			}
			var params struct {
				ID     string `json:"deployment_event_id"`
				Commit string `json:"commit_sha"`
			}
			checkControl(t, json.Unmarshal(item.QueryParameters, &params))
			if params.ID != event.ID {
				continue
			}
			if item.Completeness != "COMPLETE" {
				t.Fatal("incomplete deployment or change")
			}
			if item.SourceType == "DEPLOYMENT" {
				var summary struct {
					Commit  string `json:"commit_sha"`
					Version string
				}
				checkControl(t, json.Unmarshal(item.ValueSummary, &summary))
				deployment = summary.Commit == event.CommitSHA && summary.Version == event.Version && item.ObservedStart.Equal(event.StartedAt) && item.ObservedEnd.Equal(*event.FinishedAt)
			} else {
				var summary struct{ Diff redact.UntrustedData }
				checkControl(t, json.Unmarshal(item.ValueSummary, &summary))
				diff = params.Commit == event.CommitSHA && summary.Diff.Content == releases[i+1].diff
			}
		}
		if !deployment || !diff {
			t.Fatalf("unpaired release %s", event.Version)
		}
	}
	if r.Case == pressureControl && len(pressureIDs) != 3 {
		t.Fatal("incomplete pressure evidence")
	}
	slices.Sort(pressureIDs)
	return pressureIDs
}

// Grade only after the input is verified. A bad prediction must remain
// in the denominator even when the expected proof is entirely absent.
func (r *controlReceipt) grade(wantHost bool, pressureIDs []string) bool {
	r.Score = scoreControl(wantHost, r.Report.Status, r.Report.Candidates)
	if !wantHost {
		return r.Score.CorrectAbstention
	}

	var host, counter bool
	for _, c := range r.Result.Candidates {
		switch c.RuleID {
		case diagnosis.RuleHostResourcePressure:
			host = c.Proof != nil && c.Proof.IndependentSourceGroupCount >= 2 && len(c.HostRestartSignals) == 1 && c.HostDeploymentTiming != nil && c.HostDeploymentTiming.Relation == "before"
		case diagnosis.RuleSlowQueryLatency:
			counter = c.Proof != nil && slices.Contains(c.Proof.Reasons, "significant_contradiction") && len(pressureIDs) == 3 && slices.Equal(c.ContradictEvidenceIDs, pressureIDs) && slices.Contains(c.Proof.Reasons, "concurrent_host_resource_pressure") && c.Confidence != diagnosis.ConfidenceHigh
		}
	}
	r.Score.TopThree = r.Score.TopThree && host && counter
	return r.Score.TopThree
}

func TestReleaseControls(t *testing.T) {
	if os.Getenv("RELYTHRA_TEST_DATABASE_URL") == "" {
		t.Fatal("isolated RELYTHRA_TEST_DATABASE_URL required")
	}
	dir, err := os.MkdirTemp(os.Getenv("RUNNER_TEMP"), "relythra-controls-")
	checkControl(t, err)
	t.Log("evaluator receipts", dir)
	releases := controlReleases(t)
	files := os.DirFS("../../test/evaluation/cases")
	var cases []diagnosiscase.Case
	for _, name := range []string{healthyControl, pressureControl, multipleControl} {
		path := name + "/v1.json"
		_, err := diagnosiscase.Read(files, path, diagnosiscase.Runtime, func(d diagnosiscase.AccessDenied) {
			if d.Path != path {
				t.Fatal("wrong denial audit")
			}
		})
		if !errors.Is(err, diagnosiscase.ErrAccessDenied) {
			t.Fatal("runtime case access")
		}
		c, err := diagnosiscase.Read(files, path, diagnosiscase.Evaluator, nil)
		checkControl(t, err)
		if c.CaseID != name || c.Repetitions != 10 || c.RandomizeOrder || c.Service != "inventory" || c.Environment != "demo" || c.Window.End.Sub(c.Window.Start) != 10*time.Minute {
			t.Fatal("invalid control contract")
		}
		expected, metric := diagnosis.StatusInconclusive, "correct_abstention"
		if name == pressureControl {
			expected, metric = diagnosis.RuleHostResourcePressure, "top3"
		}
		if !slices.Equal(c.AllowedVariants, []string{expected}) || !slices.Equal(c.Scoring.Metrics, []string{"false_high_confidence", metric}) {
			t.Fatal("unsupported scoring contract")
		}
		cases = append(cases, c)
	}
	var total, wrong, negative, abstain, positive, hits int
	for round := -1; round <= 10; round++ {
		phase := "formal"
		number := round
		if round <= 0 {
			phase = "preflight"
			number = round + 2
		}
		for _, c := range cases {
			name := fmt.Sprintf("%s-%02d-%s", phase, number, c.CaseID)
			receipt := controlReceipt{Case: c.CaseID}
			ok := t.Run(name, func(t *testing.T) {
				defer func() {
					data, err := json.MarshalIndent(receipt, "", "  ")
					checkControl(t, err)
					checkControl(t, os.WriteFile(filepath.Join(dir, name+".json"), data, 0600))
				}()
				runReleaseControl(t, c, releases, &receipt)
			})
			if round <= 0 {
				if !ok || !receipt.Passed {
					t.Fatal("unstable preflight, refusing formal evaluation")
				}
				continue
			}
			if !receipt.Verified {
				t.Fatal("incomplete trial, aggregate invalid")
			}
			total++
			if receipt.Score.FalseHigh {
				wrong++
			}
			if c.CaseID == pressureControl {
				positive++
				if receipt.Score.TopThree {
					hits++
				}
			} else {
				negative++
				if receipt.Score.CorrectAbstention {
					abstain++
				}
			}
		}
	}
	summary, err := json.MarshalIndent(map[string][2]int{
		"false_high_confidence": {wrong, total}, "correct_abstention": {abstain, negative}, "host_top3": {hits, positive},
	}, "", "  ")
	checkControl(t, err)
	checkControl(t, os.WriteFile(filepath.Join(dir, "summary.json"), summary, 0600))
	t.Logf("false high %d/%d, correct abstention %d/%d, host Top-3 %d/%d", wrong, total, abstain, negative, hits, positive)
}
