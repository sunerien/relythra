package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

func memoryDeploymentTimeline(t *testing.T, step time.Duration) (store.InvestigationTimeline, store.InvestigationContext) {
	t.Helper()
	return memoryDeploymentTimelineWithValues(t, step, [8]float64{100, 100, 100, 100, 100, 100, 120, 140})
}

func memoryDeploymentTimelineWithValues(t *testing.T, step time.Duration, values [8]float64) (store.InvestigationTimeline, store.InvestigationContext) {
	t.Helper()
	start := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)
	environment := "prod"
	registration := store.InvestigationContext{InvestigationID: reportID, MappingStatus: "MATCHED",
		Project: store.ContextEntity{ID: reportID, Slug: "demo"}, Service: &store.ContextEntity{ID: evidenceID, Slug: "checkout"}, Environment: &environment}
	samples := []prometheusconnector.Sample{}
	startSamples := []prometheusconnector.Sample{}
	for minute, value := range values {
		at := start.Add(time.Duration(minute) * time.Minute)
		samples = append(samples, prometheusconnector.Sample{Timestamp: at, Value: value})
		startSamples = append(startSamples, prometheusconnector.Sample{Timestamp: at, Value: float64(start.Add(-time.Hour).Unix())})
	}
	measure := func(values []prometheusconnector.Sample) runtimeconnector.Measurement {
		return runtimeconnector.Measurement{Samples: values, SourceReference: "https://metrics.example.test/api/v1/query_range"}
	}
	observed := start.Add(7 * time.Minute)
	runtime := runtimeconnector.Result{Runtime: datasource.RuntimeDockerCompose, HostID: "host-1", Service: "checkout", Environment: environment,
		MappingVersion: 1, Start: start, End: observed, Step: step, Containers: []runtimeconnector.Container{{
			ID: "0123456789abcdef", HostID: "host-1", Service: "checkout", MappingStatus: "explicit_mapping", MappingVersion: 1,
			State: "observed", LastObservedAt: &observed, Memory: measure(samples), StartEvidence: measure(startSamples),
			CPU: runtimeconnector.Measurement{Empty: true}, OOMEvents: runtimeconnector.Measurement{Empty: true}, PeerContainerIDs: []string{},
		}}}
	filter, err := redact.NewFilter()
	if err != nil {
		t.Fatal(err)
	}
	records, err := evidence.FromRuntimeResult(context.Background(), runtime, evidence.RuntimeEvidenceContext{InvestigationID: reportID, ToolCallID: evidenceID, CollectedAt: runtime.End}, filter)
	if err != nil {
		t.Fatal(err)
	}
	finished := start.Add(4 * time.Minute)
	release := store.DeploymentEvent{ID: deploymentID, ProjectID: registration.Project.ID, ServiceID: registration.Service.ID, ReleaseID: reportID,
		Environment: environment, SourceSystem: "test", SourceReference: "https://deploy.example.test/releases/fixture", SourceConsistency: "MATCHED",
		SourceConflicts: json.RawMessage(`[]`), Status: "SUCCEEDED", EventVersion: 1, StartedAt: start.Add(3 * time.Minute), FinishedAt: &finished}
	deployment, err := store.DeploymentEvidence(context.Background(), release, store.DeploymentEvidenceContext{InvestigationID: reportID, ToolCallID: evidenceID, CollectedAt: runtime.End}, filter)
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, deployment)
	timeline := store.InvestigationTimeline{InvestigationID: reportID, Total: len(records), Limit: 100, Items: []store.InvestigationTimelineItem{}}
	for index, record := range records {
		timeline.Items = append(timeline.Items, store.InvestigationTimelineItem{Evidence: store.Evidence{
			ID: fmt.Sprintf("%08x-1111-4111-8111-111111111111", index+1), InvestigationID: reportID, SourceType: string(record.SourceType),
			EntityType: record.EntityType, EntityID: record.EntityID, ObservedStart: record.ObservedStart, ObservedEnd: record.ObservedEnd,
			QueryParameters: record.QueryParameters, ValueSummary: record.ValueSummary, Completeness: string(record.Completeness), IndependenceGroup: record.IndependenceGroup,
		}})
	}
	return timeline, registration
}

func TestDiagnosisMemoryDeploymentReturnsCounterevidence(t *testing.T) {
	timeline, registration := memoryDeploymentTimelineWithValues(t, time.Minute, [8]float64{10, 20, 30, 40, 50, 60, 70, 80})
	var memoryID, startID, releaseID string
	for _, item := range timeline.Items {
		switch {
		case item.SourceType == "DEPLOYMENT":
			releaseID = item.ID
		case item.IndependenceGroup == "prometheus:prometheus.runtime.container.memory.v1:v1":
			memoryID = item.ID
		case item.IndependenceGroup == "prometheus:prometheus.runtime.container.start_time.v1:v1":
			startID = item.ID
		}
	}
	if memoryID == "" || startID == "" || releaseID == "" {
		t.Fatal("expected normalized memory, start time and deployment records")
	}
	reader := &fakeReader{timeline: timeline, context: registration}
	response := serve(NewHandler(reader, discardLogger()), http.MethodGet, diagnosisPath)
	var envelope struct {
		Data investigationDiagnosis `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil || len(envelope.Data.Candidates) != 1 {
		t.Fatalf("response = %d %s", response.Code, response.Body.String())
	}
	candidate := envelope.Data.Candidates[0]
	want := []string{startID, releaseID}
	slices.Sort(want)
	if !slices.Equal(candidate.SupportEvidenceIDs, []string{memoryID}) || !slices.Equal(candidate.ContradictEvidenceIDs, want) ||
		candidate.Proof == nil || !slices.Equal(candidate.Proof.ContradictEvidenceIDs, want) ||
		!slices.Contains(candidate.Proof.Reasons, "memory_growth_predates_deployment") {
		t.Fatalf("unexpected candidate or proof: %+v %+v", candidate, candidate.Proof)
	}
}

func TestDiagnosisMemoryDeploymentUsesTrustedRegistration(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*store.InvestigationContext)
		want string
	}{
		{"matched", func(*store.InvestigationContext) {}, diagnosis.ProofStatusSatisfied},
		{"missing", func(c *store.InvestigationContext) { *c = store.InvestigationContext{} }, diagnosis.ProofStatusMissing},
		{"conflict", func(c *store.InvestigationContext) { c.MappingStatus = "CONFLICT" }, diagnosis.ProofStatusMissing},
		{"wrong investigation", func(c *store.InvestigationContext) { c.InvestigationID = deploymentID }, diagnosis.ProofStatusMissing},
		{"missing service", func(c *store.InvestigationContext) { c.Service = nil }, diagnosis.ProofStatusMissing},
		{"missing environment", func(c *store.InvestigationContext) { c.Environment = nil }, diagnosis.ProofStatusMissing},
	} {
		t.Run(test.name, func(t *testing.T) {
			timeline, registration := memoryDeploymentTimeline(t, time.Minute)
			test.edit(&registration)
			reader := &fakeReader{timeline: timeline, context: registration}
			response := serve(NewHandler(reader, discardLogger()), http.MethodGet, diagnosisPath)
			if response.Code != http.StatusOK {
				t.Fatalf("response = %d %s", response.Code, response.Body.String())
			}
			var envelope struct {
				Data investigationDiagnosis `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			if len(envelope.Data.Candidates) != 1 {
				t.Fatalf("candidates = %+v", envelope.Data.Candidates)
			}
			candidate := envelope.Data.Candidates[0]
			for _, assessment := range candidate.Proof.Assessments {
				if assessment.ObligationID == "growth_started_after_deployment" {
					if assessment.Status != test.want {
						t.Fatalf("assessment = %+v", assessment)
					}
					return
				}
			}
			t.Fatal("missing deployment assessment")
		})
	}
}

type diagnosisContextFailureReader struct{ *fakeReader }

func (r diagnosisContextFailureReader) GetInvestigationContext(context.Context, string) (store.InvestigationContext, error) {
	return store.InvestigationContext{}, errors.New("private-context-database-detail")
}
func TestDiagnosisContextFailureIsSanitized(t *testing.T) {
	reader := diagnosisContextFailureReader{&fakeReader{timeline: diagnosisTimeline()}}
	response := serve(NewHandler(reader, discardLogger()), http.MethodGet, diagnosisPath)
	assertErrorResponse(t, response, http.StatusInternalServerError, "internal_error")
	if strings.Contains(response.Body.String(), "private-context-database-detail") {
		t.Fatal("context error detail leaked")
	}
}
