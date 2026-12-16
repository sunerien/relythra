package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	prometheusconnector "github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

func TestDiagnosisMemoryTrafficPreservesNormalizedProofReferences(t *testing.T) {
	for _, test := range []struct {
		name        string
		environment string
		matched     bool
		runtimeStep time.Duration
		want        string
	}{
		{"matched", "prod", true, time.Minute, diagnosis.ProofStatusSatisfied},
		{"legacy runtime without step", "prod", true, 0, diagnosis.ProofStatusMissing},
		{"different environment", "stage", true, time.Minute, diagnosis.ProofStatusMissing},
		{"unmatched registration", "prod", false, time.Minute, diagnosis.ProofStatusMissing},
	} {
		t.Run(test.name, func(t *testing.T) {
			timeline, registration := memoryDeploymentTimeline(t, test.runtimeStep)
			if !test.matched {
				registration.MappingStatus = "CONFLICT"
			}
			start := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)
			samples := []prometheusconnector.Sample{}
			for minute := 0; minute <= 10; minute++ {
				samples = append(samples, prometheusconnector.Sample{Timestamp: start.Add(time.Duration(minute) * time.Minute), Value: 10})
			}
			result := prometheusconnector.Result{TemplateID: "prometheus.service.request_rate.v1", TemplateVersion: 1,
				Service: registration.Service.Slug, Environment: test.environment, QueryType: "range", Query: "fixed request rate query", Unit: "requests_per_second",
				Start: start, End: start.Add(10 * time.Minute), Step: time.Minute,
				Series: []prometheusconnector.Series{{Labels: map[string]string{"route": "/checkout"}, Samples: samples}},
			}
			filter, _ := redact.NewFilter()
			record, err := evidence.FromPrometheusResult(context.Background(), result, evidence.PrometheusEvidenceContext{
				InvestigationID: reportID, EntityType: "SERVICE", EntityID: registration.Service.ID, CollectedAt: result.End,
			}, filter)
			if err != nil {
				t.Fatal(err)
			}
			trafficID := fmt.Sprintf("%08x-1111-4111-8111-111111111111", 200)
			timeline.Items = append(timeline.Items, store.InvestigationTimelineItem{Evidence: store.Evidence{
				ID: trafficID, InvestigationID: record.InvestigationID, SourceType: string(record.SourceType), EntityType: record.EntityType, EntityID: record.EntityID,
				ObservedStart: record.ObservedStart, ObservedEnd: record.ObservedEnd, QueryParameters: record.QueryParameters, ValueSummary: record.ValueSummary,
				Completeness: string(record.Completeness), IndependenceGroup: record.IndependenceGroup,
			}})
			timeline.Total = len(timeline.Items)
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
				if assessment.ObligationID != "traffic_spike_checked" {
					continue
				}
				if assessment.Status != test.want {
					t.Fatalf("assessment = %+v", assessment)
				}
				if test.want == diagnosis.ProofStatusSatisfied && (!slices.Equal(assessment.EvidenceIDs, []string{trafficID}) || !slices.Contains(candidate.SupportEvidenceIDs, trafficID)) {
					t.Fatalf("missing normalized Evidence reference: %+v", candidate)
				}
				if test.want == diagnosis.ProofStatusSatisfied {
					reader.evidence = timeline.Items[len(timeline.Items)-1].Evidence
					detail := serve(NewHandler(reader, discardLogger()), http.MethodGet, "/api/v1/evidence/"+trafficID)
					var body struct {
						Data store.Evidence `json:"data"`
					}
					if err := json.Unmarshal(detail.Body.Bytes(), &body); err != nil {
						t.Fatal(err)
					}
					if detail.Code != http.StatusOK || body.Data.ID != trafficID || !slices.Equal(body.Data.QueryParameters, record.QueryParameters) {
						t.Fatalf("evidence reference response = %d %s", detail.Code, detail.Body.String())
					}
				}
				return
			}
			t.Fatal("traffic assessment missing")
		})
	}
}
