package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

func TestDiagnosisPersistedHostOOM(t *testing.T) {
	for _, tc := range []struct {
		name     string
		positive int
		matched  bool
	}{
		{"after growth", 5, true}, {"overlaps growth", 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openDiagnosisTestDB(t)
			id, serviceID := insertDiagnosisFixture(t, db)
			repo := store.NewPostgres(db)
			filter, err := redact.NewFilter()
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			start := time.Date(2026, 12, 15, 0, 0, 0, 500000000, time.UTC)
			end := start.Add(10 * time.Minute)
			const host = "checkout-host"
			const raw = "/system.slice/docker-sensitive.scope"
			collector, err := runtimeconnector.NewCollector(diagnosisRuntimeMetrics(func(q datasource.NormalizedQuery) prometheus.Result {
				labels := map[string]string{"host_id": host, "id": raw}
				if q.Service == "host" {
					labels = map[string]string{"host_id": host, "instance": "node:9100"}
				}
				var points []prometheus.Sample
				for i := 0; i < 6; i++ {
					v := float64(min(i, 2) + 1)
					switch q.TemplateID {
					case "prometheus.runtime.host.memory_available.v1":
						v = 10 - v
					case "prometheus.runtime.container.start_time.v1":
						v = float64(start.Add(-time.Hour).Unix())
					case "prometheus.runtime.container.oom_events.v1":
						v = 0
						if i == tc.positive {
							v = 0.75
						}
					}
					points = append(points, prometheus.Sample{Timestamp: start.Add(time.Duration(i) * q.Step), Value: v})
				}
				return prometheus.Result{TemplateID: q.TemplateID, TemplateVersion: q.Version, Service: q.Service, Environment: q.Environment,
					QueryType: datasource.QueryTypeRange, Start: q.Start, End: q.End, Step: q.Step, HostScrapesChecked: q.Service == "host",
					SourceReference: "https://metrics.example.test/private-query", Series: []prometheus.Series{{Labels: labels, Samples: points}}}
			}), diagnosisRuntimeLogClient{result: loki.Result{SourceReference: "https://logs.example.test/private-query", Empty: true}})
			if err != nil {
				t.Fatal(err)
			}
			batch, err := collector.Query(ctx, runtimeconnector.Target{}, runtimeconnector.Request{
				Runtime: datasource.RuntimeDockerCompose, Service: "checkout-api", Environment: "prod", HostID: host,
				Start: start, End: end, Step: 2 * time.Minute, MappingVersion: 3,
				ContainerMappings: []datasource.RuntimeContainerMapping{{HostID: host, CgroupID: raw}},
			})
			if err != nil || !batch.Partial || !batch.CompleteHostGrid(end) || len(batch.Containers) != 1 {
				t.Fatalf("runtime gaps %v: %v", batch.Gaps, err)
			}
			records, _, err := repo.PersistRuntimeEvidence(ctx, batch, store.RuntimeEvidencePersistenceContext{InvestigationID: id, ServiceID: serviceID, CollectedAt: end}, filter)
			if err != nil || len(records) != 8 {
				t.Fatalf("runtime persistence %d: %v", len(records), err)
			}
			var want []string
			for _, item := range records {
				if strings.Contains(item.IndependenceGroup, ".runtime.host.") || tc.matched && strings.Contains(item.IndependenceGroup, ".runtime.container.") && !strings.Contains(item.IndependenceGroup, ".cpu.") {
					want = append(want, item.ID)
				}
			}
			slices.Sort(want)
			response := serve(NewHandler(repo, discardLogger()), http.MethodGet, "/api/v1/investigations/"+id+"/diagnosis")
			var envelope struct {
				Data investigationDiagnosis `json:"data"`
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil {
				t.Fatalf("diagnosis: %s", response.Body.String())
			}
			for _, secret := range []string{raw, "node:9100", "private-query", batch.Containers[0].InstanceID} {
				if strings.Contains(response.Body.String(), secret) {
					t.Fatalf("private detail %q leaked", secret)
				}
			}
			for _, c := range envelope.Data.Candidates {
				if c.RuleID != diagnosis.RuleHostResourcePressure {
					continue
				}
				if c.Proof == nil || c.Confidence != diagnosis.ConfidenceLow || c.Proof.IndependentSourceGroupCount != 1 ||
					!slices.Equal(c.SupportEvidenceIDs, want) || !slices.Equal(c.Proof.SupportEvidenceIDs, want) ||
					slices.Contains(c.Proof.Reasons, "host_pressure_followed_by_oom_window") != tc.matched {
					t.Fatalf("unexpected host proof %+v, want %v", c.Proof, want)
				}
				if strings.Contains(response.Body.String(), `"host_oom_windows"`) != tc.matched {
					t.Fatal("wrong window presence")
				}
				if tc.matched {
					if len(c.HostOOMWindows) != 1 || c.HostOOMWindows[0].ContainerID != batch.Containers[0].ID ||
						!c.HostOOMWindows[0].StartExclusive.Equal(end.Add(-5*time.Minute)) || !c.HostOOMWindows[0].EndInclusive.Equal(end) {
						t.Fatalf("wrong persisted interval: %+v", c.HostOOMWindows)
					}
				}
				return
			}
			t.Fatal("host candidate missing")
		})
	}
}
