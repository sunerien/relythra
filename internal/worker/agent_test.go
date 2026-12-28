package worker

import (
	"github.com/Weiki886/relythra/internal/store"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/datasource"
)

func TestAgentRejectsUnregisteredAndPaidOperations(t *testing.T) {
	req := toolRequest{source: datasource.SourcePrometheus, template: datasource.Template{ID: "prometheus.service.latency.v1", Version: 1, Source: datasource.SourcePrometheus}}
	if !req.allowed() {
		t.Fatal("registered template refused")
	}
	for _, name := range []string{"write_config", "execute_shell", "query_sql", "raw_http"} {
		if _, ok := registeredTools[datasource.SourceType(name)]; ok {
			t.Fatal("unsafe registration")
		}
	}
	for _, q := range []string{"sum(up)", `{env="prod"}`, "select 1", "https://unmapped.example.test/"} {
		bad := req
		bad.template.ID = q
		if bad.allowed() {
			t.Fatal("accepted arbitrary query")
		}
	}
	req.tokens = 1
	if req.allowed() {
		t.Fatal("token budget exceeded")
	}
	req.tokens = 0
	req.costMicros = 1
	if req.allowed() {
		t.Fatal("cost budget exceeded")
	}
}

func TestObservationPlanClipping(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		recovery time.Duration
		bound    string
		end      time.Time
	}{
		{"recovered", -time.Hour, "recovery", now.Add(-55 * time.Minute)},
		{"current", -time.Minute, "current_time", now},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ended := now.Add(tc.recovery)
			alert := &store.ContextAlert{StartsAt: now.Add(-8 * time.Hour), EndsAt: &ended}
			plan, ok := collectionWindow(alert, now)
			if !ok || plan.RequestedStart != alert.StartsAt.Add(-5*time.Minute) || plan.RequestedEnd == nil || *plan.RequestedEnd != ended.Add(5*time.Minute) || plan.EndBound != tc.bound || plan.End != tc.end || plan.Start != tc.end.Add(-6*time.Hour) {
				t.Fatalf("plan=%+v", plan)
			}
		})
	}
}
