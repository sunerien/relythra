package store

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

func TestDeploymentMatchCoverage(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		testDeploymentMatchCoverage(t, domain.DefaultDeploymentWindow())
	})
	t.Run("asymmetric", func(t *testing.T) {
		testDeploymentMatchCoverage(t, domain.DeploymentWindow{Lookback: 10 * time.Minute, Lookahead: 5 * time.Minute})
	})
}

func testDeploymentMatchCoverage(t *testing.T, window domain.DeploymentWindow) {
	db := openStoreTestDB(t)
	ctx := t.Context()
	f := insertStoreFixture(t, ctx, db, "grafana-unmapped")
	repo := NewPostgres(db)
	filter := mustGrafanaEvidenceFilter(t)
	create := func(key string, start, end time.Duration) string {
		t.Helper()
		in := f.deploymentInput(key)
		in.StartedAt = f.startedAt.Add(start)
		in.FinishedAt = pointerTo(f.startedAt.Add(end))
		event, _, err := repo.CreateDeploymentEvent(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return event.ID
	}
	apply := func(name string, remap bool) GrafanaAlertResult {
		t.Helper()
		in := fixtureAlertInput(f, name)
		if remap {
			in.ServiceSlug = "unknown"
		}
		results, err := repo.IngestGrafanaAlerts(ctx, []GrafanaAlertInput{in}, name, filter)
		if err != nil {
			t.Fatal(err)
		}
		r := results[0]
		if remap {
			r, err = repo.RemapGrafanaAlert(ctx, r.Alert.ID, r.Alert.EventVersion, f.serviceID, "prod", filter)
			if err != nil {
				t.Fatal(err)
			}
		}
		return r
	}

	check := func(r GrafanaAlertResult, expected []string, total int) {
		t.Helper()
		page, err := NewPostgres(db).GetInvestigationTimeline(ctx, r.InvestigationID, InvestigationTimelineFilter{SourceType: "DEPLOYMENT"}, 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		want := DeploymentMatch{Start: f.startedAt.Add(-window.Lookback), End: f.startedAt.Add(window.Lookahead), Total: total, Selected: len(expected), Truncated: total > len(expected)}
		if r.DeploymentMatch == nil || *r.DeploymentMatch != want || page.DeploymentMatch == nil || *page.DeploymentMatch != want {
			t.Fatalf("ingress=%+v persisted=%+v want=%+v", r.DeploymentMatch, page.DeploymentMatch, want)
		}
		var ids []string
		for _, item := range page.Items {
			var ref struct {
				ID string `json:"deployment_event_id"`
			}
			if err := json.Unmarshal(item.QueryParameters, &ref); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, ref.ID)
		}
		slices.Sort(ids)
		if page.Total != len(expected) || r.DeploymentCount != len(expected) || !slices.Equal(ids, expected) {
			t.Errorf("wrong selected deployment IDs for %d matches (stored %d, returned %d)", total, page.Total, r.DeploymentCount)
		}
	}
	if window != domain.DefaultDeploymentWindow() {
		repo = repo.WithDeploymentWindow(window)
	}
	before, after := window.Lookback, window.Lookahead
	left := create("left", -time.Hour, -before)
	right := create("right", after, after+time.Second)
	create("outside-left", -time.Hour, -before-time.Microsecond)
	create("outside-right", after+time.Microsecond, time.Hour)
	for _, remap := range []bool{false, true} {
		ids := []string{left, right}
		slices.Sort(ids)
		check(apply(fmt.Sprintf("boundary-%t", remap), remap), ids, 2)
	}
	var tied []string
	for n := range 101 {
		tied = append(tied, create(fmt.Sprintf("tie-%03d", n), time.Minute, 2*time.Minute))
	}
	slices.Sort(tied)
	expected := append(slices.Clone(tied[:99]), right)
	slices.Sort(expected)
	for _, remap := range []bool{false, true} {
		r := apply(fmt.Sprintf("ties-%t", remap), remap)
		check(r, expected, 103)
		limited, err := repo.ListInvestigations(ctx, InvestigationListFilter{Limit: 20})
		if err != nil || !slices.ContainsFunc(limited.Items, func(item InvestigationListItem) bool {
			return item.InvestigationID == r.InvestigationID && item.DeploymentCandidateCount == 100 &&
				item.LatestDeployment == (LatestDeployment{State: "incomplete"})
		}) {
			t.Fatalf("unexpected truncated deployment summary: %v", err)
		}
		// A later, narrower match cannot erase historical evidence or feed
		// stale incident links back into a new worker request.
		narrow := repo.WithDeploymentWindow(domain.DeploymentWindow{Lookback: time.Minute, Lookahead: 30 * time.Second})
		again, err := narrow.RemapGrafanaAlert(ctx, r.Alert.ID, r.Alert.EventVersion, f.serviceID, "prod", filter)
		if err != nil || again.InvestigationID != r.InvestigationID || again.DeploymentMatch == nil || again.DeploymentMatch.Total != 0 || again.DeploymentCount != 0 {
			t.Fatalf("narrow remap %+v: %v", again.DeploymentMatch, err)
		}
		candidates, err := repo.ListInvestigationDeploymentCandidates(ctx, r.InvestigationID)
		if err != nil || len(candidates) != 0 {
			t.Fatalf("stale worker candidates: %d %v", len(candidates), err)
		}
		history, err := repo.GetInvestigationTimeline(ctx, r.InvestigationID, InvestigationTimelineFilter{SourceType: "DEPLOYMENT"}, 5, 0)
		if err != nil || history.Total != 100 || history.DeploymentMatch == nil || history.DeploymentMatch.Total != 0 {
			t.Fatalf("lost historical evidence or latest coverage: %v", err)
		}
		list, err := repo.ListInvestigations(ctx, InvestigationListFilter{Limit: 20})
		if err != nil || !slices.ContainsFunc(list.Items, func(item InvestigationListItem) bool {
			return item.InvestigationID == r.InvestigationID && item.DeploymentCandidateCount == 0 && item.LatestDeployment == (LatestDeployment{State: "missing"})
		}) {
			t.Fatalf("stale list count: %v", err)
		}
	}
}
