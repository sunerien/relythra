package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/notify"
)

func TestDualNotificationLifecycle(t *testing.T) {
	db := openStoreTestDB(t)
	ctx := t.Context()
	a := notify.Target{Channel: notify.Feishu, Ref: "first"}
	b := notify.Target{Channel: notify.WeCom, Ref: "second"}
	repo := NewReportingPostgres(db, []notify.Target{a, b})
	fixture := insertStoreFixture(t, ctx, db, "notice")
	input := fixtureAlertInput(fixture, "notice-alert")
	input.ProjectSlug = "notice"
	created, err := repo.IngestGrafanaAlerts(ctx, []GrafanaAlertInput{input}, "notice-request", mustGrafanaEvidenceFilter(t))
	if err != nil {
		t.Fatal(err)
	}
	id := created[0].InvestigationID
	inv, err := repo.GetInvestigationContext(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []domain.InvestigationStatus{domain.InvestigationMatched, domain.InvestigationCollecting, domain.InvestigationHypothesizing, domain.InvestigationVerifying} {
		v, e := repo.TransitionInvestigation(ctx, id, inv.Version, status)
		if e != nil {
			t.Fatal(e)
		}
		inv.Version = v.Version
		inv.Status = v.Status
	}
	jobs, err := repo.ClaimInvestigationCollectionJobs(ctx, 1, 30*time.Second)
	if err != nil || len(jobs) != 1 {
		t.Fatal(err)
	}
	s := testCollectionDiagnosis(t, repo, inv)
	s.Report.Summary = "private raw summary test-only:canary"
	ok, err := repo.FinishInvestigationCollectionJob(ctx, jobs[0].ID, jobs[0].LeaseToken, inv.Version, domain.InvestigationCompleted, s)
	if err != nil || !ok {
		t.Fatal(err)
	}
	claim := func(target notify.Target) notify.Delivery {
		t.Helper()
		d, e := repo.ClaimNotification(ctx, target)
		if e != nil {
			t.Fatal(e)
		}
		return d
	}
	if claim(notify.Target{Channel: a.Channel, Ref: "wrong"}).ID != "" {
		t.Fatal("wrong target")
	}
	left, right := claim(a), claim(b)
	if left.ID == "" || right.ID == "" || left.Message.ID == right.Message.ID || left.Message.Investigation != id || left.Message.Service != inv.Service.Slug || claim(a).ID != "" {
		t.Fatal("scope or duplicate")
	}
	if e := repo.FinishNotification(ctx, right.ID, notify.Result{Sent: true, ExternalID: "receipt-123"}); e != nil {
		t.Fatal(e)
	}
	if e := repo.FinishNotification(ctx, right.ID, notify.Result{Retry: true, Code: "timeout"}); !errors.Is(e, ErrConflict) {
		t.Fatal("stale result")
	}
	first := left
	for i := 1; i <= 3; i++ {
		if i == 2 {
			_, e := db.ExecContext(ctx, "UPDATE notifications SET retry_after=now()-interval '1 second' WHERE id=$1", left.ID)
			if e != nil {
				t.Fatal(e)
			}
			if claim(a).ID != "" {
				t.Fatal("expired attempt sent again")
			}
			if e := repo.FinishNotification(ctx, left.ID, notify.Result{Sent: true}); !errors.Is(e, ErrConflict) {
				t.Fatal("expired result")
			}
		} else if e := repo.FinishNotification(ctx, left.ID, notify.Result{Retry: true, Code: "timeout"}); e != nil {
			t.Fatal(e)
		}
		if claim(a).ID != "" {
			t.Fatal("unbounded or immediate retry")
		}
		if i < 3 {
			if _, e := db.ExecContext(ctx, "UPDATE notifications SET retry_after=now() WHERE status='PENDING'"); e != nil {
				t.Fatal(e)
			}
			left = claim(a)
			if left.ID == "" || left.ID == first.ID || left.Message != first.Message {
				t.Fatal("lost logical identity")
			}
		}
	}
	result, e := repo.GetNotificationStatus(ctx, id)
	if e != nil || !result.HasMatchingReport || len(result.Channels) != 2 || !result.Channels[0].CanRetry || result.Channels[0].Failure != "timeout" || result.Channels[1].Failure != "" || result.Channels[0].Attempt != 3 || result.Channels[1].Status != domain.NotificationSent {
		t.Fatal(result, e)
	}
	retry := func(ctx context.Context, ch string, attempt int) error {
		return repo.RetryNotification(ctx, id, NotificationRetry{Channel: ch, Version: 1, Attempt: attempt}, "admin", "notice-request")
	}
	if !errors.Is(retry(ctx, b.Channel, 1), ErrConflict) || !errors.Is(retry(ctx, a.Channel, 1), ErrConflict) {
		t.Fatal("stale manual retry")
	}
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- retry(ctx, a.Channel, 3) }()
	}
	x, y := <-errs, <-errs
	if !(x == nil && errors.Is(y, ErrConflict) || y == nil && errors.Is(x, ErrConflict)) {
		t.Fatal(x, y)
	}
	last := claim(a)
	if last.Message != first.Message || claim(b).ID != "" {
		t.Fatal("wrong retry target")
	}
	if e := repo.FinishNotification(ctx, last.ID, notify.Result{Code: "rejected"}); e != nil {
		t.Fatal(e)
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM notifications WHERE summary LIKE '%canary%' OR status IN ('PENDING','SENDING')`).Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action='notification.sent'`).Scan(&n); e != nil || n != 5 {
		t.Fatal(n, e)
	}
	// A corrupt payload must fail closed without blocking the rest of this target.
	if e := retry(ctx, a.Channel, 4); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, "UPDATE notifications SET summary='not-json' WHERE status='PENDING'"); e != nil {
		t.Fatal(e)
	}
	if claim(a).ID != "" {
		t.Fatal("invalid message claimed")
	}
	result, e = repo.GetNotificationStatus(ctx, id)
	if e != nil || result.Channels[0].Status != domain.NotificationFailed {
		t.Fatal("corrupt payload blocked queue")
	}
	final, e := repo.GetInvestigationContext(ctx, id)
	if e != nil || final.Status != domain.InvestigationCompleted {
		t.Fatal("changed diagnosis")
	}
}
