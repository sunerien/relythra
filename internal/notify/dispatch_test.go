package notify

import (
	"context"
	"testing"
)

type fakeQueue struct {
	next   Delivery
	result Result
	done   string
}

func (q *fakeQueue) ClaimNotification(context.Context, Target) (Delivery, error) {
	d := q.next
	q.next = Delivery{}
	return d, nil
}

func (q *fakeQueue) FinishNotification(_ context.Context, id string, r Result) error {
	q.done = id
	q.result = r
	return nil
}

type sender func(context.Context, Message) Result

func (f sender) Send(ctx context.Context, m Message) Result { return f(ctx, m) }

func TestDispatch(t *testing.T) {
	q := &fakeQueue{next: Delivery{ID: "attempt", Message: sample()}}
	n := 0
	bot := sender(func(ctx context.Context, m Message) Result {
		n++
		if m != sample() {
			t.Fatal("wrong projection")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("missing timeout")
		}
		return Result{Retry: true, Code: "timeout"}
	})
	for range 2 {
		if err := Dispatch(t.Context(), q, Target{Feishu, "ops"}, bot); err != nil {
			t.Fatal(err)
		}
	}
	if n != 1 || q.done != "attempt" || !q.result.Retry {
		t.Fatal("attempt was lost or duplicated")
	}
}

func TestTargets(t *testing.T) {
	for _, tc := range []struct {
		a, b  string
		count int
	}{{"", "", 0}, {"ops", "", 1}, {"", "ops", 1}, {"first", "second", 2}, {"https://host", "", -1}} {
		targets, err := Targets(func(n string) string {
			if n == "RELYTHRA_FEISHU_TARGET" {
				return tc.a
			}
			return tc.b
		})
		if tc.count < 0 && err == nil || tc.count >= 0 && (err != nil || len(targets) != tc.count) {
			t.Fatal("unexpected target configuration")
		}
	}
}
