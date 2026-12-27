package model

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const valid = `{"candidates":[{"option":1,"entity":"service-1","fault_type":"DATABASE_PERFORMANCE","mechanism":"slow_query","trigger_change":"unconfirmed","impact":"service","support":["00000000-0000-4000-8000-000000000001"],"counter":[],"confidence":"MEDIUM","score":71}]}`

func TestModelStrictResponse(t *testing.T) {
	if p, err := decode([]byte(valid)); err != nil || len(p) != 1 || p[0].Score != 71 {
		t.Fatalf("valid response: %v", err)
	}
	item := strings.TrimSuffix(strings.TrimPrefix(valid, `{"candidates":[`), "]}")
	for _, bad := range []string{
		"bad", valid + valid,
		`{"candidates":[` + strings.Repeat(item+",", 3) + item + `]}`,
		strings.Replace(valid, `"score":71`, `"s\u0063ore":0,"score":71`, 1), `{"candidates":null}`,
		`{"candidates":[],"candidates":[]}`,
		strings.Replace(valid, "71", "null", 1),
		strings.Replace(valid, "71", "101", 1),
		strings.Replace(valid, "score", "Score", 1),
		strings.Replace(valid, `"score":71`, `"score":0,"score":71`, 1),
		strings.Replace(valid, `"counter":[],`, "", 1),
		strings.Replace(valid, `"counter":[]`, `"counter":null`, 1),
		strings.Replace(valid, `"option":1`, `"option":1,"tool":"write"`, 1),
		strings.Repeat(" ", maxOutput) + valid,
	} {
		if _, err := decode([]byte(bad)); err == nil {
			t.Fatal("accepted malformed model response")
		}
	}
}

type fakeClient func(context.Context, Request) ([]byte, error)

func (f fakeClient) Suggest(c context.Context, r Request) ([]byte, error) { return f(c, r) }

func TestModelBoundedFailure(t *testing.T) {
	for _, tc := range []struct {
		err          error
		body, reason string
	}{
		{context.DeadlineExceeded, "", "timeout"}, {ErrRateLimit, "", "rate_limited"}, {errors.New("private response"), "", "unavailable"}, {nil, "not json", "invalid_output"}, {nil, strings.Repeat("x", maxOutput+1), "output_budget"},
	} {
		s := Session{Model: "demo-1", Client: fakeClient(func(ctx context.Context, r Request) ([]byte, error) {
			if d, ok := ctx.Deadline(); !ok || time.Until(d) > Timeout {
				t.Fatal("unbounded model call")
			}
			return []byte(tc.body), tc.err
		})}
		_, reason := s.Generate(t.Context(), Request{})
		if reason != tc.reason {
			t.Fatalf("reason %s want %s", reason, tc.reason)
		}
	}
}

func TestBudgetPreventsDispatch(t *testing.T) {
	s := Session{Model: "fixture-1", Client: fakeClient(func(context.Context, Request) ([]byte, error) { t.Fatal("dispatched over budget"); return nil, nil })}
	if _, reason := s.Generate(t.Context(), Request{Input: make([]byte, MaxInput+1)}); reason != "input_budget" {
		t.Fatal(reason)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, reason := s.Generate(ctx, Request{}); reason != "time_budget" {
		t.Fatal(reason)
	}
}
