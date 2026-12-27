package worker

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Weiki886/relythra/internal/store"
)

type Heartbeat struct {
	interval time.Duration
	lastBeat atomic.Int64
}

func NewHeartbeat(interval time.Duration) *Heartbeat {
	heartbeat := &Heartbeat{interval: interval}
	heartbeat.lastBeat.Store(time.Now().UnixNano())
	return heartbeat
}

func (h *Heartbeat) Start(ctx context.Context) {
	ticker := time.NewTicker(h.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			h.lastBeat.Store(now.UnixNano())
		}
	}
}

func (h *Heartbeat) LastBeat() time.Time {
	return time.Unix(0, h.lastBeat.Load())
}

func (h *Heartbeat) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = fmt.Fprintf(w, "# HELP relythra_worker_heartbeat_timestamp_seconds Unix timestamp of the latest worker heartbeat.\n# TYPE relythra_worker_heartbeat_timestamp_seconds gauge\nrelythra_worker_heartbeat_timestamp_seconds %d\n", h.LastBeat().Unix())
	})
}

type activityReader interface {
	AgentActivity(context.Context) ([]store.AgentActivity, error)
}

func (h *Heartbeat) AgentMetricsHandler(reader activityReader) http.Handler {
	heartbeat := h.MetricsHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		heartbeat.ServeHTTP(w, r)
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		activity, err := reader.AgentActivity(ctx)
		fmt.Fprintln(w, "# TYPE relythra_agent_audit_available gauge")
		if err != nil {
			fmt.Fprintln(w, "relythra_agent_audit_available 0")
			return
		}
		fmt.Fprintln(w, "relythra_agent_audit_available 1")
		fmt.Fprintln(w, "# TYPE relythra_agent_transitions_5m gauge")
		fmt.Fprintln(w, "# TYPE relythra_agent_tool_calls_5m gauge")
		fmt.Fprintln(w, "# TYPE relythra_agent_expired_leases gauge")
		for _, a := range activity {
			switch a.Kind {
			case "transition":
				fmt.Fprintf(w, "relythra_agent_transitions_5m{from=%q,to=%q} %d\n", a.Name, a.Status, a.Count)
			case "tool":
				fmt.Fprintf(w, "relythra_agent_tool_calls_5m{tool=%q,status=%q} %d\n", a.Name, a.Status, a.Count)
			case "lease":
				fmt.Fprintf(w, "relythra_agent_expired_leases %d\n", a.Count)
			}
		}
	})
}
