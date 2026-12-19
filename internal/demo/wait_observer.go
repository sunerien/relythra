package demo

import (
	"context"
	"database/sql"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

const slowQueryThreshold = 150 * time.Millisecond

type waitObserver struct {
	db             *sql.DB
	locks, ioWaits atomic.Uint64
}

type stopObservationKey struct{}

// PostgreSQL reports one wait class per sample. An active session with no
// wait event gives no information about CPU saturation.
func (o *waitObserver) record(kind string) {
	switch kind {
	case "Lock":
		o.locks.Add(1)
	case "IO":
		o.ioWaits.Add(1)
	}
}

// pgx starts tracing after a pool connection has been acquired. Copy the PID
// here, never use the busy connection from the timer goroutine.
func (o *waitObserver) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL != stockQuery.statement && data.SQL != delayQuery.statement {
		return ctx
	}
	pid := conn.PgConn().PID()
	watch, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(slowQueryThreshold, func() {
		probe, stop := context.WithTimeout(watch, 250*time.Millisecond)
		defer stop()
		const query = `SELECT wait_event_type FROM pg_catalog.pg_stat_activity
            WHERE pid = $1 AND datname = current_database() AND usename = current_user
              AND state = 'active' AND wait_event_type IS NOT NULL`
		var kind string
		if err := o.db.QueryRowContext(probe, query, pid).Scan(&kind); err == nil && probe.Err() == nil {
			o.record(kind)
		}
	})
	return context.WithValue(ctx, stopObservationKey{}, func() {
		timer.Stop()
		cancel()
	})
}

// A pooled backend may immediately start another query with the same PID.
func (*waitObserver) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if stop, ok := ctx.Value(stopObservationKey{}).(func()); ok {
		stop()
	}
}
