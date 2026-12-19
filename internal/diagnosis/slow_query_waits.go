package diagnosis

import (
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

const (
	poolWaitsTemplateID = "prometheus.database.pool_waits.v1"
	lockWaitsTemplateID = "prometheus.database.lock_waits.v1"
	ioWaitsTemplateID   = "prometheus.database.io_waits.v1"
)

func validWaitSeries(series instanceSeries, start time.Time, step time.Duration, points int) bool {
	if len(series.Samples) != points {
		return false
	}
	var previous float64
	for i, sample := range series.Samples {
		if !sample.Timestamp.Equal(start.Add(time.Duration(i)*step)) || sample.Value == nil ||
			!prometheus.ValidWaitCount(*sample.Value) || *sample.Value < previous {
			return false
		}
		previous = *sample.Value
	}
	return true
}

func slowQueryWaitIDs(rises []slowQueryRise, matched map[time.Time]bool, grid *serviceMetricGrid, waits []Evidence, template string, scope ServiceScope) []string {
	item, ok := alignedInstanceMetric(grid.item, &scope, waits, template, "waits")
	if !ok || len(matched) == 0 {
		return nil
	}
	byInstance := indexSlowQueryInstances(item, grid, scope, validWaitSeries)
	return matchingDatabaseSignal(rises, matched, grid, item, byInstance, func(a, b, c float64) bool {
		// Require new waits in both intervals, not an old backlog or isolated increment.
		return a < b && b < c
	})
}
