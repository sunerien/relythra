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
	for _, rise := range rises {
		if !rise.scoped || !matched[rise.first.UTC()] {
			continue
		}
		series, found := byInstance[instanceKey{rise.hostID, rise.container}]
		if !found || series.Labels["release"] != rise.release {
			continue
		}
		// Require new waits in both intervals. An old backlog or one isolated
		// increment cannot establish repeated contention during this rise.
		i := int(rise.first.Sub(item.ObservedStart) / grid.step)
		a, b, c := series.Samples[i], series.Samples[i+1], series.Samples[i+2]
		if *a.Value < *b.Value && *b.Value < *c.Value {
			return []string{item.ID}
		}
	}
	return nil
}
