package diagnosis

import "time"

const (
	cpuPressureTemplateID = "prometheus.database.cpu_pressure.v1"
	ioPressureTemplateID  = "prometheus.database.io_pressure.v1"
	// A heuristic for PSI some avg10, not a utilization or saturation limit.
	databasePressureThreshold = 10.0
)

func validPressureSeries(series instanceSeries, start time.Time, step time.Duration, points int) bool {
	// Steps shorter than the freshness limit could reuse the same measurement.
	if step < 15*time.Second || len(series.Samples) != points {
		return false
	}
	for i, sample := range series.Samples {
		if !sample.Timestamp.Equal(start.Add(time.Duration(i)*step)) || sample.Value == nil || *sample.Value < 0 || *sample.Value > 100 {
			return false
		}
	}
	return true
}

func slowQueryPressureIDs(rises []slowQueryRise, matched map[time.Time]bool, grid *serviceMetricGrid, pressure []Evidence, template string, scope ServiceScope) []string {
	item, ok := alignedInstanceMetric(grid.item, &scope, pressure, template, "percent")
	if !ok || len(matched) == 0 {
		return nil
	}
	byInstance := indexSlowQueryInstances(item, grid, scope, validPressureSeries)
	return matchingDatabaseSignal(rises, matched, grid, item, byInstance, func(a, b, c float64) bool {
		return a >= databasePressureThreshold && b >= databasePressureThreshold && c >= databasePressureThreshold
	})
}
