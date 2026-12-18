package diagnosis

import "time"

// Use only the probe series belonging to the instance that emitted each
// qualifying event. A healthy peer cannot clear an unknown instance.
func slowQueryProbeAssessment(rises []slowQueryRise, matched map[time.Time]bool, grid *serviceMetricGrid, readiness []Evidence, scope ServiceScope) (string, string) {
	item, ok := alignedInstanceMetric(grid.item, &scope, readiness, readinessTemplateID, "boolean")
	if !ok || len(matched) == 0 {
		return "", ProofStatusMissing
	}
	seriesByInstance := indexSlowQueryInstances(item, grid, scope, func(s instanceSeries, start time.Time, step time.Duration, points int) bool {
		return s.readyAtAllSamples(start, step, points) != nil
	})
	if seriesByInstance == nil {
		return "", ProofStatusMissing
	}
	allReady := true
	for _, rise := range rises {
		if !matched[rise.first.UTC()] {
			continue
		}
		series, found := seriesByInstance[instanceKey{rise.hostID, rise.container}]
		if !rise.scoped || !found || series.Labels["release"] != rise.release {
			allReady = false
			continue
		}
		// All three grids were verified against the exact same window and step.
		i := int(rise.first.Sub(item.ObservedStart) / grid.step)
		a, b, c := series.Samples[i], series.Samples[i+1], series.Samples[i+2]
		if *a.Value == 1 && *b.Value == 1 && *c.Value == 1 {
			continue
		}
		allReady = false
		// A lone failure near a log does not establish overlap. Require an
		// exact failed sample or failed samples immediately bracketing the log.
		left, right := a, b
		if rise.at.After(b.Timestamp) {
			left, right = b, c
		}
		if *right.Value == 0 && (rise.at.Equal(right.Timestamp) || *left.Value == 0) {
			return item.ID, ProofStatusContradicted
		}
	}
	if allReady {
		return item.ID, ProofStatusSatisfied
	}
	return "", ProofStatusMissing
}
