package diagnosis

import (
	"slices"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

// Only a positive observation can contradict the exclusion of alternatives.
// Stable traffic alone cannot rule out resource pressure or shorter bursts.
func slowSQLTrafficCounterEvidenceIDs(candidate Candidate, correlated []string, items map[string]Evidence, scope *ServiceScope) []string {
	if scope == nil || scope.ServiceID != candidate.EntityID || scope.Environment == "" || scope.ServiceSlug == "" ||
		len(correlated) != 3 || len(candidate.latencyLogPairs) != 1 {
		return nil
	}
	pair := candidate.latencyLogPairs[0]
	if !pair.complete {
		return nil
	}
	rates := completeServiceMetric(items, *scope, serviceRequestRateTemplateID, "requests_per_second", "route")
	if rates == nil {
		return nil
	}
	db := completeServiceMetric(items, *scope, latencyTemplateID, "seconds", "operation")
	service := completeServiceMetric(items, *scope, serviceLatencyTemplateID, "seconds", "route")
	if db == nil || service == nil || db.item.ID != pair.latencyID || !slices.Contains(correlated, service.item.ID) ||
		!db.alignedWith(service) || !db.alignedWith(rates) {
		return nil
	}

	// Aligned, gap-free grids make the first timestamp sufficient to
	// identify all three samples surrounding the scoped slow query.
	starts := make(map[time.Time]bool)
	for _, rise := range pair.rises {
		if rise.scoped {
			starts[rise.first.UTC()] = true
		}
	}
	for route, latencies := range service.series {
		traffic := rates.series[route]
		for i := 0; i+2 < min(len(latencies), len(traffic)); i++ {
			if !starts[latencies[i].Timestamp.UTC()] {
				continue
			}
			if risingTriplet(latencies[i:i+3]) && risingTriplet(traffic[i:i+3]) &&
				traffic[i].Value > 0 && traffic[i+2].Value >= 2*traffic[i].Value {
				return []string{rates.item.ID}
			}
		}
	}
	return nil
}

func (grid *serviceMetricGrid) alignedWith(other *serviceMetricGrid) bool {
	return grid.step == other.step && grid.item.ObservedStart.Equal(other.item.ObservedStart) && grid.item.ObservedEnd.Equal(other.item.ObservedEnd)
}

func risingTriplet(points []prometheus.Sample) bool {
	return points[0].Value < points[1].Value && points[1].Value < points[2].Value
}
