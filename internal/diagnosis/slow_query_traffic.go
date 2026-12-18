package diagnosis

import (
	"slices"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

// Only a positive observation can contradict the exclusion of alternatives.
// Stable traffic alone cannot rule out resource pressure or shorter bursts.
func slowSQLCounterEvidenceIDs(candidate Candidate, correlated []string, items map[string]Evidence, metrics map[queryMetadata][]Evidence, scope *ServiceScope) (trafficIDs, hostIDs []string) {
	if scope == nil || scope.ServiceID != candidate.EntityID || scope.Environment == "" || scope.ServiceSlug == "" ||
		len(correlated) != 3 || len(candidate.latencyLogPairs) != 1 {
		return nil, nil
	}
	pair := candidate.latencyLogPairs[0]
	if !pair.complete {
		return nil, nil
	}
	rates := completeServiceMetric(items, *scope, serviceRequestRateTemplateID, "requests_per_second", "route")
	db := completeServiceMetric(items, *scope, latencyTemplateID, "seconds", "operation")
	service := completeServiceMetric(items, *scope, serviceLatencyTemplateID, "seconds", "route")
	if db == nil || service == nil || db.item.ID != pair.latencyID || !slices.Contains(correlated, service.item.ID) ||
		!db.alignedWith(service) {
		return nil, nil
	}

	// Only match events on the same three consecutive samples as both
	// latency rises. A traffic surge and host pressure can occur independently.
	starts := make(map[time.Time]bool)
	for _, rise := range pair.rises {
		if rise.scoped {
			starts[rise.first.UTC()] = true
		}
	}
	matched := make(map[time.Time]bool)
	for route, latencies := range service.series {
		var traffic []prometheus.Sample
		if rates != nil && db.alignedWith(rates) {
			traffic = rates.series[route]
		}
		for i := 0; i+2 < len(latencies); i++ {
			at := latencies[i].Timestamp.UTC()
			if !starts[at] || !risingTriplet(latencies[i:i+3]) {
				continue
			}
			matched[at] = true
			if i+2 < len(traffic) && risingTriplet(traffic[i:i+3]) &&
				traffic[i].Value > 0 && traffic[i+2].Value >= 2*traffic[i].Value {
				trafficIDs = []string{rates.item.ID}
			}
		}
	}
	hostIDs = slowQueryHostPressureIDs(pair.rises, matched, db, metrics, *scope)
	return trafficIDs, hostIDs
}

func (grid *serviceMetricGrid) alignedWith(other *serviceMetricGrid) bool {
	return grid.step == other.step && grid.item.ObservedStart.Equal(other.item.ObservedStart) && grid.item.ObservedEnd.Equal(other.item.ObservedEnd)
}

func risingTriplet(points []prometheus.Sample) bool {
	return points[0].Value < points[1].Value && points[1].Value < points[2].Value
}
