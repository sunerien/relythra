package diagnosis

import (
	"slices"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

type slowQueryChecks struct {
	controlIDs, counterIDs                                  []string
	trafficIDs, hostIDs, poolIDs, lockIDs, ioIDs, changeIDs []string
	cpuPressureIDs, ioPressureIDs                           []string
	probeID, probeStatus                                    string
}

// All checks must use the same aligned latency grids and qualifying events.
func checkSlowQueryRises(candidate Candidate, correlated []string, items map[string]Evidence,
	metrics map[queryMetadata][]Evidence, deployments []Evidence, instances instanceMetrics, scope *ServiceScope) slowQueryChecks {
	var checks slowQueryChecks
	if scope == nil || scope.ServiceID != candidate.EntityID || scope.Environment == "" || scope.ServiceSlug == "" ||
		len(correlated) != 3 || len(candidate.latencyLogPairs) != 1 {
		return checks
	}
	pair := candidate.latencyLogPairs[0]
	if !pair.complete {
		return checks
	}
	rates := completeServiceMetric(items, *scope, serviceRequestRateTemplateID, "requests_per_second", "route")
	db := completeServiceMetric(items, *scope, latencyTemplateID, "seconds", "operation")
	service := completeServiceMetric(items, *scope, serviceLatencyTemplateID, "seconds", "route")
	if db == nil || service == nil || db.item.ID != pair.latencyID || !slices.Contains(correlated, service.item.ID) ||
		!db.alignedWith(service) {
		return checks
	}

	// Only match events on the same three consecutive samples as both
	// latency rises. Resource pressure and traffic can vary independently.
	// Keep unscoped events for readiness coverage. They cannot establish
	// a traffic match or borrow the identity of another event.
	scopedStarts := make(map[time.Time]bool)
	for _, rise := range pair.rises {
		at := rise.first.UTC()
		scopedStarts[at] = scopedStarts[at] || rise.scoped
	}
	matched := make(map[time.Time]bool)
	for route, latencies := range service.series {
		var traffic []prometheus.Sample
		if rates != nil && db.alignedWith(rates) {
			traffic = rates.series[route]
		}
		for i := 0; i+2 < len(latencies); i++ {
			at := latencies[i].Timestamp.UTC()
			scoped, exists := scopedStarts[at]
			if !exists || !risingTriplet(latencies[i:i+3]) {
				continue
			}
			matched[at] = true
			if scoped && i+2 < len(traffic) && risingTriplet(traffic[i:i+3]) &&
				traffic[i].Value > 0 && traffic[i+2].Value >= 2*traffic[i].Value {
				checks.trafficIDs = []string{rates.item.ID}
			}
		}
	}
	checks.hostIDs = slowQueryHostPressureIDs(pair.rises, matched, db, metrics, *scope)
	checks.probeID, checks.probeStatus = slowQueryProbeAssessment(pair.rises, matched, db, instances.readiness, *scope)
	checks.poolIDs = slowQueryWaitIDs(pair.rises, matched, db, instances.poolWaits, poolWaitsTemplateID, *scope)
	checks.lockIDs = slowQueryWaitIDs(pair.rises, matched, db, instances.lockWaits, lockWaitsTemplateID, *scope)
	checks.ioIDs = slowQueryWaitIDs(pair.rises, matched, db, instances.ioWaits, ioWaitsTemplateID, *scope)
	checks.cpuPressureIDs = slowQueryPressureIDs(pair.rises, matched, db, instances.cpuPressure, cpuPressureTemplateID, *scope)
	checks.ioPressureIDs = slowQueryPressureIDs(pair.rises, matched, db, instances.ioPressure, ioPressureTemplateID, *scope)
	checks.changeIDs = slowQueryChangeIDs(pair.rises, matched, items, deployments, *scope)
	checks.counterIDs = uniqueSorted(slices.Concat(checks.trafficIDs, checks.hostIDs, checks.poolIDs, checks.lockIDs, checks.ioIDs, checks.cpuPressureIDs, checks.ioPressureIDs))
	if len(checks.counterIDs) == 0 {
		checks.controlIDs = slowQueryControlIDs(pair, matched, db, service, rates, items, metrics, instances, *scope)
	}
	return checks
}

func (grid *serviceMetricGrid) alignedWith(other *serviceMetricGrid) bool {
	return grid.step == other.step && grid.item.ObservedStart.Equal(other.item.ObservedStart) && grid.item.ObservedEnd.Equal(other.item.ObservedEnd)
}

func risingTriplet(points []prometheus.Sample) bool {
	return points[0].Value < points[1].Value && points[1].Value < points[2].Value
}
