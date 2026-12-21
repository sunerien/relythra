package diagnosis

import (
	"encoding/json"
	"time"

	"github.com/Weiki886/relythra/internal/datasource"
)

type instanceMetrics struct {
	readiness, poolWaits, lockWaits, ioWaits  []Evidence
	cpuPressure, ioPressure, clockDifferences []Evidence
}

type instanceSeries struct {
	Labels  map[string]string `json:"labels"`
	Samples []struct {
		Timestamp time.Time `json:"timestamp"`
		// A missing or null value must never decode as zero.
		Value *float64 `json:"value"`
	} `json:"samples"`
}

func alignedInstanceMetric(anchor Evidence, scope *ServiceScope, items []Evidence, template, unit string) (Evidence, bool) {
	var match Evidence
	for _, item := range items {
		if item.EntityID == nil || *item.EntityID != scope.ServiceID || !item.ObservedStart.Equal(anchor.ObservedStart) || !item.ObservedEnd.Equal(anchor.ObservedEnd) {
			continue
		}
		if match.ID != "" {
			return Evidence{}, false
		}
		match = item
	}
	var query serviceMetricParameters
	if match.Completeness != "COMPLETE" || match.IndependenceGroup != "prometheus:"+template+":v1" ||
		json.Unmarshal(match.QueryParameters, &query) != nil || query.TemplateID != template || query.TemplateVersion != 1 || query.Unit != unit ||
		query.QueryType != datasource.QueryTypeRange || query.Service != scope.ServiceSlug || query.Environment != scope.Environment ||
		runtimeMetricStep(match) != runtimeMetricStep(anchor) {
		return Evidence{}, false
	}
	return match, true
}

type instanceKey struct{ host, container string }

// Instance signals must match the same scope and complete latency grid.
// Reject ambiguous peers before looking up any particular slow query.
func indexSlowQueryInstances(item Evidence, grid *serviceMetricGrid, scope ServiceScope, valid func(instanceSeries, time.Time, time.Duration, int) bool) map[instanceKey]instanceSeries {
	return indexInstanceSeries(item, grid.step, scope, "", valid)
}

// Runtime and application signals use the same instance labels and sampling contract.
// An empty hostID keeps the service-wide scope used by slow-query checks.
func indexInstanceSeries(item Evidence, step time.Duration, scope ServiceScope, hostID string, valid func(instanceSeries, time.Time, time.Duration, int) bool) map[instanceKey]instanceSeries {
	if step <= 0 {
		return nil
	}
	var snapshot struct {
		Series   []instanceSeries `json:"series"`
		Warnings []string         `json:"warnings"`
	}
	points := int(item.ObservedEnd.Sub(item.ObservedStart)/step) + 1
	if json.Unmarshal(item.ValueSummary, &snapshot) != nil || len(snapshot.Warnings) != 0 || len(snapshot.Series) == 0 ||
		len(snapshot.Series) > datasource.MaxQueryMaxSeries || points*len(snapshot.Series) > datasource.MaxQueryTotalPoints {
		return nil
	}

	seriesByInstance := make(map[instanceKey]instanceSeries)
	for _, series := range snapshot.Series {
		labels := series.Labels
		binding := datasource.ReadinessBinding{Container: labels["container"], Release: labels["release"]}
		key := instanceKey{labels["host_id"], binding.Container}
		if len(labels) != 7 || labels["project"] != scope.ProjectSlug || labels["service"] != scope.ServiceSlug || labels["env"] != scope.Environment ||
			labels["runtime_type"] != "docker-compose" || !validHostID(key.host) || !binding.Valid() {
			return nil
		}
		// Readiness is queried service-wide. Check snapshot limits and labels
		// globally, but require unique, complete peers only on the selected host.
		if hostID != "" && key.host != hostID {
			continue
		}
		if !valid(series, item.ObservedStart, step, points) {
			return nil
		}
		// Two releases under one container name are ambiguous, even if one matches.
		if _, duplicate := seriesByInstance[key]; duplicate {
			return nil
		}
		seriesByInstance[key] = series
	}

	return seriesByInstance
}

func matchingDatabaseSignal(rises []slowQueryRise, matched map[time.Time]bool, grid *serviceMetricGrid,
	item Evidence, byInstance map[instanceKey]instanceSeries, matches func(float64, float64, float64) bool) []string {
	for _, rise := range rises {
		if !rise.scoped || !matched[rise.first.UTC()] {
			continue
		}
		series, found := byInstance[instanceKey{rise.hostID, rise.container}]
		if !found || series.Labels["release"] != rise.release {
			continue
		}
		i := int(rise.first.Sub(item.ObservedStart) / grid.step)
		if matches(*series.Samples[i].Value, *series.Samples[i+1].Value, *series.Samples[i+2].Value) {
			return []string{item.ID}
		}
	}
	return nil
}
