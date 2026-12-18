package diagnosis

import (
	"encoding/json"
	"time"

	"github.com/Weiki886/relythra/internal/datasource"
)

// Use only the probe series belonging to the instance that emitted each
// qualifying event. A healthy peer cannot clear an unknown instance.
func slowQueryProbeAssessment(rises []slowQueryRise, matched map[time.Time]bool, grid *serviceMetricGrid, readiness []Evidence, scope ServiceScope) (string, string) {
	item, ok := alignedReadiness(grid.item, &scope, readiness)
	if !ok || len(matched) == 0 {
		return "", ProofStatusMissing
	}
	var probes struct {
		Series   []readinessSeries `json:"series"`
		Warnings []string          `json:"warnings"`
	}
	points := int(item.ObservedEnd.Sub(item.ObservedStart)/grid.step) + 1
	if json.Unmarshal(item.ValueSummary, &probes) != nil || len(probes.Warnings) != 0 || len(probes.Series) == 0 ||
		len(probes.Series) > datasource.MaxQueryMaxSeries || points*len(probes.Series) > datasource.MaxQueryTotalPoints {
		return "", ProofStatusMissing
	}
	type instance struct{ host, container string }
	seriesByInstance := make(map[instance]readinessSeries)
	for _, series := range probes.Series {
		labels := series.Labels
		binding := datasource.ReadinessBinding{Container: labels["container"], Release: labels["release"]}
		key := instance{labels["host_id"], binding.Container}
		if len(labels) != 7 || labels["project"] != scope.ProjectSlug || labels["service"] != scope.ServiceSlug || labels["env"] != scope.Environment ||
			labels["runtime_type"] != "docker-compose" || !validHostID(key.host) || !binding.Valid() ||
			series.readyAtAllSamples(item.ObservedStart, grid.step, points) == nil {
			return "", ProofStatusMissing
		}
		// Two releases under one container name are ambiguous, even if one matches.
		if _, duplicate := seriesByInstance[key]; duplicate {
			return "", ProofStatusMissing
		}
		seriesByInstance[key] = series
	}

	allReady := true
	for _, rise := range rises {
		if !matched[rise.first.UTC()] {
			continue
		}
		series, found := seriesByInstance[instance{rise.hostID, rise.container}]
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
