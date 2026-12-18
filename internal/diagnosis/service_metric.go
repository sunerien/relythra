package diagnosis

import (
	"encoding/json"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
)

const serviceRequestRateTemplateID = "prometheus.service.request_rate.v1"

type serviceMetricParameters struct {
	TemplateID      string `json:"template_id"`
	TemplateVersion int    `json:"template_version"`
	Service         string `json:"service"`
	Environment     string `json:"environment"`
	QueryType       string `json:"query_type"`
	Unit            string `json:"unit"`
	Step            string `json:"step"`
}

type serviceMetricGrid struct {
	item   Evidence
	step   time.Duration
	series map[string][]prometheus.Sample
}

// Require one scoped snapshot and a complete, unambiguous sampling grid
// before comparing values across templates.
func completeServiceMetric(items map[string]Evidence, scope ServiceScope, template, unit, label string) *serviceMetricGrid {
	matches := []Evidence{}
	var parameters serviceMetricParameters
	for _, item := range items {
		if item.SourceType != "PROMETHEUS" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != scope.ServiceID {
			continue
		}
		var query serviceMetricParameters
		if json.Unmarshal(item.QueryParameters, &query) != nil {
			return nil
		}
		if query.TemplateID != template {
			continue
		}
		// An unscoped snapshot may be a correction for this environment. Do not
		// discard it before deciding whether the snapshot is unique.
		if query.Service == "" || query.Environment == "" {
			return nil
		}
		if query.Environment != scope.Environment {
			continue
		}
		if query.Service != scope.ServiceSlug {
			return nil
		}
		matches = append(matches, item)
		parameters = query
	}
	if len(matches) != 1 {
		return nil
	}
	item := matches[0]
	query := parameters
	step, err := time.ParseDuration(query.Step)
	if err != nil || step < datasource.MinQueryStep || step > datasource.MaxQueryStep || step%time.Second != 0 ||
		query.TemplateVersion != 1 || query.QueryType != datasource.QueryTypeRange || query.Unit != unit ||
		item.Completeness != "COMPLETE" || item.IndependenceGroup != "prometheus:"+template+":v1" ||
		item.ObservedEnd.Sub(item.ObservedStart) > datasource.MaxQueryWindow {
		return nil
	}
	var summary struct {
		prometheusSummary
		Warnings []string `json:"warnings"`
	}
	if json.Unmarshal(item.ValueSummary, &summary) != nil || len(summary.Warnings) > 0 ||
		len(summary.Series) == 0 || len(summary.Series) > datasource.MaxQueryMaxSeries {
		return nil
	}
	expectedPoints := int(item.ObservedEnd.Sub(item.ObservedStart)/step) + 1
	if expectedPoints*len(summary.Series) > datasource.MaxQueryTotalPoints {
		return nil
	}
	curves := make(map[string][]prometheus.Sample)
	for _, series := range summary.Series {
		key := series.Labels[label]
		if len(series.Labels) != 1 || key == "" || curves[key] != nil {
			return nil
		}
		points, ok := orderedMemoryDeploymentSamples(item, series.Samples)
		if !ok || len(points) != expectedPoints {
			return nil
		}
		for i, point := range points {
			if !point.Timestamp.Equal(item.ObservedStart.Add(time.Duration(i) * step)) {
				return nil
			}
		}
		curves[key] = points
	}
	if !explicitMemorySampleValues(item) {
		return nil
	}
	return &serviceMetricGrid{item: item, step: step, series: curves}
}
