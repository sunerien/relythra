package diagnosis

import (
	"encoding/json"
	"slices"
	"time"

	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/domain"
)

const readinessTemplateID = "prometheus.service.readiness.v1"

type matchedReleases struct {
	byContainer      map[string]string
	evidenceID       string
	allSeriesMatched bool
}

// Readiness describes only the sampled dependency probes. Never infer a
// container from a scrape label or count this as a separate health witness.
func attachPeerReadiness(checks map[string]PeerRuntime, memory Evidence, metadata queryMetadata, summary runtimeSummary, scope *ServiceScope, items []Evidence) matchedReleases {
	if len(items) == 0 || scope == nil || scope.InvestigationID != memory.InvestigationID ||
		!domain.IsID(scope.ProjectID) || !domain.IsID(scope.ServiceID) || scope.ProjectSlug == "" ||
		scope.ServiceSlug != metadata.Service || scope.Environment == "" || scope.Environment != metadata.Environment ||
		slices.Contains(summary.Gaps, "runtime_entities_truncated") || slices.Contains(summary.Gaps, "runtime_duplicate_series") {
		return matchedReleases{}
	}
	item, ok := alignedReadiness(memory, scope, items)
	if !ok {
		return matchedReleases{}
	}

	bindings := uniqueReadinessBindings(summary)
	if len(bindings) == 0 {
		return matchedReleases{}
	}
	var probes struct {
		Series   []readinessSeries `json:"series"`
		Warnings []string          `json:"warnings"`
	}
	step := runtimeMetricStep(memory)
	_, points, err := runtimeconnector.BoundedQueryLimits(memory.ObservedEnd.Sub(memory.ObservedStart), step)
	if err != nil || json.Unmarshal(item.ValueSummary, &probes) != nil || len(probes.Warnings) > 0 ||
		len(probes.Series) > datasource.MaxQueryMaxSeries || points*len(probes.Series) > datasource.MaxQueryTotalPoints {
		return matchedReleases{}
	}
	byName := make(map[string]*readinessSeries)
	for i := range probes.Series {
		series := &probes.Series[i]
		labels := series.Labels
		if labels["project"] != scope.ProjectSlug || labels["service"] != scope.ServiceSlug || labels["env"] != scope.Environment ||
			labels["runtime_type"] != metadata.Runtime || labels["host_id"] != metadata.HostID {
			continue
		}
		name := labels["container"]
		// Count duplicates before checking release, samples or other labels.
		if _, duplicate := byName[name]; duplicate {
			series = nil
		}
		byName[name] = series
	}
	// Keep only releases corroborated by a complete probe series. Raw labels
	// stay local to this snapshot and are never returned by the diagnosis API.
	releases := make(map[string]string)
	for id, binding := range bindings {
		series := byName[binding.Container]
		if series == nil || len(series.Labels) != 7 || series.Labels["release"] != binding.Release {
			continue
		}
		if all := series.readyAtAllSamples(memory.ObservedStart, step, points); all != nil {
			check := checks[id]
			check.ReadyAtAllSamples = all
			check.ReadinessEvidenceID = item.ID
			checks[id] = check
			releases[id] = binding.Release
		}
	}
	return matchedReleases{
		byContainer: releases, evidenceID: item.ID,
		allSeriesMatched: len(releases) == len(byName),
	}
}

// Include stale bindings when checking ambiguity. The caller only emits
// runtime facts for comparable peers with unique, explicitly mapped IDs.
func uniqueReadinessBindings(summary runtimeSummary) map[string]datasource.ReadinessBinding {
	names := make(map[string]bool)
	bindings := make(map[string]datasource.ReadinessBinding)
	for _, obs := range summary.Measurements {
		if len(obs.ReadinessBinding) == 0 {
			continue
		}
		var binding datasource.ReadinessBinding
		if json.Unmarshal(obs.ReadinessBinding, &binding) != nil || !binding.Valid() || names[binding.Container] {
			return nil
		}
		names[binding.Container] = true
		bindings[obs.EntityID] = binding
	}
	return bindings
}

type readinessSeries struct {
	Labels  map[string]string `json:"labels"`
	Samples []struct {
		Timestamp time.Time `json:"timestamp"`
		// A missing or null value must never decode as a failed probe.
		Value *float64 `json:"value"`
	} `json:"samples"`
}

func (series readinessSeries) readyAtAllSamples(start time.Time, step time.Duration, points int) *bool {
	if len(series.Samples) != points {
		return nil
	}
	all := true
	for i, sample := range series.Samples {
		if !sample.Timestamp.Equal(start.Add(time.Duration(i)*step)) ||
			sample.Value == nil || (*sample.Value != 0 && *sample.Value != 1) {
			return nil
		}
		all = all && *sample.Value == 1
	}
	return &all
}

func alignedReadiness(memory Evidence, scope *ServiceScope, items []Evidence) (Evidence, bool) {
	var match Evidence
	for _, item := range items {
		if item.EntityID == nil || *item.EntityID != scope.ServiceID || !item.ObservedStart.Equal(memory.ObservedStart) || !item.ObservedEnd.Equal(memory.ObservedEnd) {
			continue
		}
		if match.ID != "" {
			return Evidence{}, false
		}
		match = item
	}
	var query serviceMetricParameters
	if match.Completeness != "COMPLETE" || match.IndependenceGroup != "prometheus:"+readinessTemplateID+":v1" ||
		json.Unmarshal(match.QueryParameters, &query) != nil || query.TemplateVersion != 1 || query.Unit != "boolean" ||
		query.QueryType != datasource.QueryTypeRange || query.Service != scope.ServiceSlug || query.Environment != scope.Environment ||
		runtimeMetricStep(match) != runtimeMetricStep(memory) {
		return Evidence{}, false
	}
	return match, true
}
