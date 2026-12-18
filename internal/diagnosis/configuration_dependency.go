package diagnosis

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/domain"
)

const generalErrorTemplateID = "loki.service.errors.v1"

// Limit this check to a single matched deployment and one observed instance.
// Count corrections before filtering by version, completeness or window.
func configurationDependencyEvidenceIDs(serviceID string, changeIDs []string, items map[string]Evidence, scope *ServiceScope, investigationID string) []string {
	if len(changeIDs) != 3 || scope == nil || scope.InvestigationID != investigationID || scope.ServiceID != serviceID || !domain.IsID(scope.ProjectID) ||
		scope.ProjectSlug == "" || scope.ServiceSlug == "" || scope.Environment == "" {
		return nil
	}
	var config, general, ready, deployment, github Evidence
	for _, item := range items {
		if item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != serviceID {
			continue
		}
		var target *Evidence
		switch item.SourceType {
		case "DEPLOYMENT":
			target = &deployment
		case "GITHUB":
			target = &github
		case "LOKI", "PROMETHEUS":
			var query queryMetadata
			if json.Unmarshal(item.QueryParameters, &query) != nil {
				return nil
			}
			switch {
			case item.SourceType == "LOKI" && query.TemplateID == configurationErrorTemplateID:
				target = &config
			case item.SourceType == "LOKI" && query.TemplateID == generalErrorTemplateID:
				target = &general
			case item.SourceType == "PROMETHEUS" && query.TemplateID == readinessTemplateID:
				target = &ready
			default:
				continue
			}
			if query.TemplateVersion != 1 || item.IndependenceGroup != strings.ToLower(item.SourceType)+":"+query.TemplateID+":v1" {
				return nil
			}
		default:
			continue
		}
		if target.ID != "" || item.Completeness != "COMPLETE" {
			return nil
		}
		*target = item
	}
	if !slices.Contains(changeIDs, config.ID) || !slices.Contains(changeIDs, github.ID) || !slices.Contains(changeIDs, deployment.ID) ||
		general.ID == "" || ready.ID == "" || !config.ObservedStart.Equal(general.ObservedStart) || !config.ObservedEnd.Equal(general.ObservedEnd) ||
		config.ObservedEnd.Sub(config.ObservedStart) > datasource.MaxLokiQueryWindow ||
		!ready.ObservedStart.Equal(config.ObservedStart.Round(time.Millisecond)) || !ready.ObservedEnd.Equal(config.ObservedEnd.Round(time.Millisecond)) {
		return nil
	}

	var release struct {
		memoryDeploymentSummary
		ReleaseID     string `json:"release_id"`
		Version       string `json:"version"`
		InstanceCount int    `json:"instance_count"`
	}
	if json.Unmarshal(deployment.ValueSummary, &release) != nil || release.ProjectID != scope.ProjectID || release.Environment != scope.Environment ||
		!domain.IsID(release.ReleaseID) || !release.Finished || release.SourceConflicts == nil || release.InstanceCount != 1 {
		return nil
	}
	probes := configurationReadyInstance(ready, *scope, release.Version)
	if probes == nil || !probes.sameConfigurationErrors(config, general, deployment.ObservedEnd) {
		return nil
	}
	return uniqueSorted([]string{config.ID, general.ID, ready.ID})
}

type configurationProbes struct {
	labels      map[string]string
	first, last time.Time
	step        time.Duration
}

func configurationReadyInstance(item Evidence, scope ServiceScope, version string) *configurationProbes {
	var query serviceMetricParameters
	var probes struct {
		Series   []readinessSeries `json:"series"`
		Warnings []string          `json:"warnings"`
	}
	step := runtimeMetricStep(item)
	_, points, err := runtimeconnector.BoundedQueryLimits(item.ObservedEnd.Sub(item.ObservedStart), step)
	if err != nil || points < 3 || json.Unmarshal(item.QueryParameters, &query) != nil || query.Unit != "boolean" || query.QueryType != datasource.QueryTypeRange ||
		query.Service != scope.ServiceSlug || query.Environment != scope.Environment || json.Unmarshal(item.ValueSummary, &probes) != nil ||
		len(probes.Warnings) != 0 || len(probes.Series) != 1 {
		return nil
	}
	series := probes.Series[0]
	labels := series.Labels
	binding := datasource.ReadinessBinding{Container: labels["container"], Release: labels["release"]}
	if len(labels) != 7 || !binding.Valid() || binding.Release != version || labels["project"] != scope.ProjectSlug || labels["service"] != scope.ServiceSlug ||
		labels["env"] != scope.Environment || labels["runtime_type"] != "docker-compose" || !validHostID(labels["host_id"]) {
		return nil
	}
	if all := series.readyAtAllSamples(item.ObservedStart, step, points); all == nil || !*all {
		return nil
	}
	// Loki uses the host label, while the probe projects it to host_id.
	labels["host"] = labels["host_id"]
	delete(labels, "host_id")
	return &configurationProbes{labels: labels, first: series.Samples[0].Timestamp, last: series.Samples[points-1].Timestamp, step: step}
}

func configurationErrorPage(item Evidence) []loki.Entry {
	var query struct {
		FirstPage bool    `json:"first_page"`
		Direction string  `json:"direction"`
		Severity  *string `json:"severity"`
		Limit     int     `json:"limit"`
	}
	var page struct {
		lokiSummary
		Warnings []string `json:"warnings"`
		HasMore  *bool    `json:"has_more"`
		Partial  *bool    `json:"partial"`
		Empty    *bool    `json:"empty"`
		TimeSkew *bool    `json:"time_skew"`
	}
	// A final continuation page also has no next cursor. Historical pages
	// without explicit first-page provenance cannot establish full coverage.
	if json.Unmarshal(item.QueryParameters, &query) != nil || !query.FirstPage || query.Direction != "backward" || query.Severity == nil || *query.Severity != "" ||
		query.Limit > datasource.DefaultQueryLimit || json.Unmarshal(item.ValueSummary, &page) != nil || len(page.Warnings) > 0 ||
		page.HasMore == nil || *page.HasMore || page.Partial == nil || *page.Partial || page.Empty == nil || *page.Empty || page.TimeSkew == nil || *page.TimeSkew ||
		len(page.Entries) < 2 || len(page.Entries) > query.Limit {
		return nil
	}
	return page.Entries
}

// Both templates return the same descending sequence. An unknown error in
// either page is enough to withhold the check, even if its text looks benign.
func (probes *configurationProbes) sameConfigurationErrors(config, general Evidence, finished time.Time) bool {
	logs, errors := configurationErrorPage(config), configurationErrorPage(general)
	if len(logs) == 0 || len(logs) != len(errors) {
		return false
	}
	first, last := logs[len(logs)-1].Timestamp, logs[0].Timestamp
	// Require a recent deployment, probes on both sides of the errors,
	// and a burst spanning at most two probe intervals.
	if !first.After(finished) || last.Sub(finished) > datasource.MaxLokiQueryWindow ||
		!first.After(probes.first) || !last.Before(probes.last) || last.Sub(first) > 2*probes.step {
		return false
	}
	message := logs[0].Line.Content
	match := configurationKeyError.FindStringSubmatch(message)
	if len(match) == 0 || !strings.EqualFold(match[1], "configuration error") {
		return false
	}
	for i, entry := range logs {
		if !entry.Timestamp.Equal(errors[i].Timestamp) || !inWindow(entry.Timestamp, config.ObservedStart, config.ObservedEnd) ||
			(i > 0 && !entry.Timestamp.Before(logs[i-1].Timestamp)) || !maps.Equal(entry.Labels, errors[i].Labels) {
			return false
		}
		for key, value := range probes.labels {
			if entry.Labels[key] != value {
				return false
			}
		}
		for _, event := range []loki.Entry{entry, errors[i]} {
			if event.OutsideTimeWindow || event.Line.Truncated || event.Line.Trust != "untrusted_data" || event.Line.Source != "loki" || event.Line.Content != message {
				return false
			}
		}
	}
	return true
}
