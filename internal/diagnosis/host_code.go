package diagnosis

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

// HostCodeConflict links the competing service candidate without copying
// configuration keys, log text or GitHub content into the host response.
type HostCodeConflict struct {
	RuleID           string `json:"rule_id"`
	ServiceID        string `json:"service_id"`
	ContainerID      string `json:"container_id"`
	GitHubEvidenceID string `json:"github_evidence_id"`
	ClockEvidenceID  string `json:"clock_evidence_id"`
}

// The HIGH configuration proof has already matched one rollout, one GitHub
// record, identical error pages and one continuously ready instance. Bind
// that exact witness to the selected Runtime observation, never a nearby log.
func hostConfigurationConflict(config Candidate, items map[string]Evidence, memory *hostContainerSnapshot,
	id string, host Candidate, bounds HostClockAlignment) *HostCodeConflict {
	binding, ok := uniqueReadinessBindings(memory.summary)[id]
	if !ok || bounds.InstanceCount != 1 {
		return nil
	}
	var change, probe, log Evidence
	for _, evidenceID := range config.SupportEvidenceIDs {
		item := items[evidenceID]
		switch item.SourceType {
		case "GITHUB":
			change = item
		case "PROMETHEUS":
			probe = item
		case "LOKI":
			var q queryMetadata
			if json.Unmarshal(item.QueryParameters, &q) != nil {
				return nil
			}
			if q.TemplateID == configurationErrorTemplateID {
				log = item
			}
		}
	}
	var params struct {
		MaxAge int `json:"readiness_scrape_max_age_seconds"`
	}
	if !probe.ObservedStart.Equal(memory.item.ObservedStart) || !probe.ObservedEnd.Equal(memory.item.ObservedEnd) ||
		runtimeMetricStep(probe) != runtimeMetricStep(memory.item) || json.Unmarshal(probe.QueryParameters, &params) != nil ||
		params.MaxAge != prometheus.ReadinessScrapeMaxAgeSeconds || !intactConfigurationChange(change) {
		return nil
	}
	entries := completeLokiPage(log)
	if len(entries) < 2 {
		return nil
	}
	window := host.HostPressureWindow
	// The configuration pages are newest first. A burst must remain
	// distinct under the same time shifts used for the host comparison.
	var newer time.Time
	for _, entry := range entries {
		labels := entry.Labels
		if labels["host"] != host.EntityID || labels["container"] != binding.Container || labels["release"] != binding.Release {
			return nil
		}
		if alias, present := labels["host_id"]; present && alias != host.EntityID {
			return nil
		}
		early, late := bounds.timeRange(entry.Timestamp)
		if early.Before(window.Start) || late.After(window.End) || !early.After(probe.ObservedStart) || !late.Before(probe.ObservedEnd) ||
			!newer.IsZero() && !late.Before(newer) {
			return nil
		}
		newer = early
	}
	return &HostCodeConflict{
		RuleID: config.RuleID, ServiceID: config.EntityID, ContainerID: id,
		GitHubEvidenceID: change.ID, ClockEvidenceID: bounds.EvidenceID,
	}
}

func intactConfigurationChange(change Evidence) bool {
	var params configurationGitHubQueryParameters
	var summary configurationGitHubSummary
	if json.Unmarshal(change.QueryParameters, &params) != nil || json.Unmarshal(change.ValueSummary, &summary) != nil ||
		!intactGitHubText(summary.Diff) || fmt.Sprintf("%x", sha256.Sum256([]byte(summary.Diff.Content))) != params.DiffSHA256 || len(summary.PullRequests) == 0 {
		return false
	}
	var pr github.PullRequest
	return json.Unmarshal(summary.PullRequests[0], &pr) == nil && pr.Number > 0
}
