package diagnosis

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

type hostCodeAlternatives struct {
	configuration, query *Candidate
	serviceSignal        bool // A weaker service signal still prevents ruling out a code change.
}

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
	var params configurationGitHubQueryParameters
	var summary configurationGitHubSummary
	if !freshHostProbe(probe, memory.item) || json.Unmarshal(change.QueryParameters, &params) != nil ||
		json.Unmarshal(change.ValueSummary, &summary) != nil || !intactDeployedDiff(summary, params.DiffSHA256) {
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

func intactDeployedDiff(summary configurationGitHubSummary, digest string) bool {
	if !intactGitHubText(summary.Diff) || fmt.Sprintf("%x", sha256.Sum256([]byte(summary.Diff.Content))) != digest || len(summary.PullRequests) == 0 {
		return false
	}
	var pr github.PullRequest
	return json.Unmarshal(summary.PullRequests[0], &pr) == nil && pr.Number > 0
}

func freshHostProbe(probe, memory Evidence) bool {
	var params struct {
		MaxAge int `json:"readiness_scrape_max_age_seconds"`
	}
	return probe.ObservedStart.Equal(memory.ObservedStart) && probe.ObservedEnd.Equal(memory.ObservedEnd) &&
		runtimeMetricStep(probe) == runtimeMetricStep(memory) && json.Unmarshal(probe.QueryParameters, &params) == nil &&
		params.MaxAge == prometheus.ReadinessScrapeMaxAgeSeconds
}

// A HIGH SQL proof requires quiet host metrics throughout the latency rise.
// Only join adjacent triplets on the very same host curves. The last quiet
// evaluation must be the baseline of the subsequent pressure trend.
func hostQueryConflict(sql Candidate, items map[string]Evidence, memory, starts *hostContainerSnapshot,
	window HostOOMWindow, host Candidate, scope ServiceScope, instances instanceMetrics) *HostCodeConflict {
	if sql.Confidence != ConfidenceHigh || sql.Proof == nil || sql.EntityID != scope.ServiceID ||
		len(sql.latencyLogPairs) != 1 || len(sql.latencyLogPairs[0].rises) == 0 {
		return nil
	}
	for _, id := range host.SupportEvidenceIDs {
		if !slices.Contains(sql.Proof.SupportEvidenceIDs, id) {
			return nil
		}
	}
	pair := sql.latencyLogPairs[0]
	first := pair.rises[0].first
	last := host.HostPressureWindow.Start
	binding, ok := uniqueReadinessBindings(memory.summary)[window.ContainerID]
	if !ok {
		return nil
	}
	// Do not select a convenient database rise from overlapping triplets.
	for _, r := range pair.rises {
		if !r.first.Equal(first) || !r.last.Equal(last) || r.hostID != host.EntityID ||
			r.container != binding.Container || r.release != binding.Release {
			return nil
		}
	}
	probe, ok := alignedInstanceMetric(memory.item, &scope, instances.readiness, readinessTemplateID, "boolean")
	if !ok || !freshHostProbe(probe, memory.item) || !slices.Contains(sql.Proof.SupportEvidenceIDs, probe.ID) {
		return nil
	}
	// Extend only this comparison back through the SQL rise. Its clock
	// bounds must not change any pressure-only assessments.
	_, bounds := compareServiceClock(memory, starts, host.EntityID, scope, instances.clockDifferences, first, window.EndInclusive)
	if bounds == nil || bounds.InstanceCount != 1 {
		return nil
	}
	page, entries := alignedHostLogPage(items, scope, memory, slowQueryTemplateID)
	if page.ID != pair.logID || len(entries) != len(pair.rises) {
		return nil
	}
	for _, entry := range entries {
		early, late := bounds.timeRange(entry.Timestamp)
		if !early.After(first) || !late.Before(last) || !decodeHostEvent(entry, scope, "slow query observed", nil) {
			return nil
		}
	}
	for _, id := range sql.Proof.SupportEvidenceIDs {
		if items[id].SourceType == "GITHUB" {
			return &HostCodeConflict{RuleID: sql.RuleID, ServiceID: sql.EntityID, ContainerID: window.ContainerID,
				GitHubEvidenceID: id, ClockEvidenceID: bounds.EvidenceID}
		}
	}
	return nil
}
