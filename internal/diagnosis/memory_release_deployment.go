package diagnosis

import (
	"encoding/json"
	"regexp"
	"sort"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

var (
	releaseCommitPattern = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	releaseDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type releaseDeployments struct {
	ids     []string
	started map[string]time.Time
}

// Match only an exact set of corroborated labels and completed deployments.
// MATCHED records the catalog cross-check, not the image running in a cgroup.
func matchedReleaseDeployments(events []Evidence, releases matchedReleases, start time.Time) *releaseDeployments {
	if len(events) < 2 || !releases.allSeriesMatched {
		return nil
	}
	labels := make(map[string]bool)
	for _, label := range releases.byContainer {
		labels[label] = true
	}
	if len(labels) != len(events) {
		return nil
	}

	releaseIDs, commits, digests := map[string]bool{}, map[string]bool{}, map[string]bool{}
	matched := &releaseDeployments{started: make(map[string]time.Time)}
	for _, event := range events {
		var identity struct {
			ReleaseID   string `json:"release_id"`
			Version     string `json:"version"`
			CommitSHA   string `json:"commit_sha"`
			ImageDigest string `json:"image_digest"`
		}
		if event.ObservedEnd.After(start) || json.Unmarshal(event.ValueSummary, &identity) != nil ||
			!labels[identity.Version] || !domain.IsID(identity.ReleaseID) ||
			!releaseCommitPattern.MatchString(identity.CommitSHA) || !releaseDigestPattern.MatchString(identity.ImageDigest) ||
			releaseIDs[identity.ReleaseID] || commits[identity.CommitSHA] || digests[identity.ImageDigest] {
			return nil
		}
		delete(labels, identity.Version)
		releaseIDs[identity.ReleaseID] = true
		commits[identity.CommitSHA] = true
		digests[identity.ImageDigest] = true
		matched.ids = append(matched.ids, event.ID)
		matched.started[identity.Version] = event.ObservedStart
	}
	sort.Strings(matched.ids)
	return matched
}

// Check the entire mapped group once. A flat interval within an otherwise
// rising series, or a single step up, cannot serve as a negative control.
func (d *releaseDeployments) isolatedLabel(observations []runtimeMemoryObservation, releases matchedReleases, peers map[string]PeerRuntime, metrics releaseControlMetrics) string {
	if metrics.startID == "" || metrics.oomID == "" {
		return ""
	}
	var growing string
	for _, obs := range observations {
		id := obs.Observation.EntityID
		label := releases.byContainer[id]
		start, ok := metrics.stableStarts[id]
		if !ok || label == "" || start < unixSeconds(d.started[label]) {
			return ""
		}
		if obs.Increasing {
			if growing != "" && growing != label {
				return ""
			}
			growing = label
		}
	}
	if growing == "" {
		return ""
	}
	for _, obs := range observations {
		id := obs.Observation.EntityID
		label := releases.byContainer[id]
		if label == growing {
			continue
		}
		if assessPeerControl(obs, peers[id], growing, label).Status != "candidate" {
			return ""
		}
		samples := obs.Observation.Measurement.Samples
		for i := 1; i < len(samples); i++ {
			if samples[i].Value > samples[i-1].Value {
				return ""
			}
		}
	}
	return growing
}

func (snapshot PeerMemorySnapshot) releaseIsolationEvidence() (support, counter []string) {
	growth := snapshot.CrossReleaseGrowth
	if growth.AllLabelsConcurrent == nil || len(growth.DeploymentEvidenceIDs) < 2 {
		return nil, nil
	}
	if *growth.AllLabelsConcurrent {
		// The memory curve already supports the minimum growth signal.
		// Only the additional release references may contradict isolation.
		return nil, append([]string{growth.ReadinessEvidenceID}, growth.DeploymentEvidenceIDs...)
	}
	if len(growth.ControlMetricEvidenceIDs) != 2 {
		return nil, nil
	}
	support = append([]string{snapshot.EvidenceID, growth.ReadinessEvidenceID}, growth.DeploymentEvidenceIDs...)
	return append(support, growth.ControlMetricEvidenceIDs...), nil
}
