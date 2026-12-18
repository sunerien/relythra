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

// Match only an exact set of corroborated labels and completed deployments.
// MATCHED records the catalog cross-check, not the image running in a cgroup.
func matchedReleaseDeployments(events []Evidence, releases matchedReleases, start time.Time) []string {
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
	ids := make([]string, 0, len(events))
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
		ids = append(ids, event.ID)
	}
	sort.Strings(ids)
	return ids
}
