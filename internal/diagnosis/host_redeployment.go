package diagnosis

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/domain"
)

// HostRedeployment exposes the recorded pair, never the release label or diff.
// Deployment events establish chronology. Only their linked GitHub snapshots
// enter the code assessment, sharing a single deployment source family.
type HostRedeployment struct {
	PreviousDeploymentEvidenceID string `json:"previous_deployment_evidence_id"`
	CurrentDeploymentEvidenceID  string `json:"current_deployment_evidence_id"`
	PreviousGitHubEvidenceID     string `json:"previous_github_evidence_id"`
	CurrentGitHubEvidenceID      string `json:"current_github_evidence_id"`
}

// scopedDeployments has already verified service scope, catalog consistency,
// success and corrections. Never select a convenient pair from more events.
func matchHostRedeployment(events []Evidence, items map[string]Evidence, serviceID string, memory, starts *hostContainerSnapshot) *HostRedeployment {
	if len(events) != 2 {
		return nil
	}
	previous, current := events[0], events[1]
	if previous.ObservedStart.After(current.ObservedStart) {
		previous, current = current, previous
	}
	if strings.EqualFold(previous.IndependenceGroup, current.IndependenceGroup) ||
		!previous.ObservedEnd.Before(current.ObservedStart) || !current.ObservedEnd.Before(memory.item.ObservedStart) {
		return nil
	}

	type release struct {
		ID        string `json:"release_id"`
		Version   string `json:"version"`
		Commit    string `json:"commit_sha"`
		Digest    string `json:"image_digest"`
		Instances int    `json:"instance_count"`
	}
	var before, after release
	if json.Unmarshal(previous.ValueSummary, &before) != nil || json.Unmarshal(current.ValueSummary, &after) != nil ||
		before != after || !domain.IsID(after.ID) || !validCommitSHA(after.Commit) || !releaseDigestPattern.MatchString(after.Digest) ||
		after.Commit == strings.Repeat("0", 40) || after.Digest == "sha256:"+strings.Repeat("0", 64) {
		return nil
	}

	// The entire peer group must belong to the later rollout. Matching a
	// label on an old survivor is insufficient, even for the same commit.
	bindings := uniqueReadinessBindings(memory.summary)
	if len(bindings) < 2 || len(bindings) != after.Instances || len(bindings) != len(starts.observations) {
		return nil
	}
	for id, binding := range bindings {
		at := starts.observations[id].StartTime
		if binding.Release != after.Version || at == nil || at.Before(current.ObservedStart) || at.After(current.ObservedEnd) {
			return nil
		}
	}

	byGroup := map[string]Evidence{}
	for _, item := range items {
		if item.SourceType != "GITHUB" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != serviceID {
			continue
		}
		if _, duplicate := byGroup[item.IndependenceGroup]; duplicate || item.Completeness != "COMPLETE" {
			return nil
		}
		byGroup[item.IndependenceGroup] = item
	}
	if len(byGroup) != 2 {
		return nil
	}
	first, second := byGroup[previous.IndependenceGroup], byGroup[current.IndependenceGroup]
	// The immutable snapshots are persisted as normalized JSON. Require the
	// same inventory, PR metadata and diff, not just matching commit labels.
	if !first.ObservedStart.Equal(second.ObservedStart) || first.ObservedStart.After(previous.ObservedStart) ||
		!bytes.Equal(first.ValueSummary, second.ValueSummary) {
		return nil
	}
	oldDigest := hostCommitDigest(first, after.Commit)
	if oldDigest == "" || oldDigest != hostCommitDigest(second, after.Commit) {
		return nil
	}
	return &HostRedeployment{
		PreviousDeploymentEvidenceID: previous.ID, CurrentDeploymentEvidenceID: current.ID,
		PreviousGitHubEvidenceID: first.ID, CurrentGitHubEvidenceID: second.ID,
	}
}

func hostCommitDigest(change Evidence, commit string) string {
	var params struct {
		configurationGitHubQueryParameters
		ResponseSHA256 string `json:"response_sha256"`
		TimeBasis      string `json:"time_basis"`
	}
	var summary struct {
		configurationGitHubSummary
		Files []github.ChangedFile `json:"changed_files"`
	}
	if !change.ObservedStart.Equal(change.ObservedEnd) || json.Unmarshal(change.QueryParameters, &params) != nil ||
		params.TimeBasis != "commit_author_time" || params.CommitSHA != commit || "deployment:"+params.DeploymentEventID != change.IndependenceGroup ||
		!validDiffSHA256(params.ResponseSHA256) || params.ResponseSHA256 == strings.Repeat("0", 64) ||
		json.Unmarshal(change.ValueSummary, &summary) != nil ||
		summary.Partial || summary.Truncated || summary.MissingPullRequest || summary.PullRequestsTruncated ||
		len(summary.Warnings) > 0 || len(summary.OmittedFiles) > 0 || len(summary.Files) == 0 || len(summary.PullRequests) != 1 ||
		!intactDeployedDiff(summary.configurationGitHubSummary, params.DiffSHA256) || !strings.HasPrefix(summary.Diff.Content, "diff --git ") {
		return ""
	}
	// Require each ordinary file to occur in the intact diff. An empty
	// inventory entry cannot establish what was compared.
	headers := make(map[string]bool, len(summary.Files))
	for _, file := range summary.Files {
		path := file.Filename
		header := "diff --git a/" + path + " b/" + path
		if path == "" || headers[header] || strings.ContainsAny(path, "\n\r\x00") {
			return ""
		}
		headers[header] = true
	}
	for line := range strings.SplitSeq(summary.Diff.Content, "\n") {
		if !strings.HasPrefix(line, "diff --git ") {
			continue
		}
		if !headers[line] {
			return ""
		}
		delete(headers, line)
	}
	if len(headers) != 0 {
		return ""
	}
	return params.ResponseSHA256
}
