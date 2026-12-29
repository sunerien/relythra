package diagnosis

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/security/redact"
)

// scopedDeployments already checks ownership, completion, catalog consistency
// and corrections. An author timestamp cannot stand in for deployment time.
func slowQueryChangeIDs(rises []slowQueryRise, matched map[time.Time]bool, items map[string]Evidence, deployments []Evidence, scope ServiceScope) []string {
	if len(deployments) != 1 || !domain.IsID(scope.ProjectID) {
		return nil
	}
	deploy := deployments[0]
	var release struct {
		ReleaseID     string `json:"release_id"`
		Version       string `json:"version"`
		CommitSHA     string `json:"commit_sha"`
		InstanceCount int    `json:"instance_count"`
	}
	if json.Unmarshal(deploy.ValueSummary, &release) != nil || !domain.IsID(release.ReleaseID) || !validCommitSHA(release.CommitSHA) ||
		release.InstanceCount != 1 || strings.TrimSpace(release.Version) == "" || strings.Contains(release.Version, redact.RedactedValue) {
		return nil
	}

	var change Evidence
	for _, item := range items {
		if item.SourceType != "GITHUB" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != scope.ServiceID {
			continue
		}
		if change.ID != "" || item.Completeness != "COMPLETE" || item.IndependenceGroup != deploy.IndependenceGroup {
			return nil
		}
		change = item
	}
	var params configurationGitHubQueryParameters
	if change.ID == "" || json.Unmarshal(change.QueryParameters, &params) != nil || "deployment:"+params.DeploymentEventID != deploy.IndependenceGroup ||
		!strings.EqualFold(params.CommitSHA, release.CommitSHA) {
		return nil
	}
	fingerprint := changedQueryFingerprint(change.ValueSummary, params.DiffSHA256)
	if fingerprint == "" {
		return nil
	}
	for _, rise := range rises {
		if rise.scoped && matched[rise.first.UTC()] && rise.release == release.Version && rise.fingerprint == fingerprint &&
			!rise.first.Before(deploy.ObservedEnd) && rise.at.Sub(deploy.ObservedEnd) <= datasource.MaxLokiQueryWindow {
			return uniqueSorted([]string{deploy.ID, change.ID})
		}
	}
	return nil
}

var queryFilePath = regexp.MustCompile(`^(?:[A-Za-z0-9_-]+/)*queries/[A-Za-z0-9_-]+\.sql$`)
var queryDiffIndex = regexp.MustCompile(`^index ([0-9a-f]{7,40})\.\.([0-9a-f]{7,40}) 100644$`)

// Match one ordinary file with a complete one-line replacement. Never extract
// a statement from prose, context, a partial hunk or a redacted fragment.
func changedQueryFingerprint(raw json.RawMessage, digest string) string {
	fp, _ := verifiedQueryChange(raw, digest)
	return fp
}

func verifiedQueryChange(raw json.RawMessage, digest string) (fingerprint, patch string) {
	var summary struct {
		configurationGitHubSummary
		Files []github.ChangedFile `json:"changed_files"`
	}
	if json.Unmarshal(raw, &summary) != nil || summary.Partial || summary.Truncated || summary.MissingPullRequest || summary.PullRequestsTruncated ||
		len(summary.Warnings) > 0 || len(summary.OmittedFiles) > 0 || len(summary.Files) != 1 || len(summary.PullRequests) == 0 {
		return "", ""
	}
	var pr github.PullRequest
	if json.Unmarshal(summary.PullRequests[0], &pr) != nil || pr.Number <= 0 {
		return "", ""
	}
	file := summary.Files[0]
	if !queryFilePath.MatchString(file.Filename) || file.Status != "modified" || file.Additions != 1 || file.Deletions != 1 || file.Changes != 2 ||
		!intactGitHubText(file.Patch) || !intactGitHubText(summary.Diff) {
		return "", ""
	}
	diff := summary.Diff.Content
	if fmt.Sprintf("%x", sha256.Sum256([]byte(diff))) != digest {
		return "", ""
	}
	lines := strings.Split(diff, "\n")
	if len(lines) != 8 || lines[7] != "" || lines[0] != "diff --git a/"+file.Filename+" b/"+file.Filename ||
		lines[2] != "--- a/"+file.Filename || lines[3] != "+++ b/"+file.Filename || lines[4] != "@@ -1 +1 @@" ||
		!strings.HasPrefix(lines[5], "-SELECT ") || !strings.HasPrefix(lines[6], "+SELECT ") ||
		strings.Join(lines[4:7], "\n") != file.Patch.Content {
		return "", ""
	}
	index := queryDiffIndex.FindStringSubmatch(lines[1])
	if len(index) != 3 || index[1] == index[2] {
		return "", ""
	}
	before, after := lines[5][1:], lines[6][1:]
	for _, sql := range []string{before, after} {
		if strings.ContainsAny(sql, ";\r") || strings.Contains(sql, "--") || strings.Contains(sql, "/*") || len(strings.Fields(sql)) < 2 {
			return "", ""
		}
	}
	if strings.EqualFold(strings.Join(strings.Fields(before), " "), strings.Join(strings.Fields(after), " ")) {
		return "", ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(file.Filename+"\n"+after+"\n"))), file.Patch.Content
}

func intactGitHubText(text *redact.UntrustedData) bool {
	return text != nil && text.Trust == "untrusted_data" && text.Source == "github" && !text.Truncated && text.OriginalBytes == len(text.Content) &&
		!strings.Contains(text.Content, "[REDACTED")
}
