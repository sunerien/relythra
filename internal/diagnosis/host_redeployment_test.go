package diagnosis

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/security/redact"
)

func TestMatchHostRedeployment(t *testing.T) {
	input := verifiedHostScopeFixture(t)
	start := input.Evidence[0].ObservedStart
	const commit = "0123456789abcdef0123456789abcdef01234567"
	const diff = "diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-old\n+new\n"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(diff)))
	for _, name := range []string{
		"same", "other image", "other commit", "other release", "different count", "wrong version",
		"surviving peer", "overlap", "touching", "late rollout", "third rollout", "incomplete event", "correction", "different environment",
		"wrong group", "wrong sha", "different response", "zero response", "wrong diff digest", "empty inventory",
		"different inventory", "wrong path", "duplicate file", "truncated", "missing PR", "newer commit", "different author time", "other service", "duplicate", "unavailable",
	} {
		t.Run(name, func(t *testing.T) {
			memory := &hostContainerSnapshot{item: input.Evidence[0]}
			starts := &hostContainerSnapshot{observations: map[string]runtimeMeasurementObservation{}}
			if json.Unmarshal(memory.item.ValueSummary, &memory.summary) != nil || json.Unmarshal(input.Evidence[1].ValueSummary, &starts.summary) != nil {
				t.Fatal("bad fixture")
			}
			for _, o := range starts.summary.Measurements {
				if name == "surviving peer" && o.EntityID == scopePeerID {
					early := start.Add(-2 * time.Hour)
					o.StartTime = &early
				}
				starts.observations[o.EntityID] = o
			}
			var events []Evidence
			items := map[string]Evidence{}
			for i := 0; i < 2; i++ {
				eventID := fmt.Sprintf("aaaa1111-aaaa-4aaa-8aaa-%012d", i+1)
				at := start.Add(time.Duration(i-2) * time.Hour)
				deployment := Evidence{ID: fmt.Sprintf("dddd1111-aaaa-4aaa-8aaa-%012d", i+1), SourceType: "DEPLOYMENT", EntityType: "SERVICE", EntityID: &input.Scope.ServiceID,
					ObservedStart: at.Add(-time.Minute), ObservedEnd: at.Add(time.Minute), Completeness: "COMPLETE", IndependenceGroup: "deployment:" + eventID,
					QueryParameters: marshalMemoryRestart(t, map[string]any{"deployment_event_id": eventID})}
				release := map[string]any{
					"project_id": input.Scope.ProjectID, "environment": "prod", "release_id": memoryDeploymentID, "version": "private-release",
					"commit_sha": commit, "image_digest": "sha256:" + strings.Repeat("b", 64), "instance_count": 2, "finished": true,
					"status": "SUCCEEDED", "source_consistency": "MATCHED", "source_conflicts": []string{},
				}
				change := deployment
				change.ID = fmt.Sprintf("bbbb1111-aaaa-4aaa-8aaa-%012d", i+1)
				change.SourceType = "GITHUB"
				change.ObservedStart = start.Add(-3 * time.Hour)
				params := map[string]any{"deployment_event_id": eventID, "time_basis": "commit_author_time", "commit_sha": commit, "diff_sha256": digest, "response_sha256": strings.Repeat("a", 64)}
				summary := map[string]any{
					"diff":          redact.UntrustedData{Source: "github", Trust: "untrusted_data", Content: diff, OriginalBytes: len(diff)},
					"changed_files": []map[string]any{{"filename": "app.txt", "status": "modified"}}, "pull_requests": []map[string]int{{"number": 1}},
				}
				switch name {
				case "zero response":
					params["response_sha256"] = strings.Repeat("0", 64)
				case "wrong diff digest":
					params["diff_sha256"] = strings.Repeat("a", 64)
				case "wrong path":
					summary["changed_files"] = []map[string]any{{"filename": "other.txt"}}
				case "duplicate file":
					summary["changed_files"] = []map[string]any{{"filename": "app.txt"}, {"filename": "app.txt"}}
				case "empty inventory":
					summary["changed_files"] = []map[string]any{{}}
				case "truncated":
					summary["truncated"] = true
				case "missing PR":
					delete(summary, "pull_requests")
				case "wrong version":
					release["version"] = "old"
				case "newer commit":
					change.ObservedStart = start
				}
				if i == 1 {
					switch name {
					case "other image":
						release["image_digest"] = "sha256:" + strings.Repeat("a", 64)
					case "other commit":
						release["commit_sha"] = strings.Repeat("a", 40)
					case "other release":
						release["release_id"] = memoryDeploymentEventID
					case "different count":
						release["instance_count"] = 1
					case "different environment":
						release["environment"] = "staging"
					case "overlap":
						deployment.ObservedStart = events[0].ObservedStart
					case "touching":
						deployment.ObservedStart = events[0].ObservedEnd
					case "late rollout":
						deployment.ObservedEnd = start
					case "incomplete event":
						deployment.Completeness = "PARTIAL"
					case "wrong group":
						params["deployment_event_id"] = memoryDeploymentEventID
					case "wrong sha":
						params["commit_sha"] = strings.Repeat("c", 40)
					case "different response":
						params["response_sha256"] = strings.Repeat("c", 64)
					case "different inventory":
						summary["changed_files"] = []map[string]any{{"filename": "other.txt"}}
					case "different author time":
						change.ObservedStart = change.ObservedStart.Add(time.Second)
					case "other service":
						other := memoryDeploymentID
						change.EntityID = &other
					case "unavailable":
						change.Completeness = "MISSING"
					}
				}
				deployment.ValueSummary = marshalMemoryRestart(t, release)
				events = append(events, deployment)
				change.ObservedEnd = change.ObservedStart
				change.QueryParameters = marshalMemoryRestart(t, params)
				change.ValueSummary = marshalMemoryRestart(t, summary)
				items[change.ID] = change
				if i == 1 {
					switch name {
					case "duplicate":
						change.ID = memoryDeploymentID
						items[change.ID] = change
					case "correction", "third rollout":
						deployment.ID = memoryDeploymentID
						if name == "third rollout" {
							deployment.IndependenceGroup = "deployment:" + memoryDeploymentEventID
							deployment.QueryParameters = marshalMemoryRestart(t, map[string]any{"deployment_event_id": memoryDeploymentEventID})
						}
						events = append(events, deployment)
					}
				}
			}
			for range 2 {
				got := matchHostRedeployment(scopedDeployments(events, input.Scope), items, input.Scope.ServiceID, memory, starts)
				if (got != nil) != (name == "same") || got != nil && got.PreviousDeploymentEvidenceID != "dddd1111-aaaa-4aaa-8aaa-000000000001" {
					t.Fatalf("comparison %+v", got)
				}
				slices.Reverse(events)
			}
		})
	}
}
