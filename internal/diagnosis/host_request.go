package diagnosis

import (
	"cmp"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/datasource"
)

// HostRequestFailure is a logged response, not a cause or a failure count.
// Neither stream labels nor the original request path leave the rule.
type HostRequestFailure struct {
	ContainerID string    `json:"container_id"`
	CompletedAt time.Time `json:"completed_at"`
	Status      int       `json:"status"`
	EvidenceID  string    `json:"evidence_id"`
}

// The existing duration_ms selector returns request completions as well
// as slow queries. Require a complete first page with no severity filter.
func hostRequestFailure(items map[string]Evidence, scope ServiceScope, memory *hostContainerSnapshot,
	window HostOOMWindow, host string) *HostRequestFailure {
	var page Evidence
	for _, item := range items {
		if item.SourceType != "LOKI" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != scope.ServiceID {
			continue
		}
		var q queryMetadata
		if json.Unmarshal(item.QueryParameters, &q) != nil {
			return nil
		}
		if q.TemplateID != slowQueryTemplateID {
			continue
		}
		if page.ID != "" || q.TemplateVersion != 1 || item.Completeness != "COMPLETE" || item.IndependenceGroup != "loki:"+slowQueryTemplateID+":v1" ||
			q.Service != "" && q.Service != scope.ServiceSlug || q.Environment != "" && q.Environment != scope.Environment {
			return nil
		}
		page = item
	}
	if page.ID == "" || page.ObservedEnd.Sub(page.ObservedStart) > datasource.MaxLokiQueryWindow ||
		!page.ObservedStart.Round(time.Millisecond).Equal(memory.item.ObservedStart) ||
		!page.ObservedEnd.Round(time.Millisecond).Equal(memory.item.ObservedEnd) {
		return nil
	}
	bindings := uniqueReadinessBindings(memory.summary)
	byInstance := make(map[datasource.ReadinessBinding]string, len(bindings))
	for id, binding := range bindings {
		byInstance[binding] = id
	}
	var target, peer *HostRequestFailure
	for _, entry := range completeLokiPage(page) {
		if entry.OutsideTimeWindow || !inWindow(entry.Timestamp, page.ObservedStart, page.ObservedEnd) || entry.Line.Truncated ||
			entry.Line.Trust != "untrusted_data" || entry.Line.Source != "loki" || len(entry.Line.Content) > loki.MaxLogLineBytes {
			return nil
		}
		if !entry.Timestamp.After(window.StartExclusive) || entry.Timestamp.After(window.EndInclusive) || entry.Labels["host"] != host {
			continue
		}
		id := byInstance[datasource.ReadinessBinding{Container: entry.Labels["container"], Release: entry.Labels["release"]}]
		if id == "" {
			continue
		}
		status := requestFailureStatus(entry, scope)
		if status == 0 {
			continue
		}
		failure := &HostRequestFailure{ContainerID: id, CompletedAt: entry.Timestamp.UTC(), Status: status, EvidenceID: page.ID}
		if id == window.ContainerID {
			target = earlierRequestFailure(target, failure)
		} else {
			peer = earlierRequestFailure(peer, failure)
		}
	}
	// A page has one proof role. A failed peer invalidates the healthy control
	// even if the page also contains an earlier failure on the target.
	if peer != nil {
		return peer
	}
	return target
}

func earlierRequestFailure(a, b *HostRequestFailure) *HostRequestFailure {
	if a == nil || cmp.Or(b.CompletedAt.Compare(a.CompletedAt), cmp.Compare(b.ContainerID, a.ContainerID), cmp.Compare(b.Status, a.Status)) < 0 {
		return b
	}
	return a
}

// Match the structured demo event, including the application time Alloy
// copied to Loki. Reject duplicate JSON keys, including escaped spellings.
func requestFailureStatus(entry loki.Entry, scope ServiceScope) int {
	d := json.NewDecoder(strings.NewReader(entry.Line.Content))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return 0
	}
	seen := map[string]bool{}
	labels := map[string]string{}
	var status int
	var at time.Time
	var duration *float64
	var msg, route string
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return 0
		}
		seen[key] = true
		var dest any
		var extra json.RawMessage
		switch key {
		case "project", "service", "env", "release", "host", "host_id", "runtime_type", "container":
			var value string
			if d.Decode(&value) != nil || value == "" {
				return 0
			}
			labels[key] = value
			continue
		case "time":
			dest = &at
		case "status":
			dest = &status
		case "route":
			dest = &route
		case "msg":
			dest = &msg
		case "duration_ms":
			dest = &duration
		default:
			dest = &extra
		}
		if d.Decode(dest) != nil {
			return 0
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return 0
	}
	if _, err := d.Token(); err != io.EOF || msg != "request completed" || status < 500 || status > 599 || !strings.HasPrefix(route, "/") ||
		duration == nil || *duration < 0 || !at.Equal(entry.Timestamp) || slowQueryHostID(entry.Labels, labels, &scope) == "" {
		return 0
	}
	for _, key := range []string{"project", "service", "env", "release", "container"} {
		if labels[key] == "" || labels[key] != entry.Labels[key] {
			return 0
		}
	}
	if !scope.matchesQueryLabels(labels) {
		return 0
	}
	return status
}
