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
	window HostOOMWindow, host string, bounds *HostClockAlignment) (*HostRequestFailure, *HostClockAlignment) {
	page, entries := alignedHostLogPage(items, scope, memory, slowQueryTemplateID)
	if len(entries) == 0 {
		return nil, bounds
	}
	bindings := uniqueReadinessBindings(memory.summary)
	byInstance := make(map[datasource.ReadinessBinding]string, len(bindings))
	for id, binding := range bindings {
		byInstance[binding] = id
	}
	var target, peer *HostRequestFailure
	for _, entry := range entries {
		if entry.Labels["host"] != host {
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
		// Check all mapped failures, including peers just outside the window.
		// An uncertain boundary cancels timing support, not the original observation.
		if bounds != nil {
			early, late := bounds.timeRange(entry.Timestamp)
			if early.After(window.StartExclusive) != late.After(window.StartExclusive) ||
				early.After(window.EndInclusive) != late.After(window.EndInclusive) {
				bounds = nil
			}
		}
		if !entry.Timestamp.After(window.StartExclusive) || entry.Timestamp.After(window.EndInclusive) {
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
		return peer, nil
	}
	return target, bounds
}

func earlierRequestFailure(a, b *HostRequestFailure) *HostRequestFailure {
	if a == nil || cmp.Or(b.CompletedAt.Compare(a.CompletedAt), cmp.Compare(b.ContainerID, a.ContainerID), cmp.Compare(b.Status, a.Status)) < 0 {
		return b
	}
	return a
}

func requestFailureStatus(entry loki.Entry, scope ServiceScope) int {
	var status int
	var route string
	var duration *float64
	if !decodeHostEvent(entry, scope, "request completed", map[string]any{"route": &route, "duration_ms": &duration, "status": &status}) ||
		status < 500 || status > 599 || !strings.HasPrefix(route, "/") || duration == nil || *duration < 0 {
		return 0
	}
	return status
}

func alignedHostLogPage(items map[string]Evidence, scope ServiceScope, memory *hostContainerSnapshot, template string) (Evidence, []loki.Entry) {
	var page Evidence
	for _, item := range items {
		if item.SourceType != "LOKI" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != scope.ServiceID {
			continue
		}
		var q queryMetadata
		if json.Unmarshal(item.QueryParameters, &q) != nil {
			return Evidence{}, nil
		}
		if q.TemplateID != template {
			continue
		}
		if page.ID != "" || q.TemplateVersion != 1 || item.Completeness != "COMPLETE" || item.IndependenceGroup != "loki:"+template+":v1" ||
			q.Service != "" && q.Service != scope.ServiceSlug || q.Environment != "" && q.Environment != scope.Environment {
			return Evidence{}, nil
		}
		page = item
	}
	if page.ID == "" || page.ObservedEnd.Sub(page.ObservedStart) > datasource.MaxLokiQueryWindow ||
		!page.ObservedStart.Round(time.Millisecond).Equal(memory.item.ObservedStart) ||
		!page.ObservedEnd.Round(time.Millisecond).Equal(memory.item.ObservedEnd) {
		return Evidence{}, nil
	}
	entries := completeLokiPage(page)
	for _, entry := range entries {
		if entry.OutsideTimeWindow || !inWindow(entry.Timestamp, page.ObservedStart, page.ObservedEnd) || entry.Line.Truncated ||
			entry.Line.Trust != "untrusted_data" || entry.Line.Source != "loki" || len(entry.Line.Content) > loki.MaxLogLineBytes {
			return Evidence{}, nil
		}
	}
	return page, entries
}

// Match the structured demo event, including the application time Alloy
// copied to Loki. Reject duplicate JSON keys, including escaped spellings.
func decodeHostEvent(entry loki.Entry, scope ServiceScope, expectedMessage string, fields map[string]any) bool {
	d := json.NewDecoder(strings.NewReader(entry.Line.Content))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	labels := map[string]string{}
	var at time.Time
	var msg string
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return false
		}
		seen[key] = true
		var dest any
		var extra json.RawMessage
		switch key {
		case "project", "service", "env", "release", "host", "host_id", "runtime_type", "container":
			var value string
			if d.Decode(&value) != nil || value == "" {
				return false
			}
			labels[key] = value
			continue
		case "time":
			dest = &at
		case "msg":
			dest = &msg
		default:
			dest = fields[key]
			if dest == nil {
				dest = &extra
			}
		}
		if d.Decode(dest) != nil {
			return false
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return false
	}
	if _, err := d.Token(); err != io.EOF || msg != expectedMessage || !at.Equal(entry.Timestamp) || slowQueryHostID(entry.Labels, labels, &scope) == "" {
		return false
	}
	for _, key := range []string{"project", "service", "env", "release", "container"} {
		if labels[key] == "" || labels[key] != entry.Labels[key] {
			return false
		}
	}
	return scope.matchesQueryLabels(labels)
}
