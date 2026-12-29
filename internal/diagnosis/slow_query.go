package diagnosis

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
)

// Match the demo service's slow query event and its database histogram.
// HTTP request durations and query identifiers also pass the Loki template.
const slowQueryThreshold = 150 * time.Millisecond

type slowQueryEvent struct {
	at                   time.Time
	operation            string
	durationMS           float64
	release, fingerprint string
	hostID, container    string
	scoped               bool
}

type slowQueryLog struct {
	matchedEvidence
	events []slowQueryEvent
}

// Older snapshots can lack slug metadata. Keep the service UUID join and
// reject explicit conflicts with the investigation's trusted registration.
func (scope *ServiceScope) matchesQueryLabels(labels map[string]string) bool {
	if scope == nil {
		return true
	}
	return (labels["project"] == "" || labels["project"] == scope.ProjectSlug) &&
		(labels["service"] == "" || labels["service"] == scope.ServiceSlug) &&
		(labels["env"] == "" || labels["env"] == scope.Environment)
}

func slowQueryEvents(summary lokiSummary, start, end time.Time, scope *ServiceScope) []slowQueryEvent {
	var events []slowQueryEvent
	for _, entry := range summary.Entries {
		line := entry.Line
		if entry.OutsideTimeWindow || !inWindow(entry.Timestamp, start, end) || !scope.matchesQueryLabels(entry.Labels) ||
			line.Truncated || line.Trust != "untrusted_data" || line.Source != "loki" || len(line.Content) > loki.MaxLogLineBytes {
			continue
		}
		event := slowQueryIdentity(line.Content, entry.Labels, scope)
		if event.operation != "" {
			event.at = entry.Timestamp
			events = append(events, event)
		}
	}
	return events
}

// Decode only top-level, case-sensitive fields. Never let a duplicate key
// overwrite a failed or unrelated event, even when its name is escaped.
func slowQueryIdentity(content string, stream map[string]string, scope *ServiceScope) slowQueryEvent {
	d := json.NewDecoder(strings.NewReader(content))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return slowQueryEvent{}
	}
	seen := make(map[string]bool)
	labels := make(map[string]string)
	var message, operation string
	var durationMS float64
	var success bool
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] {
			return slowQueryEvent{}
		}
		seen[key] = true
		var extra json.RawMessage
		var dest any
		switch key {
		case "project", "service", "env":
			var value string
			if d.Decode(&value) != nil || value == "" {
				return slowQueryEvent{}
			}
			labels[key] = value
			continue
		case "host", "runtime_type", "host_id", "release", "container", "query_sha256":
			// Malformed optional identity must not discard a valid slow query.
			if d.Decode(&extra) != nil {
				return slowQueryEvent{}
			}
			var value string
			if json.Unmarshal(extra, &value) != nil {
				value = ""
			}
			labels[key] = value
			continue
		case "msg":
			dest = &message
		case "operation":
			dest = &operation
		case "success":
			dest = &success
		case "duration_ms":
			dest = &durationMS
		default:
			dest = &extra
		}
		if d.Decode(dest) != nil {
			return slowQueryEvent{}
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return slowQueryEvent{}
	}
	if _, err := d.Token(); err != io.EOF || message != "slow query observed" || !success ||
		durationMS < float64(slowQueryThreshold.Milliseconds()) || !scope.matchesQueryLabels(labels) {
		return slowQueryEvent{}
	}
	switch operation {
	case "SELECT", "INSERT", "UPDATE", "DELETE":
		event := slowQueryEvent{operation: operation, durationMS: durationMS, hostID: slowQueryHostID(stream, labels, scope),
			scoped: scope != nil && stream["service"] == scope.ServiceSlug && stream["env"] == scope.Environment}
		if event.scoped && scope.ProjectSlug != "" && stream["project"] == scope.ProjectSlug && stream["release"] == labels["release"] {
			event.release = labels["release"]
			if event.hostID != "" && stream["container"] == labels["container"] {
				event.container = labels["container"]
			}
			if operation == "SELECT" && validDiffSHA256(labels["query_sha256"]) {
				event.fingerprint = labels["query_sha256"]
			}
		}
		return event
	}
	return slowQueryEvent{}
}

// Alloy copies the emitting host and runtime into stream labels. Only
// attach a host when both observations agree within the registered project.
func slowQueryHostID(stream, event map[string]string, scope *ServiceScope) string {
	host := stream["host"]
	if scope == nil || scope.ProjectSlug == "" || stream["project"] != scope.ProjectSlug ||
		!validHostID(host) || event["host"] != host || stream["runtime_type"] != "docker-compose" || event["runtime_type"] != stream["runtime_type"] {
		return ""
	}
	for _, labels := range []map[string]string{stream, event} {
		if id, present := labels["host_id"]; present && id != host {
			return ""
		}
	}
	return host
}

type latencySample struct {
	Timestamp time.Time `json:"timestamp"`
	Value     *float64  `json:"value"`
}

type latencySeries struct {
	Labels  map[string]string `json:"labels"`
	Samples []latencySample   `json:"samples"`
}

type observedLatency struct {
	matchedEvidence
	Series []latencySeries `json:"series"`
}

// Decode and sort once per record. Keep nulls as gaps so they can neither
// supply a zero baseline nor join two otherwise disconnected trends.
func readLatency(item matchedEvidence, scope *ServiceScope) (observedLatency, bool, error) {
	var query serviceMetricParameters
	if json.Unmarshal(item.evidence.QueryParameters, &query) != nil {
		return observedLatency{}, false, fmt.Errorf("%w: decode latency query", ErrInvalidInput)
	}
	if query.Unit != "" && query.Unit != "seconds" || query.QueryType != "" && query.QueryType != "range" ||
		scope != nil && (scope.InvestigationID != item.evidence.InvestigationID || scope.ServiceID != *item.evidence.EntityID ||
			query.Service != "" && query.Service != scope.ServiceSlug || query.Environment != "" && query.Environment != scope.Environment) {
		return observedLatency{}, false, nil
	}
	result := observedLatency{matchedEvidence: item}
	if json.Unmarshal(item.evidence.ValueSummary, &result) != nil {
		return observedLatency{}, false, fmt.Errorf("%w: decode latency Evidence", ErrInvalidInput)
	}
	usable := false
	for i, series := range result.Series {
		if !scope.matchesQueryLabels(series.Labels) {
			result.Series[i].Samples = nil
			continue
		}
		samples := series.Samples
		for _, s := range samples {
			if s.Timestamp.IsZero() || s.Value != nil && *s.Value < 0 {
				return observedLatency{}, false, fmt.Errorf("%w: invalid latency sample", ErrInvalidInput)
			}
			if s.Value != nil && inWindow(s.Timestamp, item.evidence.ObservedStart, item.evidence.ObservedEnd) {
				usable = true
			}
		}
		sort.SliceStable(samples, func(i, j int) bool { return samples[i].Timestamp.Before(samples[j].Timestamp) })
	}
	return result, usable, nil
}

type slowQueryRise struct {
	first, last time.Time
	slowQueryEvent
}

// Keep the exact log time and the enclosing three database samples. Later
// service correlation must use the same log and cover the entire rise.
func (db observedLatency) matchSlowQueries(events []slowQueryEvent, start, end time.Time) (bool, []slowQueryRise) {
	matched := false
	var rises []slowQueryRise
	for _, series := range db.Series {
		for i, sample := range series.Samples {
			if !inWindow(sample.Timestamp, start, end) || sample.Value == nil || *sample.Value < slowQueryThreshold.Seconds() {
				continue
			}
			for _, event := range events {
				if series.Labels["operation"] != event.operation || !inWindow(event.at, start, end) {
					continue
				}
				matched = true
				if series.risesAt(i, event.at, start, end) {
					rises = append(rises, slowQueryRise{first: series.Samples[i-2].Timestamp, last: sample.Timestamp, slowQueryEvent: event})
				}
			}
		}
	}
	return matched, rises
}

func (series latencySeries) risesAt(i int, at, start, end time.Time) bool {
	if i < 2 {
		return false
	}
	a, b, c := series.Samples[i-2], series.Samples[i-1], series.Samples[i]
	return !a.Timestamp.Before(start) && !c.Timestamp.After(end) && a.Timestamp.Before(b.Timestamp) && b.Timestamp.Before(c.Timestamp) &&
		a.Timestamp.Before(at) && !at.After(c.Timestamp) && a.Value != nil && b.Value != nil && c.Value != nil && *a.Value < *b.Value && *b.Value < *c.Value
}

func (service observedLatency) confirmsRise(rises []slowQueryRise, start, end time.Time) bool {
	for _, rise := range rises {
		if rise.first.Before(start) || rise.last.After(end) {
			continue
		}
		for _, series := range service.Series {
			// Only the first two samples at or after the event can end
			// a three-point rise whose first sample predates the event.
			i := sort.Search(len(series.Samples), func(i int) bool { return !series.Samples[i].Timestamp.Before(rise.at) })
			for ; i < len(series.Samples); i++ {
				if i >= 2 && !series.Samples[i-2].Timestamp.Before(rise.at) {
					break
				}
				if series.risesAt(i, rise.at, start, end) {
					return true
				}
			}
		}
	}
	return false
}
