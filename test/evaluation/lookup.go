package main

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/github"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

// Resolve the specific lookup hypothesis only from a deployed statement
// matched by the production proof. The match alone allows unrelated edits
// and a single log event. Require the whole slow series to refer to this
// replacement. Neither the actual execution plan nor index availability is known.
func citedLookupChange(s snapshot, v pick) bool {
	if v.Proof == nil || len(v.Proof.ContradictEvidenceIDs) != 0 ||
		!slices.Contains(v.Proof.Reasons, "deployed_query_change_matched") {
		return false
	}
	var summary struct {
		Files []github.ChangedFile `json:"changed_files"`
	}
	var logs observation
	var release observation
	var deployed time.Time
	var grids [][]prometheus.Sample
	for _, item := range s.Timeline.Items {
		if !slices.Contains(v.Support, item.ID) {
			continue
		}
		if item.Completeness != "COMPLETE" {
			return false
		}
		switch item.SourceType {
		case "GITHUB":
			if summary.Files != nil || json.Unmarshal(item.ValueSummary, &summary) != nil {
				return false
			}
		case "LOKI":
			if logs.Entries != nil || json.Unmarshal(item.ValueSummary, &logs) != nil {
				return false
			}
		case "PROMETHEUS":
			var metric observation
			if json.Unmarshal(item.ValueSummary, &metric) != nil || len(metric.Series) != 1 {
				return false
			}
			grids = append(grids, metric.Series[0].Samples)
		case "DEPLOYMENT":
			if !deployed.IsZero() {
				return false
			}
			deployed = item.ObservedEnd
			if json.Unmarshal(item.ValueSummary, &release) != nil {
				return false
			}
		}
	}
	if len(grids) != 2 || len(summary.Files) != 1 || release.Version == "" || len(logs.Entries) != 3 {
		return false
	}
	file := summary.Files[0]
	if file.Patch == nil || !changedLookupPredicate(file.Patch.Content) {
		return false
	}
	_, after, _ := strings.Cut(file.Patch.Content, "\n+")
	fingerprint := hash([]byte(file.Filename + "\n" + after + "\n"))
	// For both correlated metrics the first observation is the baseline.
	for _, grid := range grids {
		if len(grid) != len(logs.Entries)+1 || !grid[0].Timestamp.Before(deployed) {
			return false
		}
		for i, e := range logs.Entries {
			a, b := grid[i], grid[i+1]
			if !b.Timestamp.Equal(e.Timestamp) || !b.Timestamp.After(deployed) || a.Value < 0 || b.Value >= 60 || b.Value <= a.Value {
				return false
			}
		}
	}
	var last float64
	for _, entry := range logs.Entries {
		var m struct {
			Fingerprint        string  `json:"query_sha256"`
			MS                 float64 `json:"duration_ms"`
			Release, Operation string
			Success            bool
		}
		if entry.OutsideTimeWindow || entry.Line.Truncated || json.Unmarshal([]byte(entry.Line.Content), &m) != nil || !m.Success || m.Operation != "SELECT" ||
			m.Fingerprint != fingerprint || m.Release != release.Version || entry.Labels["release"] != release.Version ||
			m.MS < 180 || m.MS <= last {
			return false
		}
		last = m.MS
	}
	return true
}

// Recognize a change from equality on a bare column to equality on its
// case-folded value. Keep projection, relation, column and bind identical.
var directLookup = regexp.MustCompile(`^(SELECT [a-zA-Z_][a-zA-Z0-9_]* FROM [a-zA-Z_][a-zA-Z0-9_]* WHERE )([a-zA-Z_][a-zA-Z0-9_]*) = (\$[1-9][0-9]*)$`)

func changedLookupPredicate(patch string) bool {
	hunk, ok := strings.CutPrefix(patch, "@@ -1 +1 @@\n-")
	before, after, found := strings.Cut(hunk, "\n+")
	parts := directLookup.FindStringSubmatch(before)
	if !ok || !found || parts == nil {
		return false
	}
	for _, fn := range []string{"lower", "upper"} {
		if after == parts[1]+fn+"("+parts[2]+") = "+fn+"("+parts[3]+")" {
			return true
		}
	}
	return false
}
