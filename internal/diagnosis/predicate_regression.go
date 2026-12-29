package diagnosis

import (
	"encoding/json"
	"regexp"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

// Applying a function to a previously bare lookup column can change the
// access path. A matching deployment alone says nothing about its cost.
var equalityReplacement = regexp.MustCompile(`^@@ -1 \+1 @@\n-(SELECT [a-zA-Z_][a-zA-Z0-9_]* FROM [a-zA-Z_][a-zA-Z0-9_]* WHERE )([a-zA-Z_][a-zA-Z0-9_]*) = (\$[1-9][0-9]*)\n\+(.+)$`)

func foldedLookup(patch string) bool {
	m := equalityReplacement.FindStringSubmatch(patch)
	if m == nil {
		return false
	}
	for _, f := range []string{"lower", "upper"} {
		if m[4] == m[1]+f+"("+m[2]+") = "+f+"("+m[3]+")" {
			return true
		}
	}
	return false
}

func predicateRegression(items map[string]Evidence, scope ServiceScope, deploy time.Time, diff Evidence, entries []loki.Entry) []string {
	var q configurationGitHubQueryParameters
	if len(entries) < 3 || json.Unmarshal(diff.QueryParameters, &q) != nil {
		return nil
	}
	fp, patch := verifiedQueryChange(diff.ValueSummary, q.DiffSHA256)
	if fp == "" || !foldedLookup(patch) {
		return nil
	}
	service := completeServiceMetric(items, scope, serviceLatencyTemplateID, "seconds", "route")
	db := completeServiceMetric(items, scope, latencyTemplateID, "seconds", "operation")
	if service == nil || db == nil || service.step != db.step || len(service.series) != 1 || len(db.series) != 1 || !service.item.ObservedStart.Equal(db.item.ObservedStart) || !service.item.ObservedEnd.Equal(db.item.ObservedEnd) {
		return nil
	}
	var http []prometheus.Sample
	for _, curve := range service.series {
		http = curve
	}
	sql := db.series["SELECT"]
	if len(sql) != len(http) || len(sql) <= len(entries) {
		return nil
	}
	// Every observed slow operation must correspond to one consecutive
	// post-deployment interval. Allow a longer healthy pre-release history.
	baseline := len(sql) - len(entries) - 1
	if !sql[baseline].Timestamp.Before(deploy) || !sql[baseline+1].Timestamp.After(deploy) {
		return nil
	}
	for i := 0; i <= baseline; i++ {
		if sql[i].Value >= slowQueryThreshold.Seconds() || sql[i].Value >= sql[baseline+1].Value || http[i].Value >= http[baseline+1].Value {
			return nil
		}
	}
	host := entries[0].Labels["host"]
	lastMS := float64(0)
	for i, e := range entries {
		s := slowQueryIdentity(e.Line.Content, e.Labels, &scope)
		j := baseline + i + 1
		if s.operation != "SELECT" || s.fingerprint != fp || s.hostID == "" || s.hostID != host || s.durationMS <= lastMS ||
			!e.Timestamp.After(sql[j-1].Timestamp) || e.Timestamp.After(sql[j].Timestamp) ||
			sql[j].Value < slowQueryThreshold.Seconds() || sql[j].Value <= sql[j-1].Value || http[j].Value <= http[j-1].Value {
			return nil
		}
		lastMS = s.durationMS
	}
	return []string{service.item.ID, db.item.ID}
}
