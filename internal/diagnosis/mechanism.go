package diagnosis

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/domain"
)

const (
	InvalidTimeoutMechanism = "An invalid timeout setting may explain the repeated configuration errors."
	QueryPlanMechanism      = "A query plan regression after the lookup predicate changed may explain the latency increase."
	RetainedMemoryMechanism = "Retained memory may explain the growth that cleared after the container started again."
)

// The raw signal and grade do not imply a specific cause. Only the final
// report may narrow the mechanism, after deployment coverage is known.
type mechanismRefinement struct {
	text string
	ids  []string
}

func (c Candidate) RefineMechanism(r *ReportCandidate) {
	h := r.Hypothesis
	if h == nil || r.Proof == nil || c.refinement.text == "" || len(r.Proof.ContradictEvidenceIDs) > 0 {
		return
	}
	for _, id := range c.refinement.ids {
		if !slices.Contains(r.Proof.SupportEvidenceIDs, id) {
			return
		}
	}
	switch c.refinement.text {
	case InvalidTimeoutMechanism:
		if h.TriggerChange != "configuration_change_associated" {
			return
		}
		r.Review = "Check the changed timeout against the deployed parser and repeated invalid-value errors for the same key and release."
	case QueryPlanMechanism:
		if h.TriggerChange != "sql_change_associated" {
			return
		}
		r.Review = "Compare execution plans and expression indexes for the old and case-folded predicates. Neither the plan nor index coverage was observed."
	case RetainedMemoryMechanism:
		r.Review = "Compare heap profiles, cache size and traffic across the start change. A memory reset alone cannot prove a leak."
	default:
		return
	}
	r.Mechanism = c.refinement.text
	h.MechanismEvidenceIDs = slices.Clone(c.refinement.ids)
}

func changedMechanism(c Candidate, items map[string]Evidence, scope ServiceScope) mechanismRefinement {
	if !domain.IsID(scope.ProjectID) || scope.ProjectSlug == "" || scope.ServiceSlug == "" || scope.Environment == "" ||
		len(c.Proof.ContradictEvidenceIDs) != 0 || c.Confidence == ConfidenceInconclusive {
		return mechanismRefinement{}
	}
	obligation, template := "matching_configuration_change", configurationErrorTemplateID
	if c.FaultType == ProofFaultSlowSQL {
		obligation, template = "relevant_deployment_change", slowQueryTemplateID
	} else if c.FaultType != ProofFaultConfiguration {
		return mechanismRefinement{}
	}
	var matched []string
	for _, a := range c.Proof.Assessments {
		if a.ObligationID == obligation && a.Status == ProofStatusSatisfied {
			matched = a.EvidenceIDs
		}
	}
	if len(matched) == 0 {
		return mechanismRefinement{}
	}
	// A competing correction, including incomplete data, makes the
	// particular version or log series ambiguous.
	var deploy, diff, log Evidence
	for _, item := range items {
		if item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != c.EntityID {
			continue
		}
		var dest *Evidence
		switch item.SourceType {
		case "DEPLOYMENT":
			dest = &deploy
		case "GITHUB":
			dest = &diff
		case "LOKI":
			q, _, _ := registeredTemplate(item)
			if q.TemplateID != template {
				continue
			}
			var page struct {
				FirstPage            *bool `json:"first_page"`
				SourceMappingVersion int   `json:"source_mapping_version"`
			}
			if q.Service != "" && q.Service != scope.ServiceSlug || q.Environment != "" && q.Environment != scope.Environment ||
				json.Unmarshal(item.QueryParameters, &page) != nil || page.FirstPage != nil && !*page.FirstPage || page.SourceMappingVersion > 0 && page.FirstPage == nil ||
				q.TemplateVersion != 1 || item.IndependenceGroup != "loki:"+template+":v1" {
				return mechanismRefinement{}
			}
			dest = &log
		default:
			continue
		}
		if dest.ID != "" || item.Completeness != "COMPLETE" || !slices.Contains(c.Proof.SupportEvidenceIDs, item.ID) {
			return mechanismRefinement{}
		}
		*dest = item
	}
	var release struct {
		Version     string `json:"version"`
		Finished    *bool  `json:"finished"`
		Project     string `json:"project_id"`
		Environment string `json:"environment"`
	}
	if !slices.Contains(matched, deploy.ID) || !slices.Contains(matched, diff.ID) || log.ID == "" ||
		json.Unmarshal(deploy.ValueSummary, &release) != nil || !releaseLabel.MatchString(release.Version) || release.Finished != nil && !*release.Finished ||
		release.Project != "" && release.Project != scope.ProjectID || release.Environment != "" && release.Environment != scope.Environment {
		return mechanismRefinement{}
	}
	var logs struct {
		lokiSummary
		Empty    bool     `json:"empty"`
		Partial  bool     `json:"partial"`
		HasMore  bool     `json:"has_more"`
		TimeSkew bool     `json:"time_skew"`
		Warnings []string `json:"warnings"`
	}
	if json.Unmarshal(log.ValueSummary, &logs) != nil || logs.Empty || logs.Partial || logs.HasMore || logs.TimeSkew || len(logs.Warnings) > 0 || len(logs.Entries) < 2 ||
		log.ObservedEnd.Sub(log.ObservedStart) > datasource.MaxLokiQueryWindow {
		return mechanismRefinement{}
	}
	entries := logs.Entries
	slices.SortFunc(entries, func(a, b loki.Entry) int { return a.Timestamp.Compare(b.Timestamp) })
	last := deploy.ObservedEnd
	for _, e := range entries {
		if !e.Timestamp.After(last) || e.Timestamp.Sub(deploy.ObservedEnd) > datasource.MaxLokiQueryWindow || e.OutsideTimeWindow || !inWindow(e.Timestamp, log.ObservedStart, log.ObservedEnd) ||
			e.Labels["project"] != scope.ProjectSlug || e.Labels["env"] != scope.Environment || e.Labels["service"] != scope.ServiceSlug || e.Labels["release"] != release.Version ||
			e.Line.Trust != "untrusted_data" || e.Line.Source != "loki" || e.Line.Truncated || e.Line.OriginalBytes != len(e.Line.Content) {
			return mechanismRefinement{}
		}
		last = e.Timestamp
	}
	ids := []string{deploy.ID, diff.ID, log.ID}
	if c.FaultType == ProofFaultConfiguration {
		if slices.Contains(matched, log.ID) && invalidTimeoutChange(diff, entries) {
			return mechanismRefinement{InvalidTimeoutMechanism, uniqueSorted(ids)}
		}
		return mechanismRefinement{}
	}
	if metrics := predicateRegression(items, scope, deploy.ObservedEnd, diff, entries); len(metrics) > 0 {
		return mechanismRefinement{QueryPlanMechanism, uniqueSorted(append(ids, metrics...))}
	}
	return mechanismRefinement{}
}

var releaseLabel = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,127}$`)

// Require a replacement of the same key, not a substring in an unrelated
// edit. Unfamiliar numeric conventions are left to the service's parser.
func invalidTimeoutChange(diff Evidence, entries []loki.Entry) bool {
	var q configurationGitHubQueryParameters
	var change configurationGitHubSummary
	if json.Unmarshal(diff.QueryParameters, &q) != nil || json.Unmarshal(diff.ValueSummary, &change) != nil || !intactGitHubText(change.Diff) ||
		fmt.Sprintf("%x", sha256.Sum256([]byte(change.Diff.Content))) != q.DiffSHA256 {
		return false
	}
	// Both sides must describe the same file. A key removed from one
	// config and added to another is not necessarily a replacement.
	body := change.Diff.Content
	header, _, _ := strings.Cut(body, "\n")
	filename, _, ok := strings.Cut(strings.TrimPrefix(header, "diff --git a/"), " b/")
	if !ok || !supportedConfigurationDiffPath(filename) || header != "diff --git a/"+filename+" b/"+filename ||
		strings.Contains(body, "\ndiff --git ") || strings.Count(body, "\n--- ") != 1 || strings.Count(body, "\n+++ ") != 1 ||
		!strings.Contains(body, "\n--- a/"+filename+"\n+++ b/"+filename+"\n@@ ") {
		return false
	}
	var oldKey, key, oldValue, value string
	for _, line := range strings.Split(change.Diff.Content, "\n") {
		if len(line) < 2 || strings.HasPrefix(line, "--- a/") || strings.HasPrefix(line, "+++ b/") || line[0] != '+' && line[0] != '-' {
			continue
		}
		m := configurationDiffAssignment.FindStringSubmatch(strings.TrimSpace(line[1:]))
		if m == nil {
			return false
		}
		if line[0] == '-' {
			if oldKey != "" {
				return false
			}
			oldKey, oldValue = m[1], m[2]
		} else {
			if key != "" {
				return false
			}
			key, value = m[1], m[2]
		}
	}
	if key != oldKey || !timeoutKey.MatchString(key) || !invalidDurationToken.MatchString(value) {
		return false
	}
	if prior, err := time.ParseDuration(oldValue); err != nil || prior <= 0 {
		return false
	}
	if _, err := time.ParseDuration(value); err == nil {
		return false
	}
	for _, e := range entries {
		m := configurationKeyError.FindStringSubmatch(e.Line.Content)
		if m == nil || !strings.EqualFold(m[2], "invalid value for key") || strings.Trim(m[3], `"'`) != key {
			return false
		}
	}
	return true
}

var timeoutKey = regexp.MustCompile(`(?i)^(?:[a-z0-9_.-]+[_.-])?timeout$`)
var invalidDurationToken = regexp.MustCompile(`^[a-zA-Z][a-zA-Z_-]*$`)
