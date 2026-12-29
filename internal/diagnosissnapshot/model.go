package diagnosissnapshot

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/model"
	"github.com/Weiki886/relythra/internal/store"
)

func digest(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// Review never calls the provider during recovery from an already reserved
// VERIFYING step, even if the worker crashed before receiving a response.
func Review(ctx context.Context, result Result, items []store.InvestigationTimelineItem, session model.Session, interrupted bool) Report {
	report := eligibleReport(result, items)
	if len(report.Candidates) == 0 {
		return finishReport(report, items, store.RecoveryGapVersion)
	}
	input, reason := project(report, items)
	raw, err := json.Marshal(input)
	if err != nil {
		reason = "invalid_context"
	}
	req := model.NewRequest(session.Model, raw)
	var proposals []diagnosis.Proposal
	if reason == "" {
		if interrupted {
			reason = "interrupted"
		} else {
			proposals, reason = session.Generate(ctx, req)
		}
	}
	return finishReport(rank(report, req, input.Options, proposals, reason), items, store.RecoveryGapVersion)
}

// Reconstruct the entire decision from the immutable evidence and bounded
// proposals. Fail closed if a saved error, version or binding is unknown.
func rebuild(result Result, items []store.InvestigationTimelineItem, saved *diagnosis.ModelReview, gapVersion string) Report {
	report := eligibleReport(result, items)
	if saved == nil {
		return finishReport(report, items, gapVersion)
	}
	if len(report.Candidates) == 0 || !model.ValidName(saved.Model) {
		return Report{}
	}
	input, reason := project(report, items)
	raw, err := json.Marshal(input)
	if err != nil {
		reason = "invalid_context"
	}
	req := model.NewRequest(saved.Model, raw)
	switch input.Version {
	case model.PreviousVersion:
		req = model.PreviousRequest(saved.Model, raw)
	case model.LegacyVersion:
		req = model.LegacyRequest(saved.Model, raw)
	}
	if saved.Status == "degraded" && reason == "" {
		if len(saved.Reasons) != 1 {
			return Report{}
		}
		switch saved.Reasons[0] {
		case "unavailable", "timeout", "rate_limited", "invalid_output", "invalid_reference", "output_budget", "time_budget", "interrupted", "unsafe_input":
			reason = saved.Reasons[0]
		case "input_budget":
			if len(raw) <= model.MaxInput {
				return Report{}
			}
			reason = "input_budget"
		default:
			return Report{}
		}
	}
	if len(saved.Proposals) > 3 || reason == "" && len(raw) > model.MaxInput {
		return Report{}
	}
	return finishReport(rank(report, req, input.Options, saved.Proposals, reason), items, gapVersion)
}

func rank(report Report, request model.Request, options []option, proposals []diagnosis.Proposal, reason string) Report {
	version := promptVersion(report)
	review := &diagnosis.ModelReview{Provider: model.Provider, Model: request.Model, PromptVersion: version, Temperature: request.Temperature,
		MaxTokens: request.MaxTokens, InputSHA256: digest(request), Status: "accepted", Reasons: []string{}, Proposals: []diagnosis.Proposal{}}
	report.ModelReview = review
	scores := map[*diagnosis.ProofEvaluation]int{}
	if reason == "" {
		for _, p := range proposals {
			if p.Option < 1 || p.Option > len(options) || !options[p.Option-1].matches(p) {
				reason = "invalid_reference"
				break
			}
			candidate := report.Candidates[p.Option-1]
			if confidenceOrder(p.Confidence) < confidenceOrder(candidate.Confidence) {
				review.Reasons = append(review.Reasons, "confidence_capped")
			}
			if previous, ok := scores[candidate.Proof]; ok {
				review.Reasons = append(review.Reasons, "duplicate_merged")
				scores[candidate.Proof] = max(previous, p.Score)
			} else {
				scores[candidate.Proof] = p.Score
			}
			review.Proposals = append(review.Proposals, p)
		}
	}
	switch {
	case reason != "":
		review.Status = "degraded"
		review.Proposals = []diagnosis.Proposal{}
		review.Reasons = []string{reason}
		report.Summary = "Model advice was unavailable or rejected. Only deterministic hypotheses are shown."
	case len(proposals) == 0:
		review.Status = "abstained"
	default:
		slices.Sort(review.Reasons)
		review.Reasons = slices.Compact(review.Reasons)
		slices.SortStableFunc(report.Candidates, func(a, b ReportCandidate) int {
			return cmp.Or(cmp.Compare(confidenceOrder(a.Confidence), confidenceOrder(b.Confidence)), cmp.Compare(scores[b.Proof], scores[a.Proof]))
		})
	}
	review.OutputSHA256 = digest(review)
	return report
}

func (o option) matches(p diagnosis.Proposal) bool {
	switch p.Confidence {
	case diagnosis.ConfidenceLow, diagnosis.ConfidenceMedium, diagnosis.ConfidenceHigh:
	default:
		return false
	}
	return p.Score >= 0 && p.Score <= 100 && p.Entity == o.Entity && p.FaultType == o.FaultType && p.Mechanism == o.Mechanism &&
		p.Impact == o.Impact && p.Trigger == o.Trigger && p.Counter != nil && slices.Equal(sortedIDs(p.Support), o.Support) && slices.Equal(sortedIDs(p.Counter), o.Counter)
}
