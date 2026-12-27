package worker

import (
	"context"
	"errors"
	"fmt"
	"time"

	runtimeconnector "github.com/Weiki886/relythra/internal/connector/runtime"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/evidence"
	"github.com/Weiki886/relythra/internal/store"
)

// Each entry is one fixed connector operation. Runtime is one bounded
// composite observation. GitHub is one read per linked deployment.
type toolSpec struct {
	name    string
	timeout time.Duration
}

var registeredTools = map[datasource.SourceType]toolSpec{
	datasource.SourcePrometheus: {"query_metric_template", 15 * time.Second},
	datasource.SourceLoki:       {"query_log_template", 15 * time.Second},
	datasource.SourceRuntime:    {"get_workload_state", 90 * time.Second},
	datasource.SourceGitHub:     {"get_code_diff", 80 * time.Second},
}

// No free-form arguments, model, tokens or paid tools are admitted in v1.
type toolRequest struct {
	source             datasource.SourceType
	template           datasource.Template
	deployment         store.DeploymentEvent
	tokens, costMicros int64
}

func (r *toolRequest) allowed() bool {
	if r.tokens != 0 || r.costMicros != 0 {
		return false
	}
	switch r.source {
	case datasource.SourcePrometheus, datasource.SourceLoki:
		ts, issues := datasource.ResolveTemplates(r.source, []string{r.template.ID})
		if len(issues) != 0 || len(ts) != 1 || ts[0].ID != r.template.ID || ts[0].Version != r.template.Version || r.template.Source != r.source || r.deployment.ID != "" {
			return false
		}
		r.template = ts[0] // Only the registry supplies parameter and result schemas.
		return true
	case datasource.SourceRuntime:
		return r.template.ID == "" && r.deployment.ID == ""
	case datasource.SourceGitHub:
		return r.template.ID == "" && domain.IsID(r.deployment.ID) && commitSHAValid(r.deployment.CommitSHA)
	}
	return false
}

func (p *CollectionProcessor) Process(parent context.Context, job store.InvestigationCollectionJob) error {
	if p == nil || parent == nil || job.ID == "" || job.InvestigationID == "" || job.LeaseToken == "" || job.AttemptCount < 1 {
		return errors.New("collection task claim is invalid")
	}
	remaining, err := p.repository.RenewCollection(parent, job, collectionLease)
	if err != nil {
		if parent.Err() != nil {
			return p.fail(parent, job, "agent_cancelled")
		}
		return errCollectionLeaseLost
	}
	if remaining <= 0 {
		return p.fail(parent, job, "agent_budget_exhausted")
	}
	ctx, stop := context.WithTimeout(store.WithAgentClaim(parent, job), remaining)
	defer stop()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(collectionLease / 3)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				renew, finish := context.WithTimeout(ctx, collectionLease/4)
				left, err := p.repository.RenewCollection(renew, job, collectionLease)
				finish()
				if err != nil {
					cancel(errCollectionLeaseLost)
					return
				}
				if left <= 0 {
					cancel(store.ErrAgentBudget)
					return
				}
			}
		}
	}()
	err = p.process(ctx, job)
	cause := context.Cause(ctx)
	cancel(nil)
	<-done
	if err == nil {
		return nil
	}
	switch cause {
	case errCollectionLeaseLost:
		return errCollectionLeaseLost
	case context.DeadlineExceeded, store.ErrAgentBudget:
		return p.fail(parent, job, "agent_budget_exhausted")
	case nil:
		return err
	default:
		return p.fail(parent, job, "agent_cancelled")
	}
}

func (p *CollectionProcessor) fail(ctx context.Context, job store.InvestigationCollectionJob, code string) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := p.repository.FailCollection(cleanup, job, code); err != nil {
		return errCollectionRetryFailed
	}
	return fmt.Errorf("collection stopped: %s", code)
}

func retryable(code string) bool {
	_, kind := domain.ClassifyAgentFailure(code)
	return kind == domain.FailureTransient
}

func persistenceFailure(err error) *collectionFailure {
	switch {
	case errors.Is(err, store.ErrAgentBudget):
		return &collectionFailure{code: "agent_budget_exhausted"}
	case errors.Is(err, evidence.ErrInvalidInput), errors.Is(err, store.ErrInvalidInput):
		return &collectionFailure{code: "invalid_tool_result"}
	default:
		return &collectionFailure{code: "evidence_persist_failed"}
	}
}

// Resolve authority before dispatch. A missing mapping is a local evidence
// gap, never a permission to run an unregistered or partial query bundle.
func (p *CollectionProcessor) collect(ctx context.Context, job store.InvestigationCollectionJob, inv store.InvestigationContext, mappings []store.DataSourceMapping, start, end time.Time) error {
	var pending *collectionFailure
	hasMetrics := false
	for _, m := range mappings {
		if m.SourceType == datasource.SourceGrafana {
			continue
		}
		spec, known := registeredTools[m.SourceType]
		if !known {
			return p.fail(ctx, job, "mapping_source_unsupported")
		}
		if m.SourceType == datasource.SourcePrometheus {
			hasMetrics = true
		}
		if (m.SourceType == datasource.SourceRuntime && p.runtimeConnector == nil) ||
			(m.SourceType == datasource.SourceLoki && p.lokiConnector == nil) ||
			(m.SourceType == datasource.SourceGitHub && p.githubConnector == nil) {
			if err := p.persistUnsupportedGaps(ctx, job, inv, m, start, end); err != nil {
				return p.retry(ctx, job, persistenceFailure(err).code)
			}
			continue
		}
		var requests []toolRequest
		args := store.ToolArguments{MappingID: m.ID, MappingVersion: m.Version, Start: start, End: end}
		switch m.SourceType {
		case datasource.SourcePrometheus, datasource.SourceLoki:
			for _, t := range m.Templates {
				requests = append(requests, toolRequest{source: m.SourceType, template: t})
			}
			if len(requests) == 0 {
				requests = append(requests, toolRequest{source: m.SourceType})
			}
			if m.SourceType == datasource.SourceLoki {
				args.Start = maxStart(start, end, datasource.MaxLokiQueryWindow)
			} else {
				// Match the Prometheus connector's wire precision at both boundaries.
				args.Start = start.Round(time.Millisecond)
				args.End = end.Round(time.Millisecond)
			}
		case datasource.SourceRuntime:
			args.Start = maxStart(start, end, runtimeconnector.MaxQueryWindow).Round(time.Millisecond)
			args.End = end.Round(time.Millisecond)
			for _, d := range mappings {
				if d.SourceType == datasource.SourcePrometheus || d.SourceType == datasource.SourceLoki {
					if !domain.IsID(d.ID) || d.Version < 1 {
						return p.fail(ctx, job, "invalid_dependency")
					}
					args.Dependencies = append(args.Dependencies, fmt.Sprintf("%s:%s:%d", d.SourceType, d.ID, d.Version))
				}
			}
			requests = []toolRequest{{source: m.SourceType}}
		case datasource.SourceGitHub:
			if !hasTemplateBundle(m.Templates, m.SourceType, githubBundleTemplates) {
				if err := p.persistGitHubGaps(ctx, job, inv, start, end, evidence.CollectionFailureRequestRejected); err != nil {
					return p.retry(ctx, job, persistenceFailure(err).code)
				}
				continue
			}
			events, err := p.repository.ListInvestigationDeploymentCandidates(ctx, inv.InvestigationID)
			if err != nil {
				return p.retry(ctx, job, "deployment_candidate_read_failed")
			}
			if len(events) == 0 || len(events) > collectionGitHubCandidates {
				reason := evidence.CollectionFailureMissingRevision
				if len(events) > collectionGitHubCandidates {
					reason = evidence.CollectionFailureResultLimit
					events = events[:collectionGitHubCandidates]
				}
				if err := p.persistGitHubGaps(ctx, job, inv, start, end, reason); err != nil {
					return p.retry(ctx, job, persistenceFailure(err).code)
				}
			}
			for _, event := range events {
				if !commitSHAValid(event.CommitSHA) || !domain.IsID(event.ID) {
					if err := p.persistGitHubGaps(ctx, job, inv, start, end, evidence.CollectionFailureMissingRevision); err != nil {
						return p.retry(ctx, job, persistenceFailure(err).code)
					}
					continue
				}
				requests = append(requests, toolRequest{source: m.SourceType, deployment: event})
			}
		}
		for _, req := range requests {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failure := p.invoke(ctx, job, inv, m, mappings, req, spec, args, start, end)
			if failure == nil {
				continue
			}
			if !retryable(failure.code) || failure.code == "audit_unavailable" || failure.code == "evidence_persist_failed" || failure.code == "gap_persist_failed" {
				return p.retry(ctx, job, failure.code)
			}
			if pending == nil || failure.retryAfter > pending.retryAfter {
				pending = failure
			}
			if failure.retryAfter > 0 {
				break
			}
		}
	}
	if !hasMetrics {
		if err := p.persistMissingPrometheusGap(ctx, job, inv, start, end); err != nil {
			return p.retry(ctx, job, persistenceFailure(err).code)
		}
	}
	// Only transient connector failures reach here. On the last claim
	// analyze the durable evidence (including the gaps) instead of losing
	// the whole report to a permanently unavailable source.
	if pending != nil && job.AttemptCount < store.CollectionJobMaxAttempts {
		return p.retryAfter(ctx, job, pending.code, pending.retryAfter)
	}
	return nil
}

func maxStart(start, end time.Time, window time.Duration) time.Time {
	if end.Sub(start) > window {
		return end.Add(-window)
	}
	return start
}

func (p *CollectionProcessor) invoke(ctx context.Context, job store.InvestigationCollectionJob, inv store.InvestigationContext, m store.DataSourceMapping, mappings []store.DataSourceMapping, r toolRequest, spec toolSpec, args store.ToolArguments, start, end time.Time) *collectionFailure {
	allowed := r.allowed()
	if allowed {
		args.Template = r.template.ID
		args.DeploymentID = r.deployment.ID
	}
	id, err := p.repository.StartAgentTool(ctx, spec.name, args)
	if errors.Is(err, store.ErrAgentBudget) {
		return &collectionFailure{code: "agent_budget_exhausted"}
	}
	if errors.Is(err, store.ErrInvalidInput) {
		return &collectionFailure{code: "invalid_tool_arguments"}
	}
	if err != nil {
		return &collectionFailure{code: "audit_unavailable"}
	}
	if id == "" {
		return nil
	}
	call, cancel := context.WithTimeout(store.WithAgentTool(ctx, id), spec.timeout)
	defer cancel()
	if !allowed {
		if ts, issues := datasource.ResolveTemplates(r.source, []string{r.template.ID}); len(issues) == 0 && len(ts) == 1 {
			if gapErr := p.persistGap(call, job, inv, string(r.source), ts[0].ID, ts[0].Version, evidence.CollectionFailureRequestRejected, start, end); gapErr != nil {
				return persistenceFailure(gapErr)
			}
		}
		err = &collectionFailure{code: "invalid_tool_arguments"}
	} else {
		switch r.source {
		case datasource.SourcePrometheus:
			err = p.collectPrometheus(call, job, inv, m, r.template, args.Start, args.End)
		case datasource.SourceLoki:
			err = p.collectLoki(call, job, inv, m, r.template, start, end)
		case datasource.SourceRuntime:
			err = p.collectRuntime(call, job, inv, m, mappings, start, end)
		case datasource.SourceGitHub:
			err = p.collectGitHub(call, job, inv, m, r.deployment, start, end)
		}
	}
	var failure *collectionFailure
	if err != nil && !errors.As(err, &failure) {
		failure = persistenceFailure(err)
	}
	if ctx.Err() != nil {
		// The claim owner seals cancellation, not the individual tool.
		return &collectionFailure{code: "tool_timeout"}
	}
	// A deadline racing a successful commit or an already recorded
	// connector failure must not overwrite that result or cause a replay.
	if call.Err() != nil && failure != nil && (failure.code == "gap_persist_failed" ||
		failure.code == "evidence_persist_failed" || failure.code == "runtime_collection_cancelled") {
		failure = &collectionFailure{code: "tool_timeout"}
		// The interrupted persistence used the expired child context. Retry
		// only the gap write under the still-live parent lease.
		gapCtx := store.WithAgentTool(ctx, id)
		switch r.source {
		case datasource.SourceGitHub:
			err = p.persistGitHubGaps(gapCtx, job, inv, start, end, evidence.CollectionFailureTimeout)
		case datasource.SourceRuntime:
			err = p.persistRuntimeGaps(gapCtx, job, inv, m, start, end, evidence.CollectionFailureTimeout)
		default:
			err = p.persistGap(gapCtx, job, inv, string(r.source), r.template.ID, r.template.Version, evidence.CollectionFailureTimeout, args.Start, args.End)
		}
		if err != nil {
			return persistenceFailure(err)
		}
	}
	code := ""
	if failure != nil {
		code = failure.code
		// FailCollection closes permanent failures and the investigation in
		// one transaction. A crash cannot leave a rejected call ready to retry.
		if !retryable(code) {
			return failure
		}
	}
	if err := p.repository.EndAgentTool(ctx, id, code); err != nil {
		if errors.Is(err, store.ErrAgentBudget) {
			return &collectionFailure{code: "agent_budget_exhausted"}
		}
		if errors.Is(err, store.ErrInvalidInput) {
			return &collectionFailure{code: "invalid_tool_result"}
		}
		return &collectionFailure{code: "audit_unavailable"}
	}
	return failure
}
