package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/domain"
)

const GitHubCandidateLimit = 4

// Save the plan before invoking tools. Re-entering analysis must not move
// the window forward, and hard failures may never generate a report.
func (r *Postgres) RecordObservationPlan(ctx context.Context, plan diagnosis.ObservationPlan) error {
	job, ok := ctx.Value(agentClaimKey{}).(InvestigationCollectionJob)
	if !ok || !plan.Start.Before(plan.End) {
		return ErrInvalidInput
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = guardAgent(ctx, tx, job.InvestigationID); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE investigation_collection_jobs j SET observation_plan=$2::jsonb
 FROM investigations i WHERE j.id=$1 AND i.id=j.investigation_id AND i.status='COLLECTING'`, job.ID, raw)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	return commitGuarded(ctx, tx, job.InvestigationID)
}

// Use the timeline's repeatable-read snapshot, independently of its paging.
// A successful call can contain only gaps. Require the actual linked snapshot
// for this deployment and revision, including deduplicated evidence.
func readDeploymentCoverage(ctx context.Context, tx *sql.Tx, id string, match *DeploymentMatch) (*diagnosis.DeploymentCoverage, error) {
	var raw []byte
	var failure string
	err := tx.QueryRowContext(ctx, `SELECT observation_plan,CASE WHEN status='FAILED' THEN coalesce(last_error_code,'') ELSE '' END
 FROM investigation_collection_jobs WHERE investigation_id=$1`, id).Scan(&raw, &failure)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if raw == nil && (match == nil || failure == "") {
		return nil, nil
	}
	coverage := &diagnosis.DeploymentCoverage{Candidates: []diagnosis.DeploymentCheck{}}
	if raw != nil {
		if err = json.Unmarshal(raw, &coverage.Observation); err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, `
 WITH selected AS (
 SELECT deployment.id,deployment.commit_sha,deployment.started_at,count(*) OVER() AS total
 `+investigationDeploymentScope+`
 ORDER BY deployment.started_at,deployment.id LIMIT 100
 ), calls AS (
 SELECT status,arguments->>'deployment_id' AS deployment_id,started_at,id,error_code,result_summary
 FROM tool_calls WHERE investigation_id=$1 AND tool_version='agent-v1' AND tool_name='get_code_diff'
 ORDER BY started_at DESC,id DESC LIMIT $2
 )
 SELECT d.id::text,d.total,coalesce(d.commit_sha ~ '^[a-fA-F0-9]{40}$',false),
 coalesce(t.status,''),coalesce(t.error_code,''),coalesce(e.id::text,''),coalesce(e.completeness,''),
 coalesce(e.value_summary->>'reason_code','')
 FROM selected d
 LEFT JOIN LATERAL (SELECT * FROM calls WHERE deployment_id=d.id::text ORDER BY started_at DESC,id DESC LIMIT 1) t ON true
 LEFT JOIN LATERAL (
 SELECT id,completeness,value_summary FROM evidence
 WHERE investigation_id=$1 AND source_type='GITHUB' AND (t.result_summary->'evidence_ids') ? id::text
 AND ((completeness IN ('COMPLETE','PARTIAL') AND query_parameters->>'deployment_event_id'=d.id::text AND lower(query_parameters->>'commit_sha')=lower(d.commit_sha))
 OR (completeness='MISSING' AND value_summary->>'kind'='collection_gap'))
 ORDER BY id LIMIT 1
 ) e ON true
 ORDER BY d.started_at,d.id`, id, AgentCallLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var total int
	var rateLimited bool
	for rows.Next() {
		var check diagnosis.DeploymentCheck
		var status, code, completeness, gap string
		var valid bool
		if err := rows.Scan(&check.DeploymentID, &total, &valid, &status, &code, &check.EvidenceID, &completeness, &gap); err != nil {
			return nil, err
		}
		check.Status = "unexamined"
		switch status {
		case "SUCCEEDED":
			check.Status = "failed"
			switch completeness {
			case "COMPLETE":
				check.Status, check.Reason = "verified", "complete_evidence"
			case "PARTIAL":
				check.Reason = "partial_evidence"
			default:
				check.Reason = "missing_evidence"
				if gap == "result_limit" || gap == "request_rejected" {
					check.Reason = gap
				}
			}
		case "FAILED":
			check.Status = "failed"
			check.Reason, _ = domain.ClassifyAgentFailure(code)
			if check.Reason == "" {
				check.Reason = "other_failure"
			}
			rateLimited = rateLimited || check.Reason == "rate_limited"
		case "STARTED":
			check.Reason = "in_progress"
		default:
			switch {
			case failure != "":
				check.Reason, _ = domain.ClassifyAgentFailure(failure)
			case coverage.Observation != nil && coverage.Observation.GitHubSkip != "":
				check.Reason = coverage.Observation.GitHubSkip
			case len(coverage.Candidates) >= GitHubCandidateLimit:
				check.Reason = "candidate_limit"
			case !valid:
				check.Reason = "missing_revision"
			case rateLimited:
				check.Reason = "rate_limited"
			default:
				check.Reason = "not_started"
			}
		}
		coverage.Candidates = append(coverage.Candidates, check)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if match != nil {
		total = max(total, match.Total)
	}
	coverage.Omitted = max(0, total-len(coverage.Candidates))
	return coverage, nil
}
