package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

type InvestigationActivity struct {
	InvestigationID string         `json:"investigation_id"`
	Status          string         `json:"status"`
	Attempts        int            `json:"attempts"`
	Failure         string         `json:"failure"`
	Calls           []ActivityCall `json:"calls"`
}
type ActivityCall struct {
	ID           string                `json:"id"`
	Tool         string                `json:"tool"`
	Status       string                `json:"status"`
	StartedAt    time.Time             `json:"started_at"`
	DurationMS   *int                  `json:"duration_ms"`
	Failure      string                `json:"failure"`
	Observations []ActivityObservation `json:"observations"`
}
type ActivityObservation struct {
	ID           string `json:"id"`
	Source       string `json:"source"`
	Completeness string `json:"completeness"`
}

// Keep arbitrary provider errors and administrative details off the public DTO.
func activityFailure(code string) string {
	switch code {
	case "", "agent_budget_exhausted", "agent_cancelled", "lease_expired", "audit_unavailable", "diagnosis_failed", "evidence_persist_failed", "mapping_read_failed":
		return code
	}
	for _, kind := range []string{"timeout", "permission_denied", "rate_limited", "network_error", "invalid_response", "secret_unavailable", "request_rejected"} {
		if strings.HasSuffix(code, "_"+kind) {
			return kind
		}
	}
	return "other_failure"
}

// GetInvestigationActivity reads one consistent snapshot. The summary may
// reference deduplicated rows owned by an earlier call. Check membership
// against immutable evidence, never copy arguments, query text or raw JSON.
func (r *Postgres) GetInvestigationActivity(ctx context.Context, id string) (InvestigationActivity, error) {
	if !domain.IsID(id) {
		return InvestigationActivity{}, ErrInvalidInput
	}
	var result InvestigationActivity
	var calls []byte
	err := r.db.QueryRowContext(ctx, `
 SELECT i.id::text,i.status,coalesce(j.attempt_count,0),coalesce(i.error_code,j.last_error_code,''),
 coalesce((
   SELECT jsonb_agg(jsonb_build_object(
     'id',t.id,'tool',t.tool_name,'status',t.status,'started_at',t.started_at,
     'duration_ms',t.duration_ms,'failure',coalesce(t.error_code,''),
     'observations',coalesce((
       SELECT jsonb_agg(jsonb_build_object('id',e.id,'source',e.source_type,'completeness',e.completeness) ORDER BY e.observed_start,e.id)
       FROM evidence e WHERE e.investigation_id=i.id
       AND jsonb_typeof(t.result_summary->'evidence_ids')='array'
       AND (t.result_summary->'evidence_ids') ? e.id::text
     ),'[]'::jsonb)
   ) ORDER BY t.started_at,t.id)
   FROM (SELECT id,tool_name,status,started_at,duration_ms,error_code,result_summary
         FROM tool_calls WHERE investigation_id=i.id AND tool_version='agent-v1'
         AND tool_name IN ('query_metric_template','query_log_template','get_workload_state','get_code_diff')
         ORDER BY started_at,id LIMIT $2) t
 ),'[]'::jsonb)
 FROM investigations i LEFT JOIN investigation_collection_jobs j ON j.investigation_id=i.id
 WHERE i.id=$1`, id, AgentCallLimit).Scan(&result.InvestigationID, &result.Status, &result.Attempts, &result.Failure, &calls)
	if errors.Is(err, sql.ErrNoRows) {
		return InvestigationActivity{}, ErrNotFound
	}
	if err != nil {
		return InvestigationActivity{}, err
	}
	if err := json.Unmarshal(calls, &result.Calls); err != nil {
		return InvestigationActivity{}, errors.New("invalid agent history")
	}
	result.Failure = activityFailure(result.Failure)
	for i := range result.Calls {
		call := &result.Calls[i]
		call.Failure = activityFailure(call.Failure)
	}
	return result, nil
}
