package store

import "context"

type AgentActivity struct {
	Kind, Name, Status string
	Count              int64
}

// Count committed audit rows, including failures finalized by a different
// Worker. The series show a shared rolling window, not per-process counters.
func (r *Postgres) AgentActivity(ctx context.Context) ([]AgentActivity, error) {
	rows, err := r.db.QueryContext(ctx, `
 SELECT 'transition',coalesce(from_status,'NEW'),to_status,count(*) FROM investigation_transition_audits
 WHERE occurred_at>=now()-interval '5 minutes' GROUP BY 2,3
 UNION ALL
 SELECT 'tool',tool_name,status,count(*) FROM tool_calls
 WHERE tool_version='agent-v1' AND completed_at>=now()-interval '5 minutes'
 AND tool_name IN ('query_metric_template','query_log_template','get_workload_state','get_code_diff') GROUP BY 2,3
 UNION ALL
 SELECT 'lease','collection','EXPIRED',count(*) FROM investigation_collection_jobs
 WHERE status='RUNNING' AND locked_until<now()-interval '1 minute'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []AgentActivity
	for rows.Next() {
		var a AgentActivity
		if err := rows.Scan(&a.Kind, &a.Name, &a.Status, &a.Count); err != nil {
			return nil, err
		}
		result = append(result, a)
	}
	return result, rows.Err()
}
