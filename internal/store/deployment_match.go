package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

// DeploymentMatch counts distinct deployment events, not evidence revisions.
type DeploymentMatch struct {
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Total     int       `json:"total"`
	Selected  int       `json:"selected"`
	Truncated bool      `json:"truncated"`
}

// WithDeploymentWindow returns a configured copy without changing other users of the pool.
func (r Postgres) WithDeploymentWindow(window domain.DeploymentWindow) *Postgres {
	r.deploymentWindow = window
	return &r
}

// An incident may retain links from earlier attempts or mappings. Older
// investigations without a saved selection keep the original link semantics.
const currentDeploymentSelection = `
 AND NOT EXISTS (
   SELECT 1 FROM investigation_deployment_matches m
   WHERE m.investigation_id=investigation.id AND NOT (deployment.id=ANY(m.selected_ids))
 )`

// Count and select from the same database snapshot. Retain only the first
// 100 IDs, including when a fresh match replaces an earlier selection.
func (r *Postgres) linkGrafanaDeploymentsTx(ctx context.Context, tx *sql.Tx, projectID, incidentID, investigationID, serviceID, environment string, startsAt time.Time) (*DeploymentMatch, error) {
	w := r.deploymentWindow
	if w == (domain.DeploymentWindow{}) {
		w = domain.DefaultDeploymentWindow()
	}
	if !w.Valid() {
		return nil, ErrInvalidInput
	}
	match := &DeploymentMatch{Start: startsAt.UTC().Add(-w.Lookback), End: startsAt.UTC().Add(w.Lookahead)}
	err := tx.QueryRowContext(ctx, `
 WITH selected AS (
   SELECT id, started_at, count(*) OVER () AS total
   FROM deployment_events
   WHERE project_id=$1 AND service_id=$2 AND environment=$3
     AND started_at <= $5 AND COALESCE(finished_at,started_at) >= $4
   ORDER BY started_at DESC, id LIMIT 100
 ), linked AS (
   INSERT INTO deployment_candidates(project_id,incident_id,deployment_event_id,match_status,match_reason)
   SELECT $1,$6,id,CASE WHEN total>1 THEN 'AMBIGUOUS' ELSE 'MATCHED' END,
          'Grafana alert overlaps bounded deployment window'
   FROM selected
   ON CONFLICT (incident_id,deployment_event_id) DO UPDATE
   SET match_status=EXCLUDED.match_status, match_reason=EXCLUDED.match_reason
 )
 INSERT INTO investigation_deployment_matches(investigation_id,window_start,window_end,match_total,selected_ids)
 SELECT $7,$4,$5,coalesce(max(total),0),coalesce(array_agg(id ORDER BY started_at DESC,id),'{}'::uuid[])
 FROM selected
 ON CONFLICT (investigation_id) DO UPDATE
 SET window_start=EXCLUDED.window_start, window_end=EXCLUDED.window_end,
     match_total=EXCLUDED.match_total, selected_ids=EXCLUDED.selected_ids
 RETURNING match_total,cardinality(selected_ids)`, projectID, serviceID, environment, match.Start, match.End, incidentID, investigationID).Scan(&match.Total, &match.Selected)
	if err != nil {
		return nil, err
	}
	match.Truncated = match.Total > match.Selected
	return match, nil
}

func readDeploymentMatch(ctx context.Context, tx *sql.Tx, id string) (*DeploymentMatch, error) {
	var m DeploymentMatch
	err := tx.QueryRowContext(ctx, `SELECT window_start,window_end,match_total,cardinality(selected_ids)
 FROM investigation_deployment_matches WHERE investigation_id=$1`, id).Scan(&m.Start, &m.End, &m.Total, &m.Selected)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.Start, m.End = m.Start.UTC(), m.End.UTC()
	m.Truncated = m.Total > m.Selected
	return &m, nil
}
