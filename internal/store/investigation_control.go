package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/security/redact"
)

type InvestigationControl struct {
	Action  string `json:"action"`
	Version int64  `json:"version"`
}

// Both the activity view and the locked command use this policy. A retry
// starts a new attempt using current registered ownership, never client input.
// A completed analysis can contain only raw signals. In that case require
// the sealed final report itself to have no supported hypothesis.
const availableControl = `CASE
 WHEN j.status IN ('RUNNING','PENDING') AND i.completed_at IS NULL THEN 'cancel'
 WHEN j.status IN ('FAILED','COMPLETED') AND (
   i.status IN ('FAILED','INSUFFICIENT_EVIDENCE')
   OR (i.status='COMPLETED' AND j.status='COMPLETED' AND j.diagnosis_snapshot IS NOT NULL
       AND EXISTS (
         SELECT 1 FROM reports r WHERE r.investigation_id=i.id
         AND r.result_status='COMPLETED' AND r.confidence='INCONCLUSIVE'
         AND r.rule_report->>'status'='INCONCLUSIVE' AND r.rule_report->'candidates'='[]'::jsonb
       ))
 )
 AND NOT EXISTS (SELECT 1 FROM investigations newer WHERE newer.incident_id=i.incident_id AND newer.attempt>i.attempt)
 AND EXISTS (
 SELECT 1 FROM incidents inc JOIN alerts a ON a.id=inc.alert_id AND a.project_id=inc.project_id
 JOIN projects p ON p.id=inc.project_id AND p.deleted_at IS NULL
 JOIN services s ON s.id=inc.service_id AND s.project_id=inc.project_id AND s.deleted_at IS NULL
 WHERE inc.id=i.incident_id AND inc.status IN ('OPEN','INVESTIGATING') AND inc.ended_at IS NULL
 AND a.status='FIRING' AND a.ends_at IS NULL AND a.service_id=i.service_id AND inc.service_id=i.service_id
 AND a.environment=i.environment AND inc.environment=i.environment
 ) THEN 'retry' ELSE '' END`

func (r *Postgres) ControlInvestigation(ctx context.Context, id string, input InvestigationControl, actor, request string, filter *redact.Filter) (string, error) {
	if !domain.IsID(id) || input.Version < 1 || (input.Action != "cancel" && input.Action != "retry") || filter == nil || !validRequestID(request) {
		return "", ErrInvalidInput
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var alert, project, incident, service, environment string
	var startsAt time.Time
	if input.Action == "retry" {
		// Serialize with ingestion/remapping and other retries. Re-read the
		// latest attempt in a new statement after acquiring the alert lock.
		err = tx.QueryRowContext(ctx, `SELECT a.id::text,a.project_id::text,inc.id::text,coalesce(a.service_id::text,''),coalesce(a.environment,''),a.starts_at FROM alerts a JOIN incidents inc ON inc.alert_id=a.id
 JOIN investigations i ON i.incident_id=inc.id WHERE i.id=$1 FOR UPDATE OF a`, id).Scan(&alert, &project, &incident, &service, &environment, &startsAt)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrConflict
		}
		if err != nil {
			return "", err
		}
	}
	var job string
	err = tx.QueryRowContext(ctx, `SELECT id::text FROM investigation_collection_jobs WHERE investigation_id=$1 FOR UPDATE`, id).Scan(&job)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrConflict
	}
	if err != nil {
		return "", err
	}
	var action string
	err = tx.QueryRowContext(ctx, `SELECT `+availableControl+` FROM investigations i JOIN investigation_collection_jobs j ON j.investigation_id=i.id
 WHERE i.id=$1 AND i.version=$2 FOR UPDATE OF i`, id, input.Version).Scan(&action)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrConflict
	}
	if err != nil {
		return "", err
	}
	if action != input.Action {
		return "", ErrConflict
	}
	target := id
	if action == "cancel" {
		if _, err = tx.ExecContext(ctx, `UPDATE investigation_collection_jobs SET status='FAILED',last_error_code='agent_cancelled',locked_until=NULL,lease_token=NULL WHERE id=$1`, job); err != nil {
			return "", err
		}
		if err = closeInterruptedCalls(ctx, tx, id, "agent_cancelled"); err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE investigations SET status='FAILED',version=version+1,error_code='agent_cancelled',completed_at=clock_timestamp() WHERE id=$1`, id); err != nil {
			return "", err
		}
	} else {
		err = tx.QueryRowContext(ctx, `INSERT INTO investigations(incident_id,service_id,environment,attempt)
 SELECT incident_id,service_id,environment,attempt+1 FROM investigations WHERE id=$1
 ON CONFLICT (incident_id,attempt) DO NOTHING RETURNING id::text`, id).Scan(&target)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrConflict
		}
		if err != nil {
			return "", err
		}
		now := time.Now().UTC()
		if _, _, err = persistGrafanaAlertEvidenceTx(ctx, tx, alert, GrafanaAlertEvidenceContext{InvestigationID: target, CollectedAt: now}, filter); err != nil {
			return "", err
		}
		if _, err = r.linkGrafanaDeploymentsTx(ctx, tx, project, incident, target, service, environment, startsAt); err != nil {
			return "", err
		}
		if err = persistGrafanaDeploymentCandidateEvidenceTx(ctx, tx, target, now, filter); err != nil {
			return "", err
		}
		if err = enqueueInvestigationCollectionJobTx(ctx, tx, target); err != nil {
			return "", err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_events(actor,action,object_type,object_id,result,request_id,parameters,occurred_at)
 VALUES($1,'config.changed',$2,$3,'SUCCEEDED',$4,jsonb_build_object('source_investigation',$5::text),clock_timestamp())`, actor, "investigation_"+action, target, request, id); err != nil {
		return "", err
	}
	return target, tx.Commit()
}
