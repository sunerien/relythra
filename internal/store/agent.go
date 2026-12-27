package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

var ErrAgentBudget = errors.New("agent budget exhausted")

const (
	AgentCallLimit     = 40
	AgentEvidenceLimit = 100
)

// Agent arguments have no place for endpoints, credentials or free-form queries.
type ToolArguments struct {
	MappingID      string    `json:"mapping_id"`
	MappingVersion int       `json:"mapping_version"`
	Template       string    `json:"template,omitempty"`
	DeploymentID   string    `json:"deployment_id,omitempty"`
	Dependencies   []string  `json:"dependencies,omitempty"`
	Start          time.Time `json:"start"`
	End            time.Time `json:"end"`
}

type agentClaimKey struct{}
type agentToolKey struct{}

func WithAgentClaim(ctx context.Context, job InvestigationCollectionJob) context.Context {
	return context.WithValue(ctx, agentClaimKey{}, job)
}

func WithAgentTool(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, agentToolKey{}, id)
}

// Always lock in job -> investigation -> evidence order. Ordinary API and
// ingestion writes have no Worker claim and retain their own authorization.
func guardAgent(ctx context.Context, tx *sql.Tx, id string) error {
	job, ok := ctx.Value(agentClaimKey{}).(InvestigationCollectionJob)
	if !ok {
		return nil
	}
	if id != job.InvestigationID {
		return ErrConflict
	}
	var active bool
	err := tx.QueryRowContext(ctx, `SELECT agent_deadline>clock_timestamp() FROM investigation_collection_jobs
 WHERE id=$1 AND investigation_id=$2 AND status='RUNNING' AND lease_token=$3 AND locked_until>clock_timestamp() FOR UPDATE`, job.ID, id, job.LeaseToken).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if !active {
		return ErrAgentBudget
	}
	return nil
}

// Recheck after waiting for other rows. Even a transaction holding the
// job lock can outlive the lease while waiting on an investigation.
func commitGuarded(ctx context.Context, tx *sql.Tx, id string) error {
	if err := guardAgent(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

// The database clock owns both the lease and the non-renewable total budget.
func (r *Postgres) RenewCollection(ctx context.Context, job InvestigationCollectionJob, lease time.Duration) (time.Duration, error) {
	if lease < time.Microsecond || lease > collectionJobMaxLease {
		return 0, ErrInvalidInput
	}
	var remaining int64
	err := r.db.QueryRowContext(ctx, `UPDATE investigation_collection_jobs
 SET locked_until=clock_timestamp()+$4::bigint * interval '1 microsecond'
 WHERE id=$1 AND investigation_id=$2 AND lease_token=$3 AND status='RUNNING' AND locked_until>clock_timestamp()
 RETURNING (extract(epoch FROM agent_deadline-clock_timestamp())*1000000)::bigint`, job.ID, job.InvestigationID, job.LeaseToken, lease.Microseconds()).Scan(&remaining)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrConflict
	}
	return time.Duration(remaining) * time.Microsecond, err
}

// A committed STARTED record always precedes I/O. Successful mapped reads
// are checkpoints. A different deployment or mapping is a distinct read.
func (r *Postgres) StartAgentTool(ctx context.Context, name string, args ToolArguments) (string, error) {
	job, ok := ctx.Value(agentClaimKey{}).(InvestigationCollectionJob)
	if !ok || !domain.IsID(args.MappingID) || args.MappingVersion < 1 || !args.Start.Before(args.End) || args.End.Sub(args.Start) > 6*time.Hour {
		return "", ErrInvalidInput
	}
	data, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = guardAgent(ctx, tx, job.InvestigationID); err != nil {
		return "", err
	}
	var count int
	var done, running bool
	err = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE status='SUCCEEDED' AND tool_name=$2
 AND (arguments - 'start' - 'end')=($3::jsonb - 'start' - 'end'))>0,
 count(*) FILTER (WHERE status='STARTED')>0 FROM tool_calls WHERE investigation_id=$1 AND tool_version='agent-v1'`, job.InvestigationID, name, data).Scan(&count, &done, &running)
	if err != nil {
		return "", err
	}
	if running {
		return "", ErrConflict
	}
	if done {
		return "", nil
	}
	if count >= AgentCallLimit {
		return "", ErrAgentBudget
	}
	var id string
	err = tx.QueryRowContext(ctx, `INSERT INTO tool_calls(investigation_id,tool_name,tool_version,arguments,started_at)
 SELECT id,$2,'agent-v1',$3::jsonb,clock_timestamp() FROM investigations WHERE id=$1 AND status='COLLECTING' RETURNING id::text`, job.InvestigationID, name, data).Scan(&id)
	if err != nil {
		return "", err
	}
	return id, commitGuarded(ctx, tx, job.InvestigationID)
}

const finishCalls = `UPDATE tool_calls SET status=CASE WHEN $2::text='' THEN 'SUCCEEDED' ELSE 'FAILED' END,
 error_code=NULLIF($2,''), completed_at=clock_timestamp(),
 duration_ms=least(2147483647,greatest(0,extract(epoch FROM clock_timestamp()-started_at)*1000))::integer
 WHERE investigation_id=$1 AND tool_version='agent-v1' AND status='STARTED'`

func closeInterruptedCalls(ctx context.Context, tx *sql.Tx, id, code string) error {
	_, err := tx.ExecContext(ctx, finishCalls, id, code)
	return err
}

func (r *Postgres) EndAgentTool(ctx context.Context, id, code string) error {
	job, ok := ctx.Value(agentClaimKey{}).(InvestigationCollectionJob)
	if !ok || (code != "" && !collectionJobErrorCodePattern.MatchString(code)) {
		return ErrInvalidInput
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = guardAgent(ctx, tx, job.InvestigationID); err != nil {
		return err
	}
	var closed string
	err = tx.QueryRowContext(ctx, finishCalls+` AND id=$3 AND ($2<>'' OR raw_reference IS NOT NULL) RETURNING id::text`, job.InvestigationID, code, id).Scan(&closed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidInput
	}
	if err != nil {
		return err
	}
	return commitGuarded(ctx, tx, job.InvestigationID)
}
