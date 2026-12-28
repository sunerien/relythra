package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

const (
	collectionJobMaxBatchSize  = 100
	collectionJobMaxLease      = time.Hour
	collectionJobMaxRetryDelay = 24 * time.Hour
	CollectionJobMaxAttempts   = 5
)

var collectionJobErrorCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// InvestigationCollectionJob is an in-memory claim. LeaseToken is a bearer
// capability and must never be logged or exposed by an API.
type InvestigationCollectionJob struct {
	ID              string
	InvestigationID string
	AttemptCount    int
	LeaseToken      string
}

// ClaimInvestigationCollectionJobs claims a bounded batch without waiting for
// rows held by other consumers. Expired leases are reclaimable; attempts are
// incremented at claim time, so process crashes count toward the retry limit.
func (repository *Postgres) ClaimInvestigationCollectionJobs(
	ctx context.Context,
	limit int,
	lease time.Duration,
) ([]InvestigationCollectionJob, error) {
	if limit < 1 || limit > collectionJobMaxBatchSize || lease < time.Microsecond || lease > collectionJobMaxLease {
		return nil, ErrInvalidInput
	}
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin collection job claim: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `
		WITH exhausted AS (
			SELECT id
			FROM investigation_collection_jobs
			WHERE status='RUNNING' AND locked_until <= now()
            AND (attempt_count >= $1 OR EXISTS (
               -- The Worker died between committing evidence and sealing the call.
               -- Preserve that evidence and fail rather than collecting it twice.
               SELECT 1 FROM tool_calls t
               WHERE t.investigation_id=investigation_collection_jobs.investigation_id
                 AND t.tool_version='agent-v1' AND t.status='STARTED' AND t.raw_reference IS NOT NULL
            ))
			ORDER BY locked_until, created_at, id
			FOR UPDATE SKIP LOCKED
			LIMIT $2
		), failed AS (
			UPDATE investigation_collection_jobs jobs
			SET status='FAILED', locked_until=NULL, lease_token=NULL, last_error_code='lease_expired'
			FROM exhausted
			WHERE jobs.id=exhausted.id
			RETURNING jobs.investigation_id::text
		)
		SELECT investigation_id FROM failed
	`, CollectionJobMaxAttempts, collectionJobMaxBatchSize)
	if err != nil {
		return nil, fmt.Errorf("fail exhausted collection job leases: %w", err)
	}
	var exhaustedInvestigationIDs []string
	for rows.Next() {
		var investigationID string
		if err := rows.Scan(&investigationID); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan exhausted investigation lease: %w", err)
		}
		exhaustedInvestigationIDs = append(exhaustedInvestigationIDs, investigationID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("read exhausted investigation leases: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close exhausted investigation leases: %w", err)
	}
	for _, investigationID := range exhaustedInvestigationIDs {
		if err := closeInterruptedCalls(ctx, tx, investigationID, "lease_expired"); err != nil {
			return nil, err
		}
		var status string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM investigations WHERE id=$1 FOR UPDATE`, investigationID).Scan(&status); err != nil {
			return nil, fmt.Errorf("lock exhausted investigation: %w", err)
		}
		investigation := domain.Investigation{Status: domain.InvestigationStatus(status)}
		if investigation.Status == domain.InvestigationCompleted || investigation.Status == domain.InvestigationInsufficientEvidence || investigation.Status == domain.InvestigationFailed {
			continue
		}
		if err := investigation.Transition(domain.InvestigationFailed); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidTransition, err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE investigations SET status='FAILED', version=version+1, error_code='lease_expired', completed_at=now(), updated_at=now() WHERE id=$1
		`, investigationID); err != nil {
			return nil, fmt.Errorf("fail exhausted investigation: %w", err)
		}
	}

	rows, err = tx.QueryContext(ctx, `
		WITH candidates AS (
			SELECT id
			FROM investigation_collection_jobs
			WHERE attempt_count < $3
			  AND ((status='PENDING' AND available_at <= now())
			    OR (status='RUNNING' AND locked_until <= now() AND NOT EXISTS (
                    SELECT 1 FROM tool_calls t
                    WHERE t.investigation_id=investigation_collection_jobs.investigation_id
                      AND t.tool_version='agent-v1' AND t.status='STARTED' AND t.raw_reference IS NOT NULL
                )))
			ORDER BY available_at, created_at, id
			FOR UPDATE SKIP LOCKED
			LIMIT $1
		)
		UPDATE investigation_collection_jobs jobs
		SET status='RUNNING', attempt_count=jobs.attempt_count+1,
			available_at=now(), locked_until=now()+($2::bigint * interval '1 microsecond'),
			agent_deadline=coalesce(agent_deadline, clock_timestamp()+interval '15 minutes'), lease_token=gen_random_uuid(),
			last_error_code=CASE WHEN jobs.status='RUNNING' THEN 'lease_expired' ELSE jobs.last_error_code END
		FROM candidates
		WHERE jobs.id=candidates.id
		RETURNING jobs.id::text, jobs.investigation_id::text, jobs.attempt_count, jobs.lease_token::text
	`, limit, lease.Microseconds(), CollectionJobMaxAttempts)
	if err != nil {
		return nil, fmt.Errorf("claim investigation collection jobs: %w", err)
	}
	jobs := make([]InvestigationCollectionJob, 0, limit)
	for rows.Next() {
		var job InvestigationCollectionJob
		if err := rows.Scan(&job.ID, &job.InvestigationID, &job.AttemptCount, &job.LeaseToken); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan claimed investigation collection job: %w", err)
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("read claimed investigation collection jobs: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close claimed investigation collection jobs: %w", err)
	}
	for _, job := range jobs {
		if job.AttemptCount > 1 {
			if err := closeInterruptedCalls(ctx, tx, job.InvestigationID, "lease_expired"); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit investigation collection job claim: %w", err)
	}
	return jobs, nil
}

// CompleteInvestigationCollectionJob completes only the active claim identified
// by leaseToken. A false result means the token was stale or the row is terminal.
func (repository *Postgres) CompleteInvestigationCollectionJob(
	ctx context.Context,
	jobID string,
	leaseToken string,
) (bool, error) {
	if !domain.IsID(jobID) || !domain.IsID(leaseToken) {
		return false, ErrInvalidInput
	}
	result, err := repository.db.ExecContext(ctx, `
		UPDATE investigation_collection_jobs
		SET status='COMPLETED', locked_until=NULL, lease_token=NULL, last_error_code=NULL
		WHERE id=$1 AND status='RUNNING' AND lease_token=$2 AND locked_until > now()
	`, jobID, leaseToken)
	if err != nil {
		return false, fmt.Errorf("complete investigation collection job: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("read completed collection job result: %w", err)
	}
	return changed == 1, nil
}

// FinishInvestigationCollectionJob commits the final Investigation state, diagnosis inputs and
// collection lease together, so a crash cannot leave one complete without the other.
func (repository *Postgres) FinishInvestigationCollectionJob(
	ctx context.Context,
	jobID string,
	leaseToken string,
	expectedVersion int64,
	terminalStatus domain.InvestigationStatus,
	snapshot *CollectionDiagnosis,
) (bool, error) {
	if !domain.IsID(jobID) || !domain.IsID(leaseToken) || expectedVersion < 1 || !snapshot.validFor(terminalStatus) {
		return false, ErrInvalidInput
	}
	var encoded []byte
	if snapshot != nil {
		if snapshot.Report == nil {
			return false, ErrInvalidInput
		}
		var err error
		// All writers seal the projection version, including non-Worker
		// callers that construct a diagnosis directly.
		manifest := *snapshot
		manifest.GapVersion = RecoveryGapVersion
		manifest.HypothesisVersion = snapshot.Report.HypothesisVersion
		encoded, err = json.Marshal(&manifest)
		if err != nil {
			return false, fmt.Errorf("encode collection diagnosis: %w", err)
		}
	}
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin investigation completion: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var investigationID string
	err = tx.QueryRowContext(ctx, `
		SELECT investigation_id::text
		FROM investigation_collection_jobs
		WHERE id=$1 AND status='RUNNING' AND lease_token=$2 AND locked_until > now()
		FOR UPDATE
	`, jobID, leaseToken).Scan(&investigationID)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock active investigation collection job: %w", err)
	}
	if snapshot != nil && snapshot.InvestigationID != investigationID {
		return false, ErrInvalidInput
	}
	var currentStatus string
	var currentVersion int64
	if err := tx.QueryRowContext(ctx, `
		SELECT status, version FROM investigations WHERE id=$1 FOR UPDATE
	`, investigationID).Scan(&currentStatus, &currentVersion); err != nil {
		return false, fmt.Errorf("lock investigation for completion: %w", err)
	}
	if currentVersion != expectedVersion {
		return false, fmt.Errorf("%w: investigation version is %d, expected %d", ErrConflict, currentVersion, expectedVersion)
	}
	investigation := domain.Investigation{Status: domain.InvestigationStatus(currentStatus)}
	if err := investigation.Transition(terminalStatus); err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalidTransition, err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE investigations SET status=$2, version=version+1, completed_at=now(), updated_at=now() WHERE id=$1
	`, investigationID, terminalStatus); err != nil {
		return false, fmt.Errorf("persist terminal investigation status: %w", err)
	}
	if snapshot != nil {
		if err := insertRuleReport(ctx, tx, jobID, snapshot, terminalStatus); err != nil {
			return false, err
		}
		if err := repository.enqueueNotifications(ctx, tx, investigationID); err != nil {
			return false, err
		}
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE investigation_collection_jobs
		SET status='COMPLETED', locked_until=NULL, lease_token=NULL, last_error_code=NULL, diagnosis_snapshot=$3::jsonb
		WHERE id=$1 AND status='RUNNING' AND lease_token=$2 AND locked_until > clock_timestamp()
          AND agent_deadline > clock_timestamp()
          AND NOT EXISTS (
            SELECT 1 FROM tool_calls
            WHERE investigation_id=investigation_collection_jobs.investigation_id
              AND tool_version='agent-v1' AND status='STARTED'
          )
	`, jobID, leaseToken, encoded)
	if err != nil {
		return false, fmt.Errorf("complete investigation collection job: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("count completed investigation collection jobs: %w", err)
	}
	if changed != 1 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit investigation completion: %w", err)
	}
	return true, nil
}

// RetryInvestigationCollectionJob stores only a stable error code. A retry is
// scheduled with a caller-provided bounded delay; exhausted attempts become
// terminal and cannot be resurrected by a late Worker.
func (repository *Postgres) RetryInvestigationCollectionJob(
	ctx context.Context,
	jobID string,
	leaseToken string,
	errorCode string,
	delay time.Duration,
) (bool, error) {
	return repository.reschedule(ctx, jobID, leaseToken, errorCode, delay, false)
}

func (repository *Postgres) FailCollection(ctx context.Context, job InvestigationCollectionJob, code string) error {
	_, err := repository.reschedule(ctx, job.ID, job.LeaseToken, code, 0, true)
	return err
}

func (repository *Postgres) reschedule(ctx context.Context, jobID, leaseToken, errorCode string, delay time.Duration, stop bool) (bool, error) {
	if !domain.IsID(jobID) || !domain.IsID(leaseToken) || !collectionJobErrorCodePattern.MatchString(errorCode) || delay < 0 || (delay > 0 && delay < time.Microsecond) || delay > collectionJobMaxRetryDelay {
		return false, ErrInvalidInput
	}
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin investigation collection retry: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var investigationID, status string
	err = tx.QueryRowContext(ctx, `
		UPDATE investigation_collection_jobs
		SET status=CASE WHEN $6 OR attempt_count >= $4 THEN 'FAILED' ELSE 'PENDING' END,
			available_at=CASE WHEN $6 OR attempt_count >= $4 THEN available_at ELSE now()+($5::bigint * interval '1 microsecond') END,
			locked_until=NULL, lease_token=NULL, last_error_code=$3
		WHERE id=$1 AND status='RUNNING' AND lease_token=$2 AND locked_until > clock_timestamp()
		RETURNING investigation_id::text, status
	`, jobID, leaseToken, errorCode, CollectionJobMaxAttempts, delay.Microseconds(), stop).Scan(&investigationID, &status)
	if err == sql.ErrNoRows {
		if stop {
			return false, ErrConflict
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reschedule investigation collection job: %w", err)
	}
	if err := closeInterruptedCalls(ctx, tx, investigationID, errorCode); err != nil {
		return false, err
	}
	if status == "FAILED" {
		var currentStatus string
		var version int64
		if err := tx.QueryRowContext(ctx, `SELECT status, version FROM investigations WHERE id=$1 FOR UPDATE`, investigationID).Scan(&currentStatus, &version); err != nil {
			return false, fmt.Errorf("lock exhausted investigation: %w", err)
		}
		investigation := domain.Investigation{Status: domain.InvestigationStatus(currentStatus)}
		if err := investigation.Transition(domain.InvestigationFailed); err != nil {
			return false, fmt.Errorf("%w: %v", ErrInvalidTransition, err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE investigations SET status='FAILED', version=$2, error_code=$3, completed_at=now(), updated_at=now() WHERE id=$1
		`, investigationID, version+1, errorCode); err != nil {
			return false, fmt.Errorf("fail exhausted investigation: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit investigation collection retry: %w", err)
	}
	return status == "FAILED", nil
}
