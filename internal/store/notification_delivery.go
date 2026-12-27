package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Weiki886/relythra/internal/notify"
)

// Only the reporting Worker registers targets. Readers and historical reports
// never create deliveries. The target is an operator-assigned group alias.
func NewReportingPostgres(db *sql.DB, targets []notify.Target) *Postgres {
	return &Postgres{db: db, targets: targets}
}

// The immutable report and the intent to deliver become visible together.
// Never call a provider while the diagnosis transaction is open.
func (repository *Postgres) enqueueNotifications(ctx context.Context, tx *sql.Tx, id string) error {
	for _, target := range repository.targets {
		result, err := tx.ExecContext(ctx, `
 INSERT INTO notifications(report_id,channel,target_ref,idempotency_key,summary,status,message_id,auto_attempt)
 SELECT r.id,$2,$3,r.id::text||':1:1',
   jsonb_build_object('Incident',i.incident_id,'Investigation',i.id,'Severity',inc.severity,
     'Service',s.slug,'Confidence',r.confidence,'Fault',r.rule_report#>>'{candidates,0,fault_type}')::text,
   'PENDING',gen_random_uuid(),1
 FROM reports r
 JOIN investigations i ON i.id=r.investigation_id AND i.status=r.result_status
 JOIN incidents inc ON inc.id=i.incident_id
 JOIN services s ON s.id=i.service_id AND s.project_id=inc.project_id
 WHERE i.id=$1 AND r.rule_report IS NOT NULL`, id, target.Channel, target.Ref)
		if err != nil {
			return errors.New("record notification intent failed")
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return errors.New("notification scope mismatch")
		}
	}
	return nil
}

type NotificationRetry struct {
	Channel string `json:"channel"`
	Version int    `json:"message_version"`
	Attempt int    `json:"attempt"`
}

// RetryNotification compares the last observed attempt and appends one row.
// The unique attempt constraint also fences simultaneous management requests.
func (repository *Postgres) RetryNotification(ctx context.Context, id string, r NotificationRetry, actor, requestID string) error {
	var nextID string
	err := repository.db.QueryRowContext(ctx, `
 WITH queued AS (
 INSERT INTO notifications(report_id,channel,target_ref,message_version,attempt,idempotency_key,
                            summary,status,message_id,auto_attempt)
 SELECT n.report_id,n.channel,n.target_ref,n.message_version,n.attempt+1,
        n.report_id::text||':'||n.message_version::text||':'||(n.attempt+1)::text,
        n.summary,'PENDING',n.message_id,1
 FROM notifications n
 JOIN reports r ON r.id=n.report_id
 JOIN investigations i ON i.id=r.investigation_id AND i.status=r.result_status
 WHERE i.id=$1 AND n.channel=$2 AND n.message_version=$3 AND n.attempt=$4
   AND n.status='FAILED' AND n.message_id IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM notifications newer WHERE newer.report_id=n.report_id
     AND newer.channel=n.channel AND (newer.message_version,newer.attempt)>(n.message_version,n.attempt))
 ON CONFLICT DO NOTHING RETURNING id)
 INSERT INTO audit_events(actor,action,object_type,object_id,result,request_id,occurred_at)
 SELECT $5,'config.changed','notification_retry',id::text,'SUCCEEDED',$6,clock_timestamp()
 FROM queued RETURNING object_id`, id, r.Channel, r.Version, r.Attempt, actor, requestID).Scan(&nextID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return errors.New("queue notification retry failed")
	}
	return nil
}

// An attempt owns its row once. Never hand a timed-out row to a second
// sender: close it as ambiguous and consume one of the bounded attempts.
func (repository *Postgres) ClaimNotification(ctx context.Context, target notify.Target) (notify.Delivery, error) {
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return notify.Delivery{}, err
	}
	defer tx.Rollback()
	var d notify.Delivery
	var content []byte
	var expired bool
	err = tx.QueryRowContext(ctx, `
 SELECT id::text,message_id::text,summary,status='SENDING'
 FROM notifications
 WHERE channel=$1 AND target_ref=$2 AND message_version=1 AND message_id IS NOT NULL
   AND status IN ('PENDING','SENDING') AND (retry_after IS NULL OR retry_after<=clock_timestamp())
 ORDER BY created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`, target.Channel, target.Ref).Scan(&d.ID, &d.Message.ID, &content, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return notify.Delivery{}, nil
	}
	if err != nil {
		return notify.Delivery{}, err
	}
	if expired {
		err = finishDelivery(ctx, tx, d.ID, notify.Result{Code: "lease_expired", Retry: true}, true)
		d = notify.Delivery{}
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE notifications SET status='SENDING',
 retry_after=clock_timestamp()+interval '30 seconds' WHERE id=$1`, d.ID)
		if err == nil && json.Unmarshal(content, &d.Message) != nil {
			err = finishDelivery(ctx, tx, d.ID, notify.Result{Code: "invalid_message"}, false)
			d = notify.Delivery{}
		}
	}
	if err != nil {
		return notify.Delivery{}, err
	}
	if err = tx.Commit(); err != nil {
		return notify.Delivery{}, err
	}
	return d, nil
}

func (repository *Postgres) FinishNotification(ctx context.Context, id string, result notify.Result) error {
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = finishDelivery(ctx, tx, id, result, false); err != nil {
		return err
	}
	return tx.Commit()
}

func finishDelivery(ctx context.Context, tx *sql.Tx, id string, r notify.Result, expired bool) error {
	var attempt int
	err := tx.QueryRowContext(ctx, `
 WITH finished AS (
 UPDATE notifications SET status=CASE WHEN $2 THEN 'SENT' ELSE 'FAILED' END,
 sent_at=CASE WHEN $2 THEN clock_timestamp() END, retry_after=NULL,
 error_code=NULLIF($3,''),external_message_id=NULLIF($4,'')
 WHERE id=$1 AND status='SENDING' AND message_id IS NOT NULL
   AND (retry_after<=clock_timestamp())=$5::boolean
 RETURNING id,auto_attempt),
 audited AS (
 INSERT INTO audit_events(actor,action,object_type,object_id,result,request_id,occurred_at)
 SELECT 'notifier','notification.sent','notification',id::text,
 CASE WHEN $2 THEN 'SUCCEEDED' ELSE 'FAILED' END,id::text,clock_timestamp() FROM finished)
 SELECT auto_attempt FROM finished`, id, r.Sent, r.Code, r.ExternalID, expired).Scan(&attempt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("finish notification: %w", err)
	}
	if r.Sent || !r.Retry || attempt >= 3 {
		return nil
	}
	delay := time.Second << attempt
	if r.Code == "rate_limited" {
		delay *= 15
	}
	_, err = tx.ExecContext(ctx, `
 INSERT INTO notifications(report_id,channel,target_ref,message_version,attempt,idempotency_key,
                           summary,status,message_id,auto_attempt,retry_after)
 SELECT report_id,channel,target_ref,message_version,attempt+1,
 report_id::text||':'||message_version::text||':'||(attempt+1)::text,
 summary,'PENDING',message_id,auto_attempt+1,clock_timestamp()+$2*interval '1 second'
 FROM notifications WHERE id=$1`, id, delay.Seconds())
	return err
}
