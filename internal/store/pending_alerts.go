package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/security/audit"
	"github.com/Weiki886/relythra/internal/security/redact"
)

// Never expose the original labels, annotations, summary, payload or source URL.
type PendingAlert struct {
	AlertID         string    `json:"alert_id"`
	IncidentID      string    `json:"incident_id"`
	ProjectID       string    `json:"project_id"`
	Project         string    `json:"project"`
	Version         int64     `json:"version"`
	StartsAt        time.Time `json:"starts_at"`
	Severity        string    `json:"severity"`
	AlertName       string    `json:"alert_name"`
	ServiceHint     string    `json:"service_hint"`
	EnvironmentHint string    `json:"environment_hint"`
}

type PendingAlertPage struct {
	Items     []PendingAlert `json:"items"`
	NextAfter string         `json:"next_after"`
}

// Both paths use the same definition of eligible. Having a delivery excludes
// unrelated alerts. A prior investigation requires the existing recovery flow.
const pendingFrom = ` FROM alerts a
 JOIN incidents i ON i.alert_id=a.id AND i.project_id=a.project_id
 JOIN projects p ON p.id=a.project_id
 WHERE p.deleted_at IS NULL AND a.status='FIRING' AND a.ends_at IS NULL
 AND i.status='OPEN' AND i.ended_at IS NULL
 AND a.service_id IS NULL AND a.environment IS NULL
 AND i.service_id IS NULL AND i.environment IS NULL
 AND EXISTS(SELECT 1 FROM alert_deliveries d WHERE d.alert_id=a.id)
 AND NOT EXISTS(SELECT 1 FROM investigations inv WHERE inv.incident_id=i.id)`

var alertNameHint = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func (r *Postgres) ListPendingAlerts(ctx context.Context, after string) (PendingAlertPage, error) {
	const limit = 50
	if after != "" && !domain.IsID(after) {
		return PendingAlertPage{}, ErrInvalidInput
	}
	rows, err := r.db.QueryContext(ctx, `SELECT a.id,i.id,p.id,p.slug,a.event_version,a.starts_at,a.severity,
 COALESCE(a.labels->>'alertname',''),COALESCE(a.labels->>'service',''),COALESCE(a.labels->>'env','')`+pendingFrom+
		` AND a.id>COALESCE(NULLIF($1,'')::uuid,'00000000-0000-0000-0000-000000000000'::uuid)
 ORDER BY a.id LIMIT $2`, after, limit+1)
	if err != nil {
		return PendingAlertPage{}, err
	}
	defer rows.Close()
	page := PendingAlertPage{Items: []PendingAlert{}}
	for rows.Next() {
		if len(page.Items) == limit {
			page.NextAfter = page.Items[limit-1].AlertID
			break
		}
		var item PendingAlert
		if err := rows.Scan(&item.AlertID, &item.IncidentID, &item.ProjectID, &item.Project, &item.Version, &item.StartsAt, &item.Severity, &item.AlertName, &item.ServiceHint, &item.EnvironmentHint); err != nil {
			return PendingAlertPage{}, err
		}
		if !alertNameHint.MatchString(item.AlertName) {
			item.AlertName = ""
		}
		if !catalogSlug.MatchString(item.ServiceHint) {
			item.ServiceHint = ""
		}
		if !validGrafanaEnvironment(item.EnvironmentHint) {
			item.EnvironmentHint = ""
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}

type PendingMapping struct {
	IncidentID      string `json:"incident_id"`
	ExpectedVersion int64  `json:"expected_version"`
	ServiceID       string `json:"service_id"`
	Environment     string `json:"environment"`
}

type pendingConfirmation struct {
	incidentID, actor, request string
}

func (r *Postgres) ConfirmPendingAlert(ctx context.Context, id string, input PendingMapping, actor, request string, filter *redact.Filter) (GrafanaAlertResult, error) {
	if !domain.IsID(input.IncidentID) || !validRequestID(request) || actor == "" {
		return GrafanaAlertResult{}, ErrInvalidInput
	}
	guard := &pendingConfirmation{input.IncidentID, actor, request}
	return r.remapGrafanaAlert(ctx, id, input.ExpectedVersion, input.ServiceID, input.Environment, filter, guard)
}

// Called only after acquiring the canonical alert row lock shared with webhook
// redeliveries and legacy remaps. Use a new statement to see committed changes.
func (c pendingConfirmation) lockIncident(ctx context.Context, tx *sql.Tx, alertID string) error {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT i.id`+pendingFrom+` AND a.id=$1 AND i.id=$2 FOR UPDATE OF i FOR SHARE OF p`, alertID, c.incidentID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	return err
}

func (c pendingConfirmation) record(ctx context.Context, tx *sql.Tx, filter *redact.Filter, result GrafanaAlertResult) error {
	if result.IncidentID != c.incidentID || !domain.IsID(result.InvestigationID) {
		return ErrConflict
	}
	_, err := audit.RecordTx(ctx, tx, filter, audit.Event{
		Actor: c.actor, RequestID: c.request, Action: audit.ActionAlertMappingChanged, Result: audit.ResultSucceeded,
		ObjectType: "pending_alert", ObjectID: result.Alert.ID, OccurredAt: time.Now().UTC(),
		Parameters: map[string]any{
			"incident_id": c.incidentID, "investigation_id": result.InvestigationID,
			"service_id": result.Alert.ServiceID, "version": result.Alert.EventVersion,
		},
	})
	return err
}
