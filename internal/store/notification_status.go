package store

import (
	"context"
	"fmt"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

type ReportNotificationStatus struct {
	InvestigationID   string                      `json:"investigation_id"`
	HasMatchingReport bool                        `json:"has_matching_report"`
	Channels          []NotificationChannelStatus `json:"channels"`
}

type NotificationChannelStatus struct {
	Failure        string                    `json:"failure,omitempty"`
	CanRetry       bool                      `json:"can_retry,omitempty"`
	Channel        string                    `json:"channel"`
	MessageVersion int                       `json:"message_version"`
	Attempt        int                       `json:"attempt"`
	Status         domain.NotificationStatus `json:"status"`
	UpdatedAt      time.Time                 `json:"updated_at"`
}

// GetNotificationStatus uses the same report match as ListInvestigations.
// An older message can be retried later, so timestamps do not define precedence.
func (repository *Postgres) GetNotificationStatus(ctx context.Context, id string) (ReportNotificationStatus, error) {
	if !domain.IsID(id) {
		return ReportNotificationStatus{}, fmt.Errorf("%w: invalid investigation UUID", ErrInvalidInput)
	}
	rows, err := repository.db.QueryContext(ctx, `
        SELECT DISTINCT ON (n.channel) i.id::text, r.id IS NOT NULL,
            COALESCE(n.channel, ''), COALESCE(n.message_version, 0), COALESCE(n.attempt, 0),
            COALESCE(n.status, ''), n.updated_at, n.message_id IS NOT NULL AND n.message_version=1 AND n.status='FAILED',
            CASE WHEN n.message_id IS NOT NULL AND n.status='FAILED' AND n.error_code IN
              ('timeout','unavailable','blocked','rate_limited','rejected','invalid_response','invalid_message','lease_expired')
              THEN n.error_code ELSE '' END
        FROM investigations i
        LEFT JOIN reports r ON r.investigation_id = i.id AND r.result_status = i.status
        LEFT JOIN notifications n ON n.report_id = r.id
        WHERE i.id = $1
        ORDER BY n.channel, n.message_version DESC, n.attempt DESC
    `, id)
	if err != nil {
		return ReportNotificationStatus{}, fmt.Errorf("query notification status: %w", err)
	}
	defer rows.Close()
	result := ReportNotificationStatus{Channels: []NotificationChannelStatus{}}
	for rows.Next() {
		var item NotificationChannelStatus
		var updated *time.Time
		if err := rows.Scan(&result.InvestigationID, &result.HasMatchingReport, &item.Channel,
			&item.MessageVersion, &item.Attempt, &item.Status, &updated, &item.CanRetry, &item.Failure); err != nil {
			return ReportNotificationStatus{}, fmt.Errorf("scan notification status: %w", err)
		}
		if updated != nil {
			item.UpdatedAt = updated.UTC()
			result.Channels = append(result.Channels, item)
		}
	}
	if err := rows.Err(); err != nil {
		return ReportNotificationStatus{}, fmt.Errorf("read notification status: %w", err)
	}
	if result.InvestigationID == "" {
		return ReportNotificationStatus{}, ErrNotFound
	}
	return result, nil
}
