package store

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

type InvestigationListFilter struct {
	Status, Severity, Service, Before string
	Limit                             int
}

var investigationServiceSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func (f InvestigationListFilter) Valid() bool {
	switch f.Severity {
	case "", "INFO", "WARNING", "ERROR", "CRITICAL", "UNKNOWN":
	default:
		return false
	}
	return f.Limit >= 1 && f.Limit <= 50 &&
		(f.Status == "" || domain.InvestigationStatus(f.Status).Valid()) &&
		(f.Service == "" || investigationServiceSlug.MatchString(f.Service)) &&
		(f.Before == "" || domain.IsID(f.Before))
}

type InvestigationListItem struct {
	InvestigationID          string                     `json:"investigation_id"`
	ProjectSlug              string                     `json:"project_slug"`
	ServiceSlug              *string                    `json:"service_slug"`
	Environment              *string                    `json:"environment"`
	Status                   domain.InvestigationStatus `json:"status"`
	Severity                 string                     `json:"severity"`
	StartedAt                time.Time                  `json:"started_at"`
	DurationMS               *int64                     `json:"duration_ms"`
	DeploymentCandidateCount int                        `json:"deployment_candidate_count"`
	ReportConfidence         *string                    `json:"report_confidence"`
}

type InvestigationPage struct {
	Items      []InvestigationListItem `json:"items"`
	Limit      int                     `json:"limit"`
	NextBefore string                  `json:"next_before,omitempty"`
}

func (repository *Postgres) ListInvestigations(ctx context.Context, f InvestigationListFilter) (InvestigationPage, error) {
	if !f.Valid() {
		return InvestigationPage{}, fmt.Errorf("%w: invalid investigation list filter", ErrInvalidInput)
	}
	// Resolve the cursor independently of mutable filters. Only consistent
	// registrations can match a service filter or expose service details.
	rows, err := repository.db.QueryContext(ctx, `
  SELECT i.id::text,p.slug,s.slug,
    CASE WHEN s.id IS NOT NULL AND i.environment ~ '^[a-z0-9][a-z0-9-]{0,31}$' THEN i.environment END,
    i.status,inc.severity,i.started_at,
    CASE WHEN COALESCE(i.completed_at,statement_timestamp())>=i.started_at
      THEN floor(extract(epoch FROM (COALESCE(i.completed_at,statement_timestamp())-i.started_at))*1000)::bigint END,
    coalesce(cardinality(dm.selected_ids),
      (SELECT count(*) FROM deployment_candidates dc WHERE dc.incident_id=inc.id AND dc.project_id=inc.project_id)),
    r.confidence
  FROM investigations i
  JOIN incidents inc ON inc.id=i.incident_id
  JOIN projects p ON p.id=inc.project_id
  LEFT JOIN investigation_deployment_matches dm ON dm.investigation_id=i.id
  LEFT JOIN alerts a ON a.id=inc.alert_id AND a.project_id=inc.project_id
  LEFT JOIN services s ON s.id=i.service_id AND s.project_id=inc.project_id
    AND i.service_id=inc.service_id AND i.environment IS NOT DISTINCT FROM inc.environment
    AND (inc.alert_id IS NULL OR (a.id IS NOT NULL AND a.service_id=i.service_id
      AND a.environment IS NOT DISTINCT FROM i.environment))
  LEFT JOIN reports r ON r.investigation_id=i.id AND r.result_status=i.status
  WHERE ($1='' OR i.status=$1) AND ($2='' OR inc.severity=$2) AND ($3='' OR s.slug=$3)
    AND ($4::text='' OR (i.started_at,i.id)<(
      SELECT prior.started_at,prior.id FROM investigations prior WHERE prior.id=NULLIF($4::text,'')::uuid))
  ORDER BY i.started_at DESC,i.id DESC
  LIMIT $5
 `, f.Status, f.Severity, f.Service, f.Before, f.Limit+1)
	if err != nil {
		return InvestigationPage{}, fmt.Errorf("list investigations: %w", err)
	}
	defer rows.Close()
	page := InvestigationPage{Items: make([]InvestigationListItem, 0, f.Limit), Limit: f.Limit}
	for rows.Next() {
		if len(page.Items) == f.Limit {
			page.NextBefore = page.Items[f.Limit-1].InvestigationID
			break
		}
		var item InvestigationListItem
		if err := rows.Scan(&item.InvestigationID, &item.ProjectSlug, &item.ServiceSlug, &item.Environment,
			&item.Status, &item.Severity, &item.StartedAt, &item.DurationMS, &item.DeploymentCandidateCount, &item.ReportConfidence); err != nil {
			return InvestigationPage{}, fmt.Errorf("scan investigation list: %w", err)
		}
		page.Items = append(page.Items, item)
	}
	if err := rows.Err(); err != nil {
		return InvestigationPage{}, fmt.Errorf("read investigation list: %w", err)
	}
	return page, nil
}
