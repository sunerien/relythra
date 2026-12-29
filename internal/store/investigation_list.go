package store

import (
	"context"
	"fmt"
	"regexp"
	"strings"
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

// LatestDeployment describes the most recent successful completion within
// this investigation's candidates. A tied time never picks a version by ID.
type LatestDeployment struct {
	State      string     `json:"state"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Version    string     `json:"version,omitempty"`
}

var deploymentListVersion = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,255}$`)

func latestDeployment(count int, truncated bool, at *time.Time, version *string, tied bool) LatestDeployment {
	switch {
	case truncated:
		return LatestDeployment{State: "incomplete"}
	case count == 0:
		return LatestDeployment{State: "missing"}
	case at == nil:
		return LatestDeployment{State: "unconfirmed"}
	}
	utc := at.UTC()
	if tied {
		return LatestDeployment{State: "tied", FinishedAt: &utc}
	}
	result := LatestDeployment{State: "confirmed", FinishedAt: &utc}
	if version != nil && deploymentListVersion.MatchString(*version) && !strings.EqualFold(*version, "unknown") {
		result.Version = *version
	}
	return result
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
	LatestDeployment         LatestDeployment           `json:"latest_deployment"`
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
  WITH page AS MATERIALIZED (
    SELECT i.id,inc.id AS incident_id,inc.project_id,p.slug AS project,s.id AS service_id,s.slug AS service,
      CASE WHEN s.id IS NOT NULL AND i.environment ~ '^[a-z0-9][a-z0-9-]{0,31}$' THEN i.environment END AS environment,
      i.status,inc.severity,i.started_at,
      CASE WHEN COALESCE(i.completed_at,statement_timestamp())>=i.started_at
        THEN floor(extract(epoch FROM (COALESCE(i.completed_at,statement_timestamp())-i.started_at))*1000)::bigint END AS duration_ms,
      dm.selected_ids,dm.match_total,
      coalesce(cardinality(dm.selected_ids),
        (SELECT count(*) FROM deployment_candidates dc WHERE dc.incident_id=inc.id AND dc.project_id=inc.project_id)) AS candidates,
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
  )
  SELECT p.id::text,p.project,p.service,p.environment,p.status,p.severity,p.started_at,p.duration_ms,
    p.candidates,p.confidence,coalesce(p.match_total>p.candidates,p.candidates>100),
    latest.finished_at,latest.version,coalesce(latest.tied,false)
  FROM page p
  LEFT JOIN LATERAL (
    -- The newest two valid events suffice to distinguish a unique maximum
    -- from any number of simultaneous completions. Never fall back to an
    -- older version when the most recent one cannot be displayed.
    SELECT finished_at,version,count(*) OVER (PARTITION BY finished_at)>1 AS tied
    FROM (
      SELECT d.finished_at,CASE WHEN octet_length(d.version)<=256 THEN d.version END AS version
      FROM deployment_candidates dc
      JOIN deployment_events d ON d.id=dc.deployment_event_id AND d.project_id=dc.project_id
      WHERE dc.incident_id=p.incident_id AND dc.project_id=p.project_id
        AND dc.match_status IN ('MATCHED','AMBIGUOUS')
        AND (p.selected_ids IS NULL OR d.id=ANY(p.selected_ids))
        AND d.service_id=p.service_id AND d.environment=p.environment
        AND d.status='SUCCEEDED' AND d.source_consistency='MATCHED' AND d.source_conflicts='[]'::jsonb
        AND d.finished_at BETWEEN TIMESTAMPTZ '0001-01-01 00:00:00+00' AND statement_timestamp()
        AND coalesce(p.match_total,p.candidates) BETWEEN 1 AND 100
      ORDER BY d.finished_at DESC,d.id LIMIT 2
    ) recent
    ORDER BY finished_at DESC LIMIT 1
  ) latest ON true
  ORDER BY p.started_at DESC,p.id DESC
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
		var finished *time.Time
		var version *string
		var truncated, tied bool
		if err := rows.Scan(&item.InvestigationID, &item.ProjectSlug, &item.ServiceSlug, &item.Environment,
			&item.Status, &item.Severity, &item.StartedAt, &item.DurationMS, &item.DeploymentCandidateCount, &item.ReportConfidence,
			&truncated, &finished, &version, &tied); err != nil {
			return InvestigationPage{}, fmt.Errorf("scan investigation list: %w", err)
		}
		item.LatestDeployment = latestDeployment(item.DeploymentCandidateCount, truncated, finished, version, tied)
		page.Items = append(page.Items, item)
	}
	if err := rows.Err(); err != nil {
		return InvestigationPage{}, fmt.Errorf("read investigation list: %w", err)
	}
	return page, nil
}
