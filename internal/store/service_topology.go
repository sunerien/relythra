package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/Weiki886/relythra/internal/domain"
)

const (
	maxTopologyServices = 100
	maxTopologyCalls    = 500
)

var ErrTopologyLimit = errors.New("service topology exceeds display limits")

type ServiceTopology struct {
	InvestigationID string            `json:"investigation_id"`
	ProjectID       string            `json:"project_id"`
	ServiceID       string            `json:"service_id"`
	Environment     string            `json:"environment"`
	Services        []TopologyService `json:"services"`
}

type TopologyService struct {
	ID        string   `json:"id"`
	Slug      string   `json:"slug"`
	Complete  bool     `json:"complete"`
	CalleeIDs []string `json:"callee_ids"`
}

// GetServiceTopology reads registration and calls from the same snapshot.
// Only show the root, explicitly registered callers and their active targets.
// An unregistered or partly retired set cannot establish an isolated service.
func (repo *Postgres) GetServiceTopology(ctx context.Context, id string) (ServiceTopology, error) {
	if !domain.IsID(id) {
		return ServiceTopology{}, ErrInvalidInput
	}
	rows, err := repo.db.QueryContext(ctx, `
    WITH scope AS MATERIALIZED (
        SELECT i.id,root.project_id,i.service_id,i.environment
        FROM investigations i
        JOIN incidents inc ON inc.id=i.incident_id AND inc.service_id=i.service_id AND inc.environment=i.environment
        JOIN projects p ON p.id=inc.project_id AND p.deleted_at IS NULL
        JOIN services root ON root.id=i.service_id AND root.project_id=p.id AND root.deleted_at IS NULL
        LEFT JOIN alerts a ON a.id=inc.alert_id AND a.project_id=p.id
        WHERE i.id=$1 AND i.environment ~ '^[a-z0-9][a-z0-9-]{0,31}$'
          AND (inc.alert_id IS NULL OR (a.service_id=i.service_id AND a.environment=i.environment))
    ), callers AS MATERIALIZED (
        SELECT d.* FROM scope
        JOIN service_dependency_sets d USING (project_id,environment)
        JOIN services s ON s.id=d.caller_id AND s.project_id=d.project_id AND s.deleted_at IS NULL
        LIMIT $2
    ), calls AS MATERIALIZED (
        SELECT c.caller_id,t.id AS callee_id,t.slug AS callee_slug
        FROM callers c JOIN service_dependencies e USING (project_id,environment,caller_id)
        LEFT JOIN services t ON t.id=e.callee_id AND t.project_id=c.project_id AND t.deleted_at IS NULL
        LIMIT $3
    ), members AS (
        SELECT service_id FROM scope
        UNION SELECT caller_id FROM callers
        UNION SELECT callee_id FROM calls
    )
    SELECT b.id::text,b.project_id::text,b.service_id::text,b.environment,
           s.id::text,s.slug,c.caller_id IS NOT NULL,e.caller_id IS NOT NULL,e.callee_id::text
    FROM scope b
    JOIN services s ON s.project_id=b.project_id AND s.deleted_at IS NULL
    JOIN members m ON m.service_id=s.id
    LEFT JOIN callers c ON c.caller_id=s.id
    LEFT JOIN calls e ON e.caller_id=s.id
    ORDER BY s.slug COLLATE "C",e.callee_slug COLLATE "C"`, id, maxTopologyServices+1, maxTopologyCalls+1)
	if err != nil {
		return ServiceTopology{}, fmt.Errorf("query service topology: %w", err)
	}
	defer rows.Close()
	var result ServiceTopology
	calls := 0
	for rows.Next() {
		var node TopologyService
		var hasCall bool
		var target *string
		if err := rows.Scan(&result.InvestigationID, &result.ProjectID, &result.ServiceID, &result.Environment,
			&node.ID, &node.Slug, &node.Complete, &hasCall, &target); err != nil {
			return ServiceTopology{}, fmt.Errorf("scan service topology: %w", err)
		}
		if n := len(result.Services); n == 0 || result.Services[n-1].ID != node.ID {
			if n >= maxTopologyServices {
				return ServiceTopology{}, ErrTopologyLimit
			}
			node.CalleeIDs = []string{}
			result.Services = append(result.Services, node)
		}
		if hasCall {
			calls++
			if calls > maxTopologyCalls {
				return ServiceTopology{}, ErrTopologyLimit
			}
			current := &result.Services[len(result.Services)-1]
			if target == nil {
				current.Complete = false
			} else {
				current.CalleeIDs = append(current.CalleeIDs, *target)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return ServiceTopology{}, fmt.Errorf("read service topology: %w", err)
	}
	if len(result.Services) == 0 {
		return ServiceTopology{}, ErrNotFound
	}
	return result, nil
}
