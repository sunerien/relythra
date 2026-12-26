package store

import (
	"context"
	"fmt"

	"github.com/Weiki886/relythra/internal/domain"
)

type EvidenceSummary struct {
	InvestigationID string                 `json:"investigation_id"`
	Sources         []EvidenceSourceCounts `json:"sources"`
}

type EvidenceSourceCounts struct {
	SourceType     string `json:"source_type"`
	Complete       int64  `json:"complete"`
	Partial        int64  `json:"partial"`
	Missing        int64  `json:"missing"`
	Expired        int64  `json:"expired"`
	CollectionGaps int64  `json:"collection_gaps"` // Subset of Missing.
}

// GetEvidenceSummary counts immutable snapshots, not connector attempts.
// The outer join distinguishes an empty investigation from an unknown one
// without a separate existence check or returning individual evidence payloads.
func (repository *Postgres) GetEvidenceSummary(ctx context.Context, id string) (EvidenceSummary, error) {
	if !domain.IsID(id) {
		return EvidenceSummary{}, fmt.Errorf("%w: invalid investigation UUID", ErrInvalidInput)
	}
	rows, err := repository.db.QueryContext(ctx, `
		SELECT i.id::text, COALESCE(e.source_type, ''),
			count(*) FILTER (WHERE e.completeness = 'COMPLETE'),
			count(*) FILTER (WHERE e.completeness = 'PARTIAL'),
			count(*) FILTER (WHERE e.completeness = 'MISSING'),
			count(*) FILTER (WHERE e.completeness = 'EXPIRED'),
			count(*) FILTER (WHERE e.completeness = 'MISSING' AND e.value_summary->>'kind' = 'collection_gap')
		FROM investigations i
		LEFT JOIN evidence e ON e.investigation_id = i.id
		WHERE i.id = $1
		GROUP BY i.id, e.source_type
		ORDER BY e.source_type
	`, id)
	if err != nil {
		return EvidenceSummary{}, fmt.Errorf("query evidence summary: %w", err)
	}
	defer rows.Close()
	summary := EvidenceSummary{Sources: []EvidenceSourceCounts{}}
	for rows.Next() {
		var counts EvidenceSourceCounts
		if err := rows.Scan(&summary.InvestigationID, &counts.SourceType, &counts.Complete, &counts.Partial,
			&counts.Missing, &counts.Expired, &counts.CollectionGaps); err != nil {
			return EvidenceSummary{}, fmt.Errorf("scan evidence summary: %w", err)
		}
		if counts.SourceType != "" {
			summary.Sources = append(summary.Sources, counts)
		}
	}
	if err := rows.Err(); err != nil {
		return EvidenceSummary{}, fmt.Errorf("read evidence summary: %w", err)
	}
	if summary.InvestigationID == "" {
		return EvidenceSummary{}, ErrNotFound
	}
	return summary, nil
}
