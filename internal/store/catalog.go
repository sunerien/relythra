package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
)

// The empty parent selects the project collection. Service operations always
// include their parent, even for a globally unique service ID.
type CatalogEntry struct {
	ID        string    `json:"id"`
	ProjectID string    `json:"project_id,omitempty"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
}

type CatalogPage struct {
	Items     []CatalogEntry `json:"items"`
	NextAfter string         `json:"next_after"`
}

var (
	catalogSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	catalogName = regexp.MustCompile(`^[\pL\pN][\pL\pN ._()（）-]{0,79}$`)
)

func (repo *Postgres) ListCatalog(ctx context.Context, project, after string) (CatalogPage, error) {
	const limit = 100
	if project != "" && !domain.IsID(project) || after != "" && !catalogSlug.MatchString(after) {
		return CatalogPage{}, ErrInvalidInput
	}
	query := `SELECT id::text,slug,name,updated_at FROM projects
        WHERE deleted_at IS NULL AND slug COLLATE "C" > $1 ORDER BY slug COLLATE "C" LIMIT $2`
	args := []any{after, limit + 1}
	if project != "" {
		query = `SELECT s.id::text,s.slug,s.name,s.updated_at FROM services s
        JOIN projects p ON p.id=s.project_id AND p.deleted_at IS NULL
        WHERE p.id=$3 AND s.deleted_at IS NULL AND s.slug COLLATE "C" > $1
        ORDER BY s.slug COLLATE "C" LIMIT $2`
		args = append(args, project)
	}
	rows, err := repo.db.QueryContext(ctx, query, args...)
	if err != nil {
		return CatalogPage{}, err
	}
	defer rows.Close()
	page := CatalogPage{Items: []CatalogEntry{}}
	for rows.Next() {
		if len(page.Items) == limit {
			page.NextAfter = page.Items[limit-1].Slug
			break
		}
		item := CatalogEntry{ProjectID: project}
		if err := rows.Scan(&item.ID, &item.Slug, &item.Name, &item.UpdatedAt); err != nil {
			return CatalogPage{}, err
		}
		// Legacy names may contain arbitrary text. Keep the stable selector.
		if !catalogName.MatchString(item.Name) {
			item.Name = ""
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}

func (repo *Postgres) CreateCatalogEntry(ctx context.Context, project, slug, name string) (CatalogEntry, error) {
	if project != "" && !domain.IsID(project) || !catalogName.MatchString(name) || !catalogSlug.MatchString(slug) {
		return CatalogEntry{}, ErrInvalidInput
	}
	query := `INSERT INTO projects(slug,name) VALUES ($1,$2) RETURNING id::text,updated_at`
	args := []any{slug, name}
	if project != "" {
		query = `INSERT INTO services(slug,name,project_id)
            SELECT $1,$2,id FROM projects WHERE id=$3 AND deleted_at IS NULL FOR SHARE
            RETURNING id::text,updated_at`
		args = append(args, project)
	}
	entry := CatalogEntry{Slug: slug, Name: name, ProjectID: project}
	err := repo.db.QueryRowContext(ctx, query, args...).Scan(&entry.ID, &entry.UpdatedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return CatalogEntry{}, ErrNotFound
	case isUniqueViolation(err):
		return CatalogEntry{}, ErrConflict
	}
	return entry, err
}

// The original touch_updated_at trigger uses now(). Requiring strict advance
// prevents a second writer reusing the same snapshot even within one microsecond.
func (repo *Postgres) RenameCatalogEntry(ctx context.Context, project, id, name string, expected time.Time) (CatalogEntry, error) {
	if project != "" && !domain.IsID(project) || !domain.IsID(id) || !catalogName.MatchString(name) || expected.IsZero() {
		return CatalogEntry{}, ErrInvalidInput
	}
	query := `UPDATE projects SET name=$1
        WHERE id=$2 AND updated_at=$3 AND updated_at < now() AND deleted_at IS NULL RETURNING slug,updated_at`
	args := []any{name, id, expected}
	if project != "" {
		query = `UPDATE services SET name=$1
        WHERE id=$2 AND updated_at=$3 AND updated_at < now() AND deleted_at IS NULL
          AND project_id=$4 AND EXISTS(SELECT 1 FROM projects WHERE id=$4 AND deleted_at IS NULL FOR SHARE)
        RETURNING slug,updated_at`
		args = append(args, project)
	}
	entry := CatalogEntry{ID: id, Name: name, ProjectID: project}
	err := repo.db.QueryRowContext(ctx, query, args...).Scan(&entry.Slug, &entry.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return CatalogEntry{}, ErrConflict
	}
	return entry, err
}

func (repo *Postgres) MappingScopeSlugs(ctx context.Context, project, service, environment string) (string, string, error) {
	if !domain.IsID(project) || !domain.IsID(service) || !environmentPattern.MatchString(environment) {
		return "", "", ErrInvalidInput
	}
	var p, s string
	err := repo.db.QueryRowContext(ctx, `SELECT p.slug,s.slug FROM projects p
        JOIN services s ON s.project_id=p.id
        WHERE p.id=$1 AND s.id=$2 AND p.deleted_at IS NULL AND s.deleted_at IS NULL`, project, service).Scan(&p, &s)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return p, s, err
}
