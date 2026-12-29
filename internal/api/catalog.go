package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/store"
)

type CatalogRepository interface {
	ListCatalog(context.Context, string, string) (store.CatalogPage, error)
	CreateCatalogEntry(context.Context, string, string, string) (store.CatalogEntry, error)
	RenameCatalogEntry(context.Context, string, string, string, time.Time) (store.CatalogEntry, error)
	MappingScopeSlugs(context.Context, string, string, string) (string, string, error)
}

const (
	projectsPath = "/api/v1/projects"
	servicesPath = projectsPath + "/{project}/services"
	entrySuffix  = "/{id}"
)

func catalogObject(r *http.Request) string {
	switch r.Pattern {
	case projectsPath, projectsPath + entrySuffix:
		return "project"
	case servicesPath, servicesPath + entrySuffix:
		return "service"
	}
	return ""
}

func (h *handler) manageCatalog(w http.ResponseWriter, r *http.Request) {
	if !h.authorizeManagement(w, r) {
		return
	}
	h.withManagementAudit(w, r, func(w http.ResponseWriter, r *http.Request) {
		// Confirming an alert needs only the local service directory. Keep
		// all configuration endpoints gated by the outbound policy as before.
		if h.catalog == nil || (h.mappings == nil && (r.Pattern != servicesPath || r.Method != http.MethodGet)) {
			writeError(w, r, 503, "management_unavailable", "project configuration is unavailable")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		project := r.PathValue("project")
		if catalogObject(r) == "service" && !domain.IsID(project) {
			writeError(w, r, 400, "invalid_request", "invalid project ID")
			return
		}
		id := r.PathValue("id")
		if id == "" && r.Method == http.MethodGet {
			h.listCatalog(w, r.WithContext(ctx), project)
			return
		}
		if id == "" && r.Method != http.MethodPost {
			writeMethodNotAllowed(w, r, http.MethodGet, http.MethodPost)
			return
		}
		if id != "" && r.Method != http.MethodPut {
			writeMethodNotAllowed(w, r, http.MethodPut)
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeError(w, r, 400, "invalid_request", "unexpected query")
			return
		}
		var entry store.CatalogEntry
		var err error
		status := http.StatusCreated
		if id == "" {
			var body struct {
				Slug string `json:"slug"`
				Name string `json:"name"`
			}
			if !decodeStrictJSON(w, r, &body, false) || !h.requirePublicText(w, r, body.Name, body.Slug) {
				return
			}
			entry, err = h.catalog.CreateCatalogEntry(ctx, project, body.Slug, strings.TrimSpace(body.Name))
		} else {
			var body struct {
				Expected time.Time `json:"expected_updated_at"`
				Name     string    `json:"name"`
			}
			if !decodeStrictJSON(w, r, &body, false) || !h.requirePublicText(w, r, body.Name) {
				return
			}
			status = http.StatusOK
			entry, err = h.catalog.RenameCatalogEntry(ctx, project, id, strings.TrimSpace(body.Name), body.Expected)
		}
		if errors.Is(err, store.ErrInvalidInput) {
			writeError(w, r, 422, "validation_failed", "invalid project or service details")
			return
		}
		if err != nil {
			h.writeStoreError(w, r, err)
			return
		}
		auditStateFromRequest(r).ObjectID = entry.ID
		h.writeData(w, r, status, entry)
	})
}

func (h *handler) requirePublicText(w http.ResponseWriter, r *http.Request, values ...string) bool {
	for _, value := range values {
		if safe, err := h.filter.Text(r.Context(), value); err != nil || safe != value {
			writeError(w, r, 422, "validation_failed", "only public identifiers are allowed")
			return false
		}
	}
	return true
}

func (h *handler) listCatalog(w http.ResponseWriter, r *http.Request, project string) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) > 0 && (len(query) != 1 || len(query["after"]) != 1 || query.Get("after") == "") {
		writeError(w, r, 400, "invalid_request", "expected a single slug cursor")
		return
	}
	if !requireEmptyBody(w, r) {
		return
	}
	page, err := h.catalog.ListCatalog(r.Context(), project, query.Get("after"))
	if err != nil {
		h.writeStoreError(w, r, err)
		return
	}
	h.writeData(w, r, 200, page)
}
