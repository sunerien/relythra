package api

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/store"
)

type mappingConfiguration struct {
	ProjectID   string                             `json:"project_id"`
	ServiceID   string                             `json:"service_id"`
	Environment string                             `json:"environment"`
	Project     string                             `json:"project"`
	Service     string                             `json:"service"`
	Templates   map[datasource.SourceType][]string `json:"templates"`
}

func (h *handler) configurationOptions(w http.ResponseWriter, r *http.Request) *mappingConfiguration {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || q.Get("for_configuration") != "true" || len(q["for_configuration"]) != 1 ||
		len(q["project_id"]) != 1 || len(q["service_id"]) != 1 || len(q["environment"]) != 1 ||
		len(q["cursor"]) != 0 || len(q["limit"]) > 1 {
		writeError(w, r, 400, "invalid_request", "expected one mapping scope")
		return nil
	}
	if h.catalog == nil {
		writeError(w, r, 503, "management_unavailable", "configuration is unavailable")
		return nil
	}
	p, s, err := h.catalog.MappingScopeSlugs(r.Context(), q.Get("project_id"), q.Get("service_id"), q.Get("environment"))
	if err != nil {
		h.writeStoreError(w, r, err)
		return nil
	}
	return &mappingConfiguration{
		ProjectID: q.Get("project_id"), ServiceID: q.Get("service_id"), Environment: q.Get("environment"),
		Project: p, Service: s, Templates: datasource.TemplateOptions(),
	}
}

// A workbench write is a complete public configuration, never a credential
// or advanced binding replacement. Existing API clients can still save drafts.
func (h *handler) preparePublicMapping(w http.ResponseWriter, r *http.Request, body *mappingWriteRequest, id string, version int) bool {
	if !body.PublicOnly {
		return true
	}
	if h.catalog == nil {
		writeError(w, r, 503, "management_unavailable", "configuration is unavailable")
		return false
	}
	p, s, err := h.catalog.MappingScopeSlugs(r.Context(), body.ProjectID, body.ServiceID, body.Environment)
	if err != nil {
		h.writeStoreError(w, r, err)
		return false
	}
	settings := &body.PublicSettings
	invalid := func() bool {
		writeError(w, r, 422, "validation_failed", "check public settings, labels and templates")
		return false
	}
	// Return fixed errors even for unregistered template IDs or label names.
	if body.SecretRef != "" || settings.ContainerMappings != nil ||
		strings.ContainsAny(settings.Endpoint, "?#") ||
		len(datasource.ValidateMapping(body.SourceType, body.RuntimeType, *settings, body.TemplateIDs, nil)) != 0 {
		return invalid()
	}
	labels := settings.RuntimeLabels
	if body.SourceType == datasource.SourceRuntime {
		if body.RuntimeType != datasource.RuntimeDockerCompose ||
			!datasource.CompleteComposeLabels(labels, p, s, body.Environment) ||
			len(body.TemplateIDs) != len(datasource.TemplateOptions()[datasource.SourceRuntime]) {
			return invalid()
		}
	} else if len(labels) != 0 {
		return invalid()
	}
	if !h.requirePublicText(w, r, settings.Endpoint, settings.Repository, labels["host_id"], labels["container_id"]) {
		return false
	}
	if id == "" {
		return true
	}
	current, err := h.mappings.GetDataSourceMapping(r.Context(), id)
	if err != nil {
		h.writeMappingStoreError(w, r, err, nil)
		return false
	}
	// The store repeats the version check on UPDATE. A saved credential may
	// never be redirected to another endpoint, repository, runtime or scope.
	if current.Version != version || current.ProjectID != body.ProjectID || current.ServiceID != body.ServiceID ||
		current.Environment != body.Environment || current.SourceType != body.SourceType || current.RuntimeType != body.RuntimeType ||
		(current.SecretRef != "" && (current.PublicSettings.Endpoint != settings.Endpoint ||
			current.PublicSettings.Repository != settings.Repository)) {
		h.writeMappingStoreError(w, r, store.ErrConflict, nil)
		return false
	}
	body.SecretRef = current.SecretRef
	settings.ContainerMappings = current.PublicSettings.ContainerMappings
	return true
}
