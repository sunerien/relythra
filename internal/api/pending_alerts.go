package api

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

const (
	pendingAlertsPath = "/api/v1/alerts/pending"
	confirmAlertPath  = "/api/v1/alerts/{id}/confirm-mapping"
)

type PendingAlertRepository interface {
	ListPendingAlerts(context.Context, string) (store.PendingAlertPage, error)
	ConfirmPendingAlert(context.Context, string, store.PendingMapping, string, string, *redact.Filter) (store.GrafanaAlertResult, error)
}

func (h *handler) managePendingAlerts(w http.ResponseWriter, r *http.Request) {
	if !h.authorizeManagement(w, r) {
		return
	}
	h.withManagementAudit(w, r, func(w http.ResponseWriter, r *http.Request) {
		if h.pendingAlerts == nil {
			writeError(w, r, 503, "management_unavailable", "pending alert management unavailable")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if r.Pattern == pendingAlertsPath {
			h.listPendingAlerts(w, r.WithContext(ctx))
			return
		}
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, r, http.MethodPost)
			return
		}
		id, ok := requireID(w, r)
		if !ok {
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeError(w, r, 400, "invalid_request", "query parameters are not accepted")
			return
		}
		var input store.PendingMapping
		if !decodeStrictJSON(w, r, &input, false) {
			return
		}
		if !h.requirePublicText(w, r, input.Environment) {
			return
		}
		result, err := h.pendingAlerts.ConfirmPendingAlert(ctx, id, input, h.managementActor, RequestIDFromContext(ctx), h.filter)
		if err != nil {
			h.writeStoreError(w, r, err)
			return
		}
		// Success has already been audited in the same transaction as the job.
		auditStateFromRequest(r).SkipFinal = true
		h.writeData(w, r, http.StatusCreated, map[string]any{
			"alert_id": result.Alert.ID, "incident_id": result.IncidentID,
			"project_id": result.Alert.ProjectID, "service_id": result.Alert.ServiceID,
			"environment": result.Alert.Environment, "version": result.Alert.EventVersion,
			"investigation_id": result.InvestigationID,
		})
	})
}

func (h *handler) listPendingAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, r, http.MethodGet)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) > 0 && (len(query) != 1 || len(query["after"]) != 1 || query.Get("after") == "") {
		writeError(w, r, 400, "invalid_request", "expected a single alert cursor")
		return
	}
	if !requireEmptyBody(w, r) {
		return
	}
	page, err := h.pendingAlerts.ListPendingAlerts(r.Context(), query.Get("after"))
	if err != nil {
		h.writeStoreError(w, r, err)
		return
	}
	h.writeData(w, r, 200, page)
}
