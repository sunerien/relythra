package api

import (
	"context"
	"net/http"
	"time"

	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

const controlPath = "/api/v1/investigations/{id}/control"

type InvestigationController interface {
	ControlInvestigation(context.Context, string, store.InvestigationControl, string, string, *redact.Filter) (string, error)
}

func (h *handler) controlInvestigation(w http.ResponseWriter, r *http.Request) {
	if !h.authorizeManagement(w, r) {
		return
	}
	h.withManagementAudit(w, r, func(w http.ResponseWriter, r *http.Request) {
		state := managementAuditStateFromContext(r)
		state.ObjectType = "investigation_control"
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, r, http.MethodPost)
			return
		}
		if h.controls == nil {
			writeError(w, r, http.StatusServiceUnavailable, "management_unavailable", "investigation management unavailable")
			return
		}
		id, ok := requireID(w, r)
		if !ok {
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "query parameters are not accepted")
			return
		}
		var input store.InvestigationControl
		if !decodeStrictJSON(w, r, &input, false) {
			return
		}
		if input.Version < 1 || (input.Action != "cancel" && input.Action != "retry") {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "invalid investigation action or version")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		target, err := h.controls.ControlInvestigation(ctx, id, input, h.managementActor, RequestIDFromContext(ctx), h.filter)
		if err != nil {
			h.writeStoreError(w, r, err)
			return
		}
		// Success is already audited by the same transaction as the action.
		state.SkipFinal = true
		status := http.StatusOK
		if input.Action == "retry" {
			status = http.StatusAccepted
		}
		h.writeData(w, r, status, map[string]string{"action": input.Action, "investigation_id": target})
	})
}
