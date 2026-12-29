package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Weiki886/relythra/internal/store"
)

const topologyPath = "/api/v1/investigations/{id}/service-topology"

func (h *handler) serviceTopology(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.authorizeManagement(w, r) {
		return
	}
	h.withManagementAudit(w, r, func(w http.ResponseWriter, r *http.Request) {
		if !requireGET(w, r) {
			return
		}
		id, ok := requireID(w, r)
		if !ok {
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "topology scope comes from the investigation")
			return
		}
		if !requireEmptyBody(w, r) {
			return
		}
		if h.reader == nil {
			writeError(w, r, http.StatusServiceUnavailable, "management_unavailable", "service topology unavailable")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		graph, err := h.reader.GetServiceTopology(ctx, id)
		if errors.Is(err, store.ErrTopologyLimit) {
			writeError(w, r, http.StatusUnprocessableEntity, "topology_limit", "service topology exceeds display limits")
			return
		}
		if err != nil {
			h.writeStoreError(w, r, err)
			return
		}
		h.writeData(w, r, http.StatusOK, graph)
	})
}
