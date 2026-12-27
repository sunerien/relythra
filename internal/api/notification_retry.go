package api

import (
	"context"
	"math"
	"net/http"
	"time"

	"github.com/Weiki886/relythra/internal/notify"
	"github.com/Weiki886/relythra/internal/store"
)

const retryPath = "/api/v1/investigations/{id}/notification-status/retry"

type NotificationRepository interface {
	RetryNotification(context.Context, string, store.NotificationRetry, string, string) error
}

func (h *handler) retryNotification(w http.ResponseWriter, r *http.Request) {
	if !h.authorizeManagement(w, r) {
		return
	}
	h.withManagementAudit(w, r, func(w http.ResponseWriter, r *http.Request) {
		state := managementAuditStateFromContext(r)
		state.ObjectType = "notification_retry"
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, r, http.MethodPost)
			return
		}
		if h.notifications == nil {
			writeError(w, r, http.StatusServiceUnavailable, "management_unavailable", "notification management unavailable")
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
		var retry store.NotificationRetry
		if !decodeStrictJSON(w, r, &retry, false) {
			return
		}
		if (retry.Channel != notify.Feishu && retry.Channel != notify.WeCom) ||
			retry.Version != 1 || retry.Attempt < 1 || retry.Attempt >= math.MaxInt32 {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "invalid notification attempt")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := h.notifications.RetryNotification(ctx, id, retry, h.managementActor, RequestIDFromContext(ctx)); err != nil {
			h.writeStoreError(w, r, err)
			return
		}
		// The queue insert and management audit have already committed together.
		state.SkipFinal = true
		h.writeData(w, r, http.StatusAccepted, map[string]any{"status": "PENDING", "channel": retry.Channel, "attempt": retry.Attempt + 1, "message_version": retry.Version})
	})
}
