package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/store"
)

type retryRecorder struct{ calls int }

func (s *retryRecorder) RetryNotification(ctx context.Context, id string, r store.NotificationRetry, actor, requestID string) error {
	s.calls++
	if r.Attempt != 3 {
		return store.ErrConflict
	}
	return nil
}

func TestNotificationRetryAuth(t *testing.T) {
	recorder := &capturingAuditRecorder{}
	repo := &retryRecorder{}
	h := NewHandlerWithDependencies(Dependencies{Notifications: repo, AuditRecorder: recorder, AdminAuthenticator: mustAuthenticator(t, "management-token")}, discardLogger())
	path := "/api/v1/investigations/" + reportID + "/notification-status/retry"
	body := `{"channel":"FEISHU","message_version":1,"attempt":3}`
	for _, tc := range []struct {
		data string
		auth bool
		want int
	}{
		{body, false, 401}, {strings.Replace(body, "FEISHU", "OTHER", 1), true, 400},
		{strings.Replace(body, "3", "0", 1), true, 400},
		{strings.Replace(body, "}", `,"target":"private"}`, 1), true, 422},
		{strings.Replace(body, "3", "2", 1), true, 409}, {body, true, 202},
	} {
		req := httptest.NewRequest("POST", path, strings.NewReader(tc.data))
		req.Header.Set("Content-Type", "application/json")
		if tc.auth {
			req.Header.Set("Authorization", "Bearer management-token")
		}
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != tc.want || strings.Contains(res.Body.String(), "private") || tc.want == http.StatusAccepted && !strings.Contains(res.Body.String(), `"attempt":4`) {
			t.Fatal(res.Code, res.Body.String())
		}
	}
	if repo.calls != 2 || recorder.eventCount() < 1 {
		t.Fatal("authorization bypass")
	}
}
