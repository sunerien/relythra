package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/store"
)

type controlRecorder struct{ calls int }

func (c *controlRecorder) ControlInvestigation(ctx context.Context, id string, input store.InvestigationControl, actor, request string, filter *redact.Filter) (string, error) {
	c.calls++
	if input.Version != 2 {
		return "", store.ErrConflict
	}
	if input.Action == "retry" {
		return deploymentID, nil
	}
	return id, nil
}
func TestInvestigationControlAuth(t *testing.T) {
	repo := &controlRecorder{}
	h := NewHandlerWithDependencies(Dependencies{Controls: repo, AuditRecorder: &capturingAuditRecorder{}, AdminAuthenticator: mustAuthenticator(t, "management-token")}, discardLogger())
	for _, tc := range []struct {
		body   string
		auth   bool
		status int
		id     string
	}{
		{`{"action":"retry","version":2}`, false, 401, ""},
		{`{"action":"retry","version":2,"target":"private"}`, true, 422, ""},
		{`{"action":"resume","version":2}`, true, 400, ""},
		{`{"action":"cancel","version":0}`, true, 400, ""},
		{`{"action":"cancel","version":1}`, true, 409, ""},
		{`{"action":"cancel","version":2}`, true, 200, reportID},
		{`{"action":"retry","version":2}`, true, 202, deploymentID},
	} {
		req := httptest.NewRequest("POST", "/api/v1/investigations/"+reportID+"/control", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		if tc.auth {
			req.Header.Set("Authorization", "Bearer management-token")
		}
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != tc.status || !strings.Contains(res.Body.String(), tc.id) || strings.Contains(res.Body.String(), "private") {
			t.Fatal(res.Code, res.Body.String())
		}
	}
	if repo.calls != 3 {
		t.Fatal(repo.calls)
	}
}
