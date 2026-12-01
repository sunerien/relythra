package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGitHubFixtureReturnsBoundedCommitPullRequestDiffAndDependency(t *testing.T) {
	sha := strings.Repeat("a", 40)
	handler := newHandler()

	requests := []struct {
		name        string
		path        string
		accept      string
		wantContent string
	}{
		{"commit", "/repos/sunerien/relythra/commits/" + sha + "?page=1&per_page=100", "application/vnd.github+json", "\"sha\":\"" + sha + "\""},
		{"pull requests", "/repos/sunerien/relythra/commits/" + sha + "/pulls", "application/vnd.github+json", "fixture PR"},
		{"diff", "/repos/sunerien/relythra/commits/" + sha, "application/vnd.github.diff", "diff --git a/go.mod b/go.mod"},
		{"dependency", "/repos/sunerien/relythra/contents/go.mod?ref=" + sha, "application/vnd.github.raw+json", "module github.com/sunerien/relythra"},
	}
	for _, test := range requests {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, "http://fixture"+test.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Accept", test.accept)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			body := response.Body.Bytes()
			if response.Code != http.StatusOK || !strings.Contains(string(body), test.wantContent) {
				t.Fatalf("status=%d body=%q, want status 200 containing %q", response.Code, body, test.wantContent)
			}
			if test.name == "commit" {
				var commit map[string]any
				if err := json.Unmarshal(body, &commit); err != nil {
					t.Fatalf("commit response is not JSON: %v", err)
				}
				files, ok := commit["files"].([]any)
				if !ok || len(files) != 1 {
					t.Fatalf("commit file inventory=%v, want one file", commit["files"])
				}
			}
		})
	}
}

func TestGitHubFixtureRejectsUnknownRevisionPathsAndMethods(t *testing.T) {
	handler := newHandler()
	for _, test := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/repos/attacker/repo/commits/" + strings.Repeat("a", 40)},
		{http.MethodGet, "/repos/sunerien/relythra/commits/not-a-sha"},
		{http.MethodPost, "/repos/sunerien/relythra/commits/" + strings.Repeat("a", 40)},
		{http.MethodGet, "/repos/sunerien/relythra/contents/secrets.txt?ref=" + strings.Repeat("a", 40)},
	} {
		t.Run(fmt.Sprintf("%s %s", test.method, test.path), func(t *testing.T) {
			request, err := http.NewRequest(test.method, "http://fixture"+test.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code < 400 {
				t.Fatalf("status=%d, want rejected request", response.Code)
			}
		})
	}
}
