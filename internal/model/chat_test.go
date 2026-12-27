package model

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Weiki886/relythra/internal/security/secrets"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWorkerModelConfigAndChat(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	resolver := secrets.NewResolver(func(key string) (string, bool) { return "fixture-only", key == "FIXTURE" }, nil)
	load := func() (*Session, error) { return Load(get, resolver) }
	if s, err := load(); err != nil || s != nil {
		t.Fatal("enabled by default")
	}
	env["RELYTHRA_MODEL_HOST"] = "gateway.test"
	if _, err := load(); err == nil {
		t.Fatal("partial config")
	}
	env["RELYTHRA_MODEL_NAME"] = "test-model"
	env["RELYTHRA_MODEL_TOKEN_REF"] = "env:FIXTURE"
	for _, bad := range []string{"gateway.test:80", "https://gateway.test", "user@gateway.test", "gateway.test/url"} {
		env["RELYTHRA_MODEL_HOST"] = bad
		if _, err := load(); err == nil {
			t.Fatal("accepted URL or port")
		}
	}
	env["RELYTHRA_MODEL_HOST"] = "gateway.test"
	s, err := load()
	if err != nil {
		t.Fatal(err)
	}
	chat := s.Client.(*chatClient)
	body := `{"choices":[{"finish_reason":"stop","message":{"content":"{\"candidates\":[]}"}}]}`
	status := 200
	chat.http.Transport = transport(func(req *http.Request) (*http.Response, error) {
		data, err := io.ReadAll(req.Body)
		if err != nil || !json.Valid(data) || strings.Contains(string(data), "fixture-only") || !strings.Contains(string(data), `"strict":true`) || strings.Contains(string(data), `"tools"`) ||
			req.Header.Get("Authorization") != "Bearer fixture-only" || req.Method != "POST" || req.URL.String() != "https://gateway.test/v1/chat/completions" {
			t.Fatal("invalid chat request")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	run := func(reason string) {
		_, got := s.Generate(context.Background(), NewRequest(s.Model, []byte("{}")))
		if got != reason {
			t.Fatalf("got %q want %q", got, reason)
		}
	}
	run("")
	if _, reason := s.Generate(t.Context(), NewRequest(s.Model, []byte(`{"secret":"fixture-only"}`))); reason != "unsafe_input" {
		t.Fatal("secret entered request")
	}
	validBody := body
	for _, invalid := range []string{
		strings.Replace(validBody, `"message":{`, `"message":{"tool_calls":[{"name":"shell"}],`, 1),
		strings.Replace(validBody, `"choices":`, `"model":"other","choices":`, 1),
		strings.Replace(validBody, `"content":`, `"content":"{}","content":`, 1),
	} {
		body = invalid
		run("invalid_output")
	}
	body = validBody
	status = 429
	run("rate_limited")
	status = 200
	body = strings.Replace(body, "stop", "length", 1)
	run("invalid_output")
	body = strings.Repeat("x", 65537)
	run("output_budget")
}
