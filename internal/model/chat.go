package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Weiki886/relythra/internal/security/outbound"
	"github.com/Weiki886/relythra/internal/security/redact"
	"github.com/Weiki886/relythra/internal/security/secrets"
)

type chatClient struct {
	http     *http.Client
	endpoint string
	token    secrets.Secret
	filter   *redact.Filter
}

var errConfig = errors.New("worker model requires a valid RELYTHRA_MODEL_HOST, RELYTHRA_MODEL_NAME and resolvable RELYTHRA_MODEL_TOKEN_REF")

// Load is opt-in. The deployment operator supplies a dedicated, unmetered
// gateway, independent of the allowlist for data source mappings.
func Load(get func(string) string, resolver *secrets.Resolver) (*Session, error) {
	host, name, raw := get("RELYTHRA_MODEL_HOST"), get("RELYTHRA_MODEL_NAME"), get("RELYTHRA_MODEL_TOKEN_REF")
	if host == "" && name == "" && raw == "" {
		return nil, nil
	}
	if !ValidName(name) || host == "" || strings.ContainsAny(host, "[]:") || strings.TrimSpace(host) != host {
		return nil, errConfig
	}
	policy, err := outbound.NewPolicy(outbound.PolicyConfig{AllowedHosts: []string{host}, AllowedPorts: []int{443}, AllowPrivate: true})
	if err != nil {
		return nil, errConfig
	}
	client, err := outbound.NewHTTPClient(policy, Timeout)
	if err != nil {
		return nil, errConfig
	}
	ref, err := secrets.ParseReference(raw)
	if err != nil {
		return nil, errConfig
	}
	token, err := resolver.Resolve(context.Background(), ref)
	if err != nil || strings.IndexFunc(token.Reveal(), func(c rune) bool { return c < 33 || c > 126 }) >= 0 {
		return nil, errConfig
	}
	filter, err := redact.NewFilter(token.Reveal())
	if err != nil {
		return nil, errConfig
	}
	safe, err := filter.Text(context.Background(), name)
	if err != nil || safe != name {
		return nil, errConfig
	}
	return &Session{Model: name, Client: &chatClient{http: client, endpoint: "https://" + host + "/v1/chat/completions", token: token, filter: filter}}, nil
}

func (c *chatClient) Suggest(ctx context.Context, r Request) ([]byte, error) {
	if safe, err := c.filter.Text(ctx, string(r.Input)); err != nil || safe != string(r.Input) {
		return nil, errUnsafe
	}
	body, err := json.Marshal(map[string]any{
		"model": r.Model, "temperature": r.Temperature, "max_tokens": r.MaxTokens,
		"messages":        []map[string]string{{"role": "system", "content": r.System}, {"role": "user", "content": string(r.Input)}},
		"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "hypotheses", "strict": true, "schema": r.Schema}},
	})
	if err != nil {
		return nil, errInvalid
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errConfig
	}
	req.Header.Set("Authorization", "Bearer "+c.token.Reveal())
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		return nil, errors.New("model gateway unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusTooManyRequests {
		return nil, ErrRateLimit
	}
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("model request failed")
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if len(data) > limit {
		return nil, ErrOutputBudget
	}
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			Finish  string `json:"finish_reason"`
			Message struct {
				Content  string `json:"content"`
				Tools    any    `json:"tool_calls"`
				Function any    `json:"function_call"`
				Refusal  any    `json:"refusal"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err != nil || !uniqueJSON(data) || json.Unmarshal(data, &out) != nil || len(out.Choices) != 1 || out.Model != "" && out.Model != r.Model {
		return nil, errInvalid
	}
	choice := out.Choices[0]
	if choice.Finish != "stop" || choice.Message.Tools != nil || choice.Message.Function != nil || choice.Message.Refusal != nil {
		return nil, errInvalid
	}
	return []byte(choice.Message.Content), nil
}
