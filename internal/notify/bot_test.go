package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/security/secrets"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const id = "10000000-0000-4000-8000-000000000010"
const key = "synthetic-robot-key-123456"
const signing = "synthetic-signing-value"

func testBot(t *testing.T, ch string) *Bot {
	t.Helper()
	env := map[string]string{"RELYTHRA_NOTIFICATION_ORIGIN": "https://10.0.0.5:3000", "RELYTHRA_NOTIFICATION_KEY_REF": "env:BOT"}
	if ch == Feishu {
		env["RELYTHRA_FEISHU_SIGNING_REF"] = "env:SIGN"
	}
	r := secrets.NewResolver(func(n string) (string, bool) {
		if n == "BOT" {
			return key, true
		}
		return signing, n == "SIGN"
	}, nil)
	b, e := NewBot(ch, func(k string) string { return env[k] }, r)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func sample() Message {
	return Message{ID: id, Incident: id, Investigation: id, Service: "inventory", Severity: "WARNING", Confidence: "LOW", Fault: diagnosis.ProofFaultSlowSQL}
}

func TestWire(t *testing.T) {
	for _, ch := range []string{Feishu, WeCom} {
		b := testBot(t, ch)
		b.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			var wire struct {
				MsgType         string `json:"msg_type"`
				Type            string `json:"msgtype"`
				Content         struct{ Text string }
				Text            struct{ Content string }
				Timestamp, Sign string
			}
			if r.Method != "POST" || r.URL.Scheme != "https" || json.NewDecoder(r.Body).Decode(&wire) != nil {
				t.Fatal("invalid request")
			}
			s := wire.Content.Text
			reply := `{"code":0}`
			if ch == Feishu {
				if r.URL.Host != "open.feishu.cn" || r.URL.Path != "/open-apis/bot/v2/hook/"+key || wire.MsgType != "text" || wire.Sign == "" || wire.Timestamp == "" || wire.Sign != sign(wire.Timestamp, signing) {
					t.Fatal("bad signature or route")
				}
			} else {
				if r.URL.Host != "qyapi.weixin.qq.com" || r.URL.Path != "/cgi-bin/webhook/send" || r.URL.Query().Get("key") != key || wire.Type != "text" || wire.Sign != "" {
					t.Fatal("bad WeCom payload")
				}
				s = wire.Text.Content
				reply = `{"errcode":0,"errmsg":"ok"}`
			}
			for _, v := range []string{"Incident", "Investigation", "WARNING", "inventory", "LOW", "慢查询", "https://10.0.0.5:3000/investigations/" + id, id} {
				if !strings.Contains(s, v) {
					t.Fatal("missing " + v)
				}
			}
			if strings.Contains(s, key) || strings.Contains(s, signing) {
				t.Fatal("leaked secret")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
		})
		if got := b.Send(t.Context(), sample()); !got.Sent {
			t.Fatal(got)
		}
	}
	if sign("1599360473", signing) != "XSF/jd/JXMpT+Mrg6M2j3x+YwSgA6vuwynn4nzD2o/8=" {
		t.Fatal("incorrect HMAC")
	}
}

func TestDeliveryFailures(t *testing.T) {
	for _, tc := range []struct {
		ch    string
		http  int
		body  string
		retry bool
	}{
		{Feishu, 429, "", true}, {WeCom, 503, "", true}, {Feishu, 403, "", false}, {WeCom, 400, "", false},
		{Feishu, 200, `{"code":19021}`, false}, {WeCom, 200, `{"errcode":45009}`, true},
		{Feishu, 200, `{"code":11232}`, true}, {WeCom, 200, `{"code":0}`, false},
		{Feishu, 200, `{"code":null}`, false}, {Feishu, 200, `{"code":1,"code":0}`, false},
		{WeCom, 200, strings.Repeat("x", 20000), false}, {Feishu, 0, "", true},
	} {
		b := testBot(t, tc.ch)
		b.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if tc.http == 0 {
				return nil, context.DeadlineExceeded
			}
			return &http.Response{StatusCode: tc.http, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})
		if b.client.Timeout <= 0 || b.client.Timeout > 10*time.Second {
			t.Fatal("unbounded request")
		}
		got := b.Send(t.Context(), sample())
		if got.Sent || got.Code == "" || got.Retry != tc.retry {
			t.Fatalf("%s %d: %+v", tc.ch, tc.http, got)
		}
	}
}

func TestBoundaries(t *testing.T) {
	for _, url := range []string{"", "https://public.example", "http://10.0.0.1", "https://10.1.0.1@evil", "https://10.0.0.1/?token=x", "http://127.0.0.1:3000/a", "https://8.8.8.8", "https://[fe80::1%25eth0]"} {
		if trustedOrigin(url) {
			t.Fatal("unsafe link")
		}
	}
	b := testBot(t, Feishu)
	b.client.Transport = roundTrip(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe message sent"); return nil, nil })
	m := sample()
	m.Service = "raw log\n" + signing
	if b.Send(t.Context(), m).Sent {
		t.Fatal("unsafe service")
	}
}

func TestBotConfigurationAndRedaction(t *testing.T) {
	env := map[string]string{"RELYTHRA_NOTIFICATION_ORIGIN": "http://127.0.0.1:3000", "RELYTHRA_NOTIFICATION_KEY_REF": "env:BOT"}
	get := func(k string) string { return env[k] }
	resolver := secrets.NewResolver(func(n string) (string, bool) { return key, n == "BOT" }, nil)
	if _, err := NewBot(Feishu, get, resolver); err == nil {
		t.Fatal("missing signature accepted")
	}
	env["RELYTHRA_FEISHU_SIGNING_REF"] = "env:BOT"
	if _, err := NewBot(Feishu, get, resolver); err == nil {
		t.Fatal("key reused for signing")
	}
	if _, err := NewBot(WeCom, get, resolver); err != nil {
		t.Fatal(err)
	}
	env["RELYTHRA_NOTIFICATION_KEY_REF"] = "https://untrusted.example/" + key
	if _, err := NewBot(WeCom, get, resolver); err == nil || strings.Contains(err.Error(), key) {
		t.Fatal("accepted or leaked endpoint")
	}
	m := sample()
	m.Fault = "private raw diff"
	if strings.Contains(m.render("http://127.0.0.1"), m.Fault) {
		t.Fatal("untrusted candidate leaked")
	}
	m = sample()
	m.Confidence = "INCONCLUSIVE"
	if strings.Contains(m.render("http://127.0.0.1"), "慢查询") {
		t.Fatal("promoted an inconclusive candidate")
	}
	b := testBot(t, Feishu)
	b.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"code":0,"message_id":"prefix-` + key + `"}`))}, nil
	})
	if got := b.Send(t.Context(), sample()); got.ExternalID != "" || !got.Sent {
		t.Fatal("unsafe receipt retained")
	}
}
