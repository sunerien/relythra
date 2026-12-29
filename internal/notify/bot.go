// Package notify delivers bounded, versioned summaries. No report prose,
// connector responses or provider errors are part of the message contract.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/security/outbound"
	"github.com/Weiki886/relythra/internal/security/secrets"
)

const (
	Feishu = "FEISHU"
	WeCom  = "WECHAT_WORK"
)

type Target struct{ Channel, Ref string }
type Message struct {
	ID                                                            string `json:"-"` // assigned by the queue
	Incident, Investigation, Service, Severity, Confidence, Fault string
}
type Delivery struct {
	ID      string
	Message Message
}
type Result struct {
	Sent, Retry      bool
	Code, ExternalID string
}
type Notifier interface {
	Send(context.Context, Message) Result
}

var (
	slug       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	credential = regexp.MustCompile(`^[a-zA-Z0-9_-]{12,128}$`)
	receipt    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
	errConfig  = errors.New("invalid notification configuration: check target, trusted origin and dedicated robot secret references")
)

func Targets(get func(string) string) ([]Target, error) {
	var targets []Target
	for _, ch := range []string{Feishu, WeCom} {
		ref := get("RELYTHRA_" + ch + "_TARGET")
		if ref == "" {
			continue
		}
		if !slug.MatchString(ref) {
			return nil, errConfig
		}
		targets = append(targets, Target{ch, ref})
	}
	return targets, nil
}

func trustedOrigin(origin string) bool {
	u, e := url.Parse(origin)
	if e != nil || u.User != nil || u.Host == "" || origin != u.Scheme+"://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return false
		}
	}
	ip, e := netip.ParseAddr(u.Hostname())
	if e != nil || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	return ip.IsLoopback() && (u.Scheme == "http" || u.Scheme == "https") || ip.IsPrivate() && u.Scheme == "https"
}

type Bot struct {
	client          *http.Client
	channel, origin string
	key, signing    secrets.Secret
}

func NewBot(channel string, get func(string) string, resolver *secrets.Resolver) (*Bot, error) {
	b := &Bot{channel: channel, origin: get("RELYTHRA_NOTIFICATION_ORIGIN")}
	if !trustedOrigin(b.origin) {
		return nil, errConfig
	}
	read := func(name string) secrets.Secret {
		ref, err := secrets.ParseReference(get(name))
		if err != nil {
			return secrets.Secret{}
		}
		value, err := resolver.Resolve(context.Background(), ref)
		if err != nil || !credential.MatchString(value.Reveal()) {
			return secrets.Secret{}
		}
		return value
	}
	b.key = read("RELYTHRA_NOTIFICATION_KEY_REF")
	if b.key.Reveal() == "" {
		return nil, errConfig
	}
	var host string
	switch channel {
	case Feishu:
		host = "open.feishu.cn"
		b.signing = read("RELYTHRA_FEISHU_SIGNING_REF")
		if b.signing.Reveal() == "" || b.signing.Reveal() == b.key.Reveal() {
			return nil, errConfig
		}
	case WeCom:
		host = "qyapi.weixin.qq.com"
	default:
		return nil, errConfig
	}
	policy, err := outbound.NewPolicy(outbound.PolicyConfig{AllowedHosts: []string{host}, AllowedPorts: []int{443}})
	if err != nil {
		return nil, errConfig
	}
	b.client, err = outbound.NewHTTPClient(policy, 5*time.Second)
	if err != nil {
		return nil, errConfig
	}
	return b, nil
}

func (m Message) render(origin string) string {
	if !domain.IsID(m.ID) || !domain.IsID(m.Incident) || !domain.IsID(m.Investigation) || !slug.MatchString(m.Service) {
		return ""
	}
	switch m.Severity {
	case "INFO", "WARNING", "ERROR", "CRITICAL", "UNKNOWN":
	default:
		return ""
	}
	switch m.Confidence {
	case "HIGH", "MEDIUM", "LOW", "INCONCLUSIVE":
	default:
		return ""
	}
	top := map[string]string{
		diagnosis.ProofFaultSlowSQL:         "数据库慢查询",
		diagnosis.ProofFaultMemoryLeak:      "容器内存持续增长",
		diagnosis.ProofFaultConfiguration:   "服务配置错误",
		diagnosis.ProofFaultRuntimeResource: "宿主机资源压力",
		diagnosis.ProofFaultDiskCapacity:    "宿主机磁盘空间不足",
	}[m.Fault]
	if top == "" || m.Confidence == "INCONCLUSIVE" {
		top = "证据不足，请查看报告"
	}
	return fmt.Sprintf("Relythra v1 · %s · %s\n首要候选 %s · 置信 %s\nIncident %s\nInvestigation %s\n消息 %s\n%s/investigations/%s",
		m.Severity, m.Service, top, m.Confidence, m.Incident, m.Investigation, m.ID, origin, m.Investigation)
}

func sign(timestamp, secret string) string {
	mac := hmac.New(sha256.New, []byte(timestamp+"\n"+secret))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (b *Bot) Send(ctx context.Context, m Message) Result {
	text := m.render(b.origin)
	if text == "" || strings.Contains(text, b.key.Reveal()) || b.channel == Feishu && strings.Contains(text, b.signing.Reveal()) {
		return Result{Code: "invalid_message"}
	}
	endpoint := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=" + b.key.Reveal()
	payload := map[string]any{"msgtype": "text", "text": map[string]string{"content": text}}
	if b.channel == Feishu {
		endpoint = "https://open.feishu.cn/open-apis/bot/v2/hook/" + b.key.Reveal()
		stamp := strconv.FormatInt(time.Now().Unix(), 10)
		payload = map[string]any{"msg_type": "text", "content": map[string]string{"text": text}, "timestamp": stamp, "sign": sign(stamp, b.signing.Reveal())}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Result{Code: "invalid_message"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return Result{Code: "invalid_message"}
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := b.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return Result{Code: "timeout", Retry: true}
		}
		if errors.Is(err, outbound.ErrRedirectBlocked) || errors.Is(err, outbound.ErrUnsafeAddress) {
			return Result{Code: "blocked"}
		}
		return Result{Code: "unavailable", Retry: true}
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == 429:
		return Result{Code: "rate_limited", Retry: true}
	case res.StatusCode == 408 || res.StatusCode >= 500:
		return Result{Code: "unavailable", Retry: true}
	case res.StatusCode != 200:
		return Result{Code: "rejected"}
	}
	const limit = 8192
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return Result{Code: "unavailable", Retry: true}
	}
	if len(data) > limit {
		return Result{Code: "invalid_response"}
	}
	result := response(b.channel, data)
	if strings.Contains(result.ExternalID, b.key.Reveal()) ||
		b.channel == Feishu && strings.Contains(result.ExternalID, b.signing.Reveal()) {
		result.ExternalID = ""
	}
	return result
}

// Require an explicit provider-specific acknowledgment, even on HTTP 200.
// Decode individual fields to reject duplicate codes and never log the body.
func response(channel string, data []byte) Result {
	bad := Result{Code: "invalid_response"}
	if !json.Valid(data) {
		return bad
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, _ := dec.Token(); tok != json.Delim('{') {
		return bad
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return bad
		}
		name, ok := key.(string)
		if !ok || fields[name] != nil {
			return bad
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return bad
		}
		fields[name] = value
	}
	field := "errcode"
	if channel == Feishu {
		field = "code"
	}
	var code *int
	if json.Unmarshal(fields[field], &code) != nil || code == nil {
		return bad
	}
	if *code == 0 {
		var external string
		if json.Unmarshal(fields["message_id"], &external) != nil || !receipt.MatchString(external) {
			external = ""
		}
		return Result{Sent: true, ExternalID: external}
	}
	if channel == Feishu && *code == 11232 || channel == WeCom && *code == 45009 {
		return Result{Code: "rate_limited", Retry: true}
	}
	return Result{Code: "rejected"}
}
