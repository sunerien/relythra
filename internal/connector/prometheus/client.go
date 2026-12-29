// Package prometheus executes bounded queries from the registered Prometheus
// template catalog. It never accepts a caller-supplied PromQL expression.
package prometheus

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/security/outbound"
	"github.com/Weiki886/relythra/internal/security/secrets"
)

const (
	DefaultTimeout     = 8 * time.Second
	MaxResponseBytes   = 4 << 20
	MaxWarnings        = 20
	MaxWarningLength   = 256
	MaxMetricLabels    = 64
	MaxMetricLabelSize = 256
)

var (
	ErrInvalidQuery      = errors.New("invalid Prometheus query")
	ErrPolicyRejected    = errors.New("Prometheus target rejected by outbound policy")
	ErrSecretUnavailable = errors.New("Prometheus credential unavailable")
	ErrTimeout           = errors.New("Prometheus request timed out")
	ErrNetwork           = errors.New("Prometheus request failed")
	ErrUnauthorized      = errors.New("Prometheus denied read access")
	ErrRateLimited       = errors.New("Prometheus rate limited the request")
	ErrRemoteUnavailable = errors.New("Prometheus returned an unsuccessful response")
	ErrInvalidResponse   = errors.New("Prometheus response is invalid")
	ErrResponseTooLarge  = errors.New("Prometheus response exceeds the size limit")
)

type ErrorCategory string

const (
	ErrorInvalidQuery      ErrorCategory = "invalid_query"
	ErrorPolicyRejected    ErrorCategory = "policy_rejected"
	ErrorSecretUnavailable ErrorCategory = "secret_unavailable"
	ErrorTimeout           ErrorCategory = "timeout"
	ErrorNetwork           ErrorCategory = "network_error"
	ErrorUnauthorized      ErrorCategory = "permission_denied"
	ErrorRateLimited       ErrorCategory = "rate_limited"
	ErrorRemoteUnavailable ErrorCategory = "remote_unavailable"
	ErrorInvalidResponse   ErrorCategory = "invalid_response"
	ErrorResponseTooLarge  ErrorCategory = "response_too_large"
)

type QueryError struct {
	Category ErrorCategory
	Cause    error
}

func (err *QueryError) Error() string {
	if err == nil {
		return "<nil>"
	}
	return "Prometheus query failed: " + string(err.Category)
}

func (err *QueryError) Unwrap() error { return err.Cause }

func IsErrorCategory(err error, category ErrorCategory) bool {
	var queryError *QueryError
	return errors.As(err, &queryError) && queryError.Category == category
}

type SecretResolver interface {
	Resolve(context.Context, secrets.Reference) (secrets.Secret, error)
}

type Target struct {
	// CheckContainerScrapes selects fixed freshness guards for explicit Runtime mappings.
	CheckContainerScrapes bool `json:"-"`
	Endpoint              string
	SecretReference       *secrets.Reference
	ResolvedSecret        *secrets.Secret
}

type Sample struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
}

type Series struct {
	Labels  map[string]string `json:"labels"`
	Samples []Sample          `json:"samples"`
}

type Result struct {
	// ContainerScrapesChecked is local provenance for mapped container grids.
	ContainerScrapesChecked bool `json:"-"`
	// HostScrapesChecked is local provenance from the fixed host queries.
	HostScrapesChecked bool `json:"-"`
	// ReadinessScrapesChecked is set locally for complete range results only.
	ReadinessScrapesChecked bool `json:"-"`

	TemplateID      string        `json:"template_id"`
	TemplateVersion int           `json:"template_version"`
	Service         string        `json:"service,omitempty"`
	Environment     string        `json:"environment,omitempty"`
	QueryType       string        `json:"query_type"`
	Query           string        `json:"query"`
	Unit            string        `json:"unit"`
	Start           time.Time     `json:"start"`
	End             time.Time     `json:"end"`
	Step            time.Duration `json:"step"`
	Duration        time.Duration `json:"duration"`
	SourceReference string        `json:"source_reference"`
	ResponseSHA256  string        `json:"response_sha256"`
	Series          []Series      `json:"series"`
	Warnings        []string      `json:"warnings"`
	LatestSampleAt  *time.Time    `json:"latest_sample_at,omitempty"`
	Empty           bool          `json:"empty"`
	Partial         bool          `json:"partial"`
	Stale           bool          `json:"stale"`
}

type optionConfig struct {
	timeout time.Duration
}

type Option func(*optionConfig) error

func WithTimeout(timeout time.Duration) Option {
	return func(config *optionConfig) error {
		if timeout <= 0 || timeout > time.Minute {
			return errors.New("timeout must be between 1ns and 1m")
		}
		config.timeout = timeout
		return nil
	}
}

type Connector struct {
	policy   targetPolicy
	resolver SecretResolver
	client   *http.Client
}

type targetPolicy interface {
	Validate(context.Context, string) (outbound.Target, error)
}

func NewConnector(policy *outbound.Policy, resolver SecretResolver, options ...Option) (*Connector, error) {
	if policy == nil || resolver == nil {
		return nil, errors.New("outbound policy and secret resolver are required")
	}
	config := optionConfig{timeout: DefaultTimeout}
	for _, option := range options {
		if option == nil {
			return nil, errors.New("Prometheus connector option is nil")
		}
		if err := option(&config); err != nil {
			return nil, fmt.Errorf("configure Prometheus connector: %w", err)
		}
	}
	client, err := outbound.NewHTTPClient(policy, config.timeout)
	if err != nil {
		return nil, fmt.Errorf("create Prometheus HTTP client: %w", err)
	}
	return &Connector{policy: policy, resolver: resolver, client: client}, nil
}

func (connector *Connector) Query(ctx context.Context, target Target, query datasource.NormalizedQuery) (Result, error) {
	started := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	if connector == nil || connector.policy == nil || connector.client == nil || connector.resolver == nil {
		return Result{}, queryError(ErrorInvalidQuery, errors.New("connector is not configured"))
	}
	containerQuery := target.CheckContainerScrapes && isContainerGrid(query.TemplateID)
	expression, unit, err := buildExpression(query, containerQuery)
	if err != nil {
		return Result{}, queryError(ErrorInvalidQuery, err)
	}
	if err := validateNormalizedQuery(query); err != nil {
		return Result{}, queryError(ErrorInvalidQuery, err)
	}
	// Prometheus evaluation timestamps use millisecond precision. Keep the
	// requested window and persisted result aligned with the wire parameters.
	query.Start = query.Start.UTC().Round(time.Millisecond)
	query.End = query.End.UTC().Round(time.Millisecond)
	if err := validateNormalizedQuery(query); err != nil {
		return Result{}, queryError(ErrorInvalidQuery, err)
	}
	queryType := query.QueryType
	if queryType == "" {
		queryType = datasource.QueryTypeRange
	}
	endpoint, err := url.Parse(strings.TrimSpace(target.Endpoint))
	if err != nil || endpoint == nil || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return Result{}, queryError(ErrorPolicyRejected, outbound.ErrInvalidTarget)
	}
	base := strings.TrimRight(endpoint.String(), "/")
	requestPath := "/api/v1/query_range"
	if queryType == datasource.QueryTypeInstant {
		requestPath = "/api/v1/query"
	}
	requestURL := base + requestPath
	if _, err := connector.policy.Validate(ctx, target.Endpoint); err != nil {
		return Result{}, queryError(ErrorPolicyRejected, err)
	}
	values := url.Values{"query": []string{expression}}
	if queryType == datasource.QueryTypeInstant {
		values.Set("time", formatQueryTimestamp(query.End))
	} else {
		values.Set("start", formatQueryTimestamp(query.Start))
		values.Set("end", formatQueryTimestamp(query.End))
		values.Set("step", query.Step.String())
	}
	// Every registered query is read-only and bounded, and the demo gateway
	// permits only GET on fixed read endpoints (ADR 0005).
	requestURL += "?" + values.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return Result{}, queryError(ErrorInvalidQuery, err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "Relythra/1.0")
	if target.ResolvedSecret != nil {
		request.Header.Set("Authorization", "Bearer "+target.ResolvedSecret.Reveal())
	} else if target.SecretReference != nil {
		secret, err := connector.resolver.Resolve(ctx, *target.SecretReference)
		if err != nil {
			return Result{}, queryError(ErrorSecretUnavailable, err)
		}
		request.Header.Set("Authorization", "Bearer "+secret.Reveal())
	}
	response, err := connector.client.Do(request)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return Result{}, queryError(ErrorTimeout, err)
		}
		if errors.Is(err, outbound.ErrRedirectBlocked) || errors.Is(err, outbound.ErrUnsafeAddress) ||
			errors.Is(err, outbound.ErrHostNotAllowed) || errors.Is(err, outbound.ErrPortNotAllowed) ||
			errors.Is(err, outbound.ErrSchemeNotAllowed) || errors.Is(err, outbound.ErrResolutionFailed) {
			return Result{}, queryError(ErrorPolicyRejected, err)
		}
		return Result{}, queryError(ErrorNetwork, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil {
		return Result{}, classifyReadError(err)
	}
	if len(body) > MaxResponseBytes {
		return Result{}, queryError(ErrorResponseTooLarge, ErrResponseTooLarge)
	}
	switch {
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		return Result{}, queryError(ErrorUnauthorized, ErrUnauthorized)
	case response.StatusCode == http.StatusTooManyRequests:
		return Result{}, queryError(ErrorRateLimited, ErrRateLimited)
	case response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices:
		return Result{}, queryError(ErrorRemoteUnavailable, fmt.Errorf("HTTP status %d", response.StatusCode))
	}
	parsed, err := parseResponse(body, queryType)
	if err != nil {
		return Result{}, queryError(ErrorInvalidResponse, err)
	}
	digest := sha256.Sum256(body)
	result := Result{
		TemplateID: query.TemplateID, TemplateVersion: query.Version, QueryType: queryType, Query: expression, Unit: unit,
		Service: query.Service, Environment: query.Environment,
		Start: query.Start, End: query.End, Step: query.Step, Duration: time.Since(started),
		SourceReference: requestURL, ResponseSHA256: hex.EncodeToString(digest[:]),
		Series:   make([]Series, 0, min(len(parsed.Data.Result), query.MaxSeries)),
		Warnings: cleanWarnings(parsed.Warnings),
	}
	if len(result.Warnings) > 0 {
		result.Partial = true
	}
	diskQuery := query.TemplateID == datasource.DiskCapacityTemplate
	hostQuery := strings.HasPrefix(query.TemplateID, "prometheus.runtime.host.")
	totalPoints := 0
	allSeriesStale := true
	staleAfter := max(2*query.Step, 2*time.Minute)
	seenInstances := make(map[[4]string]struct{})
	for index, rawSeries := range parsed.Data.Result {
		if index >= query.MaxSeries {
			result.Partial = true
			addWarning(&result.Warnings, "result exceeded the requested series limit")
			break
		}
		series, err := parseSeries(rawSeries, query.MaxPoints)
		if err != nil {
			result.Partial = true
			addWarning(&result.Warnings, "one or more series could not be parsed")
			continue
		}
		if len(series.Samples) == 0 {
			result.Partial = true
			addWarning(&result.Warnings, "one or more series had no valid samples")
			continue
		}
		if diskQuery {
			// Keep only public identities. Never retain a device, path or exporter metadata.
			labels, ok := datasource.DiskLabels(series.Labels, query)
			if !ok || len(series.Samples) != len(rawSeries.Values) {
				result.Partial = true
				addWarning(&result.Warnings, "invalid disk identity or samples")
				continue
			}
			series.Labels = labels
		}
		if hostQuery && (len(series.Samples) != len(rawSeries.Values) || !validRuntimeGrid(series, query, queryType, "host_id", "instance")) {
			// Retain partial observations for inspection, never as complete controls.
			result.Partial = true
			addWarning(&result.Warnings, "invalid host identity or incomplete sample grid")
		}
		if containerQuery && (len(series.Samples) != len(rawSeries.Values) || !validRuntimeGrid(series, query, queryType, "host_id", "instance", "id")) {
			result.Partial = true
			addWarning(&result.Warnings, "invalid container identity or incomplete sample grid")
		}
		if metric, _, _ := instanceMetric(query.TemplateID); metric != "" {
			labels, ok := instanceLabels(series.Labels, query)
			if !ok || len(series.Samples) != len(rawSeries.Values) || !validInstanceSamples(series.Samples, query) {
				result.Partial = true
				addWarning(&result.Warnings, "invalid instance identity or samples")
				continue
			}
			series.Labels = labels
			// Service, environment and runtime are fixed by this query.
			key := [4]string{labels["project"], labels["host_id"], labels["container"], labels["release"]}
			if _, duplicate := seenInstances[key]; duplicate {
				result.Partial = true
				addWarning(&result.Warnings, "duplicate instance identity")
			}
			seenInstances[key] = struct{}{}
			if queryType == datasource.QueryTypeRange && len(series.Samples) != int(query.End.Sub(query.Start)/query.Step)+1 {
				result.Partial = true
				addWarning(&result.Warnings, "incomplete instance sample grid")
			}
		}
		if totalPoints+len(series.Samples) > datasource.MaxQueryTotalPoints {
			remaining := datasource.MaxQueryTotalPoints - totalPoints
			if remaining <= 0 {
				result.Partial = true
				addWarning(&result.Warnings, "result exceeded the total sample limit")
				break
			}
			series.Samples = series.Samples[:remaining]
			result.Partial = true
			addWarning(&result.Warnings, "result was truncated at the total sample limit")
		}
		if len(series.Samples) == query.MaxPoints && len(rawSeries.Values) > query.MaxPoints {
			result.Partial = true
			addWarning(&result.Warnings, "one or more series exceeded the requested point limit")
		}
		totalPoints += len(series.Samples)
		latest := series.Samples[len(series.Samples)-1].Timestamp
		if result.LatestSampleAt == nil || latest.After(*result.LatestSampleAt) {
			result.LatestSampleAt = &latest
		}
		if query.End.Sub(latest) <= staleAfter {
			allSeriesStale = false
		}
		result.Series = append(result.Series, series)
	}
	result.Empty = len(result.Series) == 0
	result.Stale = !result.Empty && allSeriesStale
	if diskQuery && !result.Empty {
		if _, ok := DiskGrid(result.Series, query, queryType); !ok {
			result.Partial = true
			addWarning(&result.Warnings, "missing or ambiguous disk capacity pair")
		}
	}
	completeRange := queryType == datasource.QueryTypeRange && !result.Empty && !result.Partial && !result.Stale
	result.HostScrapesChecked = (hostQuery || diskQuery) && completeRange
	result.ContainerScrapesChecked = containerQuery && completeRange
	result.ReadinessScrapesChecked = query.TemplateID == readinessTemplateID && completeRange
	return result, nil
}

type responseEnvelope struct {
	Status   string   `json:"status"`
	Error    string   `json:"error"`
	Warnings []string `json:"warnings"`
	Data     struct {
		ResultType string      `json:"resultType"`
		Result     []rawSeries `json:"result"`
	} `json:"data"`
}

type rawSeries struct {
	Metric map[string]any      `json:"metric"`
	Values [][]json.RawMessage `json:"values"`
	Value  []json.RawMessage   `json:"value"`
}

func parseResponse(body []byte, queryType string) (responseEnvelope, error) {
	var response responseEnvelope
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.UseNumber()
	if err := decoder.Decode(&response); err != nil {
		return responseEnvelope{}, errors.New("response is not valid JSON")
	}
	if response.Status != "success" {
		return responseEnvelope{}, errors.New("Prometheus API response status is not success")
	}
	expectedType := "matrix"
	if queryType == datasource.QueryTypeInstant {
		expectedType = "vector"
		for index := range response.Data.Result {
			response.Data.Result[index].Values = [][]json.RawMessage{response.Data.Result[index].Value}
		}
	}
	if response.Data.ResultType != expectedType {
		return responseEnvelope{}, errors.New("Prometheus response type does not match the query")
	}
	return response, nil
}

// formatQueryTimestamp preserves exact milliseconds without floating-point
// rounding at half-millisecond boundaries, including times before the epoch.
func formatQueryTimestamp(timestamp time.Time) string {
	milliseconds := timestamp.UnixMilli()
	sign := ""
	if milliseconds < 0 {
		sign = "-"
		milliseconds = -milliseconds
	}
	return fmt.Sprintf("%s%d.%03d", sign, milliseconds/1000, milliseconds%1000)
}

func parseSeries(raw rawSeries, maxPoints int) (Series, error) {
	if len(raw.Metric) == 0 || len(raw.Metric) > MaxMetricLabels {
		return Series{}, errors.New("metric labels are outside bounds")
	}
	labels := make(map[string]string, len(raw.Metric))
	for key, value := range raw.Metric {
		text, ok := value.(string)
		if !ok || strings.TrimSpace(key) == "" || len(key) > MaxMetricLabelSize || len(text) > MaxMetricLabelSize {
			return Series{}, errors.New("metric label is invalid")
		}
		labels[key] = text
	}
	series := Series{Labels: labels, Samples: make([]Sample, 0, min(len(raw.Values), maxPoints))}
	for _, pair := range raw.Values {
		if len(pair) != 2 {
			continue
		}
		var timestampValue, sampleValue string
		if err := json.Unmarshal(pair[0], &timestampValue); err != nil {
			timestampValue = string(pair[0])
		}
		if err := json.Unmarshal(pair[1], &sampleValue); err != nil {
			return Series{}, errors.New("sample value is invalid")
		}
		timestamp, err := strconv.ParseFloat(timestampValue, 64)
		if err != nil || math.IsNaN(timestamp) || math.IsInf(timestamp, 0) {
			continue
		}
		value, err := strconv.ParseFloat(sampleValue, 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
			continue
		}
		milliseconds := math.Round(timestamp * 1000)
		if milliseconds < math.MinInt64 || milliseconds >= math.MaxInt64 {
			continue
		}
		series.Samples = append(series.Samples, Sample{Timestamp: time.UnixMilli(int64(milliseconds)).UTC(), Value: value})
	}
	sort.Slice(series.Samples, func(left, right int) bool {
		return series.Samples[left].Timestamp.Before(series.Samples[right].Timestamp)
	})
	if len(series.Samples) > maxPoints {
		series.Samples = series.Samples[:maxPoints]
	}
	return series, nil
}

const (
	// ReadinessScrapeMaxAgeSeconds is exclusive, matching the probe TTL.
	ReadinessScrapeMaxAgeSeconds = 15
	clockDifferenceTemplateID    = "prometheus.service.clock_difference.v1"
	readinessTemplateID          = "prometheus.service.readiness.v1"
	poolWaitsTemplateID          = "prometheus.database.pool_waits.v1"
	lockWaitsTemplateID          = "prometheus.database.lock_waits.v1"
	ioWaitsTemplateID            = "prometheus.database.io_waits.v1"
)

// A scrape measures live counters directly. For cached gauges use the
// observation timestamp, since a fresh scrape can contain an old value.
func instanceMetric(template string) (name, unit, timestampMetric string) {
	switch template {
	case clockDifferenceTemplateID:
		return "demo_service_time_seconds", "seconds", ""
	case readinessTemplateID:
		return "demo_service_ready", "boolean", "demo_service_readiness_timestamp_seconds"
	case poolWaitsTemplateID:
		return "db_client_pool_waits_total", "waits", ""
	case lockWaitsTemplateID:
		return "db_client_lock_waits_observed_total", "waits", ""
	case ioWaitsTemplateID:
		return "db_client_io_waits_observed_total", "waits", ""
	case "prometheus.database.cpu_pressure.v1":
		return "demo_database_cpu_pressure_percent", "percent", "demo_database_pressure_timestamp_seconds"
	case "prometheus.database.io_pressure.v1":
		return "demo_database_io_pressure_percent", "percent", "demo_database_pressure_timestamp_seconds"
	}
	return "", "", ""
}

// Keep the explicit application identity, never the scrape address or arbitrary
// exporter labels. A target label can shadow a conflicting exported label.
func instanceLabels(labels map[string]string, query datasource.NormalizedQuery) (map[string]string, bool) {
	if labels["service"] != query.Service || labels["env"] != query.Environment ||
		labels["job"] != "demo" || labels["runtime_type"] != "docker-compose" || labels["host"] != labels["host_id"] {
		return nil, false
	}
	// Only host_id survives projection, so check the exporter's host first.
	if exported, ok := labels["exported_host"]; ok && exported != labels["host"] {
		return nil, false
	}
	identity := make(map[string]string, 7)
	for _, key := range []string{"project", "service", "env", "host_id", "container", "release", "runtime_type"} {
		value := labels[key]
		if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
			return nil, false
		}
		if exported, ok := labels["exported_"+key]; ok && exported != value {
			return nil, false
		}
		identity[key] = value
	}
	return identity, true
}

// ValidWaitCount accepts only nonnegative counts in the exact integer
// range of the sample representation, including when replaying stored data.
func ValidWaitCount(value float64) bool {
	return value >= 0 && value < 1<<53 && math.Trunc(value) == value
}

func validInstanceSamples(samples []Sample, query datasource.NormalizedQuery) bool {
	_, unit, _ := instanceMetric(query.TemplateID)
	for i, sample := range samples {
		switch unit {
		case "seconds":
			// parseSeries already rejected non-finite values. Either sign is valid.
			if query.TemplateID != clockDifferenceTemplateID {
				return false
			}
		case "waits":
			// A reset makes the process history ambiguous for this snapshot.
			if !ValidWaitCount(sample.Value) || (i > 0 && sample.Value < samples[i-1].Value) {
				return false
			}
		case "percent":
			if !(sample.Value >= 0 && sample.Value <= 100) {
				return false
			}
		case "boolean":
			if sample.Value != 0 && sample.Value != 1 {
				return false
			}
		default:
			return false
		}
		if query.QueryType == datasource.QueryTypeInstant {
			return len(samples) == 1 && sample.Timestamp.Equal(query.End)
		}
		if sample.Timestamp.Before(query.Start) || sample.Timestamp.After(query.End) ||
			sample.Timestamp.Sub(query.Start)%query.Step != 0 ||
			(i > 0 && !sample.Timestamp.After(samples[i-1].Timestamp)) {
			return false
		}
	}
	return true
}

func buildExpression(query datasource.NormalizedQuery, containerQuery bool) (string, string, error) {
	if query.TemplateID == "" || query.Version != 1 {
		return "", "", errors.New("template ID or version is invalid")
	}
	service, environment := strconv.Quote(query.Service), strconv.Quote(query.Environment)
	selector := "service=" + service + ",env=" + environment
	if metric, unit, timestamp := instanceMetric(query.TemplateID); metric != "" {
		// Full label-set matching keeps different releases and replicas separate.
		scope := "{" + selector + `,job="demo",runtime_type="docker-compose"}`
		value := metric + scope
		measuredAt := "timestamp(" + value + ")"
		if timestamp != "" {
			measuredAt = timestamp + scope
		}
		age := "(time() - " + measuredAt + ")"
		info := "demo_service_info" + scope
		if query.TemplateID == clockDifferenceTemplateID {
			// Use the raw sample timestamp, not the query evaluation time.
			// A future application clock must remain visible as a positive delta.
			return "(" + value + " - " + measuredAt + ") and (" + value + " > 0) and (" + info + " == 1)" +
				" and (" + measuredAt + " == timestamp(" + info + "))" +
				" and (" + age + " >= 0) and (" + age + " < 15)", unit, nil
		}
		expression := value + " and (" + info + " == 1)" +
			" and (" + age + " >= 0) and (" + age + " < 15)"
		if query.TemplateID == readinessTemplateID {
			// Lookback selects the last point independently for each gauge.
			// An old value must not borrow a newer probe time, and a future
			// probe must not become valid merely because evaluation caught up.
			scraped := "timestamp(" + value + ")"
			expression += " and (" + scraped + " > time() - " + strconv.Itoa(ReadinessScrapeMaxAgeSeconds) + ")" +
				" and (" + scraped + " <= time())" +
				" and (" + scraped + " == timestamp(" + measuredAt + "))" +
				" and (" + scraped + " == timestamp(" + info + "))" +
				" and (" + measuredAt + " <= " + scraped + ")"
		}
		return expression, unit, nil
	}
	switch query.TemplateID {
	case datasource.DiskCapacityTemplate:
		return diskExpression(selector), "bytes", nil
	case "prometheus.service.latency.v1":
		return "histogram_quantile(0.95, sum by (le, route) (rate(demo_http_request_duration_seconds_bucket{" + selector + "}[5m])))", "seconds", nil
	case "prometheus.service.error_ratio.v1":
		all := "sum by (route) (rate(demo_http_requests_total{" + selector + "}[5m]))"
		failures := "sum by (route) (rate(demo_http_requests_total{" + selector + ",status=~\"5..\"}[5m]))"
		return failures + " / clamp_min(" + all + ", 1e-12)", "ratio", nil
	case "prometheus.service.request_rate.v1":
		return "sum by (route) (rate(demo_http_requests_total{" + selector + "}[5m]))", "requests_per_second", nil
	case "prometheus.container.cpu.v1":
		return "sum by (container) (rate(container_cpu_usage_seconds_total{" + selector + "}[5m]))", "cores", nil
	case "prometheus.container.memory.v1":
		return "sum by (container) (container_memory_working_set_bytes{" + selector + "})", "bytes", nil
	case "prometheus.database.query_latency.v1":
		return "histogram_quantile(0.95, sum by (le, operation) (rate(db_client_query_duration_seconds_bucket{" + selector + "}[5m])))", "seconds", nil
	case "prometheus.node.capacity.v1":
		return "node_memory_MemAvailable_bytes{" + selector + "}", "bytes", nil
	case "prometheus.runtime.container.cpu.v1":
		return "sum by (id, host_id, mapping_status, container_label_com_docker_compose_service) (rate(container_cpu_usage_seconds_total{" + selector + "}[5m]))", "cores", nil
	case "prometheus.runtime.container.memory.v1":
		if containerQuery {
			return containerExpression("container_memory_working_set_bytes{"+selector+"}", false), "bytes", nil
		}
		return "sum by (id, host_id, mapping_status, container_label_com_docker_compose_service) (container_memory_working_set_bytes{" + selector + "})", "bytes", nil
	case "prometheus.runtime.container.oom_events.v1":
		if containerQuery {
			return containerExpression("container_oom_events_total{"+selector+"}", true), "events", nil
		}
		return "sum by (id, host_id, mapping_status, container_label_com_docker_compose_service) (increase(container_oom_events_total{" + selector + "}[5m]))", "events", nil
	case "prometheus.runtime.container.start_time.v1":
		if containerQuery {
			return containerExpression("container_start_time_seconds{"+selector+"}", false), "unix_seconds", nil
		}
		return "max by (id, host_id, mapping_status, container_label_com_docker_compose_service) (container_start_time_seconds{" + selector + "})", "unix_seconds", nil
	case "prometheus.runtime.host.cpu.v1":
		return hostExpression("node_cpu_seconds_total{"+selector+`,mode!="idle"}`, true), "cores", nil
	case "prometheus.runtime.host.memory_available.v1":
		return hostExpression("node_memory_MemAvailable_bytes{"+selector+"}", false), "bytes", nil
	case "prometheus.runtime.host.load.v1":
		return hostExpression("node_load1{"+selector+"}", false), "load_average", nil
	default:
		return "", "", errors.New("template is not registered for Prometheus execution")
	}
}

func validateNormalizedQuery(query datasource.NormalizedQuery) error {
	templates, issues := datasource.ResolveTemplates(datasource.SourcePrometheus, []string{query.TemplateID})
	if len(issues) != 0 || len(templates) != 1 || templates[0].Version != query.Version {
		return errors.New("template is not registered for Prometheus")
	}
	queryType := query.QueryType
	if queryType == "" {
		queryType = datasource.QueryTypeRange
	}
	parameters := datasource.QueryParameters{
		Service: query.Service, Environment: query.Environment,
		QueryType: queryType,
		MaxSeries: query.MaxSeries, MaxPoints: query.MaxPoints,
	}
	if queryType == datasource.QueryTypeInstant {
		parameters.At = query.End.Format(time.RFC3339Nano)
	} else {
		parameters.Start = query.Start.Format(time.RFC3339Nano)
		parameters.End = query.End.Format(time.RFC3339Nano)
		parameters.Step = query.Step.String()
	}
	_, issues = datasource.ValidateQuery(templates[0], parameters)
	if len(issues) != 0 {
		return errors.New("normalized query exceeds the registered template budget")
	}
	return nil
}

func cleanWarnings(warnings []string) []string {
	cleaned := make([]string, 0, min(len(warnings), MaxWarnings))
	for _, warning := range warnings {
		addWarning(&cleaned, warning)
	}
	return cleaned
}

func addWarning(warnings *[]string, warning string) {
	if len(*warnings) >= MaxWarnings {
		return
	}
	warning = strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return ' '
		}
		return character
	}, strings.TrimSpace(warning))
	if len(warning) > MaxWarningLength {
		warning = warning[:MaxWarningLength]
	}
	if warning != "" {
		*warnings = append(*warnings, warning)
	}
}

func classifyReadError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		return queryError(ErrorTimeout, err)
	}
	return queryError(ErrorNetwork, err)
}

type timeoutError interface{ Timeout() bool }

func isTimeout(err error) bool {
	var timeout timeoutError
	return errors.As(err, &timeout) && timeout.Timeout()
}

func queryError(category ErrorCategory, cause error) error {
	return &QueryError{Category: category, Cause: cause}
}
