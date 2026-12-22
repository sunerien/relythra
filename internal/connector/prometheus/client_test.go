package prometheus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/security/outbound"
	"github.com/Weiki886/relythra/internal/security/secrets"
)

const prometheusResponse = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"service":"checkout-api","env":"prod"},"values":[[1793772240,"1.25"],[1793772300,"2.5"]]}]}}`

func TestQueryUsesFixedTemplateAndBoundedReadonlyRequest(t *testing.T) {
	const canary = "prometheus-query-secret-canary"
	reference, err := secrets.ParseReference("env:PROMETHEUS_QUERY_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != "/api/v1/query_range" {
			t.Errorf("request = %s %s", request.Method, request.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if request.Header.Get("Authorization") != "Bearer "+canary {
			t.Error("missing Bearer credential")
		}
		query := request.URL.Query().Get("query")
		if !strings.Contains(query, `demo_http_request_duration_seconds_bucket{service="checkout-api",env="prod"}`) {
			t.Errorf("query is not the registered fixed template: %s", query)
		}
		if strings.Contains(request.URL.String(), canary) || request.Body != http.NoBody {
			t.Error("credential leaked into URL or unexpected request body")
		}
		if request.URL.Query().Get("step") != "30s" {
			t.Errorf("step = %q", request.URL.Query().Get("step"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, prometheusResponse)
	}))
	defer server.Close()

	connector := newTestConnector(t, server, func(_ context.Context, got secrets.Reference) (secrets.Secret, error) {
		if got.String() != reference.String() {
			t.Fatalf("secret reference = %q", got.String())
		}
		return secrets.New(canary)
	})
	query := validQuery("prometheus.service.latency.v1")
	result, err := connector.Query(context.Background(), Target{Endpoint: server.URL, SecretReference: &reference}, query)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if result.TemplateID != query.TemplateID || result.TemplateVersion != 1 || result.Unit != "seconds" || result.Partial || result.Empty || result.Stale {
		t.Fatalf("result metadata = %+v", result)
	}
	if len(result.Series) != 1 || len(result.Series[0].Samples) != 2 || result.Series[0].Samples[1].Value != 2.5 {
		t.Fatalf("series = %+v", result.Series)
	}
	if result.ResponseSHA256 == "" || result.Duration < 0 || result.Query == "" || strings.Contains(fmt.Sprintf("%#v", result), canary) {
		t.Fatalf("unsafe/incomplete query metadata = %+v", result)
	}
}

func TestQuerySupportsOnlyRegisteredPrometheusTemplates(t *testing.T) {
	server, called := newCountingServer(t, prometheusResponse)
	connector := newTestConnector(t, server, nil)
	if _, err := connector.Query(context.Background(), Target{Endpoint: server.URL}, validQuery("prometheus.service.latency.v1")); err != nil {
		t.Fatalf("known template: %v", err)
	}
	if *called != 1 {
		t.Fatalf("request count = %d", *called)
	}
	unknown := validQuery("prometheus.user.query.v1")
	if _, err := connector.Query(context.Background(), Target{Endpoint: server.URL}, unknown); err == nil {
		t.Fatal("unknown template was executed")
	}
	if *called != 1 {
		t.Fatalf("unknown template reached Prometheus; requests=%d", *called)
	}
}

func TestRequestRateResultRetainsValidatedQueryScope(t *testing.T) {
	// Aggregation retains only route. Response labels cannot supply query scope.
	response := strings.ReplaceAll(prometheusResponse, `"service":"checkout-api","env":"prod"`, `"route":"/checkout"`)
	server, _ := newCountingServer(t, response)
	connector := newTestConnector(t, server, nil)
	query := validQuery("prometheus.service.request_rate.v1")
	result, err := connector.Query(context.Background(), Target{Endpoint: server.URL}, query)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var scope struct {
		Service     string `json:"service"`
		Environment string `json:"environment"`
	}
	if err := json.Unmarshal(encoded, &scope); err != nil {
		t.Fatal(err)
	}
	if scope.Service != query.Service || scope.Environment != query.Environment {
		t.Fatalf("query scope = %+v, want %s/%s", scope, query.Service, query.Environment)
	}
}

func TestQueryPreservesMillisecondSampleGrid(t *testing.T) {
	for _, offset := range []time.Duration{2 * time.Millisecond, 2700 * time.Microsecond, 123456789 * time.Nanosecond, 999500 * time.Microsecond} {
		t.Run(offset.String(), func(t *testing.T) {
			query := validQuery("prometheus.service.request_rate.v1")
			query.Start = query.Start.Add(offset)
			query.End = query.End.Add(offset)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Echo the serialized query bounds as Prometheus evaluation times.
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"route":"/checkout"},"values":[[%s,"10"],[%s,"10"]]}]}}`, r.URL.Query().Get("start"), r.URL.Query().Get("end"))
			}))
			defer server.Close()
			result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Start.Equal(query.Start.Round(time.Millisecond)) || !result.End.Equal(query.End.Round(time.Millisecond)) ||
				len(result.Series) != 1 || len(result.Series[0].Samples) != 2 ||
				!result.Series[0].Samples[0].Timestamp.Equal(query.Start.Round(time.Millisecond)) ||
				!result.Series[0].Samples[1].Timestamp.Equal(query.End.Round(time.Millisecond)) {
				t.Fatalf("fractional query grid changed: %+v", result.Series)
			}
		})
	}
}

func TestQueryRejectsWindowCollapsedByMillisecondPrecision(t *testing.T) {
	server, called := newCountingServer(t, prometheusResponse)
	query := validQuery("prometheus.service.request_rate.v1")
	query.Start = query.End.Add(-100 * time.Microsecond)
	_, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
	if !IsErrorCategory(err, ErrorInvalidQuery) || *called != 0 {
		t.Fatalf("collapsed window reached source: err=%v calls=%d", err, *called)
	}
}

func TestRegisteredTemplatesBuildExpectedPromQLAndUnits(t *testing.T) {
	tests := []struct {
		templateID string
		query      string
		unit       string
	}{
		{
			templateID: "prometheus.service.latency.v1",
			query:      `histogram_quantile(0.95, sum by (le, route) (rate(demo_http_request_duration_seconds_bucket{service="checkout-api",env="prod"}[5m])))`,
			unit:       "seconds",
		},
		{
			templateID: "prometheus.service.error_ratio.v1",
			query:      `sum by (route) (rate(demo_http_requests_total{service="checkout-api",env="prod",status=~"5.."}[5m])) / clamp_min(sum by (route) (rate(demo_http_requests_total{service="checkout-api",env="prod"}[5m])), 1e-12)`,
			unit:       "ratio",
		},
		{
			templateID: "prometheus.service.request_rate.v1",
			query:      `sum by (route) (rate(demo_http_requests_total{service="checkout-api",env="prod"}[5m]))`,
			unit:       "requests_per_second",
		},
		{
			templateID: "prometheus.container.cpu.v1",
			query:      `sum by (container) (rate(container_cpu_usage_seconds_total{service="checkout-api",env="prod"}[5m]))`,
			unit:       "cores",
		},
		{
			templateID: "prometheus.container.memory.v1",
			query:      `sum by (container) (container_memory_working_set_bytes{service="checkout-api",env="prod"})`,
			unit:       "bytes",
		},
		{
			templateID: "prometheus.database.query_latency.v1",
			query:      `histogram_quantile(0.95, sum by (le, operation) (rate(db_client_query_duration_seconds_bucket{service="checkout-api",env="prod"}[5m])))`,
			unit:       "seconds",
		},
		{
			templateID: "prometheus.node.capacity.v1",
			query:      `node_memory_MemAvailable_bytes{service="checkout-api",env="prod"}`,
			unit:       "bytes",
		},
		{
			templateID: "prometheus.runtime.container.cpu.v1",
			query:      `sum by (id, host_id, mapping_status, container_label_com_docker_compose_service) (rate(container_cpu_usage_seconds_total{service="checkout-api",env="prod"}[5m]))`,
			unit:       "cores",
		},
		{
			templateID: "prometheus.runtime.container.memory.v1",
			query:      `sum by (id, host_id, mapping_status, container_label_com_docker_compose_service) (container_memory_working_set_bytes{service="checkout-api",env="prod"})`,
			unit:       "bytes",
		},
		{
			templateID: "prometheus.runtime.container.oom_events.v1",
			query:      `sum by (id, host_id, mapping_status, container_label_com_docker_compose_service) (increase(container_oom_events_total{service="checkout-api",env="prod"}[5m]))`,
			unit:       "events",
		},
		{
			templateID: "prometheus.runtime.container.start_time.v1",
			query:      `max by (id, host_id, mapping_status, container_label_com_docker_compose_service) (container_start_time_seconds{service="checkout-api",env="prod"})`,
			unit:       "unix_seconds",
		},
		{
			templateID: "prometheus.runtime.host.cpu.v1",
			query:      `sum by (host_id, instance) (rate(node_cpu_seconds_total{service="checkout-api",env="prod",mode!="idle"}[5m]))`,
			unit:       "cores",
		},
		{
			templateID: "prometheus.runtime.host.memory_available.v1",
			query:      `max by (host_id, instance) (node_memory_MemAvailable_bytes{service="checkout-api",env="prod"})`,
			unit:       "bytes",
		},
		{
			templateID: "prometheus.runtime.host.load.v1",
			query:      `max by (host_id, instance) (node_load1{service="checkout-api",env="prod"})`,
			unit:       "load_average",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.templateID, func(t *testing.T) {
			query, unit, err := buildExpression(validQuery(testCase.templateID), false)
			if err != nil {
				t.Fatalf("buildExpression: %v", err)
			}
			if strings.HasPrefix(testCase.templateID, "prometheus.runtime.host.") {
				// The fixed aggregation is followed by source timestamp checks.
				if !strings.HasPrefix(query, testCase.query+" ") || unit != testCase.unit {
					t.Fatalf("unexpected host query %s (%s)", query, unit)
				}
				return
			}
			if query != testCase.query || unit != testCase.unit {
				t.Fatalf("expression = %q (%s), want %q (%s)", query, unit, testCase.query, testCase.unit)
			}
		})
	}
}

func TestInstantQueryUsesFixedTemplateAndParsesVectorResponse(t *testing.T) {
	const instant = `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"service":"checkout-api","env":"prod","route":"/orders"},"value":[1793772300,"12.5"]}]}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != "/api/v1/query" {
			t.Errorf("request = %s %s", request.Method, request.URL.Path)
		}
		parameters := request.URL.Query()
		if parameters.Get("time") != "1793772300.000" || parameters.Has("start") || parameters.Has("end") || parameters.Has("step") {
			t.Errorf("instant parameters = %#v", parameters)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, instant)
	}))
	defer server.Close()

	query := validQuery("prometheus.service.request_rate.v1")
	query.QueryType = datasource.QueryTypeInstant
	query.Start = query.End
	query.Step, query.MaxPoints = 0, 1
	result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
	if err != nil {
		t.Fatalf("instant Query: %v", err)
	}
	if result.QueryType != datasource.QueryTypeInstant || len(result.Series) != 1 || len(result.Series[0].Samples) != 1 || result.Series[0].Samples[0].Value != 12.5 || !result.Series[0].Samples[0].Timestamp.Equal(query.End) {
		t.Fatalf("instant result = %+v", result)
	}
}

func TestQueryMarksWarningsAndMalformedSeriesPartialWhileKeepingValidSeries(t *testing.T) {
	body := `{"status":"success","warnings":["partial response"],"data":{"resultType":"matrix","result":[{"metric":{"service":"checkout-api","env":"prod"},"values":[[1793772000,"1"]]},{"metric":{"service":"bad"},"values":[["bad","NaN"]]}]}}`
	server, _ := newCountingServer(t, body)
	result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, validQuery("prometheus.service.request_rate.v1"))
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if !result.Partial || len(result.Series) != 1 || len(result.Warnings) < 2 {
		t.Fatalf("partial result = %+v", result)
	}
}

func TestQueryReportsEmptyAsMissingAndMarksStaleSamples(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		server, _ := newCountingServer(t, `{"status":"success","data":{"resultType":"matrix","result":[]}}`)
		result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, validQuery("prometheus.service.request_rate.v1"))
		if err != nil {
			t.Fatal(err)
		}
		if !result.Empty || result.Stale || result.Partial {
			t.Fatalf("empty result semantics = %+v", result)
		}
	})

	t.Run("stale", func(t *testing.T) {
		server, _ := newCountingServer(t, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"service":"checkout-api","env":"prod"},"values":[[1793772000,"1"]]}]}}`)
		query := validQuery("prometheus.service.request_rate.v1")
		query.End = time.Unix(1793772300, 0).UTC()
		result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
		if err != nil {
			t.Fatal(err)
		}
		if !result.Stale {
			t.Fatalf("stale sample was not marked: %+v", result)
		}
	})
}

func TestQueryRejectsResponseOverBudgetAndHTTPThrottle(t *testing.T) {
	t.Run("too many series", func(t *testing.T) {
		server, _ := newCountingServer(t, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"service":"checkout-api","env":"prod"},"values":[[1793772000,"1"]]},{"metric":{"service":"checkout-api","env":"prod","route":"/extra"},"values":[[1793772000,"1"]]}]}}`)
		query := validQuery("prometheus.service.request_rate.v1")
		query.MaxSeries = 1
		result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Series) != 1 || !result.Partial {
			t.Fatalf("series limit result = %+v", result)
		}
	})

	t.Run("rate limit", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer server.Close()
		_, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, validQuery("prometheus.service.request_rate.v1"))
		if !IsErrorCategory(err, ErrorRateLimited) {
			t.Fatalf("error = %v, want rate limited", err)
		}
	})

	t.Run("too many points in one series", func(t *testing.T) {
		body := `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"service":"checkout-api","env":"prod"},"values":[[1793772000,"1"],[1793772030,"2"],[1793772060,"3"]]}]}}`
		server, _ := newCountingServer(t, body)
		query := validQuery("prometheus.service.request_rate.v1")
		query.End = query.Start.Add(30 * time.Second)
		query.MaxPoints = 2
		result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if len(result.Series) != 1 || len(result.Series[0].Samples) != 2 || !result.Partial {
			t.Fatalf("point limit result = %+v", result)
		}
	})

	t.Run("response byte limit", func(t *testing.T) {
		server, _ := newCountingServer(t, strings.Repeat("x", MaxResponseBytes+1))
		_, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, validQuery("prometheus.service.request_rate.v1"))
		if !IsErrorCategory(err, ErrorResponseTooLarge) {
			t.Fatalf("error = %v, want response too large", err)
		}
	})
}

func TestQueryRejectsInsufficientBudgetBeforeNetwork(t *testing.T) {
	server, called := newCountingServer(t, prometheusResponse)
	query := validQuery("prometheus.service.latency.v1")
	query.MaxSeries, query.MaxPoints = 100, datasource.MaxQueryMaxPoints
	_, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
	if !IsErrorCategory(err, ErrorInvalidQuery) {
		t.Fatalf("error = %v, want invalid query", err)
	}
	if *called != 0 {
		t.Fatalf("invalid budget performed %d requests", *called)
	}
}

func TestQueryClassifiesResponseBodyTimeout(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       errorReadCloser{err: testTimeoutError{}},
			Header:     make(http.Header),
		}, nil
	})}
	connector := &Connector{
		policy:   allowTestTargetPolicy{},
		resolver: resolverFunc(nil),
		client:   client,
	}
	_, err := connector.Query(context.Background(), Target{Endpoint: "https://metrics.example.test"}, validQuery("prometheus.service.request_rate.v1"))
	if !IsErrorCategory(err, ErrorTimeout) {
		t.Fatalf("error = %v, want timeout", err)
	}
}

func newTestConnector(t *testing.T, server *httptest.Server, resolve func(context.Context, secrets.Reference) (secrets.Secret, error)) *Connector {
	t.Helper()
	var resolver SecretResolver = resolverFunc(resolve)
	return &Connector{
		policy:   allowTestTargetPolicy{},
		resolver: resolver,
		client:   server.Client(),
	}
}

type allowTestTargetPolicy struct{}

func (allowTestTargetPolicy) Validate(ctx context.Context, rawURL string) (outbound.Target, error) {
	return outbound.Target{}, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (roundTrip roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

type errorReadCloser struct{ err error }

func (reader errorReadCloser) Read([]byte) (int, error) { return 0, reader.err }
func (errorReadCloser) Close() error                    { return nil }

type testTimeoutError struct{}

func (testTimeoutError) Error() string   { return "test timeout" }
func (testTimeoutError) Timeout() bool   { return true }
func (testTimeoutError) Temporary() bool { return true }

type resolverFunc func(context.Context, secrets.Reference) (secrets.Secret, error)

func (resolve resolverFunc) Resolve(ctx context.Context, reference secrets.Reference) (secrets.Secret, error) {
	if resolve == nil {
		return secrets.Secret{}, secrets.ErrUnavailable
	}
	return resolve(ctx, reference)
}

func newCountingServer(t *testing.T, body string) (*httptest.Server, *int) {
	t.Helper()
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

func validQuery(templateID string) datasource.NormalizedQuery {
	return datasource.NormalizedQuery{
		TemplateID: templateID, Version: 1, Service: "checkout-api", Environment: "prod",
		Start: time.Unix(1793772000, 0).UTC(), End: time.Unix(1793772300, 0).UTC(),
		Step: 30 * time.Second, MaxSeries: 4, MaxPoints: 16,
	}
}

func TestRuntimeQueryUsesGetThroughReadonlyGateway(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "readonly gateway rejects non GET", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/api/v1/query_range" || !strings.Contains(r.URL.Query().Get("query"), "container_memory_working_set_bytes") || r.URL.Query().Get("step") != "30s" {
			t.Errorf("runtime query did not use fixed GET endpoint: %v", r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, prometheusResponse)
	}))
	defer server.Close()
	connector := newTestConnector(t, server, nil)
	_, err := connector.Query(context.Background(), Target{Endpoint: server.URL}, validQuery("prometheus.runtime.container.memory.v1"))
	if err != nil {
		t.Fatalf("runtime readonly query: %v", err)
	}
}

func TestQueryUsesAlreadyResolvedSecretWithoutResolvingReferenceAgain(t *testing.T) {
	const canary = "prometheus-scoped-secret-canary"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+canary {
			t.Errorf("authorization header = %q", request.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, prometheusResponse)
	}))
	defer server.Close()

	connector := newTestConnector(t, server, func(context.Context, secrets.Reference) (secrets.Secret, error) {
		return secrets.Secret{}, errors.New("resolver must not be called for scoped secret")
	})
	secret, err := secrets.New(canary)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := secrets.ParseReference("env:PROMETHEUS_TEST_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connector.Query(context.Background(), Target{
		Endpoint: server.URL, SecretReference: &reference, ResolvedSecret: &secret,
	}, validQuery("prometheus.service.latency.v1")); err != nil {
		t.Fatalf("Query: %v", err)
	}
}

// These URLs are also used by the Evidence size regressions. Build them through
// the real Connector so a shortened or stale fixture cannot hide payload growth.
func TestRuntimeSourceReferencesMatchEvidenceBudgetFixtures(t *testing.T) {
	data, err := os.ReadFile("../../../test/fixtures/runtime-source-references.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		TemplateID      string    `json:"template_id"`
		Endpoint        string    `json:"endpoint"`
		Service         string    `json:"service"`
		Environment     string    `json:"environment"`
		Start           time.Time `json:"start"`
		End             time.Time `json:"end"`
		Step            string    `json:"step"`
		SourceReference string    `json:"source_reference"`
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	if len(fixtures) != 2 {
		t.Fatalf("source URL fixtures = %d, want memory and OOM", len(fixtures))
	}
	for _, fixture := range fixtures {
		t.Run(fixture.TemplateID, func(t *testing.T) {
			connector := &Connector{
				policy: allowTestTargetPolicy{}, resolver: resolverFunc(nil),
				client: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
					if request.URL.String() != fixture.SourceReference {
						t.Errorf("generated URL = %q, want fixture %q", request.URL.String(), fixture.SourceReference)
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(prometheusResponse)), Header: make(http.Header)}, nil
				})},
			}
			query := validQuery(fixture.TemplateID)
			query.Service, query.Environment = fixture.Service, fixture.Environment
			query.Start, query.End = fixture.Start, fixture.End
			query.Step, err = time.ParseDuration(fixture.Step)
			if err != nil {
				t.Fatal(err)
			}
			result, err := connector.Query(context.Background(), Target{Endpoint: fixture.Endpoint}, query)
			if err != nil || result.SourceReference != fixture.SourceReference {
				t.Fatalf("Query reference = %q, error %v", result.SourceReference, err)
			}
		})
	}
}

func TestReadinessQueryKeepsSeparateInstancesAndFreshProbes(t *testing.T) {
	query := validQuery("prometheus.service.readiness.v1")
	query.Start = query.End.Add(-query.Step)
	const labels = `"job":"demo","project":"relythra-demo","env":"prod","service":"checkout-api","host_id":"demo-host","host":"demo-host","runtime_type":"docker-compose","release":"baseline","instance":"private-address"`
	server, _ := newCountingServer(t, `{"status":"success","data":{"resultType":"matrix","result":[
		{"metric":{`+labels+`,"container":"one"},"values":[[1793772270,"1"],[1793772300,"0"]]},
		{"metric":{`+labels+`,"container":"two","exported_host":"demo-host"},"values":[[1793772270,"1"],[1793772300,"1"]]}
	]}}`)
	result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
	if err != nil {
		t.Fatal(err)
	}
	if result.Partial || result.Empty || !result.ReadinessScrapesChecked || result.Unit != "boolean" || len(result.Series) != 2 {
		t.Fatalf("expected two complete series: %+v", result)
	}
	for i, name := range []string{"one", "two"} {
		s := result.Series[i]
		if s.Labels["container"] != name || s.Labels["release"] != "baseline" || s.Labels["host_id"] != "demo-host" ||
			s.Labels["instance"] != "" || s.Labels["exported_host"] != "" ||
			len(s.Samples) != 2 || s.Samples[1].Value != float64(i) {
			t.Fatalf("incorrect instance evidence: %+v", s)
		}
	}
	for _, metric := range []string{"demo_service_info", "demo_service_ready", "demo_service_readiness_timestamp_seconds"} {
		if !strings.Contains(result.Query, metric+`{service="checkout-api",env="prod",job="demo",runtime_type="docker-compose"}`) {
			t.Errorf("unscoped metric %s in %s", metric, result.Query)
		}
	}
	for _, term := range []string{"time() - ", ">= 0", "< 15", "== 1"} {
		if !strings.Contains(result.Query, term) {
			t.Errorf("missing freshness or identity check %q: %s", term, result.Query)
		}
	}
}

func TestReadinessScrapeTiming(t *testing.T) {
	query := validQuery(readinessTemplateID)
	expr, _, err := buildExpression(query, false)
	if err != nil {
		t.Fatal(err)
	}
	scope := `{service="checkout-api",env="prod",job="demo",runtime_type="docker-compose"}`
	scraped := "timestamp(demo_service_ready" + scope + ")"
	completed := "demo_service_readiness_timestamp_seconds" + scope
	for _, term := range []string{
		scraped + " > time() - 15", scraped + " <= time()",
		scraped + " == timestamp(" + completed + ")",
		scraped + " == timestamp(demo_service_info" + scope + ")",
		completed + " <= " + scraped,
		"(time() - " + completed + ") < 15",
	} {
		if !strings.Contains(expr, term) {
			t.Errorf("missing readiness check %q", term)
		}
	}
}

func TestReadinessInstantDoesNotAttestRange(t *testing.T) {
	query := validQuery(readinessTemplateID)
	query.QueryType, query.Start, query.Step, query.MaxPoints = datasource.QueryTypeInstant, query.End, 0, 1
	server, _ := newCountingServer(t, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"job":"demo","project":"shop","env":"prod","service":"checkout-api","host_id":"node","host":"node","runtime_type":"docker-compose","release":"v1","container":"one"},"value":[1793772300,"1"]}]}}`)
	result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
	if err != nil || result.Empty || result.Partial || result.ReadinessScrapesChecked {
		t.Fatalf("unexpected instant result: %+v, %v", result, err)
	}
}

func TestReadinessQueryFlagsConflictingScrapeTargets(t *testing.T) {
	query := validQuery("prometheus.service.readiness.v1")
	query.QueryType, query.Start, query.Step, query.MaxPoints = datasource.QueryTypeInstant, query.End, 0, 1
	const labels = `"job":"demo","project":"relythra-demo","env":"prod","service":"checkout-api","host_id":"demo-host","host":"demo-host","runtime_type":"docker-compose","release":"baseline","container":"one"`
	server, _ := newCountingServer(t, `{"status":"success","data":{"resultType":"vector","result":[
		{"metric":{`+labels+`,"instance":"a"},"value":[1793772300,"0"]},
		{"metric":{`+labels+`,"instance":"b"},"value":[1793772300,"1"]}
	]}}`)
	result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
	if err != nil || !result.Partial || len(result.Warnings) == 0 || len(result.Series) != 2 {
		t.Fatalf("ambiguous observations should be retained as partial: %+v err=%v", result, err)
	}
}

func TestReadinessQueryRejectsInvalidSeriesAndMarksGaps(t *testing.T) {
	query := validQuery("prometheus.service.readiness.v1")
	query.Start = query.End.Add(-query.Step)
	const valid = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"job":"demo","project":"relythra-demo","service":"checkout-api","env":"prod","runtime_type":"docker-compose","host":"demo-host","host_id":"demo-host","container":"one","release":"baseline"},"values":[[1793772270,"0"],[1793772300,"1"]]}]}}`
	for _, tc := range []struct {
		name, before, after string
		keep                bool
	}{
		{"wrong service", "checkout-api", "other", false},
		{"wrong env", "prod", "stage", false},
		{"host mismatch", `"host_id":"demo-host"`, `"host_id":"other"`, false},
		{"exported host mismatch", `"host":"demo-host"`, `"host":"demo-host","exported_host":"other-host"`, false},
		{"empty exported host", `"host":"demo-host"`, `"host":"demo-host","exported_host":""`, false},
		{"exported mismatch", `"env":"prod"`, `"env":"prod","exported_env":"other"`, false},
		{"missing release", "baseline", "", false},
		{"missing container", `"container":"one"`, `"container":""`, false},
		{"non finite", `"1"`, `"NaN"`, false},
		{"non binary", `"1"`, `"2"`, false},
		{"duplicate", "1793772300", "1793772270", false},
		{"off grid", "1793772300", "1793772299", false},
		{"out of bounds", "1793772300", "1793772330", false},
		{"missing probe", `[1793772270,"0"],`, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := newCountingServer(t, strings.Replace(valid, tc.before, tc.after, 1))
			result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, query)
			if err != nil || !result.Partial || result.ReadinessScrapesChecked || result.Empty == tc.keep || len(result.Warnings) == 0 {
				t.Fatalf("expected incomplete evidence, keep=%v: %+v err=%v", tc.keep, result, err)
			}
			if tc.keep && (len(result.Series[0].Samples) != 1 || result.Series[0].Samples[0].Value != 1) {
				t.Fatal("missing probe was filled")
			}
		})
	}
}

func TestPoolWaitQuery(t *testing.T) {
	testWaitQuery(t, "prometheus.database.pool_waits.v1", "db_client_pool_waits_total")
}

func TestIOWaitQuery(t *testing.T) {
	testWaitQuery(t, "prometheus.database.io_waits.v1", "db_client_io_waits_observed_total")
}

func TestLockWaitQuery(t *testing.T) {
	testWaitQuery(t, "prometheus.database.lock_waits.v1", "db_client_lock_waits_observed_total")
}

func testWaitQuery(t *testing.T, template, metric string) {
	t.Helper()
	q := validQuery(template)
	q.Start = q.End.Add(-q.Step)
	const valid = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"job":"demo","project":"shop","env":"prod","service":"checkout-api","host_id":"node","host":"node","runtime_type":"docker-compose","release":"v1","container":"app","instance":"private"},"values":[[1793772270,"2"],[1793772300,"4"]]}]}}`
	for _, tc := range []struct {
		name, before, after string
		ok                  bool
	}{
		{"complete", "", "", true},
		{"negative", `"2"`, `"-1"`, false},
		{"fractional", `"4"`, `"4.5"`, false},
		{"precision", `"4"`, `"9007199254740992"`, false},
		{"reset", `"4"`, `"1"`, false},
		{"conflicting host", `"host":"node"`, `"host":"another"`, false},
		{"stale grid", "1793772270", "1793772269", false},
		{"gap", `[1793772270,"2"],`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := newCountingServer(t, strings.Replace(valid, tc.before, tc.after, 1))
			result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, q)
			if err != nil || result.Partial == tc.ok {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if !tc.ok {
				return
			}
			if result.Unit != "waits" || len(result.Series) != 1 || len(result.Series[0].Labels) != 7 || result.Series[0].Labels["instance"] != "" || result.Series[0].Samples[1].Value != 4 {
				t.Fatalf("unexpected wait evidence: %+v", result)
			}
			const selector = `{service="checkout-api",env="prod",job="demo",runtime_type="docker-compose"}`
			for _, term := range []string{metric + selector, "demo_service_info" + selector + " == 1", "time() - timestamp(" + metric + selector, ">= 0", "< 15"} {
				if !strings.Contains(result.Query, term) {
					t.Fatalf("missing %s in %s", term, result.Query)
				}
			}
		})
	}
}

func TestServiceClockQuery(t *testing.T) {
	q := validQuery("prometheus.service.clock_difference.v1")
	q.Start = q.End.Add(-q.Step)
	const raw = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"job":"demo","project":"shop","env":"prod","service":"checkout-api","host_id":"node","host":"node","runtime_type":"docker-compose","release":"v1","container":"app","instance":"private"},"values":[[1793772270,"-301.25"],[1793772300,"302.5"]]}]}}`
	for _, tc := range []struct {
		from, to string
		valid    bool
	}{
		{"", "", true}, {"302.5", "NaN", false}, {"1793772270", "1793772271", false}, {`"host":"node"`, `"host":"other"`, false},
	} {
		server, _ := newCountingServer(t, strings.Replace(raw, tc.from, tc.to, 1))
		result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, q)
		if err != nil || result.Partial == tc.valid {
			t.Fatalf("clock query: %+v %v", result, err)
		}
		if !tc.valid {
			continue
		}
		if result.Unit != "seconds" || len(result.Series) != 1 || len(result.Series[0].Labels) != 7 || result.Series[0].Samples[0].Value != -301.25 || result.Series[0].Samples[1].Value != 302.5 {
			t.Fatalf("wrong signed values %+v", result)
		}
		const scope = `{service="checkout-api",env="prod",job="demo",runtime_type="docker-compose"}`
		rawTime := "demo_service_time_seconds" + scope
		scraped := "timestamp(" + rawTime + ")"
		for _, term := range []string{rawTime + " - " + scraped, "demo_service_info" + scope + " == 1", scraped + " == timestamp(demo_service_info" + scope + ")", "time() - " + scraped, ">= 0", "< 15"} {
			if !strings.Contains(result.Query, term) {
				t.Fatalf("missing %q in %s", term, result.Query)
			}
		}
	}
}

func TestDatabasePressureQuery(t *testing.T) {
	const valid = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"job":"demo","project":"shop","env":"prod","service":"checkout-api","host_id":"node","host":"node","runtime_type":"docker-compose","release":"v1","container":"app","instance":"private"},"values":[[1793772270,"100"],[1793772300,"10.5"]]}]}}`
	for _, resource := range []string{"cpu", "io"} {
		q := validQuery("prometheus.database." + resource + "_pressure.v1")
		q.Start = q.End.Add(-q.Step)
		for _, tc := range []struct {
			before, after string
			ok            bool
		}{
			{"", "", true}, {"10.5", "0", true}, {"100", "100.01", false}, {"10.5", "-1", false}, {`"host":"node"`, `"host":"peer"`, false}, {"1793772270", "1793772269", false},
		} {
			server, _ := newCountingServer(t, strings.Replace(valid, tc.before, tc.after, 1))
			result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, q)
			if err != nil || result.Partial == tc.ok {
				t.Fatalf("%s %+v: %+v %v", resource, tc, result, err)
			}
			if !tc.ok {
				continue
			}
			if result.Unit != "percent" || len(result.Series) != 1 || len(result.Series[0].Labels) != 7 || result.Series[0].Samples[0].Value != 100 {
				t.Fatalf("%+v", result)
			}
			const selector = `{service="checkout-api",env="prod",job="demo",runtime_type="docker-compose"}`
			for _, term := range []string{"demo_database_" + resource + "_pressure_percent" + selector, "demo_service_info" + selector + " == 1", "time() - demo_database_pressure_timestamp_seconds" + selector, ">= 0", "< 15"} {
				if !strings.Contains(result.Query, term) {
					t.Fatalf("missing %s in %s", term, result.Query)
				}
			}
		}
	}
}

func TestHostQueriesCheckSourceTimestamps(t *testing.T) {
	for _, tc := range []struct{ template, metric string }{
		{"cpu", "node_cpu_seconds_total"}, {"memory_available", "node_memory_MemAvailable_bytes"}, {"load", "node_load1"},
	} {
		t.Run(tc.template, func(t *testing.T) {
			q := validQuery("prometheus.runtime.host." + tc.template + ".v1")
			q.Service = "host"
			q.Start = q.End.Add(-q.Step)
			const matrix = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"host_id":"host-1","instance":"node:9100"},"values":[[1793772270,"1"],[1793772300,"2"]]}]}}`
			for _, tc2 := range []struct {
				before, after string
				partial       bool
			}{
				{"", "", false},
				{"1793772270", "1793772270.001", true},
				{`[1793772270,"1"],`, "", true},
				{`[1793772270,"1"]`, `[1793772270,"NaN"]`, true},
				{`"1"`, `"-1"`, true},
				{`"node:9100"`, `""`, true},
				{`"node:9100"`, `" node:9100"`, true},
			} {
				server, _ := newCountingServer(t, strings.Replace(matrix, tc2.before, tc2.after, 1))
				result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL}, q)
				if err != nil || result.Partial != tc2.partial || result.HostScrapesChecked == tc2.partial {
					t.Fatalf("case=%+v result=%+v err=%v", tc2, result, err)
				}
				for _, term := range []string{"timestamp(" + tc.metric + `{service="host",env="prod"`, "time() - 15", "<= time()"} {
					if !strings.Contains(result.Query, term) {
						t.Fatalf("missing %s in %s", term, result.Query)
					}
				}
				if tc.template == "cpu" && (strings.Count(result.Query, "unless") < 3 || !strings.Contains(result.Query, "[15s] offset 285s")) {
					t.Fatalf("missing CPU membership guards: %s", result.Query)
				}
			}
		})
	}
}

func TestMappedContainerQueriesCheckRawScrapes(t *testing.T) {
	const matrix = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"host_id":"host-1","instance":"cadvisor","id":"/demo"},"values":[[1793772270,"1"],[1793772300,"2"]]}]}}`
	for _, tc := range []struct{ template, metric string }{{"memory", "container_memory_working_set_bytes"}, {"start_time", "container_start_time_seconds"}, {"oom_events", "container_oom_events_total"}} {
		t.Run(tc.template, func(t *testing.T) {
			q := validQuery("prometheus.runtime.container." + tc.template + ".v1")
			q.Service = "runtime"
			q.Start = q.End.Add(-q.Step)
			for _, input := range []struct{ from, to string }{
				{"", ""}, {`"cadvisor"`, `""`}, {`"/demo"`, `""`}, {`[1793772270,"1"],`, ""},
				{"1793772270", "1793772270.001"}, {`"2"`, `"-2"`}, {`"2"`, `"NaN"`},
			} {
				server, _ := newCountingServer(t, strings.Replace(matrix, input.from, input.to, 1))
				result, err := newTestConnector(t, server, nil).Query(context.Background(), Target{Endpoint: server.URL, CheckContainerScrapes: true}, q)
				valid := input.from == ""
				if err != nil || result.ContainerScrapesChecked != valid || result.Partial == valid {
					t.Fatalf("input=%+v result=%+v err=%v", input, result, err)
				}
				for _, term := range []string{"timestamp(" + tc.metric + `{service="runtime",env="prod"}`, "time() - 15", "<= time()", "count by (id, host_id)", "== 1"} {
					if !strings.Contains(result.Query, term) {
						t.Fatalf("missing %q in %s", term, result.Query)
					}
				}
				if tc.template == "oom_events" && (!strings.Contains(result.Query, "[15s] offset 285s") || !strings.Contains(result.Query, "increase(") || !strings.Contains(result.Query, "present_over_time("+tc.metric+`{service="runtime",env="prod"}[5m])`)) {
					t.Fatalf("missing OOM history guard: %s", result.Query)
				}
			}
		})
	}
}
