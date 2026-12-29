package prometheus

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDiskCapacityQuery(t *testing.T) {
	q := validQuery("prometheus.host.disk_capacity.v1")
	q.Step = 2 * time.Minute
	q.QueryType = "range"
	rows := []rawSeries{}
	for _, kind := range []string{"available", "capacity"} {
		labels := map[string]any{"job": "relythra-disk", "project": "store", "env": "prod", "service": "checkout-api", "host_id": "h1", "instance": "disk:9101", "mount_id": "app-data", "kind": kind}
		var row rawSeries
		b, _ := json.Marshal(map[string]any{"metric": labels, "values": [][]any{{1793772000, "2048"}, {1793772120, "2048"}, {1793772240, "2048"}}})
		if err := json.Unmarshal(b, &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expr := r.URL.Query().Get("query")
		if r.Method != "GET" || r.URL.Path != "/api/v1/query_range" || !strings.Contains(expr, `service="checkout-api",env="prod",job="relythra-disk",mount_id="app-data",kind=~"available|capacity"`) ||
			!strings.Contains(expr, "timestamp(relythra_filesystem_bytes{") || !strings.Contains(expr, "> time() - 15") ||
			!strings.Contains(expr, "<= time()") || !strings.Contains(expr, "min by") || !strings.Contains(expr, "max by") {
			t.Errorf("missing read-only scope or scrape checks: %s", expr)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "matrix", "result": rows}})
	}))
	defer server.Close()
	c := newTestConnector(t, server, nil)
	run := func(complete bool) {
		t.Helper()
		result, err := c.Query(t.Context(), Target{Endpoint: server.URL}, q)
		if err != nil || result.Unit != "bytes" || result.Partial == complete || result.HostScrapesChecked != complete {
			t.Fatalf("complete=%t, partial=%t checked=%t unit=%q err=%v", complete, result.Partial, result.HostScrapesChecked, result.Unit, err)
		}
		for _, s := range result.Series {
			if s.Labels["mount_id"] != "app-data" {
				t.Fatal("persisted an unapproved mount")
			}
		}
	}
	run(true)
	rows[0].Metric["mount_id"] = "/"
	run(false)
	rows[0].Metric["mount_id"] = "app-data"
	rows[0].Metric["host_id"] = "other"
	run(false)
	rows[0].Metric["host_id"] = "h1"
	rows[1].Values = rows[1].Values[1:]
	run(false)
	rows = rows[:1]
	run(false)
}

// Optional real engine test. The fixture uses only a few samples over stdin.
func TestDiskCapacityPromQL(t *testing.T) {
	tool, err := exec.LookPath("promtool")
	if err != nil {
		t.Skip("promtool not installed")
	}
	const labels = `service="checkout-api",env="prod",job="relythra-disk",project="store",host_id="h1",instance="disk",mount_id="app-data"`
	expr := diskExpression(`service="checkout-api",env="prod"`)
	var in strings.Builder
	in.WriteString("evaluation_interval: 10s\ntests:\n")
	for _, tc := range []struct {
		name, observed, available string
		fresh                     bool
	}{
		{"fresh", "0 10 20", "9 4 0", true},
		{"cached", "0 5 5", "9 4 0", false},
		{"future", "0 10 21", "9 4 0", false},
		{"mixed_scrapes", "0 10 20", "9 4 _", false},
		{"missing_clock", "_ _ _", "9 4 0", false},
	} {
		fmt.Fprintf(&in, `- name: %s
  interval: 10s
  input_series:
    - series: 'relythra_filesystem_observed_timestamp_seconds{%s}'
      values: '%s'
    - series: 'relythra_filesystem_bytes{%s,kind="capacity"}'
      values: '100 100 100'
    - series: 'relythra_filesystem_bytes{%s,kind="available"}'
      values: '%s'
  promql_expr_test:
    - expr: '%s'
      eval_time: 20s
      exp_samples:`, tc.name, labels, tc.observed, labels, labels, tc.available, expr)
		if tc.fresh {
			fmt.Fprintf(&in, `
        - labels: 'relythra_filesystem_bytes{%s,kind="capacity"}'
          value: 100
        - labels: 'relythra_filesystem_bytes{%s,kind="available"}'
          value: 0
`, labels, labels)
		} else {
			in.WriteString(" []\n")
		}
	}
	cmd := exec.CommandContext(t.Context(), tool, "test", "rules", "/dev/stdin")
	cmd.Stdin = strings.NewReader(in.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
}
