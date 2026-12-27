package worker

import (
	"testing"

	"github.com/Weiki886/relythra/internal/datasource"
)

func TestAgentRejectsUnregisteredAndPaidOperations(t *testing.T) {
	req := toolRequest{source: datasource.SourcePrometheus, template: datasource.Template{ID: "prometheus.service.latency.v1", Version: 1, Source: datasource.SourcePrometheus}}
	if !req.allowed() {
		t.Fatal("registered template refused")
	}
	for _, name := range []string{"write_config", "execute_shell", "query_sql", "raw_http"} {
		if _, ok := registeredTools[datasource.SourceType(name)]; ok {
			t.Fatal("unsafe registration")
		}
	}
	for _, q := range []string{"sum(up)", `{env="prod"}`, "select 1", "https://unmapped.example.test/"} {
		bad := req
		bad.template.ID = q
		if bad.allowed() {
			t.Fatal("accepted arbitrary query")
		}
	}
	req.tokens = 1
	if req.allowed() {
		t.Fatal("token budget exceeded")
	}
	req.tokens = 0
	req.costMicros = 1
	if req.allowed() {
		t.Fatal("cost budget exceeded")
	}
}
