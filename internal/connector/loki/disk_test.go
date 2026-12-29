package loki

import (
	"strings"
	"testing"
)

func TestDiskWriteQuery(t *testing.T) {
	query, err := buildLogQL(validQuery("loki.host.disk_writes.v1"))
	if err != nil || query != `{service="checkout-api",env="prod",job="relythra-disk-events",mount_id="app-data"} |~ "^write failed: ENOSPC$"` {
		t.Fatalf("unexpected query %s: %v", query, err)
	}
}

func TestDiskWriteProjection(t *testing.T) {
	const payload = `{"status":"success","data":{"resultType":"streams","result":[{"stream":{
 "service":"checkout-api","env":"prod","host_id":"h1","project":"shop","job":"relythra-disk-events",
 "mount_id":"app-data","writer_service":"billing","writer_instance":"billing-1","path":"/private"},
 "values":[["1793772240000000000","write failed: ENOSPC"]]}]}}`
	for _, tc := range []struct {
		from, to string
		want     int
	}{
		{"", "", 1}, {"app-data", "/", 0}, {"checkout-api", "other", 0}, {"ENOSPC", "ENOSPC warning", 0},
		{"path", "exported_mount_id", 0}, {"billing-1", "/bad", 0},
	} {
		server, _ := newCountingServer(t, strings.Replace(payload, tc.from, tc.to, 1))
		connector := newTestConnector(t, server, nil, newTestFilter(t))
		got, err := connector.Query(t.Context(), Target{Endpoint: server.URL}, validQuery("loki.host.disk_writes.v1"))
		if err != nil || len(got.Entries) != tc.want || got.Partial != (tc.want == 0) {
			t.Fatalf("case %q: %v partial=%v count=%d", tc.to, err, got.Partial, len(got.Entries))
		}
		if tc.want > 0 && (got.Entries[0].Labels["path"] != "" || got.Entries[0].Labels["writer_service"] != "billing") {
			t.Fatal("unsafe disk log projection")
		}
	}
}
