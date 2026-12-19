package demo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDatabasePressureSample(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	sample := filepath.Join(dir, "sample")
	read := func() string {
		var out strings.Builder
		writeDatabasePressure(&out, dir, `{service="inventory"}`, now)
		return out.String()
	}
	if read() != "" {
		t.Fatal("missing file")
	}
	for _, invalid := range []string{"1699999985 10.00 20.00", "1700000001 10.00 10.00", "1700000000 100.01 10.00", "1700000000 12.00 -1.00", "1700000000 NaN 20.00", "1700000000 10.00", "1700000000 10.00 20.00\nprivate", "1700000000 10.00 20.00" + strings.Repeat(" ", 1024)} {
		if err := os.WriteFile(sample, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if got := read(); got != "" {
			t.Fatalf("unexpected metrics %q", got)
		}
	}
	if err := os.WriteFile(sample, []byte("1699999986 100.00 0.25\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := read()
	for _, term := range []string{`demo_database_cpu_pressure_percent{service="inventory"} 100`, `demo_database_io_pressure_percent{service="inventory"} 0.25`, `demo_database_pressure_timestamp_seconds{service="inventory"} 1699999986`} {
		if !strings.Contains(got, term) {
			t.Fatalf("missing %q: %s", term, got)
		}
	}
}
