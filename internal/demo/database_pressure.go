package demo

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

// The database probe publishes a single record via atomic rename. Never copy
// arbitrary file contents or labels into the metrics exposition.
var pressureRecord = regexp.MustCompile(`^([0-9]{1,12}) ([0-9]{1,3}\.[0-9]{2}) ([0-9]{1,3}\.[0-9]{2})\n?$`)

func writeDatabasePressure(w io.Writer, dir, labels string, now time.Time) {
	info, err := os.Lstat(filepath.Join(dir, "sample"))
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	f, err := os.OpenInRoot(dir, "sample")
	if err != nil {
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return
	}
	fields := pressureRecord.FindSubmatch(data)
	if fields == nil {
		return
	}
	// The fixed-width decimal fields above fit their respective numeric types.
	timestamp, _ := strconv.ParseInt(string(fields[1]), 10, 64)
	cpu, _ := strconv.ParseFloat(string(fields[2]), 64)
	diskIO, _ := strconv.ParseFloat(string(fields[3]), 64)
	if age := now.Unix() - timestamp; age < 0 || age >= 15 || cpu > 100 || diskIO > 100 {
		return
	}
	_, _ = fmt.Fprintln(w, "# HELP demo_database_cpu_pressure_percent Database cgroup CPU PSI some avg10.\n# TYPE demo_database_cpu_pressure_percent gauge")
	_, _ = fmt.Fprintf(w, "demo_database_cpu_pressure_percent%s %g\n", labels, cpu)
	_, _ = fmt.Fprintln(w, "# HELP demo_database_io_pressure_percent Database cgroup I/O PSI some avg10.\n# TYPE demo_database_io_pressure_percent gauge")
	_, _ = fmt.Fprintf(w, "demo_database_io_pressure_percent%s %g\n", labels, diskIO)
	_, _ = fmt.Fprintln(w, "# HELP demo_database_pressure_timestamp_seconds Unix time of the database pressure sample.\n# TYPE demo_database_pressure_timestamp_seconds gauge")
	_, _ = fmt.Fprintf(w, "demo_database_pressure_timestamp_seconds%s %d\n", labels, timestamp)
}
