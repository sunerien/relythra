package demo

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestPrivateWorkingSet(t *testing.T) {
	files := fstest.MapFS{
		"proc/self/cgroup":             {Data: []byte("0::/\n")},
		"sys/fs/cgroup/memory.max":     {Data: []byte("268435456\n")},
		"sys/fs/cgroup/memory.current": {Data: []byte("8400000\n")},
		"sys/fs/cgroup/memory.stat":    {Data: []byte("anon 70000\ninactive_file 400000\nactive_file 600000\n")},
	}
	metric := &telemetry{identity: Config{Service: "inventory", Container: "target"}}
	render := func() string { w := httptest.NewRecorder(); metric.serve(w, nil); return w.Body.String() }
	const name = "container_memory_working_set_bytes"
	if strings.Contains(render(), name) {
		t.Fatal("exposed while disabled")
	}
	metric.workingSetFS = files
	if data := render(); !strings.Contains(data, name+"{") || !strings.Contains(data, "} 8000000\n") || !strings.Contains(data, `container="target"`) {
		t.Fatal("wrong working set")
	}
	for _, bad := range []struct{ file, raw string }{
		{"proc/self/cgroup", "0::/not-private"},
		{"sys/fs/cgroup/memory.max", "max"},
		{"sys/fs/cgroup/memory.max", "536870912"},
		{"sys/fs/cgroup/memory.current", "-1"},
		{"sys/fs/cgroup/memory.stat", "file 600000"},
		{"sys/fs/cgroup/memory.stat", "inactive_file 10000000"},
		{"sys/fs/cgroup/memory.stat", "inactive_file x"},
		{"sys/fs/cgroup/memory.stat", "inactive_file 8\ninactive_file 9"},
	} {
		prev := files[bad.file].Data
		files[bad.file].Data = []byte(bad.raw)
		if strings.Contains(render(), name) {
			t.Errorf("accepted invalid %s", bad.file)
		}
		files[bad.file].Data = prev
	}
	delete(files, "sys/fs/cgroup/memory.current")
	if strings.Contains(render(), name) {
		t.Fatal("missing cgroup input was exported")
	}
}
