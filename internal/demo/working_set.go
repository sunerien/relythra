package demo

import (
	"io/fs"
	"strconv"
	"strings"
)

// Match the evaluator's cgroup v2 definition. Only the opt-in demo container
// has this reader. Missing, host-scoped or malformed inputs yield no sample.
func privateWorkingSet(root fs.FS) (uint64, bool) {
	if root == nil {
		return 0, false
	}
	read := func(path string) string {
		data, err := fs.ReadFile(root, path)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(data))
	}
	const base = "sys/fs/cgroup/"
	if read("proc/self/cgroup") != "0::/" || read(base+"memory.max") != "268435456" {
		return 0, false
	}
	current, err := strconv.ParseUint(read(base+"memory.current"), 10, 64)
	if err != nil || current == 0 || current > 256<<20 {
		return 0, false
	}
	var inactive uint64
	found := false
	for line := range strings.SplitSeq(read(base+"memory.stat"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "inactive_file" {
			continue
		}
		if found || len(fields) != 2 {
			return 0, false
		}
		inactive, err = strconv.ParseUint(fields[1], 10, 64)
		if err != nil || inactive > current {
			return 0, false
		}
		found = true
	}
	return current - inactive, found
}
