package diagnosissnapshot

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReplayRejectsUnsafeFiles(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "report")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "report.json")
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	reject := func(scenario string) {
		t.Helper()
		err := Replay(context.Background(), dir, scenario)
		if err == nil || strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "private") {
			t.Fatalf("unsafe replay error: %v", err)
		}
	}
	reject("../private")
	reject("runtime")
	rootDir, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer rootDir.Close()
	check := func(wantValid bool) {
		t.Helper()
		var data map[string]any
		err := readCapture(rootDir, "report.json", &data)
		if (err == nil) != wantValid {
			t.Fatalf("valid=%t error=%v", wantValid, err)
		}
	}
	write(path, strings.Repeat(" ", maxCaptureBytes-2)+"{}")
	check(true)
	write(path, strings.Repeat(" ", maxCaptureBytes-1)+"{}")
	check(false)
	write(path, `{"private":true}{}`)
	check(false)
	outside := filepath.Join(root, "private")
	write(outside, "{}")
	if err := os.Rename(path, filepath.Join(dir, "old.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	check(false)
}
