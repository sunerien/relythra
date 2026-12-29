package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
)

func run(ctx context.Context, root, dir, git, image, mode string) int {
	if !regexp.MustCompile("^[0-9a-f]{40}$").MatchString(git) || !regexp.MustCompile("^sha256:[0-9a-f]{64}$").MatchString(image) || (mode != "gate" && mode != "report") {
		return 2
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		return 2
	}
	r := manifest(git, image, 0)
	if write(dir, "report.json", raw(r)) != nil {
		return 2
	}
	cases, err := os.OpenRoot(root)
	if err != nil {
		return 2
	}
	defer cases.Close()
	suite, err := load(cases.FS())
	if err != nil {
		return 2
	}
	r.Expected = len(schedule(suite))
	if write(dir, "report.json", raw(r)) != nil {
		return 2
	}
	journal, err := os.OpenFile(filepath.Join(dir, "pairs.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 2
	}
	encoder := json.NewEncoder(journal)
	var pairs []pair
	state := execute(ctx, suite, func(p pair) error {
		if err := encoder.Encode(p); err != nil {
			return err
		}
		if err := journal.Sync(); err != nil {
			return err
		}
		pairs = append(pairs, p)
		return nil
	})
	if journal.Close() != nil {
		return 2
	}
	r.finish(suite, pairs, state)
	if publish(dir, r, suite, pairs) != nil {
		return 2
	}
	fmt.Printf("evaluation %s (%d/%d), v1 gate %s\n", r.State, r.Recorded, r.Expected, r.Gate)
	return r.exitCode(mode)
}

func (r report) exitCode(mode string) int {
	if r.State != complete {
		return 2
	}
	if mode == "gate" && r.Gate != "pass" {
		return 1
	}
	return 0
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	os.Exit(run(ctx, "/cases", "/results", os.Args[1], os.Args[2], os.Args[3]))
}
