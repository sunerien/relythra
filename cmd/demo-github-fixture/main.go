package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	repositoryPath    = "/repos/sunerien/relythra"
	fixtureCommitDate = "2026-01-01T00:00:00Z"
)

var fixtureSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	server := &http.Server{
		Addr:              ":8081",
		Handler:           newHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	done := make(chan error, 1)
	go func() {
		done <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("fixture shutdown failed: %v", err)
		}
	case err := <-done:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}
}

func newHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writer.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(repositoryPath+"/commits/", handleCommit)
	mux.HandleFunc(repositoryPath+"/contents/", handleContents)
	return mux
}

func handleCommit(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	path := strings.TrimPrefix(request.URL.Path, repositoryPath+"/commits/")
	sha, suffix, found := strings.Cut(path, "/")
	if !fixtureSHA.MatchString(sha) {
		http.NotFound(writer, request)
		return
	}
	if found && suffix == "pulls" {
		if len(request.URL.Query()) != 0 {
			http.NotFound(writer, request)
			return
		}
		writeJSON(writer, []map[string]any{{
			"number": 1, "title": "fixture PR", "state": "closed", "merged_at": fixtureCommitDate,
			"html_url": "https://github.com/sunerien/relythra/pull/1",
		}})
		return
	}
	if found {
		http.NotFound(writer, request)
		return
	}
	if strings.Contains(request.Header.Get("Accept"), "application/vnd.github.diff") {
		if len(request.URL.Query()) != 0 {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(writer, "diff --git a/go.mod b/go.mod\nindex 1111111..2222222 100644\n--- a/go.mod\n+++ b/go.mod\n@@ -1,2 +1,2 @@\n-module example.test/demo\n+module github.com/Weiki886/relythra\n")
		return
	}
	query := request.URL.Query()
	if len(query) != 2 || len(query["page"]) != 1 || len(query["per_page"]) != 1 || query.Get("page") != "1" || query.Get("per_page") != "100" {
		http.NotFound(writer, request)
		return
	}
	writeJSON(writer, map[string]any{
		"sha":      sha,
		"html_url": "https://github.com/sunerien/relythra/commit/" + sha,
		"commit": map[string]any{
			"message": "fixture slow SQL dependency change",
			"author":  map[string]string{"date": fixtureCommitDate},
		},
		"files": []map[string]any{{
			"filename": "go.mod", "status": "modified", "additions": 1, "deletions": 1, "changes": 2,
			"patch": "@@ -1,2 +1,2 @@\n-module example.test/demo\n+module github.com/Weiki886/relythra",
		}},
	})
}

func handleContents(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	path := strings.TrimPrefix(request.URL.Path, repositoryPath+"/contents/")
	sha := request.URL.Query().Get("ref")
	query := request.URL.Query()
	if path != "go.mod" || len(query) != 1 || len(query["ref"]) != 1 || !fixtureSHA.MatchString(sha) {
		http.NotFound(writer, request)
		return
	}
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = writer.Write([]byte("module github.com/Weiki886/relythra\n\ngo 1.26.0\n"))
}

func writeJSON(writer http.ResponseWriter, value any) {
	writer.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		return
	}
}
