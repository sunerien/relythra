#!/usr/bin/env bash
# Only the test orchestrator controls the two replicas in this disposable project.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${RELYTHRA_TEST_DATABASE_URL:?A disposable PostgreSQL test database is required}"
umask 077
dir="$(mktemp -d "${TMPDIR:-/tmp}/relythra-runtime.XXXXXXXX")"
dir="$(cd "$dir" && pwd)"
project="relythra-runtime-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
compose=(docker compose --env-file /dev/null -p "$project" -f test/fixtures/runtime/compose.yaml)
stage="startup"
cleanup() {
  local status=$?
  trap - EXIT
  if [ "$status" -ne 0 ]; then
    printf 'Runtime smoke failed during %s (exit %d).\n' "$stage" "$status" >&2
    "${compose[@]}" ps --all || true
    "${compose[@]}" logs --tail 10 || true
  fi
  "${compose[@]}" down --timeout 5 || status=1
  rm -rf "$dir"
  exit "$status"
}
trap cleanup EXIT

sample() {
  local name
  for name in target peer; do
    "${compose[@]}" exec -T "$name" wget -T 3 -qO- http://127.0.0.1:8080/ready > "$dir/$name-$1.json"
  done
}

"${compose[@]}" up --wait --wait-timeout 45
"${compose[@]}" images
sample 0
stage="working set growth"
for step in 1 2; do
  "${compose[@]}" exec -T target sh -c 'kill -USR1 1'
  sleep 1
  sample "$step"
done
stage="restart"
"${compose[@]}" restart --timeout 5 target
"${compose[@]}" up --wait --wait-timeout 30 --no-recreate
sample 3
"${compose[@]}" logs --no-color --no-log-prefix target > "$dir/exit.json"
stage="replacement"
"${compose[@]}" up --wait --wait-timeout 30 --no-deps --force-recreate target
sample 4
stage="Runtime evidence"
RELYTHRA_RUNTIME_CAPTURE="$dir" go test -tags=compose -count=1 -v -run '^TestComposeRuntimeLifecycle$' ./internal/api
