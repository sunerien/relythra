#!/usr/bin/env bash
# Run three independent clean demos; each child owns and cleans its Compose project.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

for ((run = 1; run <= 3; run++)); do
  printf 'Demo smoke run %d/3\n' "$run"
  if make demo-smoke; then
    continue
  else
    status=$?
    printf 'Demo smoke run %d/3 failed with exit code %d.\n' "$run" "$status" >&2
    exit "$status"
  fi
done

printf 'Three consecutive demo smoke runs passed.\n'
