#!/usr/bin/env bash
# Run full demos across a clean project and a reused persistent volume.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

persistent_only=false
if [ "$#" -eq 1 ] && [ "$1" = --persistent-only ]; then
  persistent_only=true
elif [ "$#" -ne 0 ]; then
  printf 'Usage: %s [--persistent-only]\n' "$0" >&2
  exit 2
fi

scenario="${RELYTHRA_DEMO_SMOKE_SCENARIO:-all}"
case "$scenario" in
  all|runtime|slow-sql) ;;
  *) printf 'Invalid RELYTHRA_DEMO_SMOKE_SCENARIO. Use all, runtime or slow-sql.\n' >&2; exit 2 ;;
esac
export RELYTHRA_DEMO_SMOKE_SCENARIO="$scenario"

secret_dir="$(mktemp -d "${TMPDIR:-/tmp}/relythra-demo-repeat.XXXXXX")"
chmod 700 "$secret_dir"
project="relythra-demo-smoke-reuse-$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
for name in postgres_password management_token demo_owner_password demo_reader_password observability_token grafana_admin_password grafana_webhook_secret; do
  (umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$secret_dir/$name")
done
export RELYTHRA_POSTGRES_PASSWORD_FILE="$secret_dir/postgres_password"
export RELYTHRA_MANAGEMENT_TOKEN_FILE="$secret_dir/management_token"
export DEMO_OWNER_PASSWORD_FILE="$secret_dir/demo_owner_password"
export DEMO_READER_PASSWORD_FILE="$secret_dir/demo_reader_password"
export DEMO_OBSERVABILITY_TOKEN_FILE="$secret_dir/observability_token"
export DEMO_GRAFANA_PASSWORD_FILE="$secret_dir/grafana_admin_password"
export DEMO_GRAFANA_WEBHOOK_SECRET_FILE="$secret_dir/grafana_webhook_secret"
export RELYTHRA_DEMO_SMOKE_REUSE=true
export RELYTHRA_DEMO_SMOKE_PROJECT_NAME="$project"
export RELYTHRA_DEMO_SMOKE_SECRET_DIR="$secret_dir"
export RELYTHRA_API_PORT=28080 RELYTHRA_WORKER_PORT=28081 RELYTHRA_WEB_PORT=23000 RELYTHRA_POSTGRES_PORT=25432
export DEMO_ORDERS_PORT=28090 DEMO_PROMETHEUS_PORT=29090 DEMO_LOKI_PORT=23100 DEMO_GRAFANA_PORT=23001
export DEMO_ENABLE_FAULTS=false DEMO_MEMORY_GROWTH_ENABLED=true DEMO_ORDERS_RELEASE=baseline DEMO_INVENTORY_RELEASE=baseline

cleanup() {
  local status=$?
  trap - EXIT
  if ! docker compose --env-file /dev/null --project-name "$project" \
    --file deploy/compose/compose.yaml --file deploy/compose/demo.yaml down --volumes --remove-orphans; then
    printf 'Could not remove isolated repeat-smoke project %s and its volumes.\n' "$project" >&2
    if [ "$status" -eq 0 ]; then status=1; fi
  fi
  rm -rf "$secret_dir"
  exit "$status"
}
trap cleanup EXIT

unset RELYTHRA_DEMO_SMOKE_EXPECT_PERSISTED
if [ "$persistent_only" = false ]; then
  printf 'Demo smoke: independent clean project\n'
  unset RELYTHRA_DEMO_SMOKE_REUSE RELYTHRA_DEMO_SMOKE_PROJECT_NAME RELYTHRA_DEMO_SMOKE_SECRET_DIR
  if make demo-smoke; then
    :
  else
    status=$?
    printf 'Clean demo smoke failed with exit code %d.\n' "$status" >&2
    exit "$status"
  fi
fi

export RELYTHRA_DEMO_SMOKE_REUSE=true
export RELYTHRA_DEMO_SMOKE_PROJECT_NAME="$project"
export RELYTHRA_DEMO_SMOKE_SECRET_DIR="$secret_dir"
printf 'Demo smoke: initialize persistent project %s\n' "$project"
if make demo-smoke; then
  :
else
  status=$?
  printf 'Persistent-volume initialization smoke failed with exit code %d.\n' "$status" >&2
  exit "$status"
fi

export RELYTHRA_DEMO_SMOKE_EXPECT_PERSISTED=true
printf 'Demo smoke: rerun against existing project and volumes\n'
if make demo-smoke; then
  :
else
  status=$?
  printf 'Existing-volume demo smoke failed with exit code %d.\n' "$status" >&2
  exit "$status"
fi

if [ "$persistent_only" = true ]; then
  printf 'Two demo smoke runs passed across persistent-first and existing-volume environments.\n'
else
  printf 'Three demo smoke runs passed across clean and existing-volume environments.\n'
fi
