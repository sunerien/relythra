#!/usr/bin/env bash
# Only this script's fresh project and temporary credentials are destroyed.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
scenario="${RELYTHRA_DEMO_SMOKE_SCENARIO:-all}"
case "$scenario" in
  all|runtime|slow-sql) ;;
  *) printf 'RELYTHRA_DEMO_SMOKE_SCENARIO must be all, runtime or slow-sql.\n' >&2; exit 2 ;;
esac
if [ "${RELYTHRA_DEMO_BROWSER:-false}" = true ] && [ "$scenario" != slow-sql ]; then
  printf 'Browser acceptance requires the slow-sql scenario.\n' >&2
  exit 2
fi
runtime_investigation_id=""
slow_sql_investigation_id=""
build_commit="$(git rev-parse HEAD)"
smoke_started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ -n "$(git status --porcelain --untracked-files=all -- cmd internal migrations go.mod go.sum deploy/docker)" ]; then
  printf 'Commit Go build inputs before registering their deployment source revision.\n' >&2
  exit 1
fi
reuse_mode="${RELYTHRA_DEMO_SMOKE_REUSE:-false}"
if [ "$reuse_mode" != true ] && [ "$reuse_mode" != false ]; then
  printf 'RELYTHRA_DEMO_SMOKE_REUSE must be true or false.\n' >&2
  exit 2
fi
acceptance="${RELYTHRA_SECURITY_ACCEPTANCE:-false}"
if [ "$acceptance" = true ] && { [ "$reuse_mode" = true ] || [ "$scenario" != slow-sql ] || [ "${RELYTHRA_DEMO_BROWSER:-}" != true ]; }; then
  printf 'Security acceptance requires a fresh slow-sql browser run.\n' >&2
  exit 2
fi
if [ "$reuse_mode" = true ]; then
  project="${RELYTHRA_DEMO_SMOKE_PROJECT_NAME:-}"
  temp_dir="${RELYTHRA_DEMO_SMOKE_SECRET_DIR:-}"
  case "$project" in
    relythra-demo-smoke-reuse-[a-z0-9-]*) ;;
    *) printf 'Invalid internal demo reuse project name.\n' >&2; exit 2 ;;
  esac
  case "$temp_dir" in
    "${TMPDIR:-/tmp}"/relythra-demo-repeat.*) ;;
    *) printf 'Invalid internal demo reuse secret directory.\n' >&2; exit 2 ;;
  esac
  if [ ! -d "$temp_dir" ] || [ -L "$temp_dir" ]; then
    printf 'Internal demo reuse secret directory is missing or unsafe.\n' >&2
    exit 2
  fi
  for name in postgres_password management_token demo_owner_password demo_reader_password observability_token grafana_admin_password grafana_webhook_secret; do
    if [ ! -s "$temp_dir/$name" ] || [ -L "$temp_dir/$name" ]; then
      printf 'Internal demo reuse secret %s is missing or unsafe.\n' "$name" >&2
      exit 2
    fi
  done
  preserve_volume=true
else
  if [ -n "${RELYTHRA_DEMO_SMOKE_PROJECT_NAME:-}${RELYTHRA_DEMO_SMOKE_SECRET_DIR:-}" ]; then
    printf 'Internal demo reuse inputs require RELYTHRA_DEMO_SMOKE_REUSE=true.\n' >&2
    exit 2
  fi
  temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/relythra-demo-smoke.XXXXXX")"
  chmod 700 "$temp_dir"
  project="relythra-demo-smoke-$$"
  if [ "$acceptance" = true ]; then project="$project-$(openssl rand -hex 8)"; fi
  for name in postgres_password management_token demo_owner_password demo_reader_password observability_token grafana_admin_password grafana_webhook_secret; do
    (umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$temp_dir/$name")
  done
  preserve_volume=false
fi
smoke_run_id="$(python3 -c 'import uuid; print(uuid.uuid4())')"
demo_alerting_dir="$temp_dir/grafana-alerting"
mkdir -m 700 -p "$demo_alerting_dir"
chmod 755 "$demo_alerting_dir"
cp -R deploy/demo/grafana/alerting/. "$demo_alerting_dir/"
sed "s/smoke_run_id: demo-manual/smoke_run_id: $smoke_run_id/" \
  deploy/demo/grafana/alerting/demo.yaml > "$demo_alerting_dir/demo.yaml"
if grep -q 'smoke_run_id: demo-manual' "$demo_alerting_dir/demo.yaml"; then
  printf 'Could not render a unique Grafana smoke alert identity.\n' >&2
  exit 1
fi
export DEMO_GRAFANA_ALERTING_DIR="$demo_alerting_dir"
export RELYTHRA_POSTGRES_PASSWORD_FILE="$temp_dir/postgres_password"
export RELYTHRA_MANAGEMENT_TOKEN_FILE="$temp_dir/management_token"
export DEMO_OWNER_PASSWORD_FILE="$temp_dir/demo_owner_password"
export DEMO_READER_PASSWORD_FILE="$temp_dir/demo_reader_password"
export DEMO_OBSERVABILITY_TOKEN_FILE="$temp_dir/observability_token"
export DEMO_GRAFANA_PASSWORD_FILE="$temp_dir/grafana_admin_password"
export DEMO_GRAFANA_WEBHOOK_SECRET_FILE="$temp_dir/grafana_webhook_secret"
export RELYTHRA_API_PORT=28080 RELYTHRA_WORKER_PORT=28081 RELYTHRA_WEB_PORT=23000 RELYTHRA_POSTGRES_PORT=25432
export DEMO_ORDERS_PORT=28090 DEMO_PROMETHEUS_PORT=29090 DEMO_LOKI_PORT=23100 DEMO_GRAFANA_PORT=23001
export DEMO_ENABLE_FAULTS=false DEMO_MEMORY_GROWTH_ENABLED=true DEMO_ORDERS_RELEASE=baseline DEMO_INVENTORY_RELEASE=baseline
COMPOSE=(docker compose --env-file /dev/null --project-name "$project" --file deploy/compose/compose.yaml --file deploy/compose/demo.yaml)
stage="compose configuration validation"
cleanup() {
  local status=$?
  trap - EXIT
  if [ "$status" -ne 0 ]; then
    local artifact_root="${RELYTHRA_DEMO_ARTIFACT_DIR:-${TMPDIR:-/tmp}/relythra-demo-smoke-artifacts}"
    local artifact_dir="$artifact_root/$(date -u +%Y%m%dT%H%M%SZ)-$$-$RANDOM"
    if ! (umask 077; python3 scripts/demo_artifacts.py "$project" "$artifact_dir" "$temp_dir" "$stage" "$status" "${investigation_id:-}"); then
      printf 'Could not save demo smoke diagnostics under %s\n' "$artifact_root" >&2
    fi
  fi
  local teardown_args=(down)
  if [ "$preserve_volume" != true ]; then teardown_args+=(--volumes); fi
  teardown_args+=(--remove-orphans)
  if ! "${COMPOSE[@]}" "${teardown_args[@]}"; then
    if [ "$status" -eq 0 ]; then
      status=1
      local artifact_root="${RELYTHRA_DEMO_ARTIFACT_DIR:-${TMPDIR:-/tmp}/relythra-demo-smoke-artifacts}"
      local artifact_dir="$artifact_root/$(date -u +%Y%m%dT%H%M%SZ)-$$-$RANDOM"
      if ! (umask 077; python3 scripts/demo_artifacts.py "$project" "$artifact_dir" "$temp_dir" "cleanup" "$status" "${investigation_id:-}"); then
        printf 'Could not save demo smoke diagnostics under %s\n' "$artifact_root" >&2
      fi
    fi
  fi
  if [ "$preserve_volume" != true ]; then rm -rf "$temp_dir"; fi
  exit "$status"
}
trap cleanup EXIT
if [ "$acceptance" = true ]; then
  stage="isolated notification and model fixtures"
  export TEST_TLS_DIR="$temp_dir"
  for name in model_token feishu_key notification_signing wechat_work_key; do
    (umask 077; openssl rand -hex 24 > "$temp_dir/$name")
  done
  (umask 077; openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=model.test \
    -addext 'subjectAltName=DNS:model.test,DNS:open.feishu.cn,DNS:qyapi.weixin.qq.com' \
    -keyout "$temp_dir/key.pem" -out "$temp_dir/ca.pem")
  chmod 644 "$temp_dir/ca.pem"  # Public certificate for the unprivileged clients.
  export RELYTHRA_MODEL_HOST=model.test RELYTHRA_MODEL_NAME=fixture-1
  export RELYTHRA_MODEL_TOKEN_FILE="$temp_dir/model_token"
  export RELYTHRA_NOTIFICATION_ORIGIN=http://127.0.0.1:23000
  export RELYTHRA_FEISHU_TARGET=test-feishu RELYTHRA_WECHAT_WORK_TARGET=test-wechat
  export RELYTHRA_FEISHU_KEY_FILE="$temp_dir/feishu_key"
  export RELYTHRA_FEISHU_SIGNING_FILE="$temp_dir/notification_signing"
  export RELYTHRA_WECHAT_WORK_KEY_FILE="$temp_dir/wechat_work_key"
  for overlay in model feishu wechat-work acceptance; do
    COMPOSE+=(--file "deploy/compose/$overlay.yaml")
  done
fi
verify_demo_database() {
  stage="container identity and database isolation assertions"
  for service in api inventory orders; do
    test "$("${COMPOSE[@]}" exec -T "$service" awk '$1 == "Uid:" { print $2 }' /proc/1/status)" = "10001"
  done
  test "$("${COMPOSE[@]}" exec -T api stat -c '%a:%u:%g' /run/relythra-secrets/grafana_webhook_secret)" = "440:10001:10001"
  test "$("${COMPOSE[@]}" exec -T grafana awk '$1 == "Uid:" { print $2 }' /proc/1/status)" = "472"
  # SQL grants, not only default_transaction_read_only, must prevent writes.
  "${COMPOSE[@]}" exec -T demo-postgres psql -U demo_owner -d demo -v ON_ERROR_STOP=1 <<'SQL'
SET ROLE demo_reader;
SET default_transaction_read_only = off;
DO $$ BEGIN
  IF has_table_privilege(current_user, 'demo_stock', 'INSERT,UPDATE,DELETE,TRUNCATE') THEN
    RAISE EXCEPTION 'demo_reader has write privileges';
  END IF;
END $$;
SELECT quantity FROM demo_stock WHERE sku = 'demo-sku';
SQL
  # Real login and cross-database isolation: demo_reader is not a control-plane role.
  "${COMPOSE[@]}" exec -T demo-postgres sh -c 'PGPASSWORD="$(cat /run/secrets/demo_reader_password)" psql -h 127.0.0.1 -U demo_reader -d demo -v ON_ERROR_STOP=1 -c "SELECT quantity FROM demo_stock"'
  if "${COMPOSE[@]}" exec -T postgres psql -U relythra -d relythra -tAc "SELECT 1 FROM pg_roles WHERE rolname='demo_reader'" | grep -q 1; then
    printf 'Demo role leaked into control database.\n' >&2; exit 1
  fi
  # Missing schema must fail readiness without silently resetting the persisted volume.
  "${COMPOSE[@]}" exec -T demo-postgres psql -U demo_owner -d demo -v ON_ERROR_STOP=1 -c 'ALTER TABLE demo_stock RENAME TO demo_stock_saved'
  python3 scripts/demo-assert.py dependency-down
  "${COMPOSE[@]}" exec -T demo-postgres psql -U demo_owner -d demo -v ON_ERROR_STOP=1 -c 'ALTER TABLE demo_stock_saved RENAME TO demo_stock'
  stage="schema dependency recovery assertions"
  python3 scripts/demo-assert.py recovered
  "${COMPOSE[@]}" stop demo-postgres
  stage="database outage and reconnection assertions"
  python3 scripts/demo-assert.py dependency-down
  "${COMPOSE[@]}" start --wait demo-postgres
  # The services reconnect without a restart and the seed is retained.
  python3 scripts/demo-assert.py recovered
}

stage="render and verify Compose configuration"
"${COMPOSE[@]}" config --format json > "$temp_dir/compose.json"
python3 scripts/demo-assert.py config "$temp_dir/compose.json"
if [ "$acceptance" = true ]; then
  python3 -B scripts/demo_security.py config "$temp_dir/compose.json"
fi
stage="build and start demo services"
"${COMPOSE[@]}" up --build --wait --wait-timeout 240
stage="verify observability token is available to the Worker"
"${COMPOSE[@]}" exec -T worker sh -c '
  cmp /run/secrets/observability_token /run/relythra-secrets/observability_token
  test "$(stat -c %a /run/relythra-secrets/observability_token)" = 440
  test "$(stat -c %u:%g /run/relythra-secrets/observability_token)" = 10001:10001
  su-exec relythra test -r /run/relythra-secrets/observability_token
'
stage="seed isolated Grafana webhook project and service"
"${COMPOSE[@]}" exec -T postgres psql -U relythra -d relythra -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO projects (slug, name) VALUES ('relythra-demo', 'Relythra isolated demo')
ON CONFLICT (slug) DO NOTHING;
INSERT INTO services (project_id, slug, name)
SELECT id, 'inventory', 'Inventory demo service' FROM projects WHERE slug = 'relythra-demo'
ON CONFLICT (project_id, slug) DO NOTHING;
INSERT INTO services (project_id, slug, name)
SELECT id, 'orders', 'Orders demo service' FROM projects WHERE slug = 'relythra-demo'
ON CONFLICT (project_id, slug) DO NOTHING;
INSERT INTO service_dependency_sets (project_id, environment, caller_id)
SELECT p.id, 'demo', s.id FROM projects p JOIN services s ON s.project_id = p.id
WHERE p.slug = 'relythra-demo' AND s.slug IN ('orders', 'inventory')
ON CONFLICT DO NOTHING;
INSERT INTO service_dependencies (project_id, environment, caller_id, callee_id)
SELECT p.id, 'demo', o.id, i.id FROM projects p
JOIN services o ON o.project_id = p.id AND o.slug = 'orders'
JOIN services i ON i.project_id = p.id AND i.slug = 'inventory'
WHERE p.slug = 'relythra-demo'
ON CONFLICT DO NOTHING;
COMMIT;
SQL
if [ "${RELYTHRA_DEMO_SMOKE_EXPECT_PERSISTED:-false}" = true ]; then
  stage="verify prior completed collection and required scenario sources survived volume restart"
  persisted_sources="'DEPLOYMENT', 'GITHUB', 'PROMETHEUS', 'LOKI', 'RUNTIME'"
  persisted_source_count=5
  if [ "$scenario" = runtime ]; then
    persisted_sources="'PROMETHEUS', 'LOKI', 'RUNTIME'"
    persisted_source_count=3
  fi
  persisted_investigation_id="$("${COMPOSE[@]}" exec -T postgres psql -U relythra -d relythra -At -v ON_ERROR_STOP=1 <<SQL
SELECT i.id
FROM investigations i
JOIN incidents n ON n.id = i.incident_id
JOIN alerts a ON a.id = n.alert_id
JOIN projects p ON p.id = a.project_id
JOIN services s ON s.id = a.service_id
JOIN evidence e ON e.investigation_id = i.id
JOIN investigation_collection_jobs j ON j.investigation_id = i.id
WHERE p.slug = 'relythra-demo'
  AND s.slug = 'inventory'
  AND j.status = 'COMPLETED'
  AND a.status = 'RESOLVED'
GROUP BY i.id, j.updated_at
HAVING COUNT(DISTINCT e.source_type) FILTER (WHERE e.source_type IN ($persisted_sources)) = $persisted_source_count
   AND COUNT(*) FILTER (WHERE e.source_type = 'RUNTIME') >= 8
ORDER BY j.updated_at DESC, i.id
LIMIT 1;
SQL
)"
  if [ -z "$persisted_investigation_id" ]; then
    printf 'Persisted-state check failed: no Inventory Investigation with completed collection, resolved alert, required scenario sources and at least eight Runtime Evidence records.\n' >&2
    exit 1
  fi
  printf 'Persisted Investigation %s retains completed collection, a resolved alert, required scenario sources and at least eight Runtime Evidence records.\n' "$persisted_investigation_id"
fi
stage="create isolated Inventory Prometheus mapping"
project_id="$("${COMPOSE[@]}" exec -T postgres psql -U relythra -d relythra -Atc "SELECT id FROM projects WHERE slug='relythra-demo'")"
service_id="$("${COMPOSE[@]}" exec -T postgres psql -U relythra -d relythra -Atc "SELECT s.id FROM services s JOIN projects p ON p.id=s.project_id WHERE p.slug='relythra-demo' AND s.slug='inventory'")"
test -n "$project_id" && test -n "$service_id"
python3 scripts/demo-assert.py configure-prometheus-mapping "$project_id" "$service_id"
stage="create isolated Inventory Loki mapping"
python3 scripts/demo-assert.py configure-loki-mapping "$project_id" "$service_id"
stage="create isolated Inventory Runtime mapping"
python3 scripts/demo-assert.py configure-runtime-mapping "$project_id" "$service_id"
stage="baseline telemetry assertions"
python3 scripts/demo-assert.py healthy
stage="prime Inventory latency on the Worker range-query grid before memory injection"
python3 scripts/demo-assert.py prime-prometheus-latency
if [ "$scenario" = runtime ]; then
  # Let cAdvisor accumulate history while exercising database recovery.
  # Wait for both dependencies to recover before capturing the memory baseline.
  verify_demo_database
fi
if [ "$scenario" != slow-sql ]; then
  stage="warm Runtime memory history on the Worker query grid and capture the baseline"
  python3 scripts/demo-assert.py runtime-memory-baseline "$temp_dir/runtime-memory-before.json"
  stage="inject bounded Inventory memory growth and verify the hard cap"
  for _ in $(seq 1 8); do
    "${COMPOSE[@]}" exec -T inventory wget -q -O /dev/null --post-data='' http://127.0.0.1:8080/internal/test/memory-growth
  done
  if "${COMPOSE[@]}" exec -T inventory wget -q -O /dev/null --post-data='' http://127.0.0.1:8080/internal/test/memory-growth; then
    printf 'Runtime memory injector accepted a request beyond its configured cap.\n' >&2
    exit 1
  fi
  stage="verify bounded Inventory memory growth in Prometheus"
  python3 scripts/demo-assert.py runtime-memory-growth "$temp_dir/runtime-memory-before.json"
  # Keep the baseline inside the five-minute lookback while ensuring the alert-relative point at StartsAt-60s follows injection.
  stage="age Runtime growth within the Worker collection lookback before triggering the alert"
  sleep 90
  stage="refresh Inventory stock request logs after Runtime waits"
  python3 scripts/demo-assert.py healthy
  stage="recheck Runtime memory serialized capacity before triggering the alert"
  python3 scripts/demo-assert.py runtime-memory-capacity
  stage="Grafana HMAC webhook delivery assertions"
  webhook_started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  "${COMPOSE[@]}" stop inventory
  investigation_id=""
  for attempt in $(seq 1 60); do
    investigation_id="$("${COMPOSE[@]}" exec -T postgres psql -U relythra -d relythra -Atc "SELECT i.id FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id JOIN projects p ON p.id=a.project_id JOIN services s ON s.id=a.service_id JOIN incidents n ON n.alert_id=a.id JOIN investigations i ON i.incident_id=n.id WHERE p.slug='relythra-demo' AND s.slug='inventory' AND d.delivery_status='FIRING' AND d.mapping_status='MATCHED' AND d.received_at >= '$webhook_started_at'::timestamptz ORDER BY d.received_at LIMIT 1")"
    if [ -n "$investigation_id" ]; then break; fi
    sleep 2
  done
  test -n "$investigation_id" || { printf 'Grafana alert did not reach Relythra via signed webhook.\n' >&2; exit 1; }
  python3 scripts/demo-assert.py grafana-delivery "$investigation_id" FIRING
  runtime_investigation_id="$investigation_id"
  stage="Worker Prometheus Evidence timeline assertion"
  # Check kernel support independently of the probe output so a broken writer cannot skip verification.
  database_psi="$("${COMPOSE[@]}" exec -T demo-postgres sh -c '
    if [ "$(cat /proc/self/cgroup)" = "0::/" ] && grep -q "^some avg10=" /sys/fs/cgroup/cpu.pressure &&
        grep -q "^some avg10=" /sys/fs/cgroup/io.pressure; then echo yes; else echo no; fi')"
  printf 'Checking database PSI evidence: %s\n' "$database_psi"
  DEMO_EXPECT_DATABASE_PSI="$database_psi" python3 scripts/demo-assert.py prometheus-evidence "$investigation_id"
  stage="Worker Loki Evidence timeline assertion"
  python3 scripts/demo-assert.py loki-evidence "$investigation_id" "$service_id"
  stage="Worker Runtime Evidence timeline assertion"
  python3 scripts/demo-assert.py runtime-evidence "$investigation_id" demo-host "$temp_dir/runtime-memory-before.json"
  python3 scripts/demo-assert.py investigation-terminal "$investigation_id"
  "${COMPOSE[@]}" start --wait inventory
  stage="Grafana resolved webhook and evidence assertions"
  python3 scripts/demo-assert.py grafana-delivery "$investigation_id" RESOLVED
  python3 scripts/demo-assert.py healthy
fi
if [ "$scenario" != runtime ]; then
  stage="deploy slow SQL fault fixture"
  python3 scripts/demo-assert.py configure-github-mapping "$project_id" "$service_id"
  slow_alert_started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  investigation_id=""
  DEMO_ENABLE_FAULTS=true \
    DEMO_INVENTORY_RELEASE=slow-sql-fault \
    "${COMPOSE[@]}" up --force-recreate --no-build --no-deps --wait --wait-timeout 120 inventory
  deployment_finished_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  stage="register slow SQL release configuration and actual deployment"
  release_id="$("${COMPOSE[@]}" exec -T postgres psql -U relythra -d relythra -qAt -v ON_ERROR_STOP=1 \
  -v project_id="$project_id" -v service_id="$service_id" -v commit_sha="$build_commit" <<'SQL'
INSERT INTO releases (project_id, service_id, version, commit_sha)
VALUES (:'project_id', :'service_id', 'slow-sql-fault', :'commit_sha')
ON CONFLICT (service_id, version) DO UPDATE SET
  commit_sha = EXCLUDED.commit_sha,
  updated_at = now()
RETURNING id;
SQL
)"
  test -n "$release_id"
  python3 scripts/demo-assert.py register-deployment "$project_id" "$service_id" "$release_id" \
    "$build_commit" "$slow_alert_started_at" "$deployment_finished_at" > "$temp_dir/deployment.json"
  stage="slow SQL fault telemetry assertions"
  python3 scripts/demo-assert.py slow-sql-fault
  stage="wait for slow SQL latency alert"
  investigation_id="$(python3 scripts/demo-assert.py wait-slow-sql-alert "$project" "$slow_alert_started_at")"
  test -n "$investigation_id"
  python3 scripts/demo-assert.py grafana-delivery "$investigation_id" FIRING
  stage="slow SQL actual deployment Evidence timeline assertion"
  python3 scripts/demo-assert.py deployment-evidence "$investigation_id" "$temp_dir/deployment.json"
  stage="slow SQL GitHub Commit and code change Evidence timeline assertion"
  python3 scripts/demo-assert.py github-evidence "$investigation_id" "$service_id" "$temp_dir/deployment.json"
  stage="slow SQL collected database metric, query log and rule candidate assertion"
  python3 scripts/demo-assert.py slow-sql-diagnosis "$investigation_id" "$service_id" "$deployment_finished_at"
  python3 scripts/demo-assert.py investigation-terminal "$investigation_id"
  stage="slow SQL Runtime Evidence timeline assertion"
  python3 scripts/demo-assert.py runtime-evidence "$investigation_id" demo-host
  stage="restore baseline inventory fixture"
  DEMO_ENABLE_FAULTS=false \
    DEMO_INVENTORY_RELEASE=baseline \
    "${COMPOSE[@]}" up --force-recreate --no-deps --wait --wait-timeout 120 inventory
  stage="slow SQL recovery telemetry assertions"
  python3 scripts/demo-assert.py slow-sql-recovered
  stage="verify slow SQL latency alert recovery"
  python3 scripts/demo-assert.py grafana-delivery "$investigation_id" RESOLVED
  slow_sql_investigation_id="$investigation_id"
fi
if [ "$scenario" != runtime ]; then
  verify_demo_database
fi
stage="service restart and final health assertions"
"${COMPOSE[@]}" restart inventory orders observability-gateway grafana
"${COMPOSE[@]}" up --wait --wait-timeout 120 --no-build
python3 scripts/demo-assert.py healthy
# Exact image IDs for local evidence; not claims of provenance/SBOM or deployment.
"${COMPOSE[@]}" images
stage="save acceptance report"
volume_mode=clean
if [ "$reuse_mode" = true ]; then volume_mode=persistent-first; fi
if [ "${RELYTHRA_DEMO_SMOKE_EXPECT_PERSISTED:-false}" = true ]; then volume_mode=existing-volume; fi
artifact_root="${RELYTHRA_DEMO_ARTIFACT_DIR:-${TMPDIR:-/tmp}/relythra-demo-smoke-artifacts}"
report_dir="$artifact_root/$(date -u +%Y%m%dT%H%M%SZ)-$$-$RANDOM-$volume_mode"
(umask 077; python3 scripts/demo_report.py "$project" "$report_dir" "$temp_dir" "$build_commit" \
  "$smoke_started_at" "$volume_mode" "$runtime_investigation_id" "$slow_sql_investigation_id" "${persisted_investigation_id:-}" --scenario "$scenario")
if [ "${RELYTHRA_DEMO_BROWSER:-false}" = true ]; then
  if [ "$acceptance" = true ]; then
    stage="verify isolated provider receipts and leak checks"
    (umask 077; python3 -B scripts/demo_security.py "$temp_dir" "$report_dir" "$slow_sql_investigation_id" "${COMPOSE[@]}")
  fi
  stage="slow SQL browser evidence navigation"
  node web/browser/slowSql.ts "$report_dir" "$slow_sql_investigation_id"
  test -s "$report_dir/slow-sql.png"
fi
printf 'Demo smoke passed: real call chain, telemetry, read-only access, isolation, restart and recovery.\n'
