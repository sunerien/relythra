#!/usr/bin/env python3
"""Assertions for the disposable demo stack; uses fixed local endpoints."""
import base64
import hashlib
import json
import math
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from demo_artifacts import NoRedirect
from demo_assertions import (
    GITHUB_DEMO_ENDPOINT,
    GITHUB_DEMO_REPOSITORY,
    LOKI_HEAP_TEMPLATE,
    LOKI_REQUEST_TEMPLATE,
    assert_deployment_evidence_timeline,
    assert_finite_latency_response,
    assert_demo_alert_rules,
    assert_github_evidence_timeline,
    assert_loki_evidence_timeline,
    assert_io_wait_evidence_timeline,
    assert_cpu_pressure_evidence_timeline,
    assert_io_pressure_evidence_timeline,
    assert_lock_wait_evidence_timeline,
    assert_pool_wait_evidence_timeline,
    assert_prometheus_evidence_timeline,
    assert_readiness_evidence_timeline,
    assert_clock_evidence_timeline,
    assert_runtime_evidence_timeline,
    assert_slow_sql_diagnosis,
    github_mapping_payload,
    loki_mapping_payload,
    prometheus_mapping_payload,
    runtime_mapping_payload,
    runtime_memory_evidence_growth_observed,
    runtime_memory_growth_observed,
    runtime_memory_history_ready,
    runtime_memory_range_growth_observed,
    runtime_series_count_within_limit,
)


def check_config(path):
    with open(path, encoding="utf-8") as source:
        config = json.load(source)
    for name, service in config["services"].items():
        assert service.get("mem_limit") and service.get("cpus") and service.get("pids_limit"), name
        if name != "migrate":
            assert service.get("healthcheck"), name
        assert not service.get("privileged"), name
        if service.get("ports"):
            assert any(not config["networks"][network].get("internal", False) for network in service["networks"]), (name, "published ports require an ingress network")
        for port in service.get("ports", []):
            assert port.get("host_ip") == "127.0.0.1", (name, port)
        for mount in service.get("volumes", []):
            assert "docker.sock" not in mount.get("source", ""), (name, mount)
            assert mount.get("source") != "/", (name, "host root can indirectly expose runtime sockets")
            if mount["type"] == "bind":
                assert mount.get("read_only"), (name, mount)
    assert not config["services"]["demo-postgres"].get("ports")
    worker_environment = config["services"]["worker"].get("environment", {})
    assert set(worker_environment["RELYTHRA_DATASOURCE_ALLOWED_HOSTS"].split(",")) == {
        "observability-gateway", "grafana", "github-fixture",
    }, "Worker outbound host allowlist must contain only configured demo sources and GitHub fixture"
    assert set(worker_environment["RELYTHRA_DATASOURCE_ALLOWED_PORTS"].split(",")) == {
        "9090", "3100", "3000", "8081",
    }, "Worker outbound port allowlist must include only configured demo sources and GitHub fixture"
    api_environment = config["services"]["api"].get("environment", {})
    assert "github-fixture" not in api_environment.get("RELYTHRA_DATASOURCE_ALLOWED_HOSTS", "").split(","), "GitHub fixture access must remain Worker-only"
    assert config["services"]["github-fixture"].get("ports") is None, "GitHub fixture must stay inside the Compose network"
    if "inventory" in config["services"]:
        assert config["services"]["inventory"].get("environment", {}).get("DEMO_MEMORY_GROWTH_ENABLED") == "true", "isolated smoke must explicitly enable the bounded memory injector"
        assert not config["services"]["inventory"].get("ports"), "Inventory fault injector must stay inside the Compose network"
    assert config["services"]["github-fixture"]["healthcheck"].get("test") == [
        "CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8081/healthz",
    ], "GitHub fixture healthcheck must use the Go image's built-in wget"
    print("Compose boundaries: health, limits, loopback, mounts and socket isolation verified")


def http(port, path, authorized=False, method="GET", admin=False, data=None):
    headers = {}
    if authorized:
        with open(os.environ["DEMO_OBSERVABILITY_TOKEN_FILE"], encoding="utf-8") as secret:
            headers["Authorization"] = "Bearer " + secret.read().strip()
    if admin:
        with open(os.environ["DEMO_GRAFANA_PASSWORD_FILE"], encoding="utf-8") as secret:
            credentials = "admin:" + secret.read().strip()
        headers["Authorization"] = "Basic " + base64.b64encode(credentials.encode()).decode()
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=12) as response:
            return response.status, response.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as error:
        return error.code, error.read(4096)


def eventually(assertion, timeout=100, interval=2):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            assertion()
            return
        except (AssertionError, urllib.error.URLError, TimeoutError, ConnectionError) as error:
            last = error
            time.sleep(interval)
    raise AssertionError(f"Timed out waiting for observable condition: {last}")


def runtime_memory_snapshot():
    query = 'sum by (id) (container_memory_working_set_bytes{service="runtime",env="demo",host_id="demo-host",mapping_status="raw_cgroup_only",id!="/"})'
    status, raw = http(29090, "/api/v1/query?" + urllib.parse.urlencode({"query": query}), True)
    assert status == 200, ("Runtime memory query", status)
    payload = json.loads(raw)
    assert payload.get("status") == "success", "Runtime memory query failed"
    rows = payload.get("data", {}).get("result")
    assert isinstance(rows, list), "Runtime memory query result is missing"
    snapshot = {}
    for row in rows:
        labels = row.get("metric") if isinstance(row, dict) else None
        sample = row.get("value") if isinstance(row, dict) else None
        identity = labels.get("id") if isinstance(labels, dict) else None
        if not isinstance(identity, str) or not identity or not isinstance(sample, list) or len(sample) != 2:
            continue
        try:
            value = float(sample[1])
        except (TypeError, ValueError):
            continue
        if not math.isfinite(value) or value < 0 or identity in snapshot:
            continue
        snapshot[identity] = value
    assert snapshot, "Runtime memory query returned no finite raw cgroup samples"
    return snapshot


def runtime_memory_worker_series_count():
    query = 'count(sum by (id, host_id, mapping_status, container_label_com_docker_compose_service) (container_memory_working_set_bytes{service="runtime",env="demo",host_id="demo-host",mapping_status="raw_cgroup_only",id!="/"}))'
    status, raw = http(29090, "/api/v1/query?" + urllib.parse.urlencode({"query": query}), True)
    assert status == 200, ("Runtime memory series count", status, raw[:200])
    payload = json.loads(raw)
    assert payload.get("status") == "success", "Runtime memory series count query failed"
    rows = payload.get("data", {}).get("result")
    assert isinstance(rows, list) and len(rows) == 1, "Runtime memory series count result is missing"
    sample = rows[0].get("value") if isinstance(rows[0], dict) else None
    try:
        count = float(sample[1]) if isinstance(sample, list) and len(sample) == 2 else float("nan")
    except (TypeError, ValueError):
        count = float("nan")
    assert math.isfinite(count) and count.is_integer(), "Runtime memory series count is not a finite integer"
    assert runtime_series_count_within_limit(int(count), 100), (
        f"cAdvisor exposes {int(count)} Runtime memory series, exceeding the Worker short-window query limit of 100"
    )
    # This disposable demo requires every raw memory candidate to survive
    # serialization. The Go Evidence regression proves this shared conservative
    # envelope, including full source URLs, rather than assuming query capacity.
    fixture_dir = os.path.join(os.path.dirname(__file__), "..", "test", "fixtures")
    with open(os.path.join(fixture_dir, "runtime-demo-memory-capacity.json"), encoding="utf-8") as source:
        capacity = json.load(source)
    with open(os.path.join(fixture_dir, "runtime-source-references.json"), encoding="utf-8") as source:
        references = json.load(source)
    memory_reference = next(item["source_reference"] for item in references
                            if item["template_id"] == "prometheus.runtime.container.memory.v1")
    assert len(memory_reference.encode("utf-8")) <= capacity["max_source_reference_bytes"], (
        "Runtime memory source reference exceeds the serializer-verified demo envelope"
    )
    assert runtime_series_count_within_limit(int(count), capacity["max_raw_cgroups"]), (
        f"cAdvisor exposes {int(count)} Runtime memory series, exceeding the serialized Evidence capacity "
        f"of {capacity['max_raw_cgroups']} raw cgroups for the demo growth assertion"
    )
    return int(count)


def runtime_memory_history_snapshot():
    query = 'sum by (id) (container_memory_working_set_bytes{service="runtime",env="demo",host_id="demo-host",mapping_status="raw_cgroup_only",id!="/"})'
    end = time.time()
    params = {"query": query, "start": end - 600, "end": end, "step": 120}
    status, raw = http(29090, "/api/v1/query_range?" + urllib.parse.urlencode(params), True)
    assert status == 200, ("Runtime memory range query", status, raw[:200])
    payload = json.loads(raw)
    assert payload.get("status") == "success", "Runtime memory range query failed"
    rows = payload.get("data", {}).get("result")
    assert isinstance(rows, list), "Runtime memory range result is missing"
    history = {}
    for row in rows:
        labels = row.get("metric") if isinstance(row, dict) else None
        identity = labels.get("id") if isinstance(labels, dict) else None
        values = row.get("values") if isinstance(row, dict) else None
        if not isinstance(identity, str) or not identity or not isinstance(values, list):
            continue
        samples = []
        for sample in values:
            if not isinstance(sample, list) or len(sample) != 2:
                continue
            try:
                timestamp, value = float(sample[0]), float(sample[1])
            except (TypeError, ValueError):
                continue
            if math.isfinite(timestamp) and math.isfinite(value) and value >= 0:
                samples.append((timestamp, value))
        if samples:
            history[identity] = samples
    return history


def runtime_memory_baseline(path):
    def history_ready():
        # Recreated cgroups can overlap retained samples after a volume restart.
        # Capacity and history must both settle before capturing the baseline.
        runtime_memory_worker_series_count()
        history = runtime_memory_history_snapshot()
        if runtime_memory_history_ready(history, 240):
            return
        longest_span = max((max(ts for ts, _ in samples) - min(ts for ts, _ in samples)
                            for samples in history.values() if len(samples) > 1), default=0)
        raise AssertionError(
            f"raw cgroup memory history does not yet cover two Worker query steps "
            f"(observed {longest_span:.0f}s; need 240s)"
        )

    eventually(history_ready, timeout=420, interval=6)
    series_count = runtime_memory_worker_series_count()
    with open(path, "w", encoding="utf-8") as target:
        json.dump(runtime_memory_snapshot(), target, allow_nan=False)
    os.chmod(path, 0o600)
    print(f"Runtime memory baseline captured after {series_count} cAdvisor series fit the serialized Evidence capacity and history covered two query steps")


def assert_runtime_memory_growth(path):
    with open(path, encoding="utf-8") as source:
        before = json.load(source)

    def increased():
        after = runtime_memory_history_snapshot()
        if runtime_memory_range_growth_observed(before, after, 16 * 1024 * 1024):
            return
        deltas = []
        for identity, baseline in before.items():
            samples = after.get(identity, [])
            earlier = [value for _, value in samples if value <= baseline]
            later = [value for _, value in samples if value - baseline >= 16 * 1024 * 1024]
            deltas.append(max((value - baseline for value in later), default=0) if earlier else 0)
        best_delta = max(deltas, default=0)
        raise AssertionError(
            f"Prometheus range history does not contain pre-injection and later 16 MiB growth samples "
            f"for the same raw cgroup (best delta {best_delta / (1024 * 1024):.1f} MiB)"
        )

    eventually(increased, timeout=120, interval=6)
    print("Prometheus range history contains pre-injection and later growth samples for the same raw cgroup")


def investigation_terminal(investigation_id):
    def terminal():
        status, raw = http(28080, f"/api/v1/investigations/{investigation_id}")
        assert status == 200, ("Investigation state read", status)
        payload = json.loads(raw).get("data")
        assert isinstance(payload, dict), "Investigation state has no data"
        assert payload.get("status") in {"COMPLETED", "INSUFFICIENT_EVIDENCE"}, (
            "Investigation did not reach a successful terminal state", payload.get("status")
        )

    eventually(terminal, timeout=180)


def assert_readiness_samples(expected):
    # Match all labels (including container and release) without aggregating replicas.
    age = "(time() - demo_service_readiness_timestamp_seconds)"
    query = (
        'demo_service_ready{job="demo"} and demo_service_info '
        f'and ({age} >= 0) and ({age} < 15)'
    )
    status, raw = http(29090, "/api/v1/query?" + urllib.parse.urlencode({"query": query}), True)
    assert status == 200, ("readiness query", status)
    samples = json.loads(raw)["data"]["result"]
    assert len(samples) == 2 and {s["metric"]["service"] for s in samples} == {"inventory", "orders"}, (
        "expected one fresh readiness probe per demo service", len(samples)
    )
    for sample in samples:
        labels = sample["metric"]
        assert labels.get("container") and labels.get("release"), "missing probe identity"
        assert float(sample["value"][1]) == expected, ("unexpected readiness", labels["service"], expected)


def recovered():
    assert http(28080, "/health/ready")[0] == 200, "control API readiness"
    status, raw = http(28090, "/orders")
    assert status == 200, ("orders", status)
    assert json.loads(raw)["available"] == 42, "seed data"


def healthy():
    eventually(recovered)
    for _ in range(5):
        assert http(28090, "/orders")[0] == 200
    assert http(29090, "/api/v1/query")[0] == 401, "metrics requires independent token"
    assert http(23100, "/loki/api/v1/labels")[0] == 401, "logs require independent token"
    for port, path in [(29090, "/api/v1/admin/tsdb/delete_series"), (29090, "/-/reload"), (23100, "/loki/api/v1/push")]:
        assert http(port, path, True, "POST")[0] == 403, ("write allowed", path)
        assert http(port, path, True)[0] == 403, ("unregistered path allowed", path)
    for path in ("/loki/api/v1/query", "/loki/api/v1/labels", "/ready"):
        assert http(23100, path, True, "POST")[0] == 403, ("unregistered POST allowed", path)
    assert http(23100, "/loki/api/v1/query_range", method="POST")[0] == 401, "Loki POST requires token"
    assert http(23100, "/loki/api/v1/query_range", True, "DELETE")[0] == 403, "Loki DELETE allowed"
    assert http(28090, "/internal/test/slow-query")[0] == 404, "faults must default off"

    def samples():
        status, raw = http(29090, "/api/v1/targets", True)
        assert status == 200, ("targets", status, raw[:100])
        targets = json.loads(raw)["data"]["activeTargets"]
        assert len(targets) == 6 and all(t["health"] == "up" for t in targets), [(t["labels"].get("job"), t["health"], t.get("lastError")) for t in targets]
        for query in ['demo_http_request_duration_seconds_count{service="orders"}', 'node_memory_MemAvailable_bytes', 'container_memory_working_set_bytes{id!="/"}', 'relythra_worker_heartbeat_timestamp_seconds', 'demo_service_info']:
            status, raw = http(29090, "/api/v1/query?" + urllib.parse.urlencode({"query": query}), True)
            result = json.loads(raw)["data"]["result"]
            assert status == 200 and result, ("missing sample", query)
    eventually(samples)

    _, identities_raw = http(29090, "/api/v1/query?query=demo_service_info", True)
    identities = {sample["metric"]["service"]: sample["metric"]["container"] for sample in json.loads(identities_raw)["data"]["result"]}
    assert set(identities) == {"orders", "inventory"}, "Explicit instance identities"

    def logs():
        selector = '{project="relythra-demo",env="demo"} |= "request completed"'
        status, raw = http(23100, "/loki/api/v1/query_range?" + urllib.parse.urlencode({"query": selector, "limit": 10}), True)
        assert status == 200, ("loki", status, raw[:200])
        result = json.loads(raw)["data"]["result"]
        assert result, "Loki has no business logs"
        seen = set()
        for stream in result:
            labels = stream["stream"]
            seen.add(labels["service"])
            assert labels["container"] == identities[labels["service"]], "metrics/log instance identity mismatch"
            for key in ["project", "service", "env", "host", "container", "runtime_type", "release"]:
                assert labels.get(key), ("missing log label", key)
            for _, line in stream["values"]:
                assert json.loads(line)["msg"] == "request completed"
        assert seen == {"orders", "inventory"}, seen
    eventually(logs)
    eventually(loki_post_query_probe)
    def grafana_provisioned():
        status, raw = http(23001, "/api/dashboards/uid/relythra-demo")
        assert status == 200 and len(json.loads(raw)["dashboard"]["panels"]) == 6, "Grafana dashboard"
        status, raw = http(23001, "/api/datasources")
        assert status == 200 and len(json.loads(raw)) == 2, "Grafana datasources"
        assert b"secureJsonData" not in raw and b"Bearer " not in raw, "Grafana exposed credentials"
        status, raw = http(23001, "/api/v1/provisioning/alert-rules", admin=True)
        assert status == 200, "Grafana alert provisioning request"
        assert_demo_alert_rules(json.loads(raw))
    eventually(grafana_provisioned)
    assert http(23001, "/api/dashboards/db", method="POST")[0] in (401, 403), "Viewer can write dashboards"
    print("Real telemetry verified: six healthy scrape targets, business/node/cgroup/worker samples, labeled JSON logs and Grafana dashboard")


def loki_post_query_probe():
    data = urllib.parse.urlencode({
        "query": '{service="inventory",env="demo"} |~ "(?i)(slow query|query_id|duration_ms)"',
        "limit": 10,
    }).encode()
    status, raw = http(23100, "/loki/api/v1/query_range", True, method="POST", data=data)
    assert status == 200, ("Loki POST query", status)
    response = json.loads(raw)
    assert response.get("status") == "success" and response.get("data", {}).get("result"), "Loki POST query has no logs"


def configure_mapping(mapping, source_name):
    with open(os.environ["RELYTHRA_MANAGEMENT_TOKEN_FILE"], encoding="utf-8") as secret:
        token = secret.read().strip()
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    collection_url = "http://127.0.0.1:28080/api/v1/data-source-mappings"
    query = urllib.parse.urlencode({
        "project_id": mapping["project_id"], "service_id": mapping["service_id"],
        "environment": mapping["environment"],
    })
    list_request = urllib.request.Request(collection_url + "?" + query, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(list_request, timeout=12) as response:
            list_status, list_raw = response.status, response.read(64 * 1024)
    except urllib.error.HTTPError as error:
        raise AssertionError(f"{source_name} mapping list API returned HTTP {error.code}") from None
    assert list_status == 200, (f"{source_name} mapping list", list_status)
    assert token.encode() not in list_raw, "mapping list response exposed the management token"
    listed = json.loads(list_raw).get("data", {}).get("items")
    assert isinstance(listed, list), f"{source_name} mapping list is malformed"
    existing = [item for item in listed if item.get("source_type") == mapping["source_type"]]
    assert len(existing) <= 1, f"multiple active {source_name} mappings exist for the isolated service"
    if existing:
        current = existing[0]
        mapping_id, version = current.get("id"), current.get("version")
        assert isinstance(mapping_id, str) and mapping_id and isinstance(version, int) and version > 0, (
            f"existing {source_name} mapping lacks an ID or version"
        )
        method = "PUT"
        url = collection_url + "/" + urllib.parse.quote(mapping_id, safe="")
        body = dict(mapping, expected_version=version)
        expected_status = 200
        action = "updated"
    else:
        method = "POST"
        url = collection_url
        body = mapping
        expected_status = 201
        action = "created"
    request = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=12) as response:
            status, raw = response.status, response.read(64 * 1024)
    except urllib.error.HTTPError as error:
        raise AssertionError(f"{source_name} mapping {action} API returned HTTP {error.code}") from None
    assert status == expected_status, (f"{source_name} mapping {action}", status)
    assert token.encode() not in raw, "mapping response exposed the management token"
    response = json.loads(raw)
    expected_secret_status = "configured" if mapping.get("secret_ref") else "not_configured"
    assert response.get("data", {}).get("secret_status") == expected_secret_status, f"{source_name} SecretRef status"
    print(f"Isolated Inventory {source_name} mapping {action} through the authenticated management API")


def register_deployment(project_id, service_id, release_id, commit_sha, started_at, finished_at):
    payload = {
        "external_deployment_id": "demo-slow-sql-" + release_id + "-" + hashlib.sha256(started_at.encode("utf-8")).hexdigest()[:12],
        "project_id": project_id, "service_id": service_id, "release_id": release_id,
        "environment": "demo", "status": "SUCCEEDED", "version": "slow-sql-fault",
        "commit_sha": commit_sha, "instance_count": 1,
        "started_at": started_at, "finished_at": finished_at,
        "source_timezone": "UTC", "source_time_text": finished_at,
    }
    with open(os.environ["RELYTHRA_MANAGEMENT_TOKEN_FILE"], encoding="utf-8") as secret:
        token = secret.read().strip()
    request = urllib.request.Request(
        "http://127.0.0.1:28080/api/v1/deployment-events", data=json.dumps(payload).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=12) as response:
            assert response.status == 201, ("Deployment registration", response.status)
            raw = response.read(64 * 1024)
    except urllib.error.HTTPError as error:
        error.close()
        raise AssertionError(f"Deployment API returned HTTP {error.code}") from None
    assert token.encode() not in raw, "deployment response exposed the management token"
    event = json.loads(raw).get("data")
    assert isinstance(event, dict) and event.get("id"), "Deployment API returned no event ID"
    for key, expected in payload.items():
        if key != "external_deployment_id":
            assert event.get(key) == expected, f"Deployment API mismatch for {key}"
    assert event.get("source_system") == "manual", "Deployment registration source"
    assert event.get("source_consistency") == "UNVERIFIED" and event.get("source_conflicts") == [], "Deployment provenance gaps"
    assert event.get("image_digest") == "" and event.get("source_reference") == "", "Unexpected local deployment provenance"
    return event


def deployment_evidence(investigation_id, event):
    path = f"/api/v1/investigations/{investigation_id}/timeline?" + urllib.parse.urlencode({
        "source_type": "DEPLOYMENT", "limit": 100,
    })

    def collected():
        status, raw = http(28080, path)
        assert status == 200, ("Deployment timeline read", status)
        item = assert_deployment_evidence_timeline(json.loads(raw)["data"], investigation_id, event)
        status, raw = http(28080, f"/api/v1/evidence/{item['id']}")
        assert status == 200, ("Deployment Evidence deep link", status)
        detail = json.loads(raw)["data"]
        assert detail.get("id") == item["id"], "Deployment Evidence deep link ID"
        assert_deployment_evidence_timeline({"investigation_id": investigation_id, "items": [detail]}, investigation_id, event)

    eventually(collected, timeout=180)
    print(f"Actual deployment Evidence verified for Investigation {investigation_id}")


def prometheus_evidence(investigation_id):
    path = f"/api/v1/investigations/{investigation_id}/timeline?" + urllib.parse.urlencode({
        "source_type": "PROMETHEUS",
        "limit": 100,
    })

    def collected():
        status, raw = http(28080, path)
        assert status == 200, ("Prometheus timeline read", status, raw[:200])
        envelope = json.loads(raw)
        assert envelope.get("data") is not None, "Prometheus timeline response has no data"
        checks = [assert_prometheus_evidence_timeline, assert_readiness_evidence_timeline, assert_clock_evidence_timeline,
                  assert_pool_wait_evidence_timeline, assert_lock_wait_evidence_timeline, assert_io_wait_evidence_timeline]
        if os.environ.get("DEMO_EXPECT_DATABASE_PSI") == "yes":
            checks.extend([assert_cpu_pressure_evidence_timeline, assert_io_pressure_evidence_timeline])
        for check in checks:
            item = check(envelope["data"], investigation_id)
            assert item.get("id"), "Prometheus Evidence has no ID"
            status, raw = http(28080, f"/api/v1/evidence/{item['id']}")
            assert status == 200, ("Prometheus Evidence deep link", status)
            detail = json.loads(raw)["data"]
            assert detail.get("id") == item["id"], "Prometheus Evidence deep link ID"
            check({"investigation_id": investigation_id, "items": [detail]}, investigation_id)

    eventually(collected, timeout=180)
    print(f"Worker Prometheus latency, readiness, clock difference, pool, lock and I/O wait Evidence verified for Investigation {investigation_id}")


def loki_evidence(investigation_id, service_id):
    path = f"/api/v1/investigations/{investigation_id}/timeline?" + urllib.parse.urlencode({
        "source_type": "LOKI",
        "limit": 100,
    })

    def collected():
        status, raw = http(28080, path)
        assert status == 200, ("Loki timeline read", status)
        timeline = json.loads(raw).get("data")
        assert isinstance(timeline, dict), "Loki timeline response has no data"
        for template in (LOKI_REQUEST_TEMPLATE, LOKI_HEAP_TEMPLATE):
            item = assert_loki_evidence_timeline(timeline, investigation_id, service_id, template)
            assert item.get("id"), "Loki Evidence has no ID"
            source = urllib.parse.urlparse(item.get("raw_reference", ""))
            assert source.hostname == "observability-gateway" and source.port == 3100 and source.path == "/loki/api/v1/query_range", "Loki original query reference"
            status, raw = http(28080, f"/api/v1/evidence/{item['id']}")
            evidence = json.loads(raw).get("data") if status == 200 else None
            assert isinstance(evidence, dict) and evidence.get("id") == item["id"], "Loki Evidence deep link"
            assert evidence.get("investigation_id") == investigation_id, "Loki deep link investigation ownership"
            assert_loki_evidence_timeline({"investigation_id": investigation_id, "items": [evidence]}, investigation_id, service_id, template)

    eventually(collected, timeout=180)
    print(f"Worker Loki request and heap sample Evidence verified for Investigation {investigation_id}")


def runtime_evidence(investigation_id, host_id, baseline_path=None):
    memory_baseline = None
    if baseline_path:
        with open(baseline_path, encoding="utf-8") as source:
            memory_baseline = json.load(source)
    path = f"/api/v1/investigations/{investigation_id}/timeline?" + urllib.parse.urlencode({
        "source_type": "RUNTIME",
        "limit": 100,
    })

    def collected():
        status, raw = http(28080, path)
        assert status == 200, ("Runtime timeline read", status)
        timeline = json.loads(raw).get("data")
        assert isinstance(timeline, dict), "Runtime timeline response has no data"
        items = assert_runtime_evidence_timeline(timeline, investigation_id, host_id)
        if memory_baseline is not None:
            memory_item = items["prometheus.runtime.container.memory.v1"]
            measurements = memory_item["value_summary"]["measurements"]
            assert runtime_memory_evidence_growth_observed(
                memory_baseline, measurements, host_id, 16 * 1024 * 1024,
            ), "Persisted Runtime Evidence does not contain baseline-to-growth samples for the same raw cgroup"
        for template, item in items.items():
            status, raw = http(28080, f"/api/v1/evidence/{item['id']}")
            evidence = json.loads(raw).get("data") if status == 200 else None
            assert isinstance(evidence, dict) and evidence.get("id") == item["id"], f"Runtime {template} Evidence deep link"
            assert evidence.get("investigation_id") == investigation_id, f"Runtime {template} deep link investigation ownership"
            assert evidence.get("source_type") == "RUNTIME", f"Runtime {template} deep link source"
            assert evidence.get("completeness") == item["completeness"], f"Runtime {template} deep link completeness"
            assert evidence.get("entity_type") == "HOST" and evidence.get("entity_id") == host_id, f"Runtime {template} deep link host ownership"
            assert evidence.get("query_parameters") == item.get("query_parameters"), f"Runtime {template} deep link query metadata"
            assert evidence.get("value_summary") == item.get("value_summary"), f"Runtime {template} deep link summary"
            assert evidence.get("raw_reference", "") == item.get("raw_reference", ""), f"Runtime {template} deep link source reference"

    eventually(collected, timeout=180)
    print(f"Worker Runtime Evidence (8 templates, persisted raw cgroup memory growth) verified for Investigation {investigation_id}")


def github_evidence(investigation_id, service_id, deployment_path):
    with open(deployment_path, encoding="utf-8") as source:
        event = json.load(source)
    path = f"/api/v1/investigations/{investigation_id}/timeline?" + urllib.parse.urlencode({
        "source_type": "GITHUB",
        "limit": 100,
    })

    def collected():
        status, raw = http(28080, path)
        assert status == 200, ("GitHub timeline read", status)
        timeline = json.loads(raw).get("data")
        assert isinstance(timeline, dict), "GitHub timeline response has no data"
        item = assert_github_evidence_timeline(
            timeline, investigation_id, service_id, event, GITHUB_DEMO_REPOSITORY,
        )
        status, raw = http(28080, f"/api/v1/evidence/{item['id']}")
        evidence = json.loads(raw).get("data") if status == 200 else None
        assert isinstance(evidence, dict) and evidence.get("id") == item["id"], "GitHub Evidence deep link is unavailable"
        for key in ("investigation_id", "entity_type", "entity_id", "source_type", "completeness",
                    "query_parameters", "value_summary", "raw_reference", "observed_start", "observed_end"):
            assert evidence.get(key) == item.get(key), f"GitHub Evidence deep link mismatch for {key}"
        assert_github_evidence_timeline(
            {"investigation_id": investigation_id, "items": [evidence]},
            investigation_id, service_id, event, GITHUB_DEMO_REPOSITORY,
        )

    eventually(collected, timeout=180)
    print(f"Worker GitHub fixture Commit/PR/Diff/dependency Evidence verified for Investigation {investigation_id}")


def slow_sql_diagnosis(investigation_id, service_id, since):
    def collected():
        status, raw = http(28080, f"/api/v1/investigations/{investigation_id}/timeline?limit=100")
        assert status == 200, ("Slow SQL timeline read", status)
        timeline = json.loads(raw).get("data")
        assert isinstance(timeline, dict), "Slow SQL timeline has no data"
        status, raw = http(28080, f"/api/v1/investigations/{investigation_id}/diagnosis")
        assert status == 200, ("Slow SQL diagnosis read", status)
        diagnosis = json.loads(raw).get("data")
        assert isinstance(diagnosis, dict), "Slow SQL diagnosis has no data"
        items = assert_slow_sql_diagnosis(timeline, diagnosis, investigation_id, service_id, since)
        for evidence_id, item in items.items():
            status, raw = http(28080, f"/api/v1/evidence/{evidence_id}")
            evidence = json.loads(raw).get("data") if status == 200 else None
            assert isinstance(evidence, dict), "Slow SQL Evidence deep link is unavailable"
            for key in ("id", "investigation_id", "entity_type", "entity_id", "source_type", "completeness",
                        "query_parameters", "value_summary", "raw_reference", "observed_start", "observed_end"):
                assert evidence.get(key) == item.get(key), f"Slow SQL Evidence deep link mismatch for {key}"

    eventually(collected, timeout=180)
    print(f"Slow SQL database metric, query log and cited rule candidate verified for Investigation {investigation_id}")

def prime_prometheus_latency():
    query = 'histogram_quantile(0.95, sum by (le, route) (rate(demo_http_request_duration_seconds_bucket{service="inventory",env="demo"}[5m])))'

    def finite_latency():
        status, raw = http(28090, "/orders")
        assert status == 200 and json.loads(raw).get("available") == 42, ("latency priming request", status, raw[:200])
        # Match collectionWindow and collectionQueryStep in internal/worker/collection.go.
        # On a fresh stack the latest evaluation is one minute before this end.
        end = time.time()
        params = {"query": query, "start": end - 300, "end": end, "step": 120}
        status, raw = http(29090, "/api/v1/query_range?" + urllib.parse.urlencode(params), True)
        assert status == 200, ("Prometheus latency range query", status, raw[:200])
        assert_finite_latency_response(json.loads(raw))

    eventually(finite_latency, timeout=180, interval=6)
    print("Inventory latency histogram has a finite Prometheus sample on the Worker range-query grid")


def verify_demo_topology(context):
    with open(os.environ["RELYTHRA_MANAGEMENT_TOKEN_FILE"], encoding="utf-8") as secret:
        token = secret.read().strip()
    investigation_id = context["investigation_id"]
    path_id = urllib.parse.quote(investigation_id, safe="")
    request = urllib.request.Request(
        f"http://127.0.0.1:28080/api/v1/investigations/{path_id}/service-topology",
        headers={"Authorization": "Bearer " + token},
    )
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=12) as response:
        raw = response.read(64 * 1024)
        assert response.status == 200 and token.encode() not in raw, "service topology read"
    data = json.loads(raw)["data"]
    assert data["investigation_id"] == investigation_id and data["project_id"] == context["project"]["id"]
    assert data["service_id"] == context["service"]["id"] and data["environment"] == "demo"
    inventory, orders = data["services"]
    assert inventory["slug"] == "inventory" and inventory["id"] == data["service_id"]
    assert inventory["complete"] and inventory["callee_ids"] == []
    assert orders["slug"] == "orders" and orders["complete"] and orders["callee_ids"] == [inventory["id"]]
    print("Registered demo call orders -> inventory verified")


def grafana_delivery(investigation_id, expected_status):
    def delivered():
        status, raw = http(28080, f"/api/v1/investigations/{investigation_id}")
        assert status == 200, ("Investigation read", status)
        context = json.loads(raw)["data"]
        assert context["project"]["slug"] == "relythra-demo", "Project mapping"
        assert context["service"]["slug"] == "inventory", "Service mapping"
        assert context["environment"] == "demo", "Environment mapping"
        assert context["alert"]["status"] == expected_status, ("Alert transition", context["alert"]["status"])
        alert_id = context["alert"]["id"]
        status, raw = http(28080, f"/api/v1/investigations/{investigation_id}/timeline")
        assert status == 200, ("Evidence timeline read", status)
        observations = [item for item in json.loads(raw)["data"]["items"] if item["source_type"] == "GRAFANA" and item["value_summary"]["alert_id"] == alert_id]
        transitions = {item["value_summary"]["status"] for item in observations}
        required = {"FIRING", expected_status}
        assert required <= transitions, ("Missing Grafana evidence transition", transitions)
        for item in observations:
            assert item["raw_reference"].startswith("http://127.0.0.1:23001/alerting/"), "Grafana source link"
            status, raw = http(28080, f"/api/v1/evidence/{item['id']}")
            assert status == 200 and json.loads(raw)["data"]["id"] == item["id"], "Evidence deep link"
        if expected_status == "FIRING":
            verify_demo_topology(context)
    eventually(delivered, timeout=120)
    print(f"Grafana signed {expected_status} delivery and Evidence verified for Investigation {investigation_id}")


def find_latency_investigation(project, started_at):
    query = """
SELECT i.id FROM alert_deliveries d
JOIN alerts a ON a.id = d.alert_id
JOIN projects p ON p.id = a.project_id
JOIN services s ON s.id = a.service_id
JOIN incidents n ON n.alert_id = a.id
JOIN investigations i ON i.incident_id = n.id
WHERE p.slug = 'relythra-demo' AND s.slug = 'inventory'
  AND a.labels->>'alertname' = 'Demo inventory request latency high'
  AND d.delivery_status = 'FIRING' AND d.mapping_status = 'MATCHED'
  AND d.received_at >= :'started_at'::timestamptz
ORDER BY d.received_at LIMIT 1;
"""
    command = ["docker", "compose", "--env-file", "/dev/null", "--project-name", project,
               "--file", "deploy/compose/compose.yaml", "--file", "deploy/compose/demo.yaml",
               "exec", "-T", "postgres", "psql", "-U", "relythra", "-d", "relythra",
               "-v", "ON_ERROR_STOP=1", "-v", f"started_at={started_at}", "-At"]
    result = subprocess.run(command, input=query, text=True, capture_output=True, check=True, timeout=15)
    return result.stdout.strip()


def wait_for_latency_alert(project, started_at):
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        status, raw = http(28090, "/orders")
        assert status == 200 and json.loads(raw).get("available") == 42, ("slow SQL workload", status)
        investigation_id = find_latency_investigation(project, started_at)
        if investigation_id:
            return investigation_id
        time.sleep(2)
    raise AssertionError("Timed out waiting for the Inventory latency alert after slow SQL workload")


def prometheus_scalar(query):
    status, raw = http(29090, "/api/v1/query?" + urllib.parse.urlencode({"query": query}), True)
    assert status == 200, ("Prometheus query", query, status)
    result = json.loads(raw)["data"]["result"]
    return float(result[0]["value"][1]) if result else 0.0


def inventory_request_logs(release, started_ns, slow):
    selector = '{project="relythra-demo",service="inventory",env="demo",release="' + release + '"} |= "request completed"'
    status, raw = http(23100, "/loki/api/v1/query_range?" + urllib.parse.urlencode({
        "query": selector,
        "limit": 100,
        "direction": "backward",
        # Container and host clocks can differ slightly; retain a bounded lookback
        # so fast recovery logs are not excluded by the host-side marker.
        "start": str(max(0, started_ns - 5_000_000_000)),
        "end": str(time.time_ns()),
    }), True)
    assert status == 200, ("Loki slow SQL query", status, raw[:200])
    result = json.loads(raw)["data"]["result"]
    entries = [
        json.loads(line)
        for stream in result
        for _, line in stream["values"]
        if json.loads(line).get("route") == "/stock"
    ]
    if slow:
        assert any(float(entry.get("duration_ms", 0)) >= 150 for entry in entries), ("slow SQL log missing", entries)
    else:
        assert any(float(entry.get("duration_ms", 10000)) < 150 for entry in entries), ("recovered SQL log missing", entries)


def slow_sql_fault():
    total_query = 'demo_http_request_duration_seconds_bucket{service="orders",route="/orders",le="+Inf"}'
    fast_query = 'demo_http_request_duration_seconds_bucket{service="orders",route="/orders",le="0.1"}'
    before_total = prometheus_scalar(total_query)
    before_fast = prometheus_scalar(fast_query)
    started_ns = time.time_ns()
    durations = []
    for _ in range(8):
        started = time.monotonic()
        status, raw = http(28090, "/orders")
        durations.append(time.monotonic() - started)
        assert status == 200 and json.loads(raw)["available"] == 42, ("slow SQL orders request", status, raw[:200])
    assert min(durations) >= 0.15, ("orders path did not observe the slow SQL fault", durations)

    def fault_metrics():
        total = prometheus_scalar(total_query)
        fast = prometheus_scalar(fast_query)
        assert total >= before_total + 8, ("orders request histogram did not record all fault requests", before_total, total)
        assert fast == before_fast, ("fault requests unexpectedly landed in the <=100ms bucket", before_fast, fast)

    eventually(fault_metrics)
    eventually(lambda: inventory_request_logs("slow-sql-fault", started_ns, True))
    print("Slow SQL fault verified: orders latency histogram and inventory query log show the same workload")


def slow_sql_recovered():
    total_query = 'demo_http_request_duration_seconds_bucket{service="orders",route="/orders",le="+Inf"}'
    fast_query = 'demo_http_request_duration_seconds_bucket{service="orders",route="/orders",le="0.1"}'
    before_total = prometheus_scalar(total_query)
    before_fast = prometheus_scalar(fast_query)
    started_ns = time.time_ns()
    for _ in range(8):
        status, raw = http(28090, "/orders")
        assert status == 200 and json.loads(raw)["available"] == 42, ("recovered orders request", status, raw[:200])

    def recovered_metrics():
        total = prometheus_scalar(total_query)
        fast = prometheus_scalar(fast_query)
        assert total >= before_total + 8, ("orders recovery histogram is incomplete", before_total, total)
        assert fast >= before_fast + 8, ("orders latency did not return to the <=100ms bucket", before_fast, fast)

    eventually(recovered_metrics)
    eventually(lambda: inventory_request_logs("baseline", started_ns, False))
    print("Slow SQL recovery verified: orders latency and inventory query logs returned to baseline")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "config":
        check_config(sys.argv[2])
    elif mode == "healthy":
        healthy()
    elif mode == "runtime-memory-baseline":
        runtime_memory_baseline(sys.argv[2])
    elif mode == "runtime-memory-capacity":
        runtime_memory_worker_series_count()
    elif mode == "runtime-memory-growth":
        assert_runtime_memory_growth(sys.argv[2])
    elif mode == "dependency-down":
        assert http(28090, "/health/ready")[0] == 503
        assert http(28090, "/orders")[0] == 503
        assert http(28090, "/health/live")[0] == 200
        assert http(28080, "/health/ready")[0] == 200, "demo failure reached control plane"
        eventually(lambda: assert_readiness_samples(0))
        print("Demo database loss: orders not ready, still live; control plane healthy")
    elif mode == "recovered":
        eventually(recovered)
        eventually(lambda: assert_readiness_samples(1))
    elif mode == "configure-prometheus-mapping":
        configure_mapping(prometheus_mapping_payload(sys.argv[2], sys.argv[3]), "Prometheus")
    elif mode == "configure-loki-mapping":
        configure_mapping(loki_mapping_payload(sys.argv[2], sys.argv[3]), "Loki")
    elif mode == "configure-runtime-mapping":
        configure_mapping(runtime_mapping_payload(sys.argv[2], sys.argv[3]), "Runtime")
    elif mode == "configure-github-mapping":
        configure_mapping(github_mapping_payload(sys.argv[2], sys.argv[3]), "GitHub")
    elif mode == "loki-evidence":
        loki_evidence(sys.argv[2], sys.argv[3])
    elif mode == "prometheus-evidence":
        prometheus_evidence(sys.argv[2])
    elif mode == "runtime-evidence":
        runtime_evidence(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None)
    elif mode == "investigation-terminal":
        investigation_terminal(sys.argv[2])
    elif mode == "github-evidence":
        github_evidence(sys.argv[2], sys.argv[3], sys.argv[4])
    elif mode == "prime-prometheus-latency":
        prime_prometheus_latency()
    elif mode == "grafana-delivery":
        grafana_delivery(sys.argv[2], sys.argv[3])
    elif mode == "wait-slow-sql-alert":
        print(wait_for_latency_alert(sys.argv[2], sys.argv[3]))
    elif mode == "register-deployment":
        print(json.dumps(register_deployment(*sys.argv[2:8])))
    elif mode == "deployment-evidence":
        with open(sys.argv[3], encoding="utf-8") as source:
            deployment_evidence(sys.argv[2], json.load(source))
    elif mode == "slow-sql-diagnosis":
        slow_sql_diagnosis(*sys.argv[2:5])
    elif mode == "slow-sql-fault":
        slow_sql_fault()
    elif mode == "slow-sql-recovered":
        slow_sql_recovered()
    else:
        raise ValueError("Unknown assertion mode")
