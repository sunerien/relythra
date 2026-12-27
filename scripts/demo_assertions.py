"""Pure assertions shared by the disposable demo smoke and its unit tests."""

import datetime
import hashlib
import json
import math
import re
import urllib.parse

PROMETHEUS_LATENCY_TEMPLATE = "prometheus.service.latency.v1"
CLOCK_DIFFERENCE_TEMPLATE = "prometheus.service.clock_difference.v1"
PROMETHEUS_READINESS_TEMPLATE = "prometheus.service.readiness.v1"
CPU_PRESSURE_TEMPLATE = "prometheus.database.cpu_pressure.v1"
IO_PRESSURE_TEMPLATE = "prometheus.database.io_pressure.v1"
IO_WAITS_TEMPLATE = "prometheus.database.io_waits.v1"
LOCK_WAITS_TEMPLATE = "prometheus.database.lock_waits.v1"
POOL_WAITS_TEMPLATE = "prometheus.database.pool_waits.v1"
DATABASE_LATENCY_TEMPLATE = "prometheus.database.query_latency.v1"
LOKI_HEAP_TEMPLATE = "loki.service.heap_samples.v1"
LOKI_REQUEST_TEMPLATE = "loki.service.slow_queries.v1"
GITHUB_DEMO_REPOSITORY = "sunerien/relythra"
GITHUB_DEMO_ENDPOINT = "http://github-fixture:8081"
GITHUB_EVIDENCE_TEMPLATES = (
    "github.commits.v1",
    "github.pull_requests.v1",
    "github.diff.v1",
)
RUNTIME_EVIDENCE_TEMPLATES = (
    "prometheus.runtime.host.cpu.v1",
    "prometheus.runtime.host.memory_available.v1",
    "prometheus.runtime.host.load.v1",
    "prometheus.runtime.container.cpu.v1",
    "prometheus.runtime.container.memory.v1",
    "prometheus.runtime.container.oom_events.v1",
    "prometheus.runtime.container.start_time.v1",
    "loki.container.restarts.v1",
)


def runtime_series_count_within_limit(series_count, max_series):
    return (
        isinstance(series_count, int) and not isinstance(series_count, bool) and series_count >= 0
        and isinstance(max_series, int) and not isinstance(max_series, bool) and max_series > 0
        and series_count <= max_series
    )


def runtime_memory_history_ready(history, minimum_span_seconds):
    if (not isinstance(history, dict)
            or isinstance(minimum_span_seconds, bool)
            or not isinstance(minimum_span_seconds, (int, float))
            or not math.isfinite(minimum_span_seconds)
            or minimum_span_seconds <= 0):
        return False

    for identity, samples in history.items():
        if not isinstance(identity, str) or not identity or not isinstance(samples, list):
            continue
        timestamps = []
        for sample in samples:
            if not isinstance(sample, (tuple, list)) or len(sample) != 2:
                continue
            timestamp, value = sample
            if (isinstance(timestamp, bool) or not isinstance(timestamp, (int, float))
                    or isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(timestamp) or not math.isfinite(value) or value < 0):
                continue
            timestamps.append(timestamp)
        if len(timestamps) >= 2 and max(timestamps) - min(timestamps) >= minimum_span_seconds:
            return True
    return False


def runtime_memory_range_growth_observed(before, after, minimum_increase_bytes):
    if (not isinstance(before, dict) or not isinstance(after, dict)
            or isinstance(minimum_increase_bytes, bool)
            or not isinstance(minimum_increase_bytes, (int, float))
            or not math.isfinite(minimum_increase_bytes)
            or minimum_increase_bytes <= 0):
        return False

    for identity, baseline in before.items():
        samples = after.get(identity)
        if (not isinstance(identity, str) or not identity
                or isinstance(baseline, bool) or not isinstance(baseline, (int, float))
                or not math.isfinite(baseline) or baseline < 0
                or not isinstance(samples, list)):
            continue
        valid = []
        for sample in samples:
            if not isinstance(sample, (tuple, list)) or len(sample) != 2:
                continue
            timestamp, value = sample
            if (isinstance(timestamp, bool) or not isinstance(timestamp, (int, float))
                    or isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(timestamp) or not math.isfinite(value) or value < 0):
                continue
            valid.append((timestamp, value))
        valid.sort(key=lambda sample: sample[0])
        if any(
            earlier_value <= baseline and later_value - baseline >= minimum_increase_bytes
            for earlier_index, (_, earlier_value) in enumerate(valid)
            for _, later_value in valid[earlier_index + 1:]
        ):
            return True
    return False


def runtime_memory_evidence_growth_observed(before, measurements, host_id, minimum_increase_bytes):
    if (not isinstance(before, dict) or not isinstance(measurements, list)
            or not isinstance(host_id, str) or not host_id
            or isinstance(minimum_increase_bytes, bool)
            or not isinstance(minimum_increase_bytes, (int, float))
            or not math.isfinite(minimum_increase_bytes)
            or minimum_increase_bytes <= 0):
        return False

    for raw_id, baseline in before.items():
        if (not isinstance(raw_id, str) or not raw_id
                or isinstance(baseline, bool) or not isinstance(baseline, (int, float))
                or not math.isfinite(baseline) or baseline < 0):
            continue
        identity = hashlib.sha256(f"{host_id}\x00{raw_id}".encode("utf-8")).digest()[:8].hex()
        for observation in measurements:
            if (not isinstance(observation, dict)
                    or observation.get("entity_type") != "CONTAINER"
                    or observation.get("entity_id") != identity
                    or observation.get("host_id") != host_id
                    or observation.get("mapping_status") != "raw_cgroup_only"
                    or "service" in observation):
                continue
            measurement = observation.get("measurement")
            samples = measurement.get("samples") if isinstance(measurement, dict) else None
            if not isinstance(samples, list) or len(samples) < 2:
                continue
            parsed = []
            valid = True
            for sample in samples:
                if not isinstance(sample, dict):
                    valid = False
                    break
                timestamp = sample.get("timestamp")
                value = sample.get("value")
                if (not isinstance(timestamp, str) or not timestamp
                        or isinstance(value, bool) or not isinstance(value, (int, float))
                        or not math.isfinite(value) or value < 0):
                    valid = False
                    break
                try:
                    observed_at = datetime.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                except ValueError:
                    valid = False
                    break
                if observed_at.tzinfo is None:
                    valid = False
                    break
                parsed.append((observed_at, value))
            if not valid or len(parsed) < 2:
                continue
            parsed.sort(key=lambda sample: sample[0])
            # The persisted range must show a pre-growth sample followed by
            # later growth relative to the same raw cgroup's pre-injection snapshot.
            if any(
                earlier_value <= baseline and later_value - baseline >= minimum_increase_bytes
                for earlier_index, (_, earlier_value) in enumerate(parsed)
                for _, later_value in parsed[earlier_index + 1:]
            ):
                return True
    return False


def runtime_memory_growth_observed(before, after, minimum_increase_bytes):
    if (not isinstance(before, dict) or not isinstance(after, dict)
            or isinstance(minimum_increase_bytes, bool)
            or not isinstance(minimum_increase_bytes, (int, float))
            or not math.isfinite(minimum_increase_bytes)
            or minimum_increase_bytes <= 0):
        return False

    for identity, baseline in before.items():
        current = after.get(identity)
        if (not isinstance(identity, str) or not identity
                or isinstance(baseline, bool) or not isinstance(baseline, (int, float))
                or isinstance(current, bool) or not isinstance(current, (int, float))
                or not math.isfinite(baseline) or not math.isfinite(current)
                or baseline < 0 or current < 0):
            continue
        if current - baseline >= minimum_increase_bytes:
            return True
    return False


def assert_demo_alert_rules(rules):
    assert isinstance(rules, list), "Grafana alert rules response is not a list"
    by_uid = {rule.get("uid"): rule for rule in rules if isinstance(rule, dict)}
    assert "demo-target-down" in by_uid, "Grafana target availability rule missing"
    latency = by_uid.get("demo-inventory-latency")
    assert latency is not None, "Grafana Inventory latency rule missing"
    assert latency.get("for") == "2m", "Grafana latency pending period must cover the Worker two-minute sample grid"
    labels = latency.get("labels", {})
    for key, expected in {"project": "relythra-demo", "service": "inventory", "env": "demo"}.items():
        assert labels.get(key) == expected, ("Grafana latency rule label", key, labels.get(key))
    assert isinstance(labels.get("smoke_run_id"), str) and labels["smoke_run_id"], (
        "Grafana latency rule smoke run identity is missing"
    )


def assert_deployment_evidence_timeline(timeline, investigation_id, event):
    assert timeline.get("investigation_id") == investigation_id, "Deployment investigation ownership"
    items = timeline.get("items")
    assert isinstance(items, list), "Deployment timeline items are missing"
    matches = [item for item in items if isinstance(item, dict)
               and item.get("source_type") == "DEPLOYMENT"
               and item.get("query_parameters", {}).get("deployment_event_id") == event["id"]]
    assert len(matches) == 1, "Expected exactly one Evidence for the registered deployment"
    item = matches[0]
    assert item.get("id"), "Deployment Evidence ID is missing"
    assert item.get("investigation_id") == investigation_id, "Deployment Evidence investigation ownership"
    assert item.get("source_timezone") == event["source_timezone"], "Deployment source timezone"
    assert item.get("source_time_text") == event["source_time_text"], "Deployment original source time"
    assert item.get("entity_type") == "SERVICE" and item.get("entity_id") == event["service_id"], "Deployment service ownership"
    assert item.get("observed_start") == event["started_at"], "Deployment start time"
    assert item.get("observed_end") == event["finished_at"], "Deployment finish time"
    summary = item.get("value_summary")
    assert isinstance(summary, dict), "Deployment summary is missing"
    for key in ("project_id", "release_id", "environment", "source_system", "status", "version",
                "commit_sha", "image_digest", "instance_count", "event_version", "source_consistency", "source_conflicts"):
        assert summary.get(key) == event[key], f"Deployment summary mismatch for {key}"
    assert summary.get("finished") is True, "Deployment is unfinished"
    assert item.get("completeness") == "PARTIAL", "Local build lacks registry digest and deployment source reference"
    assert summary["source_consistency"] == "UNVERIFIED" and summary["source_conflicts"] == [], "Local build provenance gaps"
    assert item.get("raw_reference") == "", "Local deployment has no external deployment reference"
    return item


def github_mapping_payload(project_id, service_id):
    return {
        "project_id": project_id,
        "service_id": service_id,
        "environment": "demo",
        "source_type": "GITHUB",
        "public_settings": {
            "endpoint": GITHUB_DEMO_ENDPOINT,
            "repository": GITHUB_DEMO_REPOSITORY,
        },
        "template_ids": list(GITHUB_EVIDENCE_TEMPLATES),
    }


def assert_github_evidence_timeline(timeline, investigation_id, service_id, event, repository):
    assert timeline.get("investigation_id") == investigation_id, "GitHub investigation ownership"
    items = timeline.get("items")
    assert isinstance(items, list), "GitHub timeline items are missing"
    matches = [
        item for item in items
        if isinstance(item, dict)
        and item.get("source_type") == "GITHUB"
        and isinstance(item.get("query_parameters"), dict)
        and item["query_parameters"].get("deployment_event_id") == event.get("id")
    ]
    assert len(matches) == 1, "Expected exactly one GitHub Evidence for the registered deployment"
    item = matches[0]
    assert item.get("id"), "GitHub Evidence ID is missing"
    assert item.get("investigation_id") == investigation_id, "GitHub Evidence investigation ownership"
    assert item.get("entity_type") == "SERVICE" and item.get("entity_id") == service_id, "GitHub service ownership"
    assert item.get("completeness") in ("COMPLETE", "PARTIAL"), "GitHub Evidence completeness is invalid"

    parameters = item["query_parameters"]
    commit_sha = event.get("commit_sha", "").lower()
    assert len(commit_sha) == 40 and all(char in "0123456789abcdef" for char in commit_sha), "Deployment Commit SHA is invalid"
    assert parameters.get("commit_sha", "").lower() == commit_sha, "GitHub Evidence does not match deployment Commit"
    assert parameters.get("time_basis") == "commit_author_time", "GitHub Evidence time basis"
    for digest_name in ("response_sha256", "diff_sha256"):
        digest = parameters.get(digest_name, "")
        assert len(digest) == 64 and all(char in "0123456789abcdef" for char in digest), f"GitHub {digest_name} is invalid"

    reference = urllib.parse.urlsplit(item.get("raw_reference", ""))
    endpoint = urllib.parse.urlsplit(GITHUB_DEMO_ENDPOINT)
    assert reference.scheme == endpoint.scheme and reference.hostname == endpoint.hostname and reference.port == endpoint.port, "GitHub source reference must point to the controlled fixture"
    assert reference.username is None and reference.password is None and not reference.query and not reference.fragment, "GitHub source reference contains unsafe URL components"
    assert reference.path.lower() == f"/repos/{repository}/commits/{commit_sha}".lower(), "GitHub source reference does not identify the deployed Commit"

    summary = item.get("value_summary")
    assert isinstance(summary, dict), "GitHub value summary is missing"
    changed_files = summary.get("changed_files")
    assert isinstance(changed_files, list) and changed_files, "GitHub Evidence has no changed files"
    assert all(isinstance(file, dict) and file.get("filename") for file in changed_files), "GitHub changed file metadata is incomplete"
    message = summary.get("message")
    assert isinstance(message, dict) and message.get("trust") == "untrusted_data" and message.get("source") == "github", "GitHub commit message trust metadata"
    diff = summary.get("diff")
    if diff is not None:
        assert diff.get("trust") == "untrusted_data" and diff.get("source") == "github" and isinstance(diff.get("content"), str) and diff["content"], "GitHub diff trust metadata"
    else:
        assert any(
            isinstance(file.get("patch"), dict)
            and file["patch"].get("trust") == "untrusted_data"
            and file["patch"].get("source") == "github"
            and isinstance(file["patch"].get("content"), str)
            and file["patch"]["content"]
            for file in changed_files if isinstance(file, dict)
        ), "GitHub Evidence has neither a complete diff nor a file-level patch"
    pull_requests = summary.get("pull_requests")
    assert isinstance(pull_requests, list) and pull_requests, "GitHub Evidence has no associated pull request"
    for pull_request in pull_requests:
        assert isinstance(pull_request, dict) and isinstance(pull_request.get("number"), int) and pull_request["number"] > 0, "GitHub pull request metadata is invalid"
        pr_reference = urllib.parse.urlsplit(pull_request.get("reference", ""))
        assert pr_reference.scheme == endpoint.scheme and pr_reference.hostname == endpoint.hostname and pr_reference.port == endpoint.port, "GitHub pull request reference must point to the controlled fixture"
        assert pr_reference.username is None and pr_reference.password is None and not pr_reference.query and not pr_reference.fragment, "GitHub pull request reference contains unsafe URL components"
        assert pr_reference.path == f"/repos/{repository}/commits/{commit_sha}/pulls", "GitHub pull request reference is outside the fixed fixture route"
    dependency_files = summary.get("dependency_files")
    assert isinstance(dependency_files, list) and dependency_files, "GitHub dependency evidence is missing"
    assert all(isinstance(file, dict) and file.get("path") and isinstance(file.get("content"), dict)
               and file["content"].get("trust") == "untrusted_data" and file["content"].get("source") == "github"
               for file in dependency_files), "GitHub dependency evidence trust metadata"
    assert any(file.get("path") == "go.mod" for file in dependency_files), "GitHub fixture dependency evidence is missing go.mod"
    for dependency in dependency_files:
        dependency_reference = urllib.parse.urlsplit(dependency.get("reference", ""))
        assert dependency_reference.scheme == endpoint.scheme and dependency_reference.hostname == endpoint.hostname and dependency_reference.port == endpoint.port, "GitHub dependency reference must point to the controlled fixture"
        assert dependency_reference.username is None and dependency_reference.password is None and not dependency_reference.fragment, "GitHub dependency reference contains unsafe URL components"
        assert dependency_reference.path == f"/repos/{repository}/contents/{dependency['path']}", "GitHub dependency reference path mismatch"
        assert urllib.parse.parse_qs(dependency_reference.query) == {"ref": [commit_sha]}, "GitHub dependency reference Commit mismatch"
    return item


def prometheus_mapping_payload(project_id, service_id):
    return {
        "project_id": project_id,
        "service_id": service_id,
        "environment": "demo",
        "source_type": "PROMETHEUS",
        "public_settings": {"endpoint": "http://observability-gateway:9090"},
        "template_ids": [PROMETHEUS_LATENCY_TEMPLATE, DATABASE_LATENCY_TEMPLATE, PROMETHEUS_READINESS_TEMPLATE,
                         POOL_WAITS_TEMPLATE, LOCK_WAITS_TEMPLATE, IO_WAITS_TEMPLATE,
                         CPU_PRESSURE_TEMPLATE, IO_PRESSURE_TEMPLATE, CLOCK_DIFFERENCE_TEMPLATE],
        "secret_ref": "file:/run/relythra-secrets/observability_token",
    }


def assert_prometheus_evidence_timeline(timeline, investigation_id):
    assert timeline.get("investigation_id") == investigation_id, (
        "investigation_id", timeline.get("investigation_id"), investigation_id
    )
    items = timeline.get("items")
    assert isinstance(items, list), "timeline items are missing"
    evidence_items = [
        item for item in items
        if isinstance(item, dict)
        and item.get("source_type") == "PROMETHEUS"
        and isinstance(item.get("query_parameters"), dict)
        and item["query_parameters"].get("template_id") == PROMETHEUS_LATENCY_TEMPLATE
    ]
    assert evidence_items, f"missing latency template {PROMETHEUS_LATENCY_TEMPLATE}"
    for item in evidence_items:
        summary = item.get("value_summary")
        series = summary.get("series") if isinstance(summary, dict) else None
        if isinstance(series, list) and any(
            isinstance(entry, dict)
            and isinstance(entry.get("samples"), list)
            and any(
                isinstance(sample, dict)
                and isinstance(sample.get("timestamp"), str)
                and bool(sample["timestamp"])
                and isinstance(sample.get("value"), (int, float))
                and not isinstance(sample["value"], bool)
                for sample in entry["samples"]
            )
            for entry in series
        ):
            return item
    raise AssertionError("Prometheus latency Evidence has no samples")


def assert_clock_evidence_timeline(timeline, investigation_id):
    return _instance_metric(timeline, investigation_id, CLOCK_DIFFERENCE_TEMPLATE,
                            lambda value: type(value) in (int, float) and math.isfinite(value))


def assert_readiness_evidence_timeline(timeline, investigation_id):
    return _instance_metric(timeline, investigation_id, PROMETHEUS_READINESS_TEMPLATE,
                            lambda value: type(value) in (int, float) and value in (0, 1))


def _pressure_percent(value):
    return type(value) in (int, float) and 0 <= value <= 100


def assert_cpu_pressure_evidence_timeline(timeline, investigation_id):
    return _instance_metric(timeline, investigation_id, CPU_PRESSURE_TEMPLATE, _pressure_percent)


def assert_io_pressure_evidence_timeline(timeline, investigation_id):
    return _instance_metric(timeline, investigation_id, IO_PRESSURE_TEMPLATE, _pressure_percent)


def _wait_count(value):
    return type(value) is int and 0 <= value < 2**53


def assert_pool_wait_evidence_timeline(timeline, investigation_id):
    return _instance_metric(timeline, investigation_id, POOL_WAITS_TEMPLATE, _wait_count)


def assert_io_wait_evidence_timeline(timeline, investigation_id):
    return _instance_metric(timeline, investigation_id, IO_WAITS_TEMPLATE, _wait_count)


def assert_lock_wait_evidence_timeline(timeline, investigation_id):
    return _instance_metric(timeline, investigation_id, LOCK_WAITS_TEMPLATE, _wait_count)


def _instance_metric(timeline, investigation_id, template, valid):
    assert timeline.get("investigation_id") == investigation_id, "instance metric investigation mismatch"
    for item in timeline.get("items", []):
        params = item.get("query_parameters") or {}
        if item.get("source_type") != "PROMETHEUS" or params.get("template_id") != template:
            continue
        if params.get("service") != "inventory" or params.get("environment") != "demo":
            continue
        for series in (item.get("value_summary") or {}).get("series", []):
            labels = series.get("labels") or {}
            expected = {"project": "relythra-demo", "service": "inventory", "env": "demo",
                        "host_id": "demo-host", "release": "baseline"}
            if not labels.get("container") or any(labels.get(k) != v for k, v in expected.items()):
                continue
            samples = series.get("samples")
            if template == CLOCK_DIFFERENCE_TEMPLATE and (
                params.get("unit") != "seconds" or labels.get("runtime_type") != "docker-compose"
            ):
                continue
            if template in (CPU_PRESSURE_TEMPLATE, IO_PRESSURE_TEMPLATE) and (
                params.get("unit") != "percent" or labels.get("runtime_type") != "docker-compose"
            ):
                continue
            if template in (POOL_WAITS_TEMPLATE, LOCK_WAITS_TEMPLATE, IO_WAITS_TEMPLATE) and (
                params.get("unit") != "waits" or labels.get("runtime_type") != "docker-compose"
            ):
                continue
            if samples and all(sample.get("timestamp") and valid(sample.get("value")) for sample in samples):
                return item
    raise AssertionError(f"missing inventory instance samples for {template}")


def assert_finite_latency_response(response):
    data = response.get("data", {}) if response.get("status") == "success" else {}
    result = data.get("result") if data.get("resultType") == "matrix" else None
    if isinstance(result, list):
        for series in result:
            values = series.get("values") if isinstance(series, dict) else None
            if not isinstance(values, list):
                continue
            for sample in values:
                if not isinstance(sample, list) or len(sample) < 2:
                    continue
                try:
                    latency = float(sample[1])
                except (TypeError, ValueError):
                    continue
                if math.isfinite(latency) and latency > 0:
                    return latency
    raise AssertionError("Prometheus range query has no finite positive latency")


def loki_mapping_payload(project_id, service_id):
    return {
        "project_id": project_id,
        "service_id": service_id,
        "environment": "demo",
        "source_type": "LOKI",
        "public_settings": {"endpoint": "http://observability-gateway:3100"},
        "template_ids": [LOKI_REQUEST_TEMPLATE, LOKI_HEAP_TEMPLATE],
        "secret_ref": "file:/run/relythra-secrets/observability_token",
    }


def runtime_mapping_payload(project_id, service_id):
    return {
        "project_id": project_id,
        "service_id": service_id,
        "environment": "demo",
        "source_type": "RUNTIME",
        "runtime_type": "docker-compose",
        "public_settings": {
            "endpoint": "http://observability-gateway:9090",
            "runtime_labels": {
                "project": "relythra-demo",
                "service": "inventory",
                "env": "demo",
                "host_id": "demo-host",
                "container_id": "unmapped",
            },
            "container_mappings": [],
        },
        "template_ids": ["runtime.containers.v1", "runtime.host.v1", "runtime.events.v1"],
    }


def assert_runtime_evidence_timeline(timeline, investigation_id, host_id):
    assert timeline.get("investigation_id") == investigation_id, "Runtime investigation ownership"
    items = timeline.get("items")
    assert isinstance(items, list), "Runtime timeline items are missing"
    evidence_by_template = {}
    verified_hosts = []
    for item in items:
        if not isinstance(item, dict) or item.get("source_type") != "RUNTIME":
            continue
        parameters = item.get("query_parameters")
        assert isinstance(parameters, dict), "Runtime query parameters are missing"
        template = parameters.get("template_id")
        assert template in RUNTIME_EVIDENCE_TEMPLATES, "Runtime Evidence has an unexpected template"
        assert template not in evidence_by_template, f"duplicate Runtime Evidence for {template}"
        assert item.get("id"), f"Runtime Evidence ID is missing for {template}"
        assert item.get("entity_type") == "HOST" and item.get("entity_id") == host_id, "Runtime Evidence host ownership"
        assert parameters.get("runtime") == "docker-compose", "Runtime type"
        assert parameters.get("service") == "inventory" and parameters.get("environment") == "demo", "Runtime service scope"
        assert parameters.get("host_id") == host_id and parameters.get("template_version") == 1, "Runtime host/template version"
        summary = item.get("value_summary")
        assert isinstance(summary, dict), "Runtime Evidence summary is missing"
        assert isinstance(summary.get("measurements"), list), "Runtime measurements are missing"
        assert isinstance(summary.get("events"), list), "Runtime lifecycle events are missing"
        reference_available = summary.get("source_reference_available")
        raw_reference = item.get("raw_reference") or ""
        assert isinstance(reference_available, bool) and reference_available == bool(raw_reference), "Runtime source reference metadata"
        if item.get("completeness") == "COMPLETE":
            assert template.startswith("prometheus.runtime.host."), "Runtime container coverage overstated"
            assert parameters.get("host_scrape_max_age_seconds") == 15 and reference_available, "Runtime scrape verification"
            assert summary.get("partial") is False and summary.get("gaps") == [], "Runtime host gaps"
            verified_hosts.append(verified_host_grid(summary["measurements"], host_id, raw_reference))
        else:
            assert item.get("completeness") in ("PARTIAL", "MISSING"), "Runtime Evidence overstates collection completeness"
            assert "host_scrape_max_age_seconds" not in parameters, "Unexpected host verification"
            assert summary.get("partial") is True, "Runtime Evidence omitted its partial-coverage marker"
            assert isinstance(summary.get("gaps"), list) and summary["gaps"], "Runtime Evidence omitted collection gaps"
        if raw_reference:
            reference = urllib.parse.urlparse(raw_reference)
            allowed_sources = {
                ("observability-gateway", 9090, "/api/v1/query_range"),
                ("observability-gateway", 3100, "/loki/api/v1/query_range"),
            }
            assert (reference.hostname, reference.port, reference.path) in allowed_sources, "Runtime original source reference"
            assert reference.scheme == "http" and reference.username is None and reference.password is None, "Runtime source reference is unsafe"
        evidence_by_template[template] = item
    assert set(evidence_by_template) == set(RUNTIME_EVIDENCE_TEMPLATES), (
        "Runtime Evidence template coverage", sorted(evidence_by_template)
    )
    if verified_hosts:
        assert len(verified_hosts) == 3 and len(set(verified_hosts)) == 1, "Runtime host grids differ"
    assert_runtime_required_memory_samples(evidence_by_template, host_id)
    return evidence_by_template


def verified_host_grid(observations, host_id, reference):
    assert len(observations) == 1 and isinstance(observations[0], dict), "Runtime host observation"
    obs = observations[0]
    assert obs.get("entity_type") == "HOST" and obs.get("entity_id") == obs.get("host_id") == host_id
    assert isinstance(obs.get("instance"), str) and obs["instance"].strip() and not obs.get("clock_skew")
    measurement = obs.get("measurement")
    assert isinstance(measurement, dict) and measurement.get("source_reference") == reference
    assert urllib.parse.urlparse(reference).path == "/api/v1/query_range"
    assert not any(measurement.get(key) for key in ("partial", "stale", "empty"))
    samples = measurement.get("samples")
    assert isinstance(samples, list) and samples, "Missing Runtime host samples"
    timestamps = []
    for sample in samples:
        assert isinstance(sample, dict) and isinstance(sample.get("timestamp"), str) and sample["timestamp"]
        value = sample.get("value")
        assert type(value) in (int, float) and math.isfinite(value) and value >= 0
        timestamps.append(sample["timestamp"])
    assert len(set(timestamps)) == len(samples), "Duplicate Runtime host timestamps"
    return obs["instance"], tuple(timestamps)


def assert_runtime_required_memory_samples(evidence_by_template, host_id):
    required = (
        ("prometheus.runtime.host.memory_available.v1", "HOST"),
        ("prometheus.runtime.container.memory.v1", "CONTAINER"),
    )
    for template, entity_type in required:
        item = evidence_by_template[template]
        observations = item["value_summary"]["measurements"]
        if entity_type == "HOST":
            matching = [observation for observation in observations
                        if isinstance(observation, dict) and observation.get("entity_type") == "HOST"
                        and observation.get("entity_id") == host_id and observation.get("host_id") == host_id]
        else:
            matching = [observation for observation in observations
                        if isinstance(observation, dict) and observation.get("entity_type") == "CONTAINER"
                        and observation.get("host_id") == host_id and observation.get("mapping_status") == "raw_cgroup_only"]
            assert all(not observation.get("service") for observation in matching), "Runtime inferred a service for an unmapped cgroup"

        has_samples = False
        for observation in matching:
            measurement = observation.get("measurement")
            assert isinstance(measurement, dict), f"Runtime {template} measurement is missing"
            samples = measurement.get("samples")
            if not isinstance(samples, list) or not samples:
                continue
            source_reference = measurement.get("source_reference")
            assert isinstance(source_reference, str) and source_reference, f"Runtime {template} sample source reference is missing"
            reference = urllib.parse.urlparse(source_reference)
            assert (reference.scheme, reference.hostname, reference.port, reference.path) == (
                "http", "observability-gateway", 9090, "/api/v1/query_range",
            ), f"Runtime {template} Prometheus source reference"
            assert reference.username is None and reference.password is None, f"Runtime {template} source reference contains credentials"
            for sample in samples:
                assert isinstance(sample, dict) and isinstance(sample.get("timestamp"), str) and sample["timestamp"], (
                    f"Runtime {template} sample timestamp is missing"
                )
                value = sample.get("value")
                assert isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0, (
                    f"Runtime {template} sample must be finite and non-negative"
                )
            has_samples = True
        assert has_samples, f"Runtime {template} has no collected sample"


def assert_loki_evidence_timeline(timeline, investigation_id, service_id, template=LOKI_REQUEST_TEMPLATE):
    assert timeline.get("investigation_id") == investigation_id, "Loki investigation ownership"
    items = timeline.get("items")
    assert isinstance(items, list), "Loki timeline items are missing"
    evidence_items = [
        item for item in items
        if isinstance(item, dict)
        and item.get("source_type") == "LOKI"
        and isinstance(item.get("query_parameters"), dict)
        and item["query_parameters"].get("template_id") == template
    ]
    assert evidence_items, f"Loki Evidence missing for {template}"
    for item in evidence_items:
        assert item.get("entity_type") == "SERVICE" and item.get("entity_id") == service_id, "Loki service ownership"
        assert item.get("completeness") in ("COMPLETE", "PARTIAL"), "Loki Evidence is missing"
        summary = item.get("value_summary")
        entries = summary.get("entries") if isinstance(summary, dict) else None
        assert isinstance(entries, list) and entries, "Loki Evidence has no entries"
        for entry in entries:
            assert isinstance(entry, dict) and entry.get("timestamp"), "Loki entry has no timestamp"
            labels = entry.get("labels")
            assert isinstance(labels, dict) and all(
                labels.get(key) == value
                for key, value in {"project": "relythra-demo", "service": "inventory", "env": "demo"}.items()
            ), "Loki entry labels do not match the demo service"
            line = entry.get("line")
            assert isinstance(line, dict) and line.get("trust") == "untrusted_data" and line.get("source") == "loki", "Loki trust metadata"
            try:
                log = json.loads(line.get("content"))
            except (ValueError, TypeError):
                continue
            if not isinstance(log, dict):
                continue
            if template == LOKI_HEAP_TEMPLATE:
                size = log.get("heap_objects_bytes")
                if log.get("msg") == "heap sample" and type(size) is int and size > 0:
                    assert not line.get("truncated") and not entry.get("outside_time_window"), "Incomplete heap sample"
                    assert evidence_time(log.get("observer_started_at")) <= evidence_time(log.get("time")) == evidence_time(entry["timestamp"]), "Heap sample time"
                    return item
                continue
            if log.get("msg") != "request completed" or log.get("route") != "/stock":
                continue
            duration = log.get("duration_ms")
            if isinstance(duration, (int, float)) and not isinstance(duration, bool) and math.isfinite(duration) and duration >= 0:
                return item
    if template == LOKI_HEAP_TEMPLATE:
        raise AssertionError("Loki Evidence has no positive Inventory heap sample")
    raise AssertionError("Loki Evidence has no Inventory stock request log with finite duration")


def evidence_time(value):
    try:
        # Match fromisoformat on Python 3.11+ for Go's RFC3339Nano fractions.
        if isinstance(value, str):
            value = re.sub(r"\.(\d{1,9})(?=Z$|[+-]\d\d:\d\d$)",
                           lambda m: "." + m[1][:6].ljust(6, "0"), value)
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        assert parsed.tzinfo is not None, "Evidence timestamp has no timezone"
        return parsed
    except (AttributeError, TypeError, ValueError):
        raise AssertionError("Evidence timestamp is invalid") from None


def assert_slow_sql_diagnosis(timeline, diagnosis, investigation_id, service_id, since):
    assert timeline.get("investigation_id") == investigation_id, "Slow SQL timeline investigation ownership"
    items = timeline.get("items")
    assert isinstance(items, list) and not timeline.get("has_more"), "Slow SQL timeline is incomplete"
    assert timeline.get("total") == len(items), "Slow SQL timeline is truncated"
    assert diagnosis.get("investigation_id") == investigation_id, "Slow SQL diagnosis investigation ownership"
    assert diagnosis.get("status") == "CANDIDATES_FOUND", "Slow SQL candidate is missing"
    assert not diagnosis.get("evidence_truncated") and diagnosis.get("evidence_total") == len(items), "Slow SQL diagnosis snapshot is incomplete"
    candidates = [candidate for candidate in diagnosis.get("candidates", [])
                  if candidate.get("rule_id") == "slow-query-latency-correlation.v1"]
    assert len(candidates) == 1, "Expected one slow SQL rule candidate"
    candidate = candidates[0]
    assert candidate.get("entity_type") == "SERVICE" and candidate.get("entity_id") == service_id, "Slow SQL candidate service ownership"
    assert candidate.get("fault_type") == "DATABASE_PERFORMANCE", "Slow SQL candidate fault type"
    assert candidate.get("contradict_evidence_ids") == [], "Unexpected slow SQL counterevidence references"
    support = candidate.get("support_evidence_ids")
    assert isinstance(support, list) and len(support) == 2 and len(set(support)) == 2, "Slow SQL supporting Evidence references"
    by_id = {item.get("id"): item for item in items}
    assert all(evidence_id in by_id for evidence_id in support), "Slow SQL citation is missing from timeline"
    selected = {evidence_id: by_id[evidence_id] for evidence_id in support}
    expected = {("PROMETHEUS", DATABASE_LATENCY_TEMPLATE), ("LOKI", LOKI_REQUEST_TEMPLATE)}
    actual = set()
    start = evidence_time(since)
    sample_times, log_times = [], []
    for item in selected.values():
        assert item.get("investigation_id") == investigation_id, "Slow SQL Evidence investigation ownership"
        assert item.get("entity_type") == "SERVICE" and item.get("entity_id") == service_id, "Slow SQL Evidence service ownership"
        assert item.get("completeness") in ("COMPLETE", "PARTIAL"), "Slow SQL Evidence is unavailable"
        query = item.get("query_parameters", {})
        assert query.get("template_version") == 1, "Slow SQL template version"
        pair = (item.get("source_type"), query.get("template_id"))
        assert pair in expected, "Slow SQL Evidence uses an unexpected template"
        actual.add(pair)
        source = urllib.parse.urlparse(item.get("raw_reference", ""))
        port, path = (9090, "/api/v1/query_range") if pair[0] == "PROMETHEUS" else (3100, "/loki/api/v1/query_range")
        assert (source.scheme, source.hostname, source.port, source.path) == ("http", "observability-gateway", port, path), "Slow SQL original source reference"
        assert source.username is None and source.password is None, "Slow SQL source reference contains credentials"
        observed_start, observed_end = evidence_time(item.get("observed_start")), evidence_time(item.get("observed_end"))
        lower = max(start, observed_start)
        summary = item.get("value_summary", {})
        if pair[0] == "PROMETHEUS":
            for series in summary.get("series", []):
                if series.get("labels", {}).get("operation") != "SELECT":
                    continue
                for sample in series.get("samples", []):
                    value = sample.get("value")
                    at = evidence_time(sample.get("timestamp"))
                    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0.15 and lower <= at <= observed_end:
                        sample_times.append(at)
        else:
            for entry in summary.get("entries", []):
                labels, line = entry.get("labels", {}), entry.get("line", {})
                if not all(labels.get(key) == value for key, value in {"project": "relythra-demo", "service": "inventory", "env": "demo"}.items()):
                    continue
                if line.get("trust") != "untrusted_data" or line.get("source") != "loki" or entry.get("outside_time_window"):
                    continue
                try:
                    log = json.loads(line.get("content"))
                except (ValueError, TypeError):
                    continue
                if not isinstance(log, dict) or log.get("msg") != "slow query observed" or log.get("operation") != "SELECT":
                    continue
                duration = log.get("duration_ms")
                at = evidence_time(entry.get("timestamp"))
                if isinstance(duration, (int, float)) and not isinstance(duration, bool) and math.isfinite(duration) and duration >= 150 and log.get("success") is True and lower <= at <= observed_end:
                    log_times.append(at)
    assert actual == expected and sample_times and log_times, "Slow SQL database samples or slow query logs are missing from the deployment window"
    overlap_start = max(evidence_time(item["observed_start"]) for item in selected.values())
    overlap_end = min(evidence_time(item["observed_end"]) for item in selected.values())
    assert any(overlap_start <= at <= overlap_end for at in sample_times) and any(overlap_start <= at <= overlap_end for at in log_times), "Slow SQL supporting observations do not overlap"
    complete = all(item["completeness"] == "COMPLETE" for item in selected.values())
    assert candidate.get("confidence") == ("MEDIUM" if complete else "LOW"), "Slow SQL confidence must reflect source completeness"
    if not complete:
        assert "complete_source_evidence" in candidate.get("missing_requirements", []), "Slow SQL source completeness gap is missing"
    return selected
