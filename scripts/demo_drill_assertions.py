"""Independent checks over the evidence and sealed report returned by the real API."""
import datetime as dt
import math
import uuid

MIB = 1024 * 1024
MEMORY = "prometheus.container.memory.v1"
READY = "prometheus.service.readiness.v1"
BASE = "release-100"
TARGET = "release-102"
INVALID = "release-103"
ERROR_RATIO = "prometheus.service.error_ratio.v1"
CONFIG_ERRORS = "loki.service.config_errors.v1"


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def epoch(timestamp):
    value = dt.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    require(value.tzinfo is not None, "missing timezone")
    return value.timestamp()


def uid(value):
    require(str(uuid.UUID(value, version=4)) == value, "invalid identity")
    return value


def check_growth(target, peer, started):
    grid = [epoch(started) - delta for delta in (300, 180, 60)]
    values = []
    for series in (target, peer):
        require(len(series) == 3, "incomplete working set")
        for point, expected in zip(series, grid):
            require(abs(epoch(point["timestamp"]) - expected) < 0.002, "off-grid working set")
            value = point["value"]
            require(type(value) in (float, int) and math.isfinite(value) and 0 < value <= 256 * MIB, "invalid working set")
        values.append([point["value"] for point in series[:3]])
    (first, second, third), control = values
    require(min(second - first, third - second) >= 8 * MIB and third - first >= 24 * MIB,
            "insufficient growth on the worker grid")
    require(max(control) - min(control) <= 8 * MIB, "control also grew")
    def samples(row):
        return [dict(timestamp=point["timestamp"], value=point["value"]) for point in row]
    return dict(delta_bytes=third - first, target=samples(target), control=samples(peer))



def check_memory(memory, ready, target, peer, started, phases):
    require(target != peer and len(memory) == 2
            and {s["labels"]["container"] for s in memory} == {target, peer}, "wrong container pair")
    by_container = {s["labels"]["container"]: s["samples"] for s in memory}
    growth = check_growth(by_container[target], by_container[peer], started)
    grid = [epoch(point["timestamp"]) for point in growth["target"]]
    require(len(phases) == 2, "missing allocation")
    for index, phase in enumerate(phases):
        require(grid[index] < epoch(phase["at"]) <= epoch(phase["finished"]) < grid[index+1],
                "allocation outside sample interval")
    check_readiness(ready, target, peer, TARGET, grid)
    return growth


def check_readiness(ready, target, peer, version, grid):
    require(target != peer and len(ready) == 2
            and {s["labels"]["container"] for s in ready} == {target, peer}, "wrong readiness pair")
    for item in ready:
        release = version if item["labels"]["container"] == target else BASE
        require(item["labels"]["release"] == release and len(item["samples"]) == len(grid)
                and all(p["value"] == 1 and epoch(p["timestamp"]) == t for p, t in zip(item["samples"], grid)),
                "release unavailable during observation")


def check_report(report, investigation, service, required, support, template=MEMORY):
    if template == CONFIG_ERRORS:
        rule, fault = "configuration-error-log-signal.v1", "CONFIGURATION_ERROR_LOG_SIGNAL"
        gap = "configuration_error_causality_unproven"
        obligations = ("configuration_error_log", "configuration_key_identified")
    else:
        require(template == MEMORY, "unknown mechanism")
        rule, fault = "container-memory-growth-trend.v1", "CONTAINER_MEMORY_GROWTH_SIGNAL"
        gap = "memory_leak_causality_unproven"
        obligations = ("same_container_memory_growth",)
    inputs = {uid(row["evidence_id"]) for row in report["input_evidence"]}
    require(report["investigation_id"] == investigation and not report["evidence_truncated"]
            and report["analysis_status"] == report["status"] == "CANDIDATES_FOUND"
            and required <= inputs and support in inputs, "missing sealed inputs")
    require(len(report["candidates"]) == 1 and report["candidates"][0]["rule_id"] == rule,
            "missing or competing mechanism")
    item = report["candidates"][0]
    proof, hypothesis = item["proof"], item["hypothesis"]
    require(item["entity_type"] == "SERVICE" and item["entity_id"] == service
            and item["fault_type"] == proof["fault_type"] == fault
            and item["confidence"] == proof["confidence"] == "LOW"
            and gap in item["missing_requirements"] and not hypothesis.get("change_evidence_ids")
            and hypothesis["trigger_change"] == "unknown" and not hypothesis.get("deployment_id"),
            "wrong scope or unsupported causal conclusion")
    require(hypothesis["mechanism_evidence_ids"] == hypothesis["entity_evidence_ids"]
            == proof["support_evidence_ids"] == [support], "wrong hypothesis citation")
    checks = {a["obligation_id"]: a for a in proof["assessments"]}
    require(len(checks) == len(proof["assessments"])
            and all(k in checks and checks[k]["status"] == "satisfied" and checks[k]["evidence_ids"] == [support]
                    for k in obligations), "unproven signal")
    if template == CONFIG_ERRORS:
        change = checks.get("matching_configuration_change", {})
        require(change.get("status") == "missing" and not change.get("evidence_ids"), "unsupported release change")
    return item["confidence"]


def find(items, source, predicate):
    matches = [item for item in items if item["source_type"] == source and predicate(item)]
    require(len(matches) == 1, "missing or ambiguous evidence")
    return matches[0]


def check_continuity(expected, current):
    for field in ("container", "started_at", "version", "binary", "image_id", "configuration"):
        require(expected[field] == current[field], "target changed during observation")


def check_deployment(items, rollout, commit, project):
    item = find(items, "DEPLOYMENT", lambda e: e["query_parameters"]["deployment_event_id"] == rollout["id"])
    value = item["value_summary"]
    require(item["completeness"] == "PARTIAL" and value["source_system"] == "manual"
            and value["source_consistency"] == "UNVERIFIED" and not value["source_conflicts"]
            and value["status"] == "SUCCEEDED" and value["environment"] == "demo"
            and value["version"] == rollout["version"] and value["project_id"] == project
            and value["release_id"] == rollout["release_id"] and value["commit_sha"] == commit
            and epoch(item["observed_start"]) == epoch(rollout["rollout_start"])
            and epoch(item["observed_end"]) == epoch(rollout["rollout_end"]), "wrong deployment evidence")
    return item


def metric(items, template):
    item = find(items, "PROMETHEUS", lambda e: e["query_parameters"]["template_id"] == template)
    # Only fixed template names and counts belong in the diagnostic.
    require(template in (READY, MEMORY, ERROR_RATIO), "unknown metric")
    value = item["value_summary"]
    if item["completeness"] != "COMPLETE" or value["warnings"]:
        counts = [len(s["samples"]) for s in value.get("series", [])[:2]]
        raise AssertionError(f"incomplete {template} samples={counts} warnings={len(value.get('warnings', []))}")
    require(item["query_parameters"]["step"] == "2m0s"
            and item["raw_reference"].startswith("http://observability-gateway:9090/api/v1/query_range?"),
            f"wrong query or link for {template}")
    return item


def check_configuration_entries(entries, container, phases, started):
    require(len(entries) == len(phases) == 3, "incorrect number of configuration errors")
    times = []
    for entry, phase in zip(sorted(entries, key=lambda item: epoch(item["timestamp"])), phases):
        labels, line, at = entry["labels"], entry["line"], epoch(entry["timestamp"])
        require(not entry.get("outside_time_window") and epoch(started) - 300 <= at <= epoch(started)
                and epoch(phase["at"]) - 1 <= at <= epoch(phase["finished"]) + 1,
                "configuration error outside request interval")
        require(labels["container"] == container and labels["release"] == INVALID
                and labels["service"] == "inventory" and labels["env"] == "demo", "configuration scope mismatch")
        require(line["trust"] == "untrusted_data" and line["source"] == "loki" and not line.get("truncated")
                and line["content"] == "configuration error: invalid value for key DEMO_STOCK_TIMEOUT",
                "missing configuration key")
        times.append(entry["timestamp"])
    return times


def check_error_ratio(series, started):
    require(len(series) == 1 and series[0]["labels"]["route"] == "/stock", "wrong error route")
    samples = series[0]["samples"]
    # rate(...[5m]) may still observe the flat tail of a retired counter.
    # A pre-failure value is acceptable only when it is a measured zero.
    require(len(samples) in (2, 3), "expected two post-failure points")
    if len(samples) == 3:
        first = samples[0]
        require(abs(epoch(first["timestamp"]) - (epoch(started) - 300)) < 0.002
                and type(first["value"]) in (float, int) and first["value"] == 0, "pre-existing errors")
    for point, delta in zip(samples[-2:], (180, 60)):
        require(abs(epoch(point["timestamp"]) - (epoch(started) - delta)) < 0.002
                and type(point["value"]) in (float, int) and 0 < point["value"] <= 1, "invalid failure rate")
    return [dict(timestamp=p["timestamp"], value=p["value"]) for p in samples]


def configuration_log(items):
    log = find(items, "LOKI", lambda e: e["query_parameters"]["template_id"] == CONFIG_ERRORS)
    value = log["value_summary"]
    require(log["raw_reference"] == "http://observability-gateway:3100/loki/api/v1/query_range"
            and not value["partial"] and not value["time_skew"] and not value["warnings"] and not value["has_more"],
            "invalid configuration query")
    return log


def check_healthy(items, report, investigation, required):
    log = configuration_log(items)
    require(log["completeness"] == "MISSING" and log["value_summary"]["empty"]
            and not log["value_summary"]["entries"], "configuration error in control")
    require(report["investigation_id"] == investigation and not report["evidence_truncated"]
            and report["status"] == report["analysis_status"] == "INCONCLUSIVE"
            and report["eligible_total"] == 0 and not report["candidates"]
            and required | {log["id"]} <= {uid(row["evidence_id"]) for row in report["input_evidence"]},
            "unexpected diagnosis in control")
    return log["id"]


def check_configuration(items, record, ready):
    target, peer = record["target"], record["control"]
    started = record["starts_at"]
    grid = [epoch(started) - delta for delta in (300, 180, 60)]
    require(target["id"] != peer["id"] and epoch(target["rollout_end"]) <= epoch(peer["rollout_start"])
            and epoch(peer["rollout_end"]) < grid[0], "wrong deployment order")
    require(all(grid[0] < epoch(p["at"]) <= epoch(p["finished"]) < grid[1] for p in record["phases"]),
            "failure outside sampling interval")
    check_readiness(ready["value_summary"]["series"], target["container"], peer["container"], INVALID, grid)
    ratio = metric(items, ERROR_RATIO)
    samples = check_error_ratio(ratio["value_summary"]["series"], started)
    log = configuration_log(items)
    require(log["completeness"] == "COMPLETE" and not log["value_summary"]["empty"],
            "missing configuration evidence")
    times = check_configuration_entries(log["value_summary"]["entries"], target["container"], record["phases"], started)
    return dict(support=log["id"], error_ratio=ratio["id"], error_samples=samples, error_times=times,
                fault_type="CONFIGURATION_ERROR_LOG_SIGNAL", satisfied="configuration_error_log",
                configuration_key="DEMO_STOCK_TIMEOUT", matching_change="missing")
