"""Independent checks over the evidence and sealed report returned by the real API."""
import datetime as dt
import math
import uuid

MIB = 1024 * 1024
MEMORY = "prometheus.container.memory.v1"
READY = "prometheus.service.readiness.v1"
BASE = "release-100"
TARGET = "release-102"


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
    for series in (memory, ready):
        require(target != peer and len(series) == 2
                and {s["labels"]["container"] for s in series} == {target, peer}, "wrong container pair")
    by_container = {s["labels"]["container"]: s["samples"] for s in memory}
    growth = check_growth(by_container[target], by_container[peer], started)
    grid = [epoch(point["timestamp"]) for point in growth["target"]]
    require(len(phases) == 2, "missing allocation")
    for index, phase in enumerate(phases):
        require(grid[index] < epoch(phase["at"]) <= epoch(phase["finished"]) < grid[index+1],
                "allocation outside sample interval")
    for item in ready:
        release = TARGET if item["labels"]["container"] == target else BASE
        require(item["labels"]["release"] == release and len(item["samples"]) == len(grid)
                and all(p["value"] == 1 and epoch(p["timestamp"]) == t for p, t in zip(item["samples"], grid)),
                "release unavailable during growth")
    return growth


def check_report(report, investigation, service, required, support):
    inputs = {uid(row["evidence_id"]) for row in report["input_evidence"]}
    require(report["investigation_id"] == investigation and not report["evidence_truncated"]
            and report["analysis_status"] == report["status"] == "CANDIDATES_FOUND"
            and required <= inputs and support in inputs, "missing sealed inputs")
    candidates = [c for c in report["candidates"] if c["rule_id"] == "container-memory-growth-trend.v1"]
    require(len(candidates) == 1, "missing memory signal")
    item = candidates[0]
    proof = item["proof"]
    require(item["entity_type"] == "SERVICE" and item["entity_id"] == service
            and item["fault_type"] == "CONTAINER_MEMORY_GROWTH_SIGNAL"
            and item["confidence"] == proof["confidence"] == "LOW"
            and "memory_leak_causality_unproven" in item["missing_requirements"]
            and item["hypothesis"]["trigger_change"] == "unknown" and not item["hypothesis"].get("deployment_id"),
            "wrong scope or unsupported causal conclusion")
    require(proof["support_evidence_ids"] == [support]
            and any(a["obligation_id"] == "same_container_memory_growth" and a["status"] == "satisfied"
                    and a["evidence_ids"] == [support] for a in proof["assessments"]), "unproven trend")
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
    require(template in (READY, MEMORY), "unknown metric")
    value = item["value_summary"]
    if item["completeness"] != "COMPLETE" or value["warnings"]:
        counts = [len(s["samples"]) for s in value.get("series", [])[:2]]
        raise AssertionError(f"incomplete {template} samples={counts} warnings={len(value.get('warnings', []))}")
    require(item["query_parameters"]["step"] == "2m0s"
            and item["raw_reference"].startswith("http://observability-gateway:9090/api/v1/query_range?"),
            f"wrong query or link for {template}")
    return item
