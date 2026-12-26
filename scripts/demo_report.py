#!/usr/bin/env python3
"""Save bounded, redacted evidence snapshots after a disposable demo passes."""
import argparse
import datetime
import json
import os
import re
import sys
import subprocess
import uuid
from pathlib import Path

from demo_artifacts import (
    MAX_CAPTURE_BYTES,
    TRUNCATION_MARKER,
    collect_http,
    compose_command,
    read_secrets,
    redact,
    write_capture,
)


VOLUME_EXPECTATIONS = {
    "clean": "独立空卷启动，初始化数据库与观测数据。",
    "persistent-first": "首次启动持久项目，初始化卷并保留给下一轮复跑。",
    "existing-volume": "复用上一轮项目、卷和凭据，先核验历史调查，再运行新的故障与恢复流程。",
}


def valid_id(value):
    try:
        return str(uuid.UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def snapshot(base, output, investigation_id, suffix, secrets):
    path = output / f"{suffix}.json"
    collect_http(base, path, "", secrets)
    if path.with_suffix(".status.txt").read_text().strip() != "200":
        raise ValueError("acceptance snapshot request failed")
    if path.read_bytes().endswith(TRUNCATION_MARKER):
        raise ValueError("acceptance snapshot exceeds the capture limit")
    payload = json.loads(path.read_text(encoding="utf-8"))
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict) or data.get("investigation_id") != investigation_id:
        raise ValueError("acceptance snapshot Investigation mismatch")
    if data.get("has_more") or data.get("evidence_truncated"):
        raise ValueError("acceptance snapshot is incomplete")
    # Apply the same permissions even when an injected capture function created it.
    for capture in (path, path.with_suffix(".status.txt")):
        os.chmod(capture, 0o600)
    return data


def required_text(data, key):
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"acceptance snapshot is missing {key}")
    return value


def diagnosis_versions(diagnosis, items):
    versions = {}
    for key in ("rule_set_version", "proof_policy_version", "threshold_version"):
        value = required_text(diagnosis, key)
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", value):
            raise ValueError(f"invalid diagnosis {key}")
        versions[key] = value

    if versions["threshold_version"] != versions["rule_set_version"]:
        raise ValueError("thresholds do not match the compiled rule set")
    candidates = diagnosis.get("candidates")
    if not isinstance(candidates, list):
        raise ValueError("missing diagnosis candidates")
    for candidate in candidates:
        if not isinstance(candidate, dict):
            raise ValueError("invalid diagnosis candidate")
        if "proof" in candidate:
            proof = candidate["proof"]
            if not isinstance(proof, dict) or proof.get("policy_version") != versions["proof_policy_version"]:
                raise ValueError("candidate proof policy mismatch")

    # Timeline and diagnosis are separate requests. Equal totals alone cannot
    # show that they describe the same inputs. Rebuild only the public fields.
    total = diagnosis.get("evidence_total")
    if type(total) is not int or total != len(items) or diagnosis.get("evidence_truncated") is not False:
        raise ValueError("diagnosis input count is inconsistent")
    expected = []
    seen = set()
    for item in items:
        evidence_id = required_text(item, "id")
        if not valid_id(evidence_id) or evidence_id in seen:
            raise ValueError("invalid or duplicate timeline Evidence ID")
        seen.add(evidence_id)
        ref = {"evidence_id": evidence_id}
        if item.get("source_type") == "RUNTIME" and item.get("entity_type") == "HOST":
            params = item.get("query_parameters")
            if not isinstance(params, dict):
                raise ValueError("invalid Runtime query metadata")
            version = params.get("mapping_version", 0)
            if type(version) is not int or version < 0:
                raise ValueError("invalid Runtime mapping version")
            if version:
                ref["runtime_mapping_version"] = version
        source = item.get("source_type")
        params = item.get("query_parameters", {})
        if source in ("PROMETHEUS", "LOKI", "GITHUB", "RUNTIME") and isinstance(params, dict):
            version = params.get("source_mapping_version", 0)
            if type(version) is not int or version < 0:
                raise ValueError("invalid source mapping version")
            if version:
                if source == "RUNTIME":
                    source = params.get("underlying_source")
                    if item.get("entity_type") != "HOST" or source not in ("PROMETHEUS", "LOKI"):
                        raise ValueError("invalid underlying source")
                ref.update(source_mapping_type=source, source_mapping_version=version)
        expected.append(ref)
    expected.sort(key=lambda ref: ref["evidence_id"])
    inputs = diagnosis.get("input_evidence")
    # JSON booleans and floats can compare equal to Python integers.
    if inputs != expected or any(type(ref.get(key, 0)) is not int
                                 for ref in inputs for key in ("runtime_mapping_version", "source_mapping_version")):
        raise ValueError("timeline and diagnosis inputs differ")
    return {**versions, "input_evidence": expected}


def save_report_files(output, report_markdown, report_json, secrets):
    contents = {"report.md": report_markdown, "report.json": report_json}
    for content in contents.values():
        if len(redact(content, secrets).encode("utf-8")) > MAX_CAPTURE_BYTES:
            raise ValueError("acceptance report exceeds the capture limit")
    for name, content in contents.items():
        write_capture(output / name, content, secrets)


def summarize(investigation_id, context, timeline, diagnosis):
    items = timeline.get("items")
    total = timeline.get("total")
    if not isinstance(items, list) or isinstance(total, bool) or not isinstance(total, int) or total < 0 or total != len(items):
        raise ValueError("acceptance timeline is incomplete")
    diagnosis_status = required_text(diagnosis, "status")
    context_status = required_text(context, "status")
    if context_status not in {"COMPLETED", "INSUFFICIENT_EVIDENCE"}:
        raise ValueError("acceptance snapshot contains a non-terminal or failed Investigation")
    alert = context.get("alert")
    if not isinstance(alert, dict):
        raise ValueError("acceptance snapshot is missing alert status")
    alert_status = required_text(alert, "status")
    sources = {}
    for item in items:
        if not isinstance(item, dict) or item.get("investigation_id") != investigation_id:
            raise ValueError("acceptance Evidence belongs to another Investigation")
        source = item.get("source_type", "UNKNOWN")
        if not isinstance(source, str) or not source.strip():
            source = "UNKNOWN"
        sources[source] = sources.get(source, 0) + 1
    return {
        "id": investigation_id,
        "status": context_status,
        "alert_status": alert_status,
        "evidence_total": timeline["total"],
        "source_counts": sources,
        "diagnosis_status": diagnosis_status,
        **diagnosis_versions(diagnosis, items),
        "workbench_path": f"/investigations/{investigation_id}",
    }


def collect_report(project, output_dir, secret_dir, commit, started_at, mode,
                   runtime_id, slow_sql_id, previous_id="", scenario="all"):
    if mode not in VOLUME_EXPECTATIONS or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid acceptance report version or volume mode")
    if scenario not in {"all", "runtime", "slow-sql"}:
        raise ValueError("invalid acceptance report scenario")
    scenario_ids = {"runtime": runtime_id, "slow-sql": slow_sql_id}
    selected = {name: value for name, value in scenario_ids.items() if scenario in {"all", name}}
    if any(not valid_id(value) for value in selected.values()):
        raise ValueError("invalid acceptance report Investigation IDs")
    if len(set(selected.values())) != len(selected) or any(
        value for name, value in scenario_ids.items() if name not in selected
    ):
        raise ValueError("acceptance report Investigation IDs do not match the scenario")
    if (mode == "existing-volume") != bool(previous_id) or (previous_id and not valid_id(previous_id)):
        raise ValueError("existing-volume report requires a prior persisted Investigation")
    if previous_id and previous_id in {runtime_id, slow_sql_id}:
        raise ValueError("prior Investigation must be distinct from current scenarios")
    if not re.fullmatch(r"relythra-demo-smoke-[a-z0-9-]+", project):
        raise ValueError("acceptance report requires an isolated demo project")
    datetime.datetime.strptime(started_at, "%Y-%m-%dT%H:%M:%SZ")
    port = os.environ.get("RELYTHRA_API_PORT", "28080")
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("invalid isolated API port")
    output = Path(output_dir)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    os.chmod(output, 0o700)
    secrets = read_secrets(secret_dir)
    images = compose_command(project, "images")
    if images.returncode != 0 or images.stderr.endswith(TRUNCATION_MARKER) or not images.stdout.strip():
        raise ValueError("could not capture complete demo image IDs")
    write_capture(output / "images.txt", images.stdout, secrets)
    investigations = {}
    for name, investigation_id in selected.items():
        base = f"http://127.0.0.1:{port}/api/v1/investigations/{investigation_id}"
        context = snapshot(base, output, investigation_id, name + "-context", secrets)
        timeline = snapshot(base + "/timeline?limit=100", output, investigation_id, name + "-timeline", secrets)
        diagnosis = snapshot(base + "/diagnosis", output, investigation_id, name + "-diagnosis", secrets)
        investigations[name] = summarize(investigation_id, context, timeline, diagnosis)
    report = {
        "schema_version": 2,
        "result": "smoke_assertions_passed",
        "source_commit": commit,
        "compose_project": project,
        "started_at": started_at,
        "collection_finished_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "volume_mode": mode,
        "scenario": scenario,
        "volume_expectation": VOLUME_EXPECTATIONS[mode],
        "previous_investigation_id": previous_id or None,
        "investigations": investigations,
    }
    lines = [
        "# 演示验收报告", "",
        f"源 Commit `{commit}`，Compose 项目 `{project}`。", "",
        f"UTC 开始时间 `{started_at}`，数据采集结束时间 `{report['collection_finished_at']}`。", "",
        f"卷模式 `{mode}`。{VOLUME_EXPECTATIONS[mode]}", "",
        f"本轮场景为 `{scenario}`。报告生成前，已执行场景的故障、证据、恢复以及公共权限、隔离和重启断言已通过。",
        "上下文、时间线与规则诊断由独立只读请求采集，文件记录各自读取时的状态。", "",
        "| 场景 | Investigation | 调查状态 | 告警状态 | Evidence 数量 | 规则诊断 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for name, item in investigations.items():
        lines.append(f"| {name} | `{item['id']}` | {item['status']} | {item['alert_status']} | {item['evidence_total']} | {item['diagnosis_status']} |")
    lines.extend(["", "| 场景 | 规则集版本 | 证明策略版本 | 阈值版本 | Runtime 映射版本 |",
                  "| --- | --- | --- | --- | --- |"])
    for name, item in investigations.items():
        mappings = sorted({ref["runtime_mapping_version"] for ref in item["input_evidence"]
                           if "runtime_mapping_version" in ref})
        mapping_text = ", ".join(map(str, mappings)) or "未记录"
        lines.append(f"| {name} | {item['rule_set_version']} | {item['proof_policy_version']} | "
                     f"{item['threshold_version']} | {mapping_text} |")
    if previous_id:
        lines.extend(["", f"复跑前已核验的历史 Investigation 为 `{previous_id}`。"])
    lines.extend([
        "", "每个场景附有 `*-context.json`、`*-timeline.json`、`*-diagnosis.json`，原始来源链接和 Evidence 引用保存在这些快照中。`images.txt` 保存实际镜像 ID。", "",
        "慢 SQL 场景的 GitHub 使用隔离的 API 兼容 fixture。代码与故障的因果关系仍需依据证据判断。", "",
        "Investigation 终态、Agent、截图和 Issue #16 整体验收继续追踪。报告中的规则诊断状态来自 API，镜像 ID 用于复查本次构建。",
    ])
    save_report_files(output, "\n".join(lines) + "\n",
                      json.dumps(report, ensure_ascii=False, indent=2) + "\n", secrets)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project")
    parser.add_argument("output_dir")
    parser.add_argument("secret_dir")
    parser.add_argument("commit")
    parser.add_argument("started_at")
    parser.add_argument("mode", choices=VOLUME_EXPECTATIONS)
    parser.add_argument("runtime_id")
    parser.add_argument("slow_sql_id")
    parser.add_argument("previous_id", nargs="?", default="")
    parser.add_argument("--scenario", choices=("all", "runtime", "slow-sql"), default="all")
    args = parser.parse_args()
    try:
        output = collect_report(args.project, args.output_dir, args.secret_dir, args.commit,
                                args.started_at, args.mode, args.runtime_id, args.slow_sql_id, args.previous_id, args.scenario)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # Remote bodies and arbitrary capture errors stay inside the redacted bundle.
        print(f"Could not save demo acceptance report ({type(error).__name__}).", file=sys.stderr)
        return 1
    print(f"Demo acceptance report saved to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
