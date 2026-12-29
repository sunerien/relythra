"""Check a Compose CI artifact without accessing the network or printing snapshots."""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from demo_artifacts import MAX_CAPTURE_BYTES, TRUNCATION_MARKER
from demo_report import summarize, valid_id

SCENARIOS = ("runtime", "slow-sql")
MODES = {"clean": ("clean",), "persistent": ("persistent-first", "existing-volume")}


class MatrixError(ValueError):
    """Only fixed check descriptions may be printed in CI."""


def require(condition, reason):
    if not condition:
        raise MatrixError(reason)


def read_file(path):
    require(not path.is_symlink() and path.is_file(), "missing or unsafe artifact file")
    with path.open("rb") as stream:
        value = stream.read(MAX_CAPTURE_BYTES + 1)
    require(value.strip() and len(value) <= MAX_CAPTURE_BYTES and not value.endswith(TRUNCATION_MARKER),
            "empty or truncated artifact file")
    return value.decode("utf-8")


def capture(folder, scenario, kind, investigation):
    path = folder / f"{scenario}-{kind}.json"
    require(read_file(path.with_suffix(".status.txt")).strip() == "200", "unsuccessful snapshot request")
    data = json.loads(read_file(path))["data"]
    require(data["investigation_id"] == investigation, "snapshot belongs to a different investigation")
    return data


def verify_round(folder, scenario, commit):
    report = json.loads(read_file(folder / "report.json"))
    require(type(report["schema_version"]) is int and report["schema_version"] == 2
            and report["result"] == "smoke_assertions_passed"
            and report["source_commit"] == commit, "report version, result or commit mismatch")
    require(report["scenario"] == scenario and list(report["investigations"]) == [scenario],
            "unexpected scenario")
    finished = datetime.fromisoformat(report["collection_finished_at"])
    require(finished.tzinfo == timezone.utc and utc(report["started_at"]) <= finished,
            "invalid report interval")
    row = report["investigations"][scenario]
    key = row["id"]
    require(valid_id(key) and re.fullmatch(r"relythra-demo-smoke-[a-z0-9-]+", report["compose_project"]),
            "invalid investigation or project")
    read_file(folder / "report.md")
    read_file(folder / "images.txt")
    context = capture(folder, scenario, "context", key)
    timeline = capture(folder, scenario, "timeline", key)
    diagnosis = capture(folder, scenario, "diagnosis", key)
    require(timeline["has_more"] is False and timeline["limit"] == 100 and timeline["offset"] == 0
            and len(timeline["items"]) <= 100, "incomplete timeline")
    expected = summarize(key, context, timeline, diagnosis)
    # JSON distinguishes true from 1 and 1.0, unlike Python dict equality.
    require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
            "report differs from captured evidence")
    status = "CANDIDATES_FOUND" if diagnosis["candidates"] else "INCONCLUSIVE"
    require(row["diagnosis_status"] == status, "diagnosis status and candidates disagree")
    counts = row["source_counts"]
    sources = {"PROMETHEUS", "LOKI", "GRAFANA", "RUNTIME"}
    if scenario == "slow-sql":
        sources.update(("DEPLOYMENT", "GITHUB"))
        require(row["diagnosis_status"] == "CANDIDATES_FOUND" and
                sum(c["rule_id"] == "slow-query-latency-correlation.v1" for c in diagnosis["candidates"]) == 1,
                "slow SQL candidate missing or ambiguous")
    require(row["alert_status"] == "RESOLVED" and sources.issubset(counts) and counts["RUNTIME"] >= 8,
            "missing recovery or scenario evidence")
    return report


def verify_job(root, scenario, kind, commit):
    require(re.fullmatch("[a-f0-9]{40}", commit), "invalid checkout commit")
    require(not root.is_symlink() and root.is_dir(), "missing or unsafe artifact directory")
    modes = MODES[kind]
    folders = list(root.iterdir())
    require(len(folders) == len(modes), "unexpected number of report directories")
    reports = {}
    for folder in folders:
        require(not folder.is_symlink() and folder.is_dir() and not folder.name.startswith("."),
                "invalid report directory")
        report = verify_round(folder, scenario, commit)
        mode = report["volume_mode"]
        require(mode in modes and mode not in reports, "wrong or duplicate volume mode")
        reports[mode] = report
    first = reports[modes[0]]
    require(first["previous_investigation_id"] is None, "unexpected prior investigation")
    ids = [reports[m]["investigations"][scenario]["id"] for m in modes]
    if kind == "persistent":
        second = reports["existing-volume"]
        # The shell start clock is truncated to seconds. Two rounds may
        # legitimately end and start within the same second.
        finished = datetime.fromisoformat(first["collection_finished_at"]).replace(microsecond=0)
        require(finished <= utc(second["started_at"]), "persistent rounds out of order")
        require(first["compose_project"] == second["compose_project"]
                and second["previous_investigation_id"] == ids[0] and ids[0] != ids[1],
                "persistent project or previous investigation mismatch")
    return ids


def utc(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def verify_run(root, metadata, commit):
    run = json.loads(read_file(metadata))
    require(run["status"] == "completed" and run["conclusion"] == "success", "workflow not successful")
    require(run["event"] == "pull_request" or (run["event"] == "push" and run["headSha"] == commit),
            "wrong checkout for push run or unsupported event")
    for key in ("databaseId", "attempt"):
        require(type(run[key]) is int and run[key] > 0, "invalid run identity")
    expected = {
        f"demo-smoke-artifacts-{kind}-{scenario}-{run['databaseId']}-{run['attempt']}": (kind, scenario)
        for kind in MODES for scenario in SCENARIOS
    }
    require(not root.is_symlink() and {p.name for p in root.iterdir()} == set(expected),
            "expected four artifacts from the same run and attempt")
    ids = set()
    for name, (kind, scenario) in expected.items():
        ids.update(verify_job(root / name, scenario, kind, commit))
    require(len(ids) == 6, "reused investigation across reports")

    names = {"Backend", "Frontend", "Compose basic smoke", "Compose smoke"}
    for scenario in SCENARIOS:
        names.update((f"Compose clean environment ({scenario})", f"Compose persistent volumes ({scenario})"))
    for scenario in ("memory-growth", "invalid-config"):
        names.update(f"Compose diagnosis ({scenario}, {mode})" for mode in ("clean", "persistent"))
    jobs = run["jobs"]
    require(len(jobs) == len(names) and {j["name"] for j in jobs} == names, "wrong CI job set")
    start, finish = utc(run["startedAt"]), utc(run["updatedAt"])
    lines = ["Job | Start offset | Duration", "--- | ---: | ---:"]
    for job in sorted(jobs, key=lambda j: j["startedAt"]):
        require(job["status"] == "completed" and job["conclusion"] == "success", "non-successful job")
        begin, end = utc(job["startedAt"]), utc(job["completedAt"])
        require(start <= begin <= end <= finish, "inconsistent job timestamps")
        lines.append(f"{job['name']} | {(begin-start).total_seconds():.0f}s | {(end-begin).total_seconds():.0f}s")
    print(f"Verified 4 artifacts, 6 reports, {len(names)} jobs. Workflow: {(finish-start).total_seconds():.0f}s")
    print("\n".join(lines))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    job = commands.add_parser("job")
    job.add_argument("directory", type=Path)
    job.add_argument("scenario", choices=SCENARIOS)
    job.add_argument("kind", choices=MODES)
    job.add_argument("commit")
    run = commands.add_parser("run")
    run.add_argument("directory", type=Path)
    run.add_argument("metadata", type=Path)
    run.add_argument("commit", help="checkout SHA (synthetic merge commit for pull requests)")
    args = parser.parse_args()
    try:
        if args.command == "run":
            verify_run(args.directory, args.metadata, args.commit)
            return 0
        verify_job(args.directory, args.scenario, args.kind, args.commit)
        print(f"Verified {args.scenario}: {', '.join(MODES[args.kind])}")
    except MatrixError as exc:
        print(f"Compose acceptance failed: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print("Compose acceptance failed: invalid or incomplete report bundle", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
