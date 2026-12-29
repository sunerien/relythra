import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMMIT = "a" * 40


def write_round(root, scenario, mode, number, previous=None):
    path = root / ("round-" + str(number))
    path.mkdir(parents=True)
    key = f"11111111-1111-4111-8111-{number:012}"
    sources = ["PROMETHEUS", "LOKI", "GRAFANA"] + ["RUNTIME"] * 8
    if scenario == "slow-sql":
        sources += ["DEPLOYMENT", "GITHUB"]
    items = [{"id": f"22222222-2222-4222-8222-{i:012}", "source_type": source,
              "investigation_id": key} for i, source in enumerate(sources)]
    versions = {"rule_set_version": "v1.0.0", "proof_policy_version": "v1.0.0",
                "threshold_version": "v1.0.0", "input_evidence": [{"evidence_id": row["id"]} for row in items]}
    slow = scenario == "slow-sql"
    row = {"id": key, "status": "COMPLETED" if slow else "INSUFFICIENT_EVIDENCE",
           "alert_status": "RESOLVED", "evidence_total": len(items),
           "source_counts": {s: sources.count(s) for s in set(sources)},
           "diagnosis_status": "CANDIDATES_FOUND" if slow else "INCONCLUSIVE",
           **versions, "workbench_path": "/investigations/" + key}
    report = {"schema_version": 2, "volume_mode": mode, "scenario": scenario,
              "source_commit": COMMIT, "result": "smoke_assertions_passed",
              "compose_project": "relythra-demo-smoke-test",
              "started_at": f"2026-12-14T10:00:{10 + number * 2:02}Z",
              "collection_finished_at": f"2026-12-14T10:00:{11 + number * 2:02}.850000+00:00",
              "previous_investigation_id": previous, "investigations": {scenario: row}}
    (path / "report.json").write_text(json.dumps(report))
    (path / "report.md").write_text("demo")
    (path / "images.txt").write_text("image")
    snapshots = {
        "context": {"status": row["status"], "alert": {"status": "RESOLVED"}},
        "timeline": {"items": items, "total": len(items), "has_more": False, "offset": 0, "limit": 100},
        "diagnosis": {"status": row["diagnosis_status"], **versions, "evidence_total": len(items),
                      "evidence_truncated": False,
                      "candidates": [{"rule_id": "slow-query-latency-correlation.v1"}] if slow else []},
    }
    for suffix, data in snapshots.items():
        file = path / f"{scenario}-{suffix}.json"
        file.write_text(json.dumps({"data": {"investigation_id": key, **data}}))
        file.with_suffix(".status.txt").write_text("200")
    return key


class MatrixTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def check_cli(self, success, *args):
        result = subprocess.run([sys.executable, str(ROOT / "scripts/demo_matrix.py"), *args],
                                text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0 if success else 1, result.stdout + result.stderr)
        self.assertNotIn("private-value", result.stderr + result.stdout)
        return result.stdout

    def test_persistent_pair_requires_same_project_and_actual_predecessor(self):
        args = ("job", self.root, "runtime", "persistent", COMMIT)
        self.check_cli(False, *args)
        first = write_round(self.root, "runtime", "persistent-first", 1)
        self.check_cli(False, *args)
        current = write_round(self.root, "runtime", "existing-volume", 2, first)
        self.check_cli(True, *args)
        path = self.root / "round-2/report.json"
        report = json.loads(path.read_text())
        for patch in ({"previous_investigation_id": current}, {"previous_investigation_id": None},
                      {"started_at": "2026-12-14T10:00:11Z"},
                      {"started_at": "2026-12-14T10:00:16Z"},
                      {"source_commit": "b" * 40}, {"compose_project": "relythra-demo-smoke-other"},
                      {"scenario": "slow-sql"}, {"volume_mode": "persistent-first"},
                      {"schema_version": 1}, {"result": "failed"}):
            with self.subTest(patch=patch):
                path.write_text(json.dumps({**report, **patch}))
                self.check_cli(False, *args)

    def test_unknown_diagnosis_is_not_valid_even_when_summary_matches(self):
        write_round(self.root, "runtime", "clean", 1)
        for name in ("report.json", "runtime-diagnosis.json"):
            file = self.root / "round-1" / name
            file.write_text(file.read_text().replace("INCONCLUSIVE", "private-value"))
        self.check_cli(False, "job", self.root, "runtime", "clean", COMMIT)

    def test_clean_requires_complete_matching_report_and_snapshots(self):
        args = ("job", self.root, "slow-sql", "clean", COMMIT)
        write_round(self.root, "slow-sql", "clean", 1)
        self.check_cli(True, *args)
        self.check_cli(False, "job", self.root, "runtime", "clean", COMMIT)
        folder = self.root / "round-1"
        for name, old, new in [
            ("report.json", '"schema_version": 2', '"schema_version": 2.0'),
            ("report.json", '"RUNTIME": 8', '"RUNTIME": 7'),
            ("report.json", '"GITHUB": 1', '"GITHUB": true'),
            ("slow-sql-context.json", "RESOLVED", "private-value"),
            ("slow-sql-diagnosis.json", "slow-query-latency-correlation.v1", "private-value"),
            ("slow-sql-timeline.json", '"has_more": false', '"has_more": true'),
            ("slow-sql-timeline.json", "11111111", "00000000"),
            ("slow-sql-timeline.status.txt", "200", "500"),
            ("images.txt", "image", ""),
        ]:
            with self.subTest(file=name, change=old):
                file = folder / name
                contents = file.read_text()
                self.assertIn(old, contents)
                file.write_text(contents.replace(old, new))
                self.check_cli(False, *args)
                file.write_text(contents)
        target = folder / "report.md"
        target.unlink()
        self.check_cli(False, *args)
        target.symlink_to(folder / "images.txt")
        self.check_cli(False, *args)
        target.unlink()
        target.write_text("demo")
        write_round(self.root, "slow-sql", "clean", 2)
        self.check_cli(False, *args)

    def test_ci_requires_reports_and_keeps_failure_diagnostics(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        for kind in ("clean", "persistent"):
            section = workflow.split(f"  compose-smoke-{kind}:\n")[1].split("\n  compose-smoke")[0]
            self.assertIn("fail-fast: false", section)
            self.assertIn("scenario: [runtime, slow-sql]", section)
            self.assertIn("RELYTHRA_DEMO_BROWSER: ${{ matrix.scenario == 'slow-sql' }}", section)
            self.assertLess(section.index("make web-install"), section.index("id: demo-smoke"))
            self.assertIn("demo_matrix.py job", section)
            self.assertIn(f' {kind} "$GITHUB_SHA"', section)
            self.assertLess(section.index("demo_matrix.py job"), section.index("actions/upload-artifact@"))
            self.assertIn("if-no-files-found: error", section)
            self.assertIn("if: always() &&", section)
            self.assertIn("steps.demo-smoke.outcome == 'failure'", section)

    def test_diagnosis_jobs_gate_compose_smoke(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("  compose-smoke-drill:", workflow)
        matrix, gate = workflow.split("  compose-smoke-drill:")[1].split("  compose-smoke:")
        self.assertIn("fail-fast: false", matrix)
        self.assertIn("scenario: [memory-growth, invalid-config]", matrix)
        self.assertIn("volume: [clean, persistent]", matrix)
        self.assertIn("scripts/demo_drill.py", matrix)
        self.assertIn("if-no-files-found: error", matrix)
        self.assertIn("- compose-smoke-drill", gate)
        self.assertIn("needs.compose-smoke-drill.result", gate)
        self.assertIn('test "$DRILL_RESULT" = success', gate)

    def test_run_binds_six_reports_to_one_attempt_and_all_jobs(self):
        names = ["Backend", "Frontend", "Compose basic smoke", "Compose smoke"]
        for scenario in ("memory-growth", "invalid-config"):
            names.extend(f"Compose diagnosis ({scenario}, {mode})" for mode in ("clean", "persistent"))
        root = self.root / "artifacts"
        number = 0
        for scenario in ("runtime", "slow-sql"):
            names.extend([f"Compose clean environment ({scenario})", f"Compose persistent volumes ({scenario})"])
            write_round(root / f"demo-smoke-artifacts-clean-{scenario}-123-2", scenario, "clean", number)
            folder = root / f"demo-smoke-artifacts-persistent-{scenario}-123-2"
            first = write_round(folder, scenario, "persistent-first", number + 1)
            write_round(folder, scenario, "existing-volume", number + 2, first)
            number += 3
        jobs = [{"name": name, "startedAt": "2026-12-14T10:00:10Z", "completedAt": "2026-12-14T10:01:00Z",
                 "status": "completed", "conclusion": "success"} for name in names]
        run = {"databaseId": 123, "attempt": 2, "startedAt": "2026-12-14T10:00:00Z",
               "updatedAt": "2026-12-14T10:01:11Z", "event": "push", "headSha": COMMIT,
               "status": "completed", "conclusion": "success", "jobs": jobs}
        path = self.root / "run.json"
        args = ("run", root, path, COMMIT)
        path.write_text(json.dumps(run))
        output = self.check_cli(True, *args)
        self.assertIn("6 reports, 12 jobs", output)
        self.assertIn("71s", output)
        self.assertIn("Backend | 10s | 50s", output)
        for patch in ({"attempt": 1}, {"databaseId": 321}, {"headSha": "b" * 40},
                      {"jobs": jobs[:-1]}, {"jobs": jobs + [jobs[0]]}, {"conclusion": "failure"},
                      {"jobs": jobs[:-1] + [{**jobs[-1], "conclusion": "skipped"}]},
                      {"jobs": jobs[:-1] + [{**jobs[-1], "startedAt": "2026-12-14T10:01:10Z"}]}):
            with self.subTest(patch=patch):
                path.write_text(json.dumps({**run, **patch}))
                self.check_cli(False, *args)
        # A PR run checks out the synthetic merge commit, not the branch tip.
        path.write_text(json.dumps({**run, "event": "pull_request", "headSha": "b" * 40}))
        self.check_cli(True, *args)
        folder.rename(root / "demo-smoke-artifacts-persistent-slow-sql-123-1")
        self.check_cli(False, *args)
