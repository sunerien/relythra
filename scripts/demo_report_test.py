import json
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from demo_report import collect_report

ROOT = Path(__file__).resolve().parent.parent
RUNTIME_ID = "11111111-1111-4111-8111-111111111111"
SLOW_ID = "22222222-2222-4222-8222-222222222222"
PRIOR_ID = "33333333-3333-4333-8333-333333333333"
COMMIT = "a" * 40


class DemoReportTests(unittest.TestCase):
    def capture(self, url, output, token, secrets):
        investigation_id = RUNTIME_ID if RUNTIME_ID in url else SLOW_ID
        context_status = "INSUFFICIENT_EVIDENCE" if investigation_id == RUNTIME_ID else "COMPLETED"
        data = {"investigation_id": investigation_id, "status": context_status, "alert": {"status": "RESOLVED"}}
        if "/timeline" in url:
            data = {"investigation_id": investigation_id, "items": [], "total": 0, "has_more": False}
        if "/diagnosis" in url:
            data = {"investigation_id": investigation_id, "status": "INCONCLUSIVE", "candidates": [],
                    "rule_set_version": "v0.6.0", "evidence_truncated": False}
        Path(output).write_text(json.dumps({"data": data}))
        Path(output).with_suffix(".status.txt").write_text("200")

    def run_report(self, root, mode="clean", previous=""):
        return collect_report(
            "relythra-demo-smoke-test", root / "report", root / "secrets", COMMIT,
            "2026-12-04T06:00:00Z", mode, RUNTIME_ID, SLOW_ID, previous,
        )

    def test_preserves_read_only_snapshots_and_actual_status_in_each_volume_mode(self):
        for mode, previous in (("clean", ""), ("persistent-first", ""), ("existing-volume", PRIOR_ID)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with patch("demo_report.collect_http", side_effect=self.capture) as http, \
                     patch("demo_report.compose_command", return_value=subprocess.CompletedProcess([], 0, b"inventory sha256:123", b"")):
                    output = self.run_report(root, mode, previous)
                report = json.loads((output / "report.json").read_text())
                self.assertEqual(report["source_commit"], COMMIT)
                self.assertEqual(report["volume_mode"], mode)
                self.assertEqual(report["previous_investigation_id"], previous or None)
                self.assertEqual(report["investigations"]["runtime"]["status"], "INSUFFICIENT_EVIDENCE")
                self.assertEqual(report["investigations"]["slow-sql"]["status"], "COMPLETED")
                self.assertEqual(report["investigations"]["runtime"]["alert_status"], "RESOLVED")
                self.assertTrue(report["collection_finished_at"].endswith("+00:00"))
                self.assertIn("数据采集结束时间", (output / "report.md").read_text())
                self.assertEqual(report["investigations"]["slow-sql"]["diagnosis_status"], "INCONCLUSIVE")
                self.assertEqual(len(list(output.glob("*-timeline.json"))), 2)
                self.assertEqual(http.call_count, 6)
                self.assertTrue(all(call.args[0].startswith("http://127.0.0.1:28080/api/v1/investigations/") for call in http.call_args_list))
                self.assertIn("sha256:123", (output / "images.txt").read_text())
                self.assertIn(COMMIT, (output / "report.md").read_text())
                self.assertIn("GitHub", (output / "report.md").read_text())
                self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
                self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in output.iterdir()))

    def test_single_scenario_report_only_captures_executed_investigation(self):
        for scenario, runtime_id, slow_id in [('runtime', RUNTIME_ID, ''), ('slow-sql', '', SLOW_ID)]:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with patch("demo_report.collect_http", side_effect=self.capture) as http, \
                     patch("demo_report.compose_command", return_value=subprocess.CompletedProcess([], 0, b"images", b"")):
                    output = collect_report(
                        "relythra-demo-smoke-test", root / "report", root / "secrets", COMMIT,
                        "2026-12-04T06:00:00Z", "existing-volume", runtime_id, slow_id, PRIOR_ID,
                        scenario=scenario,
                    )
                report = json.loads((output / "report.json").read_text())
                self.assertEqual(report["scenario"], scenario)
                self.assertEqual(set(report["investigations"]), {scenario})
                self.assertEqual(http.call_count, 3)

    def test_single_scenario_report_without_prior_id_is_valid_for_fresh_volumes(self):
        for mode, scenario, runtime_id, slow_id in [
            ('clean', 'runtime', RUNTIME_ID, ''),
            ('clean', 'slow-sql', '', SLOW_ID),
            ('persistent-first', 'runtime', RUNTIME_ID, ''),
            ('persistent-first', 'slow-sql', '', SLOW_ID),
        ]:
            with self.subTest(mode=mode, scenario=scenario), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with patch("demo_report.collect_http", side_effect=self.capture) as http, \
                     patch("demo_report.compose_command", return_value=subprocess.CompletedProcess([], 0, b"images", b"")):
                    output = collect_report(
                        "relythra-demo-smoke-test", root / "report", root / "secrets", COMMIT,
                        "2026-12-04T06:00:00Z", mode, runtime_id, slow_id, scenario=scenario,
                    )
                report = json.loads((output / "report.json").read_text())
                self.assertEqual(report["scenario"], scenario)
                self.assertEqual(report["volume_mode"], mode)
                self.assertEqual(set(report["investigations"]), {scenario})
                self.assertEqual(http.call_count, 3)

    def test_scenario_and_investigation_ids_must_match(self):
        for scenario, runtime_id, slow_id in [
            ('all', RUNTIME_ID, ''), ('runtime', '', SLOW_ID), ('runtime', RUNTIME_ID, SLOW_ID),
            ('slow-sql', RUNTIME_ID, SLOW_ID), ('unknown', RUNTIME_ID, SLOW_ID),
        ]:
            with self.subTest(scenario=scenario, runtime=runtime_id, slow=slow_id), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with patch("demo_report.collect_http") as http, self.assertRaises(ValueError):
                    collect_report(
                        "relythra-demo-smoke-test", root / "report", root / "secrets", COMMIT,
                        "2026-12-04T06:00:00Z", "clean", runtime_id, slow_id, scenario=scenario,
                    )
                http.assert_not_called()

    def test_snapshot_failure_cannot_produce_a_passing_report(self):
        for failure in ("unavailable", "http", "json", "wrong-id", "truncated", "missing-status", "missing-alert", "missing-diagnosis", "missing-rule-version", "malformed-item", "nonterminal"):
            def broken(url, output, token, secrets):
                self.capture(url, output, token, secrets)
                if failure == "unavailable":
                    Path(output).with_suffix(".status.txt").unlink()
                elif failure == "http":
                    Path(output).with_suffix(".status.txt").write_text("503")
                elif failure == "json":
                    Path(output).write_text("{truncated")
                elif failure == "wrong-id":
                    Path(output).write_text(json.dumps({"data": {"investigation_id": PRIOR_ID}}))
                elif failure == "truncated":
                    data = json.loads(Path(output).read_text())
                    data["data"]["has_more"] = True
                    Path(output).write_text(json.dumps(data))
                elif failure == "nonterminal" and "timeline" not in url and "diagnosis" not in url:
                    data = json.loads(Path(output).read_text())
                    data["data"]["status"] = "RECEIVED"
                    Path(output).write_text(json.dumps(data))
                elif failure == "missing-status" and "timeline" not in url and "diagnosis" not in url:
                    data = json.loads(Path(output).read_text())
                    del data["data"]["status"]
                    Path(output).write_text(json.dumps(data))
                elif failure == "missing-alert" and "timeline" not in url and "diagnosis" not in url:
                    data = json.loads(Path(output).read_text())
                    del data["data"]["alert"]
                    Path(output).write_text(json.dumps(data))
                elif failure == "missing-diagnosis" and "diagnosis" in url:
                    data = json.loads(Path(output).read_text())
                    del data["data"]["status"]
                    Path(output).write_text(json.dumps(data))
                elif failure == "missing-rule-version" and "diagnosis" in url:
                    data = json.loads(Path(output).read_text())
                    del data["data"]["rule_set_version"]
                    Path(output).write_text(json.dumps(data))
                elif failure == "malformed-item" and "timeline" in url:
                    data = json.loads(Path(output).read_text())
                    data["data"]["items"] = [None]
                    data["data"]["total"] = 1
                    Path(output).write_text(json.dumps(data))
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with patch("demo_report.collect_http", side_effect=broken), \
                     patch("demo_report.compose_command", return_value=subprocess.CompletedProcess([], 0, b"images", b"")):
                    with self.assertRaises((OSError, ValueError)):
                        self.run_report(root)
                self.assertFalse((root / "report/report.json").exists())

    def test_redacts_all_saved_content_and_rejects_image_capture_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "secrets").mkdir()
            secret = "synthetic-local-secret-12345"
            (root / "secrets/management_token").write_text(secret)
            with patch("demo_report.collect_http", side_effect=self.capture), \
                 patch("demo_report.compose_command", return_value=subprocess.CompletedProcess([], 0, secret.encode(), b"")):
                output = self.run_report(root)
            self.assertTrue(all(secret not in path.read_text() for path in output.iterdir()))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("demo_report.collect_http", side_effect=self.capture), \
                 patch("demo_report.compose_command", return_value=subprocess.CompletedProcess([], 1, b"", b"unavailable")):
                with self.assertRaises(ValueError):
                    self.run_report(root)
            self.assertFalse((root / "report/report.json").exists())

    def test_truncated_snapshot_and_oversized_report_are_rejected(self):
        from demo_artifacts import TRUNCATION_MARKER

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def truncated(url, output, token, secrets):
                self.capture(url, output, token, secrets)
                if "timeline" not in url and "diagnosis" not in url:
                    Path(output).write_bytes(Path(output).read_bytes() + TRUNCATION_MARKER)
            with patch("demo_report.collect_http", side_effect=truncated), \
                 patch("demo_report.compose_command", return_value=subprocess.CompletedProcess([], 0, b"images", b"")):
                with self.assertRaises(ValueError):
                    self.run_report(root)
            self.assertFalse((root / "report/report.json").exists())

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("demo_report.collect_http", side_effect=self.capture), \
                 patch("demo_report.compose_command", return_value=subprocess.CompletedProcess([], 0, b"images", b"")), \
                 patch("demo_report.MAX_CAPTURE_BYTES", 20):
                with self.assertRaises(ValueError):
                    self.run_report(root)
            self.assertFalse((root / "report/report.md").exists())
            self.assertFalse((root / "report/report.json").exists())

    def test_invalid_metadata_rejected_before_network_and_existing_directory_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("demo_report.collect_http") as http:
                with self.assertRaises(ValueError):
                    self.run_report(root, "existing-volume", "")
                with self.assertRaises(ValueError):
                    self.run_report(root, "existing-volume", RUNTIME_ID)
                http.assert_not_called()
            (root / "report").mkdir()
            (root / "report/keep.txt").write_text("existing")
            with self.assertRaises(FileExistsError):
                self.run_report(root)
            self.assertEqual((root / "report/keep.txt").read_text(), "existing")

    def test_smoke_saves_report_after_checks_and_ci_uploads_success_artifacts(self):
        script = (ROOT / "scripts/demo-smoke.sh").read_text()
        self.assertLess(script.index('stage="service restart and final health assertions"'), script.index("python3 scripts/demo_report.py"))
        self.assertLess(script.index("python3 scripts/demo_report.py"), script.index("printf 'Demo smoke passed"))
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("steps.demo-smoke.outcome == 'success'", workflow)


if __name__ == "__main__":
    unittest.main()
