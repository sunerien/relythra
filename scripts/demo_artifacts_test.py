import base64
import copy
import hashlib
import io
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from demo_artifacts import MAX_CAPTURE_BYTES, capture_compose, collect, collect_http, compose_command, read_secrets, redact, remove_partial_secret, safe_compose_output, write_capture
from demo_assertions import (
    GITHUB_DEMO_ENDPOINT,
    GITHUB_DEMO_REPOSITORY,
    LOKI_HEAP_TEMPLATE,
    RUNTIME_EVIDENCE_TEMPLATES,
    assert_github_evidence_timeline,
    assert_finite_latency_response,
    assert_demo_alert_rules,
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
    github_mapping_payload,
    loki_mapping_payload,
    prometheus_mapping_payload,
    runtime_mapping_payload,
)

ROOT = Path(__file__).resolve().parent.parent


class RuntimeMemoryCapacityTests(unittest.TestCase):
    def test_preflight_counts_same_raw_cgroups_as_baseline(self):
        spec = importlib.util.spec_from_file_location("demo_capacity_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        payload = {"status": "success", "data": {"result": [{"value": [1, "64"]}]}}
        with patch.object(smoke, "http", return_value=(200, json.dumps(payload).encode())) as request:
            self.assertEqual(smoke.runtime_memory_worker_series_count(), 64)
        query = urllib.parse.parse_qs(request.call_args.args[1].split("?", 1)[1])["query"][0]
        self.assertIn('host_id="demo-host"', query)
        self.assertIn('mapping_status="raw_cgroup_only"', query)
        self.assertIn('id!="/"', query)

    def test_preflight_rejects_series_that_fit_query_but_exceed_evidence_capacity(self):
        spec = importlib.util.spec_from_file_location("demo_capacity_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        with open(ROOT / "test/fixtures/runtime-demo-memory-capacity.json", encoding="utf-8") as source:
            capacity = json.load(source)["max_raw_cgroups"]
        for count in (capacity + 1, 100):
            payload = {"status": "success", "data": {"result": [{"value": [1, str(count)]}]}}
            with self.subTest(count=count), patch.object(smoke, "http", return_value=(200, json.dumps(payload).encode())):
                with self.assertRaisesRegex(AssertionError, "serialized Evidence capacity"):
                    smoke.runtime_memory_worker_series_count()

    def test_preflight_accepts_shared_serializer_verified_capacity(self):
        spec = importlib.util.spec_from_file_location("demo_capacity_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        with open(ROOT / "test/fixtures/runtime-demo-memory-capacity.json", encoding="utf-8") as source:
            capacity = json.load(source)["max_raw_cgroups"]
        payload = {"status": "success", "data": {"result": [{"value": [1, str(capacity)]}]}}
        with patch.object(smoke, "http", return_value=(200, json.dumps(payload).encode())):
            self.assertEqual(smoke.runtime_memory_worker_series_count(), capacity)

    def test_baseline_accepts_65_series_on_reused_volume(self):
        spec = importlib.util.spec_from_file_location("demo_capacity_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        payload = {"status": "success", "data": {"result": [{"value": [1, "65"]}]}}
        history = {"/raw/cgroup/current": [(100.0, 64), (220.0, 64), (340.0, 64)]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            with patch.object(smoke, "http", return_value=(200, json.dumps(payload).encode())), \
                 patch.object(smoke, "runtime_memory_history_snapshot", return_value=history), \
                 patch.object(smoke, "runtime_memory_snapshot", return_value={"/raw/cgroup/current": 64}), \
                 patch.object(smoke.time, "monotonic", side_effect=[0, 0, 421]), \
                 patch.object(smoke.time, "sleep") as sleep:
                smoke.runtime_memory_baseline(str(path))
            self.assertEqual(json.loads(path.read_text()), {"/raw/cgroup/current": 64})
            sleep.assert_not_called()

    def test_baseline_waits_for_retained_series_to_fit_capacity(self):
        spec = importlib.util.spec_from_file_location("demo_capacity_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        def count_response(count):
            payload = {"status": "success", "data": {"result": [{"value": [1, str(count)]}]}}
            return 200, json.dumps(payload).encode()
        history = {"/raw/cgroup/current": [(100.0, 64), (220.0, 64), (340.0, 64)]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            with patch.object(smoke, "http", side_effect=[count_response(78), count_response(61), count_response(61)]), \
                 patch.object(smoke, "runtime_memory_history_snapshot", return_value=history), \
                 patch.object(smoke, "runtime_memory_snapshot", return_value={"/raw/cgroup/current": 64}), \
                 patch.object(smoke.time, "monotonic", side_effect=[0, 0, 6]), \
                 patch.object(smoke.time, "sleep") as sleep:
                smoke.runtime_memory_baseline(str(path))
            self.assertEqual(json.loads(path.read_text()), {"/raw/cgroup/current": 64})
            sleep.assert_called_once_with(6)

    def test_baseline_fails_if_series_never_fit_capacity(self):
        spec = importlib.util.spec_from_file_location("demo_capacity_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        payload = {"status": "success", "data": {"result": [{"value": [1, "78"]}]}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            with patch.object(smoke, "http", return_value=(200, json.dumps(payload).encode())), \
                 patch.object(smoke.time, "monotonic", side_effect=[0, 0, 421]), \
                 patch.object(smoke.time, "sleep"):
                with self.assertRaisesRegex(AssertionError, "Timed out.*serialized Evidence capacity"):
                    smoke.runtime_memory_baseline(str(path))
            self.assertFalse(path.exists())


class FakeResponse:
    status = 200

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit):
        return self.body[:_limit]


def prometheus_timeline(investigation_id="demo-investigation"):
    return {
        "investigation_id": investigation_id,
        "items": [{
            "source_type": "PROMETHEUS",
            "query_parameters": {"template_id": "prometheus.service.latency.v1"},
            "value_summary": {"series": [{"samples": [{"timestamp": "2026-11-26T00:00:00Z", "value": 0.42}]}]},
        }],
    }


class DemoRepeatSmokeTests(unittest.TestCase):
    def run_repeat(self, fail_on=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            log_path = root / "make-calls.txt"
            fake_make = fake_bin / "make"
            fake_make.write_text(
                "#!/usr/bin/env python3\n"
                "import os, sys\n"
                "path = os.environ['DEMO_REPEAT_TEST_LOG']\n"
                "with open(path, 'a', encoding='utf-8') as log: log.write(' '.join(sys.argv[1:]) + '\\n')\n"
                "with open(path, encoding='utf-8') as log: count = sum(1 for _ in log)\n"
                "if os.environ.get('DEMO_REPEAT_TEST_FAIL_ON') == str(count): sys.exit(23)\n"
                "if sys.argv[1:] != ['demo-smoke']: sys.exit(24)\n",
                encoding="utf-8",
            )
            fake_make.chmod(0o755)
            fake_docker = fake_bin / "docker"
            fake_docker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_docker.chmod(0o755)
            environment = dict(os.environ)
            environment["PATH"] = str(fake_bin) + os.pathsep + environment["PATH"]
            environment["DEMO_REPEAT_TEST_LOG"] = str(log_path)
            if fail_on is not None:
                environment["DEMO_REPEAT_TEST_FAIL_ON"] = str(fail_on)
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/demo-repeat-smoke.sh")],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
            calls = log_path.read_text(encoding="utf-8").splitlines() if log_path.exists() else []
            return result, calls

    def test_runs_three_smokes_and_cleans_the_reused_project(self):
        result, calls = self.run_repeat()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["demo-smoke", "demo-smoke", "demo-smoke"])
        self.assertIn("Three demo smoke runs passed", result.stdout)

    def test_stops_after_first_failed_smoke_and_preserves_exit_code(self):
        result, calls = self.run_repeat(fail_on=2)
        self.assertEqual(result.returncode, 23)
        self.assertEqual(calls, ["demo-smoke", "demo-smoke"])
        self.assertIn("Persistent-volume initialization smoke failed with exit code 23", result.stderr)


class DemoAlertRuleTests(unittest.TestCase):
    def test_requires_health_and_inventory_latency_rules(self):
        rules = [
            {"uid": "demo-target-down"},
            {"uid": "demo-inventory-latency", "for": "2m", "labels": {"project": "relythra-demo", "service": "inventory", "env": "demo", "smoke_run_id": "demo-manual"}},
        ]
        assert_demo_alert_rules(rules)
        for invalid in (rules[:1], [rules[0], {**rules[1], "labels": {"service": "orders"}}], [rules[0], {**rules[1], "for": "10s"}]):
            with self.subTest(rules=invalid), self.assertRaises(AssertionError):
                assert_demo_alert_rules(invalid)


class DemoComposeHealthcheckTests(unittest.TestCase):
    def test_github_fixture_healthcheck_uses_binary_in_go_image(self):
        spec = importlib.util.spec_from_file_location("demo_compose_config_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        expected_test = ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8081/healthz"]
        config = {
            "services": {
                "demo-postgres": {"mem_limit": "256m", "cpus": 0.5, "pids_limit": 128, "healthcheck": {"test": ["CMD", "true"]}},
                "api": {"mem_limit": "256m", "cpus": 0.5, "pids_limit": 128, "healthcheck": {"test": ["CMD", "true"]}, "environment": {}},
                "worker": {"mem_limit": "256m", "cpus": 0.5, "pids_limit": 128, "healthcheck": {"test": ["CMD", "true"]}, "environment": {
                    "RELYTHRA_DATASOURCE_ALLOWED_HOSTS": "observability-gateway,grafana,github-fixture",
                    "RELYTHRA_DATASOURCE_ALLOWED_PORTS": "9090,3100,3000,8081",
                }},
                "github-fixture": {"mem_limit": "256m", "cpus": 0.5, "pids_limit": 128, "healthcheck": {"test": expected_test}},
            },
            "networks": {},
        }
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as source:
            json.dump(config, source)
            source.flush()
            with patch("builtins.print"):
                smoke.check_config(source.name)
            config["services"]["github-fixture"]["healthcheck"]["test"] = [
                "CMD", "/usr/local/bin/relythra-probe", "http://127.0.0.1:8081/healthz",
            ]
            source.seek(0)
            source.truncate()
            json.dump(config, source)
            source.flush()
            with patch("builtins.print"), self.assertRaisesRegex(AssertionError, "GitHub fixture healthcheck"):
                smoke.check_config(source.name)


class SlowSQLAlertWaitTests(unittest.TestCase):
    def test_sends_requests_until_matching_alert_arrives(self):
        spec = importlib.util.spec_from_file_location("demo_smoke_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        with patch.object(smoke, "http", return_value=(200, b'{"available": 42}')) as request, \
             patch.object(smoke, "find_latency_investigation", side_effect=["", "", "investigation-id"]) as find, \
             patch.object(smoke.time, "sleep"):
            self.assertEqual(smoke.wait_for_latency_alert("demo-project", "2026-11-30T00:00:00Z"), "investigation-id")
        self.assertEqual(request.call_count, 3)
        self.assertEqual(find.call_count, 3)

    def test_rejects_failed_workload_request(self):
        spec = importlib.util.spec_from_file_location("demo_smoke_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        with patch.object(smoke, "http", return_value=(503, b'{}')), \
             patch.object(smoke, "find_latency_investigation") as find:
            with self.assertRaisesRegex(AssertionError, "slow SQL workload"):
                smoke.wait_for_latency_alert("demo-project", "2026-11-30T00:00:00Z")
        find.assert_not_called()

    def test_times_out_when_no_matching_alert_arrives(self):
        spec = importlib.util.spec_from_file_location("demo_smoke_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        with patch.object(smoke.time, "monotonic", side_effect=[0, 1, 181, 301]), \
             patch.object(smoke.time, "sleep"), \
             patch.object(smoke, "http", return_value=(200, b'{"available": 42}')) as request, \
             patch.object(smoke, "find_latency_investigation", return_value=""):
            with self.assertRaisesRegex(AssertionError, "Timed out.*latency alert"):
                smoke.wait_for_latency_alert("demo-project", "2026-11-30T00:00:00Z")
        self.assertEqual(request.call_count, 2)

    def test_query_selects_latency_alert_and_started_delivery(self):
        spec = importlib.util.spec_from_file_location("demo_smoke_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        with patch.object(smoke.subprocess, "run") as run:
            run.return_value.stdout = "id\n"
            self.assertEqual(smoke.find_latency_investigation("demo-project", "2026-11-30T00:00:00Z"), "id")
        self.assertIn("Demo inventory request latency high", run.call_args.kwargs["input"])
        self.assertIn("received_at >=", run.call_args.kwargs["input"])
        self.assertIn("started_at=2026-11-30T00:00:00Z", run.call_args.args[0])


class SlowSQLDiagnosisEvidenceTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("demo_sql_smoke_assert", ROOT / "scripts/demo-assert.py")
        self.smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.smoke)
        self.since = "2026-11-30T00:00:00Z"
        common = {
            "investigation_id": "demo-investigation", "entity_type": "SERVICE", "entity_id": "inventory-id",
            "completeness": "PARTIAL", "observed_start": self.since, "observed_end": "2026-11-30T00:05:00Z",
        }
        self.metric = dict(common, id="metric-id", source_type="PROMETHEUS",
                           query_parameters={"template_id": "prometheus.database.query_latency.v1", "template_version": 1},
                           raw_reference="http://observability-gateway:9090/api/v1/query_range?query=db",
                           value_summary={"series": [{"labels": {"operation": "SELECT"}, "samples": [{
                               "timestamp": "2026-11-30T00:01:00Z", "value": 0.4,
                           }]}]})
        self.log = dict(common, id="log-id", source_type="LOKI",
                        query_parameters={"template_id": "loki.service.slow_queries.v1", "template_version": 1},
                        raw_reference="http://observability-gateway:3100/loki/api/v1/query_range?query=slow",
                        value_summary={"entries": [{
                            "timestamp": "2026-11-30T00:01:01Z", "outside_time_window": False,
                            "labels": {"project": "relythra-demo", "service": "inventory", "env": "demo"},
                            "line": {"trust": "untrusted_data", "source": "loki", "content": json.dumps({
                                "msg": "slow query observed", "operation": "SELECT", "duration_ms": 200, "success": True,
                            })},
                        }]})
        self.timeline = {"investigation_id": "demo-investigation", "total": 2, "has_more": False, "items": [self.metric, self.log]}
        self.candidate = {
            "rule_id": "slow-query-latency-correlation.v1", "fault_type": "DATABASE_PERFORMANCE",
            "entity_type": "SERVICE", "entity_id": "inventory-id", "confidence": "LOW",
            "support_evidence_ids": ["metric-id", "log-id"], "contradict_evidence_ids": [],
            "missing_requirements": ["complete_source_evidence"],
        }
        self.diagnosis = {
            "investigation_id": "demo-investigation", "evidence_total": 2, "evidence_truncated": False,
            "status": "CANDIDATES_FOUND", "candidates": [self.candidate],
        }

    def verify(self):
        return self.smoke.assert_slow_sql_diagnosis(self.timeline, self.diagnosis, "demo-investigation", "inventory-id", self.since)

    def test_requires_real_database_samples_slow_log_and_cited_candidate(self):
        self.assertEqual(set(self.verify()), {"metric-id", "log-id"})
        self.metric["completeness"] = self.log["completeness"] = "COMPLETE"
        self.candidate.update(confidence="MEDIUM", missing_requirements=[])
        self.verify()

    def test_rejects_wrong_scope_missing_links_or_unsupported_confidence(self):
        mutations = [
            (self.timeline, "investigation_id", "other"), (self.timeline, "has_more", True),
            (self.diagnosis, "investigation_id", "other"), (self.diagnosis, "evidence_truncated", True),
            (self.diagnosis, "status", "INCONCLUSIVE"), (self.diagnosis, "evidence_total", 5),
            (self.candidate, "entity_id", "orders-id"), (self.candidate, "fault_type", "OTHER"),
            (self.candidate, "support_evidence_ids", ["metric-id", "unknown-id"]),
            (self.candidate, "contradict_evidence_ids", ["unknown-id"]), (self.candidate, "confidence", "MEDIUM"),
            (self.candidate, "missing_requirements", []), (self.metric, "entity_id", "orders-id"),
            (self.metric, "investigation_id", "other"), (self.metric, "completeness", "MISSING"),
            (self.log, "raw_reference", ""),
            (self.log, "raw_reference", "http://user:secret@observability-gateway:3100/loki/api/v1/query_range"),
            (self.metric["query_parameters"], "template_id", "prometheus.service.latency.v1"),
            (self.metric["query_parameters"], "template_version", 2),
        ]
        for target, key, value in mutations:
            old = copy.deepcopy(target[key])
            target[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(AssertionError):
                self.verify()
            target[key] = old

    def test_rejects_invalid_old_or_non_database_samples_and_request_only_logs(self):
        sample = self.metric["value_summary"]["series"][0]["samples"][0]
        series = self.metric["value_summary"]["series"][0]
        entry = self.log["value_summary"]["entries"][0]
        mutations = [(sample, "value", v) for v in [0, 0.01, float("nan"), float("inf"), True, "0.4"]]
        mutations += [(sample, "timestamp", v) for v in ["", "invalid", "2026-11-29T23:59:59Z", "2026-11-30T00:05:01Z"]]
        mutations += [(series, "labels", {"operation": "HTTP"}), (entry, "outside_time_window", True),
                      (entry, "timestamp", "2026-11-29T23:59:59Z"),
                      (entry, "labels", {"service": "orders"}),
                      (entry["line"], "trust", "trusted"),
                      (entry["line"], "content", json.dumps({"msg": "request completed", "duration_ms": 200})),
                      (entry["line"], "content", json.dumps({"msg": "slow query observed", "operation": "SELECT", "duration_ms": -1})),
                      (entry["line"], "content", "invalid")]
        for target, key, value in mutations:
            old = copy.deepcopy(target[key])
            target[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(AssertionError):
                self.verify()
            target[key] = old

    def test_reads_diagnosis_and_every_supporting_evidence_deep_link(self):
        paths = []
        def http(port, path):
            self.assertEqual(port, 28080)
            paths.append(path)
            if "/timeline?" in path:
                data = self.timeline
            elif path.endswith("/diagnosis"):
                data = self.diagnosis
            else:
                data = {"metric-id": self.metric, "log-id": self.log}[path.rsplit("/", 1)[-1]]
            return 200, json.dumps({"data": data}).encode()
        with patch.object(self.smoke, "http", side_effect=http), \
             patch.object(self.smoke, "eventually", side_effect=lambda check, timeout: check()), \
             patch("builtins.print"):
            self.smoke.slow_sql_diagnosis("demo-investigation", "inventory-id", self.since)
        self.assertIn("/api/v1/evidence/metric-id", paths)
        self.assertIn("/api/v1/evidence/log-id", paths)
        self.assertIn("/api/v1/investigations/demo-investigation/diagnosis", paths)

    def test_rejects_deep_link_with_changed_facts(self):
        responses = [self.timeline, self.diagnosis, dict(self.metric, entity_id="other-service")]
        with patch.object(self.smoke, "http", side_effect=[(200, json.dumps({"data": data}).encode()) for data in responses]), \
             patch.object(self.smoke, "eventually", side_effect=lambda check, timeout: check()), \
             self.assertRaises(AssertionError):
            self.smoke.slow_sql_diagnosis("demo-investigation", "inventory-id", self.since)


class DemoDeploymentEvidenceTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("demo_smoke_assert", ROOT / "scripts/demo-assert.py")
        self.smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.smoke)
        self.event = {
            "id": "deployment-id", "project_id": "project-id", "service_id": "inventory-id",
            "release_id": "release-id", "environment": "demo", "status": "SUCCEEDED",
            "version": "slow-sql-fault", "commit_sha": "a" * 40, "image_digest": "",
            "started_at": "2026-11-30T00:00:00Z", "finished_at": "2026-11-30T00:00:05Z",
            "instance_count": 1, "source_system": "manual", "event_version": 1,
            "source_consistency": "UNVERIFIED", "source_conflicts": [], "source_reference": "",
            "source_timezone": "UTC", "source_time_text": "2026-11-30T00:00:05Z",
        }
        summary_keys = (
            "project_id", "release_id", "environment", "status", "version", "commit_sha",
            "image_digest", "instance_count", "source_system", "event_version",
            "source_consistency", "source_conflicts",
        )
        self.item = {
            "id": "evidence-id", "investigation_id": "investigation-id",
            "source_type": "DEPLOYMENT", "entity_type": "SERVICE",
            "source_timezone": "UTC", "source_time_text": self.event["finished_at"],
            "entity_id": "inventory-id", "completeness": "PARTIAL", "raw_reference": "",
            "observed_start": self.event["started_at"], "observed_end": self.event["finished_at"],
            "query_parameters": {"deployment_event_id": "deployment-id"},
            "value_summary": {**{key: self.event[key] for key in summary_keys}, "finished": True},
        }
        self.timeline = {"investigation_id": "investigation-id", "items": [self.item]}

    def register(self):
        return self.smoke.register_deployment(
            "project-id", "inventory-id", "release-id", "a" * 40,
            "2026-11-30T00:00:00Z", "2026-11-30T00:00:05Z",
        )

    def test_repeated_deployments_for_same_release_get_distinct_idempotency_keys(self):
        smoke = self.smoke
        responses = []
        requests = []
        starts = ["2026-11-30T00:00:00Z", "2026-11-30T00:10:00Z"]
        for index, started_at in enumerate(starts):
            payload = {
                "external_deployment_id": "demo-slow-sql-release-id",
                "project_id": "project-id", "service_id": "inventory-id", "release_id": "release-id",
                "environment": "demo", "status": "SUCCEEDED", "version": "slow-sql-fault",
                "commit_sha": "a" * 40, "instance_count": 1, "started_at": started_at,
                "finished_at": started_at.replace("00Z", "05Z"), "source_timezone": "UTC",
                "source_time_text": started_at.replace("00Z", "05Z"),
            }
            event = dict(payload, id=f"deployment-{index}", source_system="manual",
                         source_consistency="UNVERIFIED", source_conflicts=[], image_digest="", source_reference="")
            responses.append(FakeResponse(json.dumps({"data": event}).encode()))
            responses[-1].status = 201
        with tempfile.TemporaryDirectory() as directory:
            secret = Path(directory) / "management_token"
            secret.write_text("test-management-token", encoding="utf-8")
            with patch.dict(os.environ, {"RELYTHRA_MANAGEMENT_TOKEN_FILE": str(secret)}), \
                 patch.object(smoke.urllib.request, "build_opener") as opener:
                opener.return_value.open.side_effect = responses
                for index, started_at in enumerate(starts):
                    finished_at = started_at.replace("00Z", "05Z")
                    smoke.register_deployment("project-id", "inventory-id", "release-id", "a" * 40, started_at, finished_at)
                    requests.append(json.loads(opener.return_value.open.call_args_list[index].args[0].data))
        self.assertNotEqual(requests[0]["external_deployment_id"], requests[1]["external_deployment_id"])
        self.assertTrue(all(request["external_deployment_id"].startswith("demo-slow-sql-release-id-") for request in requests))

    def test_registers_completed_deployment_with_management_auth(self):
        with tempfile.TemporaryDirectory() as directory:
            secret = Path(directory) / "management_token"
            secret.write_text("test-management-token", encoding="utf-8")
            with patch.dict(os.environ, {"RELYTHRA_MANAGEMENT_TOKEN_FILE": str(secret)}), \
                 patch.object(self.smoke.urllib.request, "build_opener") as opener:
                opener.return_value.open.return_value = FakeResponse(json.dumps({"data": self.event}).encode())
                opener.return_value.open.return_value.status = 201
                result = self.register()
        self.assertEqual(result, self.event)
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:28080/api/v1/deployment-events")
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-management-token")
        body = json.loads(request.data)
        self.assertEqual(body["external_deployment_id"], "demo-slow-sql-release-id-" + hashlib.sha256(b"2026-11-30T00:00:00Z").hexdigest()[:12])
        for key in ("project_id", "service_id", "release_id", "commit_sha", "version", "status", "started_at", "finished_at"):
            self.assertEqual(body[key], self.event[key])
        self.assertNotIn("image_digest", body)
        self.assertEqual(body["source_timezone"], "UTC")
        self.assertEqual(opener.return_value.open.call_args.kwargs["timeout"], 12)

    def test_rejects_registration_failure_and_changed_facts(self):
        for field, wrong in (("status", "FAILED"), ("commit_sha", "b" * 40), ("release_id", "other"), ("id", "")):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                secret = Path(directory) / "management_token"
                secret.write_text("test-management-token", encoding="utf-8")
                response = FakeResponse(json.dumps({"data": {**self.event, field: wrong}}).encode())
                response.status = 201
                with patch.dict(os.environ, {"RELYTHRA_MANAGEMENT_TOKEN_FILE": str(secret)}), \
                     patch.object(self.smoke.urllib.request, "build_opener") as opener:
                    opener.return_value.open.return_value = response
                    with self.assertRaises(AssertionError):
                        self.register()
        with tempfile.TemporaryDirectory() as directory:
            secret = Path(directory) / "management_token"
            secret.write_text("test-management-token", encoding="utf-8")
            with patch.dict(os.environ, {"RELYTHRA_MANAGEMENT_TOKEN_FILE": str(secret)}), \
                 patch.object(self.smoke.urllib.request, "build_opener") as opener:
                opener.return_value.open.side_effect = self.smoke.urllib.error.HTTPError(
                    "http://127.0.0.1:28080", 401, "unauthorized", {}, io.BytesIO(),
                )
                with self.assertRaisesRegex(AssertionError, "HTTP 401"):
                    self.register()

    def test_timeline_requires_exact_deployment_facts_and_explicit_gaps(self):
        assertion = self.smoke.assert_deployment_evidence_timeline
        self.assertEqual(assertion(self.timeline, "investigation-id", self.event), self.item)
        mutations = [
            ([], "investigation_id", "other"), (["items", 0], "entity_id", "orders-id"),
            (["items", 0], "investigation_id", "other"),
            (["items", 0], "source_timezone", "Asia/Shanghai"),
            (["items", 0], "entity_type", "HOST"), (["items", 0], "completeness", "COMPLETE"),
            (["items", 0], "observed_start", "2026-11-30T00:00:01Z"),
            (["items", 0], "observed_end", "2026-11-30T00:00:06Z"),
            (["items", 0, "query_parameters"], "deployment_event_id", "other"),
            (["items", 0, "value_summary"], "commit_sha", "b" * 40),
            (["items", 0, "value_summary"], "status", "FAILED"),
            (["items", 0, "value_summary"], "source_consistency", "MATCHED"),
            (["items", 0, "value_summary"], "finished", False),
        ]
        for path, key, wrong in mutations:
            candidate = copy.deepcopy(self.timeline)
            target = candidate
            for part in path:
                target = target[part]
            target[key] = wrong
            with self.subTest(path=path, key=key), self.assertRaises(AssertionError):
                assertion(candidate, "investigation-id", self.event)
        with self.assertRaises(AssertionError):
            assertion({"investigation_id": "investigation-id", "items": []}, "investigation-id", self.event)

    def test_reads_same_investigation_timeline_and_evidence_deep_link(self):
        responses = [(200, json.dumps({"data": self.timeline}).encode()), (200, json.dumps({"data": self.item}).encode())]
        with patch.object(self.smoke, "http", side_effect=responses) as request, \
             patch.object(self.smoke, "eventually", side_effect=lambda check, timeout: check()), \
             patch("builtins.print"):
            self.smoke.deployment_evidence("investigation-id", self.event)
        self.assertIn("/investigations/investigation-id/timeline?source_type=DEPLOYMENT", request.call_args_list[0].args[1])
        self.assertEqual(request.call_args_list[1].args[1], "/api/v1/evidence/evidence-id")


class DemoPrometheusEvidenceTests(unittest.TestCase):
    def test_accepts_finite_positive_prometheus_range_latency(self):
        response = {"status": "success", "data": {"resultType": "matrix", "result": [
            {"values": [[1795651080, "NaN"], [1795651200, "0.125"]]},
        ]}}
        self.assertEqual(assert_finite_latency_response(response), 0.125)

    def test_rejects_missing_nan_or_zero_range_latency_and_instant_results(self):
        responses = [
            {"status": "success", "data": {"resultType": "matrix", "result": []}},
            {"status": "success", "data": {"resultType": "matrix", "result": [{"values": []}]}},
            {"status": "success", "data": {"resultType": "vector", "result": [{"value": [1795651200, "0.125"]}]}},
        ]
        for value in ("NaN", "+Inf", "-Inf", "0", "-1", "invalid", None):
            responses.append({"status": "success", "data": {"resultType": "matrix", "result": [
                {"values": [[1795651200, value]]},
            ]}})
        for response in responses:
            with self.subTest(response=response), self.assertRaisesRegex(AssertionError, "finite positive latency"):
                assert_finite_latency_response(response)

    def run_latency_priming(self, range_ready):
        spec = importlib.util.spec_from_file_location("demo_smoke_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        clock = [1000.0]
        requests = []
        range_queries = []

        def sleep(seconds):
            clock[0] += seconds

        def http(port, path, authorized=False):
            if port == 28090:
                self.assertEqual(path, "/orders")
                requests.append(clock[0])
                return 200, b'{"available": 42}'
            self.assertEqual(port, 29090)
            self.assertTrue(authorized)
            url = smoke.urllib.parse.urlparse(path)
            params = smoke.urllib.parse.parse_qs(url.query)
            if url.path == "/api/v1/query":
                # The old instant check passes as soon as traffic spans two scrapes.
                return 200, json.dumps({"status": "success", "data": {"resultType": "vector", "result": [
                    {"value": [clock[0], "0.125"]},
                ]}}).encode()
            self.assertEqual(url.path, "/api/v1/query_range")
            start, end, step = (float(params[key][0]) for key in ("start", "end", "step"))
            self.assertEqual(end, clock[0])
            self.assertEqual(end - start, 300)
            self.assertEqual(step, 120)
            self.assertIn('service="inventory",env="demo"', params["query"][0])
            self.assertIn("[5m]", params["query"][0])
            range_queries.append(clock[0])
            # Finite histograms begin after two 5s scrapes. Worker evaluations
            # at end-300, end-180 and end-60 initially all precede that data.
            values = [[start + index * step, "0.125" if range_ready and start + index * step >= 1010 else "NaN"]
                      for index in range(3)]
            return 200, json.dumps({"status": "success", "data": {"resultType": "matrix", "result": [
                {"values": values},
            ]}}).encode()

        with patch.object(smoke, "http", side_effect=http), \
             patch.object(smoke.time, "time", side_effect=lambda: clock[0]), \
             patch.object(smoke.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(smoke.time, "sleep", side_effect=sleep), \
             patch("builtins.print"):
            if range_ready:
                smoke.prime_prometheus_latency()
            else:
                with self.assertRaisesRegex(AssertionError, "Timed out"):
                    smoke.prime_prometheus_latency()
        return clock[0], requests, range_queries

    def test_priming_keeps_traffic_until_worker_range_grid_has_finite_data(self):
        finished, requests, queries = self.run_latency_priming(range_ready=True)
        self.assertGreaterEqual(finished, 1070)
        self.assertGreater(len(requests), 3)
        self.assertGreater(len(queries), 1)
        self.assertLessEqual(max(b - a for a, b in zip(requests, requests[1:])), 6)
        self.assertEqual(requests[-1], queries[-1])

    def test_priming_times_out_when_worker_range_grid_stays_empty(self):
        finished, requests, queries = self.run_latency_priming(range_ready=False)
        self.assertGreaterEqual(finished, 1180)
        self.assertLessEqual(finished, 1186)
        self.assertGreater(len(requests), 3)
        self.assertGreater(len(queries), 1)

    def test_mapping_is_scoped_to_demo_service_and_fixed_read_only_template(self):
        mapping = prometheus_mapping_payload("project-id", "service-id")
        self.assertEqual(mapping["project_id"], "project-id")
        self.assertEqual(mapping["service_id"], "service-id")
        self.assertEqual(mapping["environment"], "demo")
        self.assertEqual(mapping["source_type"], "PROMETHEUS")
        self.assertEqual(mapping["public_settings"]["endpoint"], "http://observability-gateway:9090")
        self.assertEqual(mapping["template_ids"], [
            "prometheus.service.latency.v1", "prometheus.database.query_latency.v1",
            "prometheus.service.readiness.v1", "prometheus.database.pool_waits.v1", "prometheus.database.lock_waits.v1",
            "prometheus.database.io_waits.v1",
            "prometheus.database.cpu_pressure.v1", "prometheus.database.io_pressure.v1",
            "prometheus.service.clock_difference.v1",
        ])
        self.assertEqual(mapping["secret_ref"], "file:/run/relythra-secrets/observability_token")

    def test_pool_waits_require_scoped_counter_samples(self):
        self.check_wait_samples("prometheus.database.pool_waits.v1", assert_pool_wait_evidence_timeline)

    def test_io_waits_require_scoped_counter_samples(self):
        self.check_wait_samples("prometheus.database.io_waits.v1", assert_io_wait_evidence_timeline)

    def test_lock_waits_require_scoped_counter_samples(self):
        self.check_wait_samples("prometheus.database.lock_waits.v1", assert_lock_wait_evidence_timeline)

    def test_pressure_samples_require_a_scoped_percentage(self):
        for resource, check in (("cpu", assert_cpu_pressure_evidence_timeline), ("io", assert_io_pressure_evidence_timeline)):
            timeline = prometheus_timeline()
            item = timeline["items"][0]
            item["query_parameters"].update(template_id=f"prometheus.database.{resource}_pressure.v1",
                                            service="inventory", environment="demo", unit="percent")
            series = item["value_summary"]["series"][0]
            series["labels"] = {"project": "relythra-demo", "service": "inventory", "env": "demo",
                                "runtime_type": "docker-compose", "container": "abc", "host_id": "demo-host", "release": "baseline"}
            sample = series["samples"][0]
            for value in (0, 100, 10.25):
                sample["value"] = value
                self.assertIs(check(timeline, "demo-investigation"), item)
            for obj, key, value in ((sample, "value", True), (sample, "value", -1), (sample, "value", 101),
                                    (series["labels"], "host_id", "other"), (item["query_parameters"], "unit", "waits")):
                original = obj[key]
                obj[key] = value
                with self.assertRaises(AssertionError):
                    check(timeline, "demo-investigation")
                obj[key] = original

    def check_wait_samples(self, template, check):
        timeline = prometheus_timeline()
        item = timeline["items"][0]
        item["query_parameters"].update(template_id=template, service="inventory", environment="demo", unit="waits")
        series = item["value_summary"]["series"][0]
        series["labels"] = {"project": "relythra-demo", "service": "inventory", "env": "demo", "runtime_type": "docker-compose",
                            "container": "abc", "host_id": "demo-host", "release": "baseline"}
        for value in (0, 3, -1, 0.5, True, None):
            series["samples"][0]["value"] = value
            if type(value) is int and value >= 0:
                self.assertIs(check(timeline, "demo-investigation"), item)
            else:
                with self.assertRaises(AssertionError):
                    check(timeline, "demo-investigation")
        series["samples"][0]["value"] = 0
        series["labels"]["container"] = ""
        with self.assertRaises(AssertionError):
            check(timeline, "demo-investigation")

    def test_inventory_clock_requires_signed_seconds_and_instance_scope(self):
        item = prometheus_timeline()["items"][0]
        item["query_parameters"].update(template_id="prometheus.service.clock_difference.v1",
                                        service="inventory", environment="demo", unit="seconds")
        series = item["value_summary"]["series"][0]
        series["labels"] = {"project": "relythra-demo", "service": "inventory", "env": "demo",
                            "container": "abc", "host_id": "demo-host", "release": "baseline",
                            "runtime_type": "docker-compose"}
        timeline = {"investigation_id": "demo-investigation", "items": [item]}
        for value in (-301.25, 0, 300.5):
            series["samples"][0]["value"] = value
            self.assertIs(assert_clock_evidence_timeline(timeline, "demo-investigation"), item)
        for obj, key, value in ((item["query_parameters"], "unit", "milliseconds"),
                                (series["labels"], "runtime_type", "other"),
                                (series["samples"][0], "value", True),
                                (series["samples"][0], "value", float("inf"))):
            original = obj[key]
            obj[key] = value
            with self.subTest(key=key), self.assertRaises(AssertionError):
                assert_clock_evidence_timeline(timeline, "demo-investigation")
            obj[key] = original

    def test_inventory_readiness_evidence_requires_instance_scope_and_binary_samples(self):
        item = prometheus_timeline()["items"][0]
        item["query_parameters"].update(template_id="prometheus.service.readiness.v1", service="inventory", environment="demo")
        series = item["value_summary"]["series"][0]
        series["labels"] = {"project": "relythra-demo", "service": "inventory", "env": "demo",
                            "container": "abc", "host_id": "demo-host", "release": "baseline"}
        series["samples"][0]["value"] = 0
        timeline = {"investigation_id": "demo-investigation", "items": [item]}
        self.assertIs(assert_readiness_evidence_timeline(timeline, "demo-investigation"), item)
        for obj, key, value in (
            (timeline, "investigation_id", "other"),
            (item["query_parameters"], "service", "orders"),
            (series["labels"], "container", ""),
            (series["labels"], "release", "other"),
            (series["samples"][0], "value", 2),
            (series["samples"][0], "value", True),
            (series, "samples", []),
        ):
            original = obj[key]
            obj[key] = value
            with self.subTest(key=key), self.assertRaises(AssertionError):
                assert_readiness_evidence_timeline(timeline, "demo-investigation")
            obj[key] = original

    def test_accepts_populated_latency_evidence_for_requested_investigation(self):
        evidence = assert_prometheus_evidence_timeline(prometheus_timeline(), "demo-investigation")
        self.assertEqual(evidence["source_type"], "PROMETHEUS")
        self.assertEqual(evidence["query_parameters"]["template_id"], "prometheus.service.latency.v1")

    def test_rejects_evidence_from_another_investigation(self):
        with self.assertRaisesRegex(AssertionError, "investigation_id"):
            assert_prometheus_evidence_timeline(prometheus_timeline("other-investigation"), "demo-investigation")

    def test_rejects_missing_latency_template(self):
        timeline = prometheus_timeline()
        timeline["items"][0]["query_parameters"]["template_id"] = "prometheus.other.v1"
        with self.assertRaisesRegex(AssertionError, "latency template"):
            assert_prometheus_evidence_timeline(timeline, "demo-investigation")

    def test_rejects_empty_or_malformed_samples(self):
        for series in ([], [{"samples": []}], [{"samples": [{"timestamp": "", "value": "unknown"}]}]):
            with self.subTest(series=series), self.assertRaisesRegex(AssertionError, "samples"):
                timeline = prometheus_timeline()
                timeline["items"][0]["value_summary"]["series"] = series
                assert_prometheus_evidence_timeline(timeline, "demo-investigation")


def loki_timeline():
    return {
        "investigation_id": "demo-investigation",
        "items": [{
            "id": "loki-evidence",
            "source_type": "LOKI",
            "entity_type": "SERVICE",
            "entity_id": "inventory-id",
            "completeness": "PARTIAL",
            "query_parameters": {"template_id": "loki.service.slow_queries.v1"},
            "value_summary": {"entries": [{
                "timestamp": "2026-11-26T00:00:00Z",
                "labels": {"project": "relythra-demo", "service": "inventory", "env": "demo"},
                "line": {
                    "trust": "untrusted_data",
                    "source": "loki",
                    "content": json.dumps({"msg": "request completed", "route": "/stock", "duration_ms": 12.5}),
                },
            }]},
        }],
    }


def heap_evidence(item, size):
    heap = copy.deepcopy(item)
    heap["id"] = "heap-evidence"
    heap["query_parameters"]["template_id"] = LOKI_HEAP_TEMPLATE
    entry = heap["value_summary"]["entries"][0]
    entry["line"]["content"] = json.dumps({"time": entry["timestamp"], "msg": "heap sample",
                                           "observer_started_at": entry["timestamp"], "heap_objects_bytes": size})
    return heap


class DemoLokiEvidenceTests(unittest.TestCase):
    def load_smoke(self):
        spec = importlib.util.spec_from_file_location("demo_loki_smoke_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        return smoke

    def test_inventory_log_query_allows_bounded_clock_skew_before_marker(self):
        smoke = self.load_smoke()
        response = {"status": "success", "data": {"result": [{"values": [["1", json.dumps({"route": "/stock", "duration_ms": 2})]]}]}}
        with patch.object(smoke, "http", return_value=(200, json.dumps(response).encode())) as call:
            smoke.inventory_request_logs("baseline", 10_000_000_000, False)
        query = smoke.urllib.parse.parse_qs(smoke.urllib.parse.urlparse(call.call_args.args[1]).query)
        self.assertEqual(query["start"], [str(5_000_000_000)])

    def test_loki_post_probe_uses_form_query_and_requires_nonempty_success(self):
        smoke = self.load_smoke()
        result = {"status": "success", "data": {"resultType": "streams", "result": [{"stream": {"service": "inventory"}, "values": [["1", "request"]]}]}}
        with patch.object(smoke, "http", return_value=(200, json.dumps(result).encode())) as call:
            smoke.loki_post_query_probe()
        args, kwargs = call.call_args
        self.assertEqual(args, (23100, "/loki/api/v1/query_range", True))
        self.assertEqual(kwargs["method"], "POST")
        params = smoke.urllib.parse.parse_qs(kwargs["data"].decode())
        self.assertIn('service="inventory",env="demo"', params["query"][0])
        self.assertEqual(params["limit"], ["10"])
        for status, response in ((403, b"denied"), (200, b'{"status":"success","data":{"result":[]}}')):
            with patch.object(smoke, "http", return_value=(status, response)), self.assertRaises(AssertionError):
                smoke.loki_post_query_probe()

    def test_mapping_is_created_through_authenticated_management_api(self):
        smoke = self.load_smoke()
        mapping = loki_mapping_payload("project-id", "inventory-id")
        list_response = FakeResponse(b'{"data":{"items":[]}}')
        created_response = FakeResponse(b'{"data":{"secret_status":"configured"}}')
        list_response.status = 200
        created_response.status = 201
        with tempfile.TemporaryDirectory() as directory:
            secret_path = Path(directory) / "management_token"
            secret_path.write_text("demo-management-canary")
            with patch.dict(os.environ, {"RELYTHRA_MANAGEMENT_TOKEN_FILE": str(secret_path)}), \
                 patch.object(smoke.urllib.request, "urlopen", side_effect=[list_response, created_response]) as calls, \
                 patch("builtins.print"):
                smoke.configure_mapping(mapping, "Loki")
            list_request = calls.call_args_list[0].args[0]
            create_request = calls.call_args_list[1].args[0]
            self.assertEqual(smoke.urllib.parse.urlparse(list_request.full_url).path, "/api/v1/data-source-mappings")
            self.assertEqual(smoke.urllib.parse.parse_qs(smoke.urllib.parse.urlparse(list_request.full_url).query), {
                "project_id": ["project-id"], "service_id": ["inventory-id"], "environment": ["demo"],
            })
            self.assertEqual(list_request.get_method(), "GET")
            self.assertEqual(create_request.full_url, "http://127.0.0.1:28080/api/v1/data-source-mappings")
            self.assertEqual(create_request.get_method(), "POST")
            self.assertEqual(create_request.get_header("Authorization"), "Bearer demo-management-canary")
            self.assertEqual(json.loads(create_request.data), mapping)
            self.assertNotIn("demo-management-canary", create_request.data.decode())

    def test_mapping_updates_existing_volume_configuration_with_optimistic_version(self):
        smoke = self.load_smoke()
        mapping = loki_mapping_payload("project-id", "inventory-id")
        existing = {
            "id": "mapping-id", "project_id": "project-id", "service_id": "inventory-id",
            "environment": "demo", "source_type": "LOKI", "version": 4,
        }
        list_response = FakeResponse(json.dumps({"data": {"items": [existing]}}).encode())
        list_response.status = 200
        update_response = FakeResponse(b'{"data":{"secret_status":"configured"}}')
        update_response.status = 200
        with tempfile.TemporaryDirectory() as directory:
            secret_path = Path(directory) / "management_token"
            secret_path.write_text("demo-management-canary")
            with patch.dict(os.environ, {"RELYTHRA_MANAGEMENT_TOKEN_FILE": str(secret_path)}), \
                 patch.object(smoke.urllib.request, "urlopen", side_effect=[list_response, update_response]) as calls, \
                 patch("builtins.print"):
                smoke.configure_mapping(mapping, "Loki")
        request = calls.call_args_list[1].args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:28080/api/v1/data-source-mappings/mapping-id")
        self.assertEqual(request.get_method(), "PUT")
        body = json.loads(request.data)
        self.assertEqual(body["expected_version"], 4)
        body.pop("expected_version")
        self.assertEqual(body, mapping)
        self.assertNotIn("demo-management-canary", request.data.decode())

    def test_loki_mode_reads_filtered_timeline_and_matching_evidence_link(self):
        self.run_loki_mode("demo-investigation")

    def test_loki_mode_rejects_deep_link_from_another_investigation(self):
        with self.assertRaisesRegex(AssertionError, "investigation ownership"):
            self.run_loki_mode("another-investigation")

    def run_loki_mode(self, deep_investigation):
        smoke = self.load_smoke()
        timeline = loki_timeline()
        item = timeline["items"][0]
        item["raw_reference"] = "http://observability-gateway:3100/loki/api/v1/query_range?query=demo"
        timeline["items"].append(heap_evidence(item, 2048))
        links = {"/api/v1/evidence/" + value["id"]: dict(value, investigation_id=deep_investigation)
                 for value in timeline["items"]}
        paths = []

        def http(port, path):
            self.assertEqual(port, 28080)
            paths.append(path)
            if path.startswith("/api/v1/investigations/"):
                params = smoke.urllib.parse.parse_qs(smoke.urllib.parse.urlparse(path).query)
                self.assertEqual(params, {"source_type": ["LOKI"], "limit": ["100"]})
                return 200, json.dumps({"data": timeline}).encode()
            return 200, json.dumps({"data": links[path]}).encode()

        with patch.object(smoke, "http", side_effect=http), \
             patch.object(smoke, "eventually", side_effect=lambda check, timeout: check()), \
             patch("builtins.print"):
            smoke.loki_evidence("demo-investigation", "inventory-id")
        self.assertCountEqual(paths[1:], links)

    def test_heap_template_rejects_invalid_samples(self):
        for value in (None, 0, -1, True, 2.5, "123"):
            timeline = loki_timeline()
            timeline["items"] = [heap_evidence(timeline["items"][0], value)]
            with self.subTest(value=value), self.assertRaisesRegex(AssertionError, "positive Inventory heap sample"):
                assert_loki_evidence_timeline(timeline, "demo-investigation", "inventory-id", LOKI_HEAP_TEMPLATE)

    def test_mapping_uses_demo_scope_gateway_and_registered_template(self):
        self.assertEqual(loki_mapping_payload("project-id", "service-id"), {
            "project_id": "project-id", "service_id": "service-id", "environment": "demo",
            "source_type": "LOKI", "public_settings": {"endpoint": "http://observability-gateway:3100"},
            "template_ids": ["loki.service.slow_queries.v1", "loki.service.heap_samples.v1"],
            "secret_ref": "file:/run/relythra-secrets/observability_token",
        })

    def test_accepts_real_inventory_request_evidence_including_partial(self):
        for completeness in ("COMPLETE", "PARTIAL"):
            timeline = loki_timeline()
            timeline["items"][0]["completeness"] = completeness
            item = assert_loki_evidence_timeline(timeline, "demo-investigation", "inventory-id")
            self.assertEqual(item["id"], "loki-evidence")

    def test_rejects_wrong_investigation_service_template_or_source(self):
        for field, value in (("entity_id", "orders-id"), ("entity_type", "HOST"),
                             ("source_type", "PROMETHEUS"), ("completeness", "MISSING")):
            with self.subTest(field=field):
                timeline = loki_timeline()
                timeline["items"][0][field] = value
                with self.assertRaises(AssertionError):
                    assert_loki_evidence_timeline(timeline, "demo-investigation", "inventory-id")
        timeline = loki_timeline()
        with self.assertRaises(AssertionError):
            assert_loki_evidence_timeline(timeline, "another-investigation", "inventory-id")
        timeline["items"][0]["query_parameters"]["template_id"] = "loki.service.errors.v1"
        with self.assertRaises(AssertionError):
            assert_loki_evidence_timeline(timeline, "demo-investigation", "inventory-id")

    def test_rejects_empty_entries_and_invalid_labels_or_trust(self):
        for field, value in (("labels", {"service": "orders", "env": "demo"}),
                             ("labels", {"service": "inventory", "env": "prod"}),
                             ("line", {"trust": "trusted", "source": "loki", "content": "request completed"}),
                             ("line", {"trust": "untrusted_data", "source": "github", "content": "request completed"})):
            with self.subTest(field=field, value=value):
                timeline = loki_timeline()
                timeline["items"][0]["value_summary"]["entries"][0][field] = value
                with self.assertRaises(AssertionError):
                    assert_loki_evidence_timeline(timeline, "demo-investigation", "inventory-id")
        for entries in (None, [], [None]):
            timeline = loki_timeline()
            timeline["items"][0]["value_summary"]["entries"] = entries
            with self.subTest(entries=entries), self.assertRaises(AssertionError):
                assert_loki_evidence_timeline(timeline, "demo-investigation", "inventory-id")

    def test_requires_stock_request_with_finite_nonnegative_duration(self):
        bad_logs = [None, "request completed", "[]", json.dumps({"route": "/health/ready", "duration_ms": 1})]
        for duration in (None, True, "12", -1, float("nan"), float("inf")):
            bad_logs.append(json.dumps({"msg": "request completed", "route": "/stock", "duration_ms": duration}))
        for content in bad_logs:
            timeline = loki_timeline()
            timeline["items"][0]["value_summary"]["entries"][0]["line"]["content"] = content
            with self.subTest(content=content), self.assertRaises(AssertionError):
                assert_loki_evidence_timeline(timeline, "demo-investigation", "inventory-id")


def runtime_timeline():
    host_memory_template = "prometheus.runtime.host.memory_available.v1"
    container_memory_template = "prometheus.runtime.container.memory.v1"
    return {
        "investigation_id": "demo-investigation",
        "items": [runtime_item(template, host_memory_template, container_memory_template)
                  for template in RUNTIME_EVIDENCE_TEMPLATES],
    }


def runtime_item(template, host_memory_template, container_memory_template):
    source_reference = "http://observability-gateway:3100/loki/api/v1/query_range" if template == "loki.container.restarts.v1" else "http://observability-gateway:9090/api/v1/query_range"
    measurements = []
    if template == host_memory_template:
        measurements.append({
            "entity_type": "HOST", "entity_id": "demo-host", "host_id": "demo-host",
            "measurement": {"samples": [{"timestamp": "2026-11-27T05:00:00Z", "value": 1024}], "source_reference": source_reference},
        })
    if template == container_memory_template:
        measurements.append({
            "entity_type": "CONTAINER", "entity_id": "opaque-cgroup-id", "host_id": "demo-host",
            "mapping_status": "raw_cgroup_only",
            "measurement": {"samples": [{"timestamp": "2026-11-27T05:00:00Z", "value": 4096}], "source_reference": source_reference},
        })
    return {
        "id": "runtime-" + template,
        "source_type": "RUNTIME",
        "entity_type": "HOST",
        "entity_id": "demo-host",
        "completeness": "PARTIAL",
        "raw_reference": source_reference,
        "query_parameters": {
            "runtime": "docker-compose",
            "service": "inventory",
            "environment": "demo",
            "host_id": "demo-host",
            "mapping_version": 1,
            "template_id": template,
            "template_version": 1,
        },
        "value_summary": {
            "measurements": measurements, "events": [], "gaps": ["healthy_peer_evidence_unavailable"],
            "partial": True, "source_reference_available": True,
        },
    }


class DemoRuntimeEvidenceTests(unittest.TestCase):
    def load_smoke(self):
        spec = importlib.util.spec_from_file_location("demo_runtime_smoke_assert", ROOT / "scripts/demo-assert.py")
        smoke = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smoke)
        return smoke

    def test_runtime_mapping_is_fixed_scoped_and_read_only(self):
        mapping = runtime_mapping_payload("project-id", "inventory-id")
        self.assertEqual(mapping["source_type"], "RUNTIME")
        self.assertEqual(mapping["runtime_type"], "docker-compose")
        self.assertEqual(mapping["environment"], "demo")
        self.assertEqual(mapping["public_settings"]["runtime_labels"], {
            "project": "relythra-demo", "service": "inventory", "env": "demo",
            "host_id": "demo-host", "container_id": "unmapped",
        })
        self.assertEqual(mapping["template_ids"], [
            "runtime.containers.v1", "runtime.host.v1", "runtime.events.v1",
        ])
        self.assertEqual(mapping["public_settings"]["container_mappings"], [])
        self.assertNotIn("secret_ref", mapping)

    def test_runtime_mapping_is_created_through_authenticated_management_api(self):
        smoke = self.load_smoke()
        mapping = runtime_mapping_payload("project-id", "inventory-id")
        listed = FakeResponse(b'{"data":{"items":[]}}')
        listed.status = 200
        created = FakeResponse(b'{"data":{"secret_status":"not_configured"}}')
        created.status = 201
        with tempfile.TemporaryDirectory() as directory:
            secret_path = Path(directory) / "management_token"
            secret_path.write_text("demo-management-canary")
            with patch.dict(os.environ, {"RELYTHRA_MANAGEMENT_TOKEN_FILE": str(secret_path)}), \
                 patch.object(smoke.urllib.request, "urlopen", side_effect=[listed, created]) as calls, \
                 patch("builtins.print"):
                smoke.configure_mapping(mapping, "Runtime")
            request = calls.call_args_list[1].args[0]
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(request.get_header("Authorization"), "Bearer demo-management-canary")
            self.assertEqual(json.loads(request.data), mapping)
            self.assertNotIn("demo-management-canary", request.data.decode())

    def test_runtime_mode_reads_all_eight_records_and_verifies_each_evidence_link(self):
        smoke = self.load_smoke()
        timeline = runtime_timeline()
        raw_id = "/raw/cgroup/inventory"
        memory_item = next(item for item in timeline["items"]
                           if item["query_parameters"]["template_id"] == "prometheus.runtime.container.memory.v1")
        measurement = memory_item["value_summary"]["measurements"][0]
        measurement["entity_id"] = hashlib.sha256(b"demo-host\x00/raw/cgroup/inventory").digest()[:8].hex()
        measurement["measurement"]["samples"] = [
            {"timestamp": "2026-11-27T05:00:00Z", "value": 64 * 1024 * 1024},
            {"timestamp": "2026-11-27T05:00:30Z", "value": 80 * 1024 * 1024},
        ]
        responses = {"/api/v1/investigations/demo-investigation/timeline?source_type=RUNTIME&limit=100":
                     (200, json.dumps({"data": timeline}).encode())}
        for item in timeline["items"]:
            evidence = dict(item)
            evidence["investigation_id"] = "demo-investigation"
            responses[f"/api/v1/evidence/{item['id']}"] = (200, json.dumps({"data": evidence}).encode())

        with tempfile.TemporaryDirectory() as directory:
            baseline_path = Path(directory) / "runtime-memory-before.json"
            baseline_path.write_text(json.dumps({raw_id: 64 * 1024 * 1024}))
            with patch.object(smoke, "http", side_effect=lambda port, path: responses[path]) as request, \
                 patch("builtins.print"):
                smoke.runtime_evidence("demo-investigation", "demo-host", str(baseline_path))

        self.assertEqual(request.call_count, 9)
        self.assertEqual(request.call_args_list[0].args, (28080, "/api/v1/investigations/demo-investigation/timeline?source_type=RUNTIME&limit=100"))

    def test_verified_host_set_keeps_container_gaps(self):
        timeline = runtime_timeline()
        hosts = timeline["items"][:3]
        for item in hosts:
            item["completeness"] = "COMPLETE"
            item["query_parameters"]["host_scrape_max_age_seconds"] = 15
            item["value_summary"].update(partial=False, gaps=[], measurements=[{
                "entity_type": "HOST", "entity_id": "demo-host", "host_id": "demo-host", "instance": "node:9100",
                "measurement": {"samples": [{"timestamp": "2026-11-27T05:00:00Z", "value": 1}],
                                "source_reference": item["raw_reference"]},
            }])
        assert_runtime_evidence_timeline(timeline, "demo-investigation", "demo-host")
        for obj, key, value in ((hosts[0]["query_parameters"], "host_scrape_max_age_seconds", 16),
                                (hosts[0]["value_summary"], "partial", True),
                                (hosts[0]["value_summary"]["measurements"][0], "instance", "other"),
                                (timeline["items"][3], "completeness", "COMPLETE")):
            before = obj[key]
            obj[key] = value
            with self.assertRaises(AssertionError):
                assert_runtime_evidence_timeline(timeline, "demo-investigation", "demo-host")
            obj[key] = before
        timeline["items"][0] = runtime_timeline()["items"][0]
        with self.assertRaises(AssertionError):
            assert_runtime_evidence_timeline(timeline, "demo-investigation", "demo-host")

    def test_runtime_timeline_requires_all_eight_host_scoped_records(self):
        timeline = runtime_timeline()
        items = assert_runtime_evidence_timeline(timeline, "demo-investigation", "demo-host")
        self.assertEqual(set(items), set(RUNTIME_EVIDENCE_TEMPLATES))

    def test_runtime_timeline_rejects_all_empty_host_and_cgroup_memory_results(self):
        timeline = runtime_timeline()
        required_templates = ("prometheus.runtime.host.memory_available.v1", "prometheus.runtime.container.memory.v1")
        for item in timeline["items"]:
            if item["query_parameters"]["template_id"] in required_templates:
                item["value_summary"]["measurements"] = []
                item["raw_reference"] = ""
                item["value_summary"]["source_reference_available"] = False
        with self.assertRaisesRegex(AssertionError, "sample"):
            assert_runtime_evidence_timeline(timeline, "demo-investigation", "demo-host")

    def test_runtime_timeline_rejects_invalid_required_memory_samples(self):
        invalid_values = (True, -1, float("nan"), float("inf"), "1024")
        for value in invalid_values:
            with self.subTest(value=value):
                timeline = runtime_timeline()
                item = next(item for item in timeline["items"] if item["query_parameters"]["template_id"] == "prometheus.runtime.container.memory.v1")
                item["value_summary"]["measurements"][0]["measurement"]["samples"][0]["value"] = value
                with self.assertRaises(AssertionError):
                    assert_runtime_evidence_timeline(timeline, "demo-investigation", "demo-host")

    def test_runtime_timeline_rejects_wrong_scope_missing_templates_and_unbounded_claims(self):
        mutations = [
            lambda timeline: timeline.update(investigation_id="another-investigation"),
            lambda timeline: timeline["items"].pop(),
            lambda timeline: timeline["items"][0].update(entity_type="SERVICE"),
            lambda timeline: timeline["items"][0].update(entity_id="orders-host"),
            lambda timeline: timeline["items"][0]["query_parameters"].update(host_id="orders-host"),
            lambda timeline: timeline["items"][0]["query_parameters"].update(template_version=2),
            lambda timeline: timeline["items"][0].update(completeness="COMPLETE"),
            lambda timeline: timeline["items"][0]["value_summary"]["gaps"].clear(),
            lambda timeline: timeline["items"][0].update(raw_reference="http://127.0.0.1:1234/private"),
        ]
        for mutate in mutations:
            timeline = runtime_timeline()
            mutate(timeline)
            with self.subTest(timeline=timeline), self.assertRaises(AssertionError):
                assert_runtime_evidence_timeline(timeline, "demo-investigation", "demo-host")


class DemoArtifactTests(unittest.TestCase):
    def test_grafana_webhook_secret_is_redacted_from_failure_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            key = "grafana-hmac-canary-value"
            (Path(directory) / "grafana_webhook_secret").write_text(key, encoding="utf-8")
            known_secrets = read_secrets(directory)
            self.assertIn(key, known_secrets)
            self.assertNotIn(key, redact("webhook=" + key, known_secrets))

    def test_redact_removes_known_and_structured_credentials(self):
        value = 'Authorization: Bearer abc123 password="hunter2"'

        result = redact(value, ["abc123"])

        self.assertNotIn("abc123", result)
        self.assertNotIn("hunter2", result)
        self.assertIn("[REDACTED]", result)

    def test_redact_removes_quoted_json_credentials_and_basic_auth(self):
        credential = base64.b64encode(b"admin:example").decode()
        value = json.dumps({"password": "hidden-pass", "token": "hidden-token", "Authorization": f"Basic {credential}"})

        result = redact(value, [])

        for secret in ("hidden-pass", "hidden-token", credential):
            self.assertNotIn(secret, result)

    def test_redacted_json_with_escaped_quotes_remains_valid(self):
        value = json.dumps({"password": 'a"b', "token": "sample-token", "data": {"result": []}})

        result = redact(value, [])
        parsed = json.loads(result)

        self.assertEqual(parsed["password"], "[REDACTED]")
        self.assertEqual(parsed["token"], "[REDACTED]")
        self.assertNotIn('a\\"b', result)

    def test_write_capture_truncates_and_restricts_file_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "capture.txt"

            write_capture(output, b"x" * (MAX_CAPTURE_BYTES + 1), [])

            self.assertLessEqual(output.stat().st_size, MAX_CAPTURE_BYTES)
            self.assertEqual(os.stat(output).st_mode & 0o777, 0o600)

    def test_compose_capture_limits_output(self):
        with tempfile.TemporaryDirectory() as directory:
            docker = Path(directory) / "docker"
            docker.write_text("#!/bin/sh\nyes x | head -c 3000000\n", encoding="utf-8")
            docker.chmod(0o755)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                result = compose_command("demo-test", "logs")
            self.assertLessEqual(len(result.stdout) + len(result.stderr), MAX_CAPTURE_BYTES + 32)

    def test_truncated_http_does_not_leak_secret_prefix(self):
        secret = "s" * 64
        body = b"x" * (MAX_CAPTURE_BYTES - 50) + secret.encode() + b"x" * 100
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "response.json"
            with patch("demo_artifacts.urllib.request.OpenerDirector.open", return_value=FakeResponse(body)):
                collect_http("http://127.0.0.1/test", output, "", [secret])
            self.assertFalse("s" * 30 in output.read_text(), "truncated HTTP response leaks a secret prefix")

    def test_truncated_compose_does_not_leak_secret_prefix(self):
        secret = "s" * 64
        with tempfile.TemporaryDirectory() as directory:
            docker = Path(directory) / "docker"
            docker.write_text(
                "#!/usr/bin/env python3\nimport sys\nsys.stdout.write('x' * (1048576 - 50) + 's' * 64 + 'x' * 100)\n",
                encoding="utf-8",
            )
            docker.chmod(0o755)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                capture_compose("demo-test", directory, [secret])
            self.assertFalse("s" * 30 in (Path(directory) / "compose-logs.txt").read_text(), "truncated Compose output leaks a secret prefix")

    def test_truncated_http_removes_partial_secret_after_prior_replacement(self):
        secret = "s" * 64
        limit = MAX_CAPTURE_BYTES + len(secret) + 1
        body = secret.encode() * 3 + b"x" * (limit - 3 * len(secret) - 32) + b"s" * 32 + b"x" * 100
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "response.json"
            with patch("demo_artifacts.urllib.request.OpenerDirector.open", return_value=FakeResponse(body)):
                collect_http("http://127.0.0.1/test", output, "", [secret])
            self.assertFalse("s" * 30 in output.read_text(), "partial secret survived truncation")

    def test_truncated_compose_removes_partial_secret_after_prior_replacement(self):
        secret = "s" * 64
        with tempfile.TemporaryDirectory() as directory:
            docker = Path(directory) / "docker"
            docker.write_text(
                "#!/usr/bin/env python3\nimport sys\n"
                "sys.stdout.write(('s' * 64 + 'z') * 3 + 'x' * (1048576 + 65 - 195 - 32) + 's' * 32 + 'x' * 100)\n",
                encoding="utf-8",
            )
            docker.chmod(0o755)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                capture_compose("demo-test", directory, [secret])
            self.assertFalse("s" * 30 in (Path(directory) / "compose-logs.txt").read_text(), "partial secret survived truncation")

    def test_partial_secret_removal_uses_longest_match_across_all_secrets(self):
        secrets = ["b" * 64, "a" * 31 + "b" + "c" * 32]
        for ordered in (secrets, list(reversed(secrets))):
            self.assertEqual(remove_partial_secret("prefix-" + "a" * 31 + "b", ordered), "prefix-[REDACTED]")

    def test_truncated_compose_stderr_removes_partial_secret(self):
        secret = "s" * 64
        result = subprocess.CompletedProcess([], -9, b"", b"details " + b"s" * 32 + b"\n[truncated]\n")

        _, stderr = safe_compose_output(result, [secret])

        self.assertNotIn(b"s" * 30, stderr)

    def test_collect_http_saves_bounded_response(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "prometheus.json"

            collect_http("http://127.0.0.1:1/unavailable", output, "", [])

            self.assertTrue(output.with_suffix(".error.txt").exists())
            self.assertFalse(output.exists())

    def test_collect_writes_private_bundle_and_redacts_captured_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            secrets = root / "secrets"
            secrets.mkdir(mode=0o700)
            (secrets / "observability_token").write_text("sample-token", encoding="utf-8")
            output = root / "artifacts" / "run"

            def compose_result(_project, *args, **_kwargs):
                if args[:4] == ("ps", "--all", "--format", "json"):
                    body = (
                        b'{"Service":"observability-gateway","State":"running"}\n'
                        b'{"Service":"grafana","State":"running"}'
                    )
                else:
                    body = b"Authorization: Bearer sample-token"
                return subprocess.CompletedProcess([], 0, body, b"")

            with patch.dict(os.environ, {"DEMO_OBSERVABILITY_TOKEN_FILE": str(secrets / "observability_token")}):
                with patch("demo_artifacts.compose_command", side_effect=compose_result):
                    with patch("demo_artifacts.urllib.request.OpenerDirector.open", return_value=FakeResponse(b'{"token":"sample-token"}')):
                        collect("demo-test", output, secrets)

            expected_files = {
                "README.txt",
                "compose-status.txt",
                "compose-logs.txt",
                "prometheus-up.json",
                "prometheus-orders-latency.json",
                "prometheus-service-info.json",
                "loki-business-logs.json",
                "loki-inventory-logs.json",
                "grafana-health.json",
            }
            self.assertEqual({path.name for path in output.iterdir()}, expected_files | {
                "prometheus-up.request.txt",
                "prometheus-orders-latency.request.txt",
                "prometheus-service-info.request.txt",
                "loki-business-logs.request.txt",
                "loki-inventory-logs.request.txt",
                "grafana-health.request.txt",
                "prometheus-up.status.txt",
                "prometheus-orders-latency.status.txt",
                "prometheus-service-info.status.txt",
                "loki-business-logs.status.txt",
                "loki-inventory-logs.status.txt",
                "grafana-health.status.txt",
            })
            self.assertEqual(os.stat(output).st_mode & 0o777, 0o700)
            for path in output.iterdir():
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
                self.assertNotIn("sample-token", path.read_text(encoding="utf-8"))

    def test_collect_does_not_query_ports_without_owned_observability_gateway(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            secrets = root / "secrets"
            secrets.mkdir(mode=0o700)
            output = root / "artifacts" / "run"
            ps = subprocess.CompletedProcess([], 0, b"[]", b"")
            other = subprocess.CompletedProcess([], 0, b"", b"")

            with patch("demo_artifacts.compose_command", side_effect=[ps, other]):
                with patch("demo_artifacts.urllib.request.OpenerDirector.open") as urlopen:
                    collect("demo-test", output, secrets)

            urlopen.assert_not_called()
            self.assertIn("skipped", (output / "prometheus-up.error.txt").read_text(encoding="utf-8"))
            self.assertIn("skipped", (output / "loki-business-logs.error.txt").read_text(encoding="utf-8"))

    @patch.dict(os.environ, {"RELYTHRA_DEMO_BROWSER": "true"})
    def test_browser_diagnostics_require_owned_web_and_preserve_failure_on_timeout(self):
        investigation_id = "d29ad40c-17b9-44f5-a09a-52b8c059de78"
        with tempfile.TemporaryDirectory() as directory, \
             patch("demo_artifacts.capture_queries"), patch("demo_artifacts.collect_http"), \
             patch("demo_artifacts.capture_compose") as services, \
             patch("demo_artifacts.subprocess.run", side_effect=subprocess.TimeoutExpired("node", 55)) as node:
            root = Path(directory)
            services.return_value = {"api"}
            output = collect("demo-test", root / "missing", root, investigation_id=investigation_id)
            node.assert_not_called()
            self.assertIn("skipped", (output / "slow-sql-failure.error.txt").read_text())
            services.return_value = {"api", "web"}
            output = collect("demo-test", root / "timeout", root, "diagnosis", 29, investigation_id)
            self.assertEqual(node.call_args.args[0], [
                "node", "web/browser/slowSql.ts", str(output), investigation_id, "--failure",
            ])
            self.assertEqual(node.call_args.kwargs["timeout"], 55)
            self.assertIn("failed", (output / "slow-sql-failure.error.txt").read_text())
            self.assertIn("Exit code: 29", (output / "README.txt").read_text())
            self.assertEqual(investigation_id, (output / "investigation-id.txt").read_text())
            collect("demo-test", root / "invalid", root, investigation_id="../../other")
            self.assertEqual(node.call_args.args[0][-2:], ["", "--failure"])

    def test_collect_captures_known_investigation_from_owned_api(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            investigation_id = "d29ad40c-17b9-44f5-a09a-52b8c059de78"
            with patch("demo_artifacts.capture_compose", return_value={"api"}), \
                 patch("demo_artifacts.capture_queries"), \
                 patch("demo_artifacts.collect_http") as capture:
                output = collect("demo-test", root / "out", root, investigation_id=investigation_id)
            self.assertEqual(investigation_id, (output / "investigation-id.txt").read_text())
            urls = [call.args[0] for call in capture.call_args_list]
            self.assertEqual(urls, [
                f"http://127.0.0.1:28080/api/v1/investigations/{investigation_id}",
                f"http://127.0.0.1:28080/api/v1/investigations/{investigation_id}/timeline?limit=100",
            ])

    def test_investigation_capture_rejects_invalid_id_and_skips_unowned_api(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("demo_artifacts.capture_compose", return_value=set()), \
                 patch("demo_artifacts.capture_queries"), \
                 patch("demo_artifacts.collect_http") as capture:
                output = collect("demo-test", root / "out", root, investigation_id="../../other")
            capture.assert_not_called()
            self.assertIn("invalid", (output / "investigation.error.txt").read_text())

            with patch("demo_artifacts.capture_compose", return_value=set()), \
                 patch("demo_artifacts.capture_queries"), \
                 patch("demo_artifacts.collect_http") as capture:
                output = collect("demo-test", root / "out2", root, investigation_id="d29ad40c-17b9-44f5-a09a-52b8c059de78")
            capture.assert_not_called()
            self.assertIn("not running", (output / "investigation.error.txt").read_text())
            self.assertEqual((output / "investigation-id.txt").read_text(), "d29ad40c-17b9-44f5-a09a-52b8c059de78")

    def test_smoke_failure_saves_redacted_bundle_and_preserves_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            marker = root / "cleanup-ran"
            fake_docker = fake_bin / "docker"
            fake_docker.write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  *' config --format json'*) exit 17 ;;\n"
                "  *' ps --all --format json'*) printf '[]\\n' ;;\n"
                "  *' logs --no-color'*) token=\"$(cat \"$DEMO_OBSERVABILITY_TOKEN_FILE\")\"; "
                f"printf '%s' \"$token\" > '{marker}.token'; printf 'Authorization: Bearer %s\\n' \"$token\" ;;\n"
                f"  *' down --volumes --remove-orphans'*) touch '{marker}' ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o700)
            fake_git = fake_bin / "git"
            fake_git.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = rev-parse ]; then printf '%040d\\n' 0; fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_git.chmod(0o700)
            environment = os.environ.copy()
            environment.update(
                {
                    "PATH": f"{fake_bin}:{environment['PATH']}",
                    "TMPDIR": str(root),
                    "RELYTHRA_DEMO_ARTIFACT_DIR": str(root / "artifacts"),
                }
            )

            result = subprocess.run(
                ["bash", str(ROOT / "scripts/demo-smoke.sh")],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

            self.assertEqual(result.returncode, 17, result.stderr)
            self.assertTrue(marker.exists(), "Compose cleanup must run after a smoke failure")
            bundle_dirs = list((root / "artifacts").iterdir())
            self.assertEqual(len(bundle_dirs), 1)
            readme = (bundle_dirs[0] / "README.txt").read_text(encoding="utf-8")
            self.assertIn("Failed stage: render and verify Compose configuration", readme)
            self.assertIn("Exit code: 17", readme)
            logs = (bundle_dirs[0] / "compose-logs.txt").read_text(encoding="utf-8")
            token = Path(f"{marker}.token").read_text(encoding="utf-8")
            self.assertNotIn(token, logs)
            self.assertNotIn("compose.json", {path.name for path in bundle_dirs[0].iterdir()})
            self.assertFalse(list(root.glob("relythra-demo-smoke.*")), "temporary secrets must be removed")


if __name__ == "__main__":
    unittest.main()


class DemoGitHubEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.commit_sha = "e1de05132b2783f7a76e49ed8cb6f35c98077133"
        self.event = {
            "id": "deployment-event-id",
            "commit_sha": self.commit_sha,
            "service_id": "inventory-id",
        }
        self.item = {
            "id": "github-evidence-id",
            "investigation_id": "demo-investigation",
            "source_type": "GITHUB",
            "entity_type": "SERVICE",
            "entity_id": "inventory-id",
            "completeness": "PARTIAL",
            "query_parameters": {
                "commit_sha": self.commit_sha,
                "deployment_event_id": self.event["id"],
                "response_sha256": "a" * 64,
                "diff_sha256": "b" * 64,
                "time_basis": "commit_author_time",
            },
            "raw_reference": f"{GITHUB_DEMO_ENDPOINT}/repos/{GITHUB_DEMO_REPOSITORY}/commits/{self.commit_sha}",
            "value_summary": {
                "message": {"trust": "untrusted_data", "source": "github", "content": "test demo assertions"},
                "changed_files": [{"filename": "go.mod", "status": "modified"}],
                "omitted_files": [],
                "pull_requests": [{"number": 1, "reference": f"{GITHUB_DEMO_ENDPOINT}/repos/{GITHUB_DEMO_REPOSITORY}/commits/{self.commit_sha}/pulls"}],
                "dependency_files": [{
                    "path": "go.mod",
                    "reference": f"{GITHUB_DEMO_ENDPOINT}/repos/{GITHUB_DEMO_REPOSITORY}/contents/go.mod?ref={self.commit_sha}",
                    "content": {"trust": "untrusted_data", "source": "github", "content": "module github.com/Weiki886/relythra"},
                }],
                "diff": {"trust": "untrusted_data", "source": "github", "content": "diff --git a/go.mod b/go.mod"},
                "warnings": [],
                "partial": False,
                "truncated": False,
                "missing_pull_request": False,
                "pull_requests_truncated": False,
            },
        }

    def verify(self):
        return assert_github_evidence_timeline(
            {"investigation_id": "demo-investigation", "items": [self.item]},
            "demo-investigation", "inventory-id", self.event, GITHUB_DEMO_REPOSITORY,
        )

    def test_mapping_is_scoped_to_fixed_repository_and_controlled_read_only_fixture(self):
        mapping = github_mapping_payload("project-id", "inventory-id")
        self.assertEqual(mapping, {
            "project_id": "project-id", "service_id": "inventory-id", "environment": "demo",
            "source_type": "GITHUB",
            "public_settings": {"endpoint": GITHUB_DEMO_ENDPOINT, "repository": GITHUB_DEMO_REPOSITORY},
            "template_ids": ["github.commits.v1", "github.pull_requests.v1", "github.diff.v1"],
        })

    def test_accepts_github_evidence_bound_to_the_deployed_commit(self):
        self.assertEqual(self.verify()["id"], "github-evidence-id")

    def test_accepts_file_patch_when_non_text_aggregate_diff_is_omitted(self):
        item = copy.deepcopy(self.item)
        item["value_summary"]["diff"] = None
        item["value_summary"]["changed_files"][0]["patch"] = {
            "trust": "untrusted_data", "source": "github", "content": "@@ -1 +1 @@\n-old\n+new",
        }
        self.assertEqual(assert_github_evidence_timeline(
            {"investigation_id": "demo-investigation", "items": [item]},
            "demo-investigation", "inventory-id", self.event, GITHUB_DEMO_REPOSITORY,
        )["id"], "github-evidence-id")

    def test_rejects_wrong_deployment_sha_scope_and_unsafe_or_missing_code_evidence(self):
        mutations = [
            lambda item: item["query_parameters"].update(commit_sha="0" * 40),
            lambda item: item["query_parameters"].update(deployment_event_id="another-event"),
            lambda item: item.update(entity_id="orders-id"),
            lambda item: item.update(investigation_id="another-investigation"),
            lambda item: item.update(source_type="PROMETHEUS"),
            lambda item: item.update(raw_reference=f"https://github.com/{GITHUB_DEMO_REPOSITORY}/commit/{self.commit_sha}"),
            lambda item: item.update(raw_reference=f"{GITHUB_DEMO_ENDPOINT.replace('http://', 'http://user:secret@')}/repos/{GITHUB_DEMO_REPOSITORY}/commits/{self.commit_sha}"),
            lambda item: item.update(raw_reference=f"{GITHUB_DEMO_ENDPOINT}/repos/{GITHUB_DEMO_REPOSITORY}/commits/{'0' * 40}"),
            lambda item: item["value_summary"].update(changed_files=[]),
            lambda item: (item["value_summary"].update(diff=None), item["value_summary"]["changed_files"][0].update(patch=None)),
            lambda item: item["value_summary"]["message"].update(trust="trusted"),
            lambda item: item["value_summary"].update(pull_requests=[]),
        ]
        for mutate in mutations:
            item = copy.deepcopy(self.item)
            mutate(item)
            with self.subTest(item=item), self.assertRaises(AssertionError):
                assert_github_evidence_timeline(
                    {"investigation_id": "demo-investigation", "items": [item]},
                    "demo-investigation", "inventory-id", self.event, GITHUB_DEMO_REPOSITORY,
                )

    def test_github_mode_reads_and_verifies_the_persisted_evidence_deep_link(self):
        smoke = importlib.util.spec_from_file_location("demo_github_smoke_assert", ROOT / "scripts/demo-assert.py")
        module = importlib.util.module_from_spec(smoke)
        smoke.loader.exec_module(module)
        timeline = {"investigation_id": "demo-investigation", "items": [self.item]}
        detail = dict(self.item)
        responses = {
            f"/api/v1/investigations/demo-investigation/timeline?source_type=GITHUB&limit=100":
                (200, json.dumps({"data": timeline}).encode()),
            "/api/v1/evidence/github-evidence-id": (200, json.dumps({"data": detail}).encode()),
        }
        with tempfile.TemporaryDirectory() as directory:
            event_path = Path(directory) / "deployment.json"
            event_path.write_text(json.dumps(self.event), encoding="utf-8")
            with patch.object(module, "http", side_effect=lambda port, path: responses[path]) as request, \
                 patch("builtins.print"):
                module.github_evidence("demo-investigation", "inventory-id", str(event_path))
            self.assertEqual(request.call_count, 2)
            self.assertEqual(request.call_args_list[0].args, (
                28080, "/api/v1/investigations/demo-investigation/timeline?source_type=GITHUB&limit=100",
            ))
