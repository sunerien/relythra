"""Adversarial inputs for the disposable deployment-to-report smoke."""
import unittest

from demo_drill import check_limits
from demo_drill_assertions import MIB, check_growth


class DrillTests(unittest.TestCase):
    def test_target_and_control_are_required_on_the_worker_grid(self):
        def points(*values):
            return [{"timestamp": f"2026-11-05T12:0{2 * i}:00Z", "value": v * MIB}
                    for i, v in enumerate(values)]
        good = points(10, 26, 41)
        stable = points(11, 12, 10)
        start = "2026-11-05T12:05:00Z"
        self.assertEqual(check_growth(good, stable, start)["delta_bytes"], 31 * MIB)
        for target, peer in [(stable, good), (good, good), (good[1:], stable), (good, stable[:-1]),
                             (points(10, 10, 48), stable), (points(10, 34, 33), stable),
                             (good, points(8, 9, 21)), (points(10, 23, float("inf")), stable),
                             (good, [stable[0], stable[0], stable[2]])]:
            with self.subTest(target=target, peer=peer), self.assertRaises(AssertionError):
                check_growth(target, peer, start)
        with self.assertRaises(AssertionError):
            check_growth(good, stable, "2026-11-05T12:05:01Z")

    def test_rejects_host_scope_and_unbounded_replicas(self):
        good = dict(cgroup="private", mem_limit="268435456", memswap_limit="268435456",
                    pids_limit=128, cpus=0.5, networks={"business": {}, "telemetry": {}})
        check_limits(good)
        for patch in [dict(cgroup="host"), dict(mem_limit="0"), dict(memswap_limit="0"),
                      dict(ports=[{}]), dict(privileged=True), dict(cpus=5), dict(pids_limit=-1),
                      dict(networks={"default": {}}), dict(volumes=[dict(type="bind", source="/")])]:
            with self.subTest(patch=patch), self.assertRaises(AssertionError):
                check_limits({**good, **patch})

    def test_receipt_rejects_secrets_and_untyped_fields(self):
        from demo_drill import encode_receipt
        for payload in [{"bad": "local-private-value"}, {"authorization": "Bearer something"},
                        {"nested": {"secret": "something"}}, {"key": "https://private.invalid"}]:
            with self.subTest(keys=list(payload)), self.assertRaises(AssertionError):
                encode_receipt(payload, ["local-private-value"])
        self.assertEqual(encode_receipt({"ok": True}, []), '{\n  "ok": true\n}\n')

    def test_rejects_unexpected_injection_configuration(self):
        from demo_drill import release_config
        for version, enabled in [("release-100", "false"), ("release-102", "true")]:
            with self.subTest(version=version):
                self.assertEqual(release_config(version), [
                    "DEMO_RELEASE=" + version, "DEMO_ENABLE_FAULTS=false",
                    "DEMO_MEMORY_GROWTH_ENABLED=" + enabled, "DEMO_STOCK_TIMEOUT=2s",
                ])
        with self.assertRaises(AssertionError):
            release_config("release-101")

    def test_must_cite_measured_evidence_without_inventing_a_cause(self):
        from demo_drill_assertions import check_report
        service = "00000000-0000-4000-8000-000000000001"
        key = "00000000-0000-4000-8000-000000000002"
        other = "00000000-0000-4000-8000-000000000003"
        proof = dict(confidence="LOW", support_evidence_ids=[key], assessments=[
            dict(obligation_id="same_container_memory_growth", status="satisfied", evidence_ids=[key]),
        ])
        item = dict(entity_type="SERVICE", entity_id=service, fault_type="CONTAINER_MEMORY_GROWTH_SIGNAL",
                    rule_id="container-memory-growth-trend.v1", confidence="LOW", proof=proof,
                    missing_requirements=["memory_leak_causality_unproven"], hypothesis=dict(trigger_change="unknown"))
        report = dict(status="CANDIDATES_FOUND", analysis_status="CANDIDATES_FOUND", candidates=[item],
                      investigation_id=other, input_evidence=[dict(evidence_id=key)], evidence_truncated=False)
        check_report(report, other, service, {key}, key)
        for patch in [dict(entity_id=other), dict(confidence="HIGH"),
                      dict(hypothesis=dict(trigger_change="deployment")), dict(missing_requirements=[]),
                      dict(proof=dict(proof, support_evidence_ids=[other])),
                      dict(proof=dict(proof, assessments=[dict(proof["assessments"][0], status="missing")])),
                      dict(proof=dict(proof, assessments=[dict(proof["assessments"][0], evidence_ids=[other])]))]:
            with self.subTest(patch=patch), self.assertRaises(AssertionError):
                check_report(dict(report, candidates=[dict(item, **patch)]), other, service, {key}, key)
        for patch in [dict(input_evidence=[]), dict(evidence_truncated=True), dict(status="INCONCLUSIVE")]:
            with self.subTest(patch=patch), self.assertRaises(AssertionError):
                check_report(dict(report, **patch), other, service, {key}, key)

    def test_grid_requires_both_healthy_releases_and_timed_injections(self):
        from demo_drill_assertions import check_memory
        def series(container, values, **tags):
            return dict(labels=dict(container=container, **tags), samples=[
                dict(timestamp=f"2026-11-05T12:0{2*i}:00Z", value=v) for i, v in enumerate(values)])
        a, b = "target", "peer"
        memory = [series(a, [10*MIB, 26*MIB, 41*MIB]), series(b, [10*MIB]*3)]
        ready = [series(b, [1]*3, release="release-100"), series(a, [1]*3, release="release-102")]
        phases = [dict(at=f"2026-11-05T12:0{minute}:00Z", finished=f"2026-11-05T12:0{minute}:02Z")
                  for minute in [1, 3]]
        def check(m=memory, r=ready, p=phases):
            return check_memory(m, r, a, b, "2026-11-05T12:05:00Z", p)
        self.assertEqual(check()["delta_bytes"], 31*MIB)
        for patch in [dict(m=memory[:1]), dict(m=[memory[0]]*2), dict(r=ready+[ready[0]]),
                      dict(r=[ready[0], series(a, [1, 0, 1], release="release-102")]),
                      dict(r=[ready[0], series(a, [1]*3, release="release-100")]),
                      dict(p=phases[::-1]), dict(p=[phases[0], dict(phases[1], finished="2026-11-05T12:04:10Z")])]:
            with self.subTest(patch=patch), self.assertRaises(AssertionError):
                check(**patch)

    def test_cleanup_owns_only_the_preflighted_project_and_keeps_volumes_between_rounds(self):
        from demo_drill import execute
        from unittest.mock import Mock, call
        drill = Mock()
        drill.prepare.side_effect = AssertionError("project in use")
        with self.assertRaisesRegex(AssertionError, "project in use"):
            execute(drill, "clean")
        drill.compose.assert_not_called()
        drill.prepare.side_effect = None
        drill.resources.side_effect = [("one", "net", "pg"), ("", "", "pg"), ("", "", "")]
        drill.exercise.side_effect = [None, AssertionError("control drift")]
        with self.assertRaisesRegex(AssertionError, "control drift"):
            execute(drill, "persistent")
        self.assertEqual(drill.exercise.call_args_list, [call("persistent-first"), call("existing-volume")])
        self.assertEqual(drill.compose.call_args_list, [
            call("stop", "prometheus-store", timeout=60),
            call("down", timeout=180), call("down", "--volumes", "--rmi", "local", timeout=180)])
        self.assertTrue(drill.cleaned)
        drill.exercise.side_effect = None
        drill.resources.side_effect = [("", "", "pg")]
        with self.assertRaisesRegex(AssertionError, "cleanup"):
            execute(drill, "clean")

    def test_recreated_or_restarted_target_cannot_supply_the_ending_sample(self):
        from demo_drill_assertions import check_continuity
        current = dict(container="target", started_at="2026-10-12T10:00:00Z",
                       version="release-102", binary="demo", image_id="sha256:"+"b"*64, configuration="active")
        deployment = dict(current, rollout_start="2026-10-12T09:59:56Z", rollout_end="2026-10-12T10:00:06Z")
        check_continuity(deployment, current)
        for patch in [dict(container="next"), dict(started_at="2026-10-12T10:02:00Z"),
                      dict(binary="other"), dict(image_id="different"), dict(configuration="other")]:
            with self.subTest(patch=patch), self.assertRaises(AssertionError):
                check_continuity(deployment, dict(current, **patch))

    def test_an_earlier_rollout_of_the_same_version_cannot_replace_todays_evidence(self):
        from demo_drill_assertions import check_deployment
        rollout = dict(id="second", version="release-102", release_id="v2",
                       rollout_start="2026-10-12T09:59:56Z", rollout_end="2026-10-12T10:00:06Z")
        details = dict(source_system="manual", source_consistency="UNVERIFIED", source_conflicts=[],
                       status="SUCCEEDED", environment="demo", version="release-102", release_id="v2",
                       project_id="demo", commit_sha="a" * 40)
        item = dict(source_type="DEPLOYMENT", completeness="PARTIAL", value_summary=details,
                    query_parameters={"deployment_event_id": "second"}, observed_start=rollout["rollout_start"],
                    observed_end=rollout["rollout_end"])
        earlier = dict(item, query_parameters={"deployment_event_id": "first"})
        self.assertEqual(check_deployment([earlier, item], rollout, "a"*40, "demo"), item)
        for wrong in [earlier, dict(item, observed_start="2026-10-12T09:40:00Z"),
                      dict(item, value_summary=dict(details, source_conflicts=["commit_sha"])),
                      dict(item, value_summary=dict(details, commit_sha="c"*40))]:
            with self.subTest(wrong=wrong), self.assertRaises(AssertionError):
                check_deployment([wrong], rollout, "a"*40, "demo")

    def test_drill_expectations_are_outside_application_build_contexts(self):
        from demo_drill import ROOT
        backend = set((ROOT / ".dockerignore").read_text().splitlines())
        self.assertTrue({"scripts/demo_drill*.py", "test/evaluation", "web/browser/drill.ts",
                         "deploy/demo/drills", "deploy/compose/diagnosis.yaml"} <= backend)
        self.assertIn("browser/drill.ts", (ROOT / "web/.dockerignore").read_text().splitlines())

    def test_previous_point_must_survive_without_extending_retired_series(self):
        from demo_drill import Drill, ROOT
        from unittest.mock import Mock
        from urllib.parse import parse_qs, urlsplit
        replica = dict(container="abc", version="release-102")
        point = dict(timestamp="2026-11-05T12:04:00Z", value=31*MIB)
        driver = Mock()
        driver.secrets = {"DEMO_OBSERVABILITY_TOKEN_FILE": "not-a-credential"}
        row = dict(metric={**replica, "release": replica["version"], "instance": "inventory:8080"},
                   value=[1, str(point["value"])])
        driver.request.return_value = dict(status="success", data=dict(result=[row]))
        self.assertEqual(Drill.measured(driver, replica, at=point["timestamp"]), point["value"])
        params = parse_qs(urlsplit(driver.request.call_args.args[0]).query)
        self.assertEqual(params["time"], [point["timestamp"]])
        self.assertNotIn("lookback_delta", params)
        self.assertIn("--query.lookback-delta=15s", (ROOT / "deploy/compose/diagnosis.yaml").read_text())
        self.assertNotIn("--query.lookback-delta=15s", (ROOT / "deploy/compose/demo.yaml").read_text())

    def test_incomplete_metric_diagnostic_names_the_template_without_copying_the_warning(self):
        from demo_drill_assertions import READY, metric
        item = dict(source_type="PROMETHEUS", completeness="PARTIAL",
                    value_summary=dict(warnings=["private-warning"], series=[]),
                    query_parameters=dict(template_id=READY, step="2m0s"))
        with self.assertRaises(AssertionError) as caught:
            metric([item], READY)
        self.assertIn(READY, str(caught.exception))
        self.assertNotIn("private-warning", str(caught.exception))
