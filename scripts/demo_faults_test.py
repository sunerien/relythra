import unittest
from unittest.mock import Mock

import demo_faults as faults


class FaultsTest(unittest.TestCase):
    def test_refuse_external_target(self):
        for env in ({"DOCKER_HOST": "tcp://remote"}, {"DEMO_ENVIRONMENT": "production"},
                    {"COMPOSE_PROFILES": "shared"}, {"RELYTHRA_ENVIRONMENT": "prod"}):
            with self.subTest(env=env), self.assertRaises(RuntimeError):
                faults.guard(env, "unix:///var/run/docker.sock")
        with self.assertRaises(RuntimeError):
            faults.guard({}, "ssh://remote")

    def test_unhealthy_baseline_prevents_fault(self):
        deploy = Mock(side_effect=RuntimeError("unhealthy"))
        with self.assertRaisesRegex(RuntimeError, "unhealthy"):
            faults.cycle(deploy)
        self.assertEqual(deploy.call_count, 1)

    def test_timeout_rolls_back_and_propagates(self):
        deploy = Mock(side_effect=[None, TimeoutError(), None])
        with self.assertRaises(TimeoutError):
            faults.cycle(deploy)
        self.assertEqual([call.args[0] for call in deploy.call_args_list],
                         ["baseline", "fault", "recovery"])

    def test_recovery_failure_is_fatal(self):
        deploy = Mock(side_effect=[None, None, RuntimeError("slow")])
        with self.assertRaisesRegex(RuntimeError, "slow"):
            faults.cycle(deploy)

    def test_each_signal_must_match_the_release(self):
        healthy = dict(statuses=[200] * 3, metric_count=3, config_errors=0,
                       http_ms=[1] * 3, delay_ms=[], sql_total_ms=5, before=0, working_set=1)
        samples = {
            None: healthy,
            "memory-growth": dict(healthy, working_set=32 * faults.MIB),
            "slow-sql": dict(healthy, http_ms=[202] * 3, delay_ms=[200] * 3, sql_total_ms=603),
            "invalid-config": dict(healthy, statuses=[503] * 3, config_errors=3),
        }
        for scenario, sample in samples.items():
            faults.verify(sample, scenario)
            for other in samples:
                if other != scenario:
                    with self.subTest(scenario=scenario, other=other), self.assertRaises(RuntimeError):
                        faults.verify(sample, other)
        for change in (dict(config_errors=0), dict(metric_count=2)):
            with self.assertRaises(RuntimeError):
                faults.verify(dict(samples["invalid-config"], **change), "invalid-config")
        with self.assertRaises(RuntimeError):
            faults.verify(dict(samples["slow-sql"], delay_ms=[]), "slow-sql")

    def test_release_diff_and_case_identity(self):
        for index, key in enumerate(("DEMO_ENABLE_FAULTS", "DEMO_MEMORY_GROWTH_ENABLED", "DEMO_STOCK_TIMEOUT")):
            name = faults.CASES[index]
            trial = faults.Trial(None, name, {})
            self.assertEqual(trial.report["case"], "inventory-" + name)
            self.assertEqual(trial.fault, f"release-10{index + 1}")
            diff = trial.report["diff"]
            for sign in "+-":
                self.assertEqual([line.split("=")[0] for line in diff if line.startswith(sign + "DEMO_")],
                                 [sign + "DEMO_RELEASE", sign + key])
