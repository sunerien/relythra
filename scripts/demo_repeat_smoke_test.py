import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRET_ENV = (
    "RELYTHRA_POSTGRES_PASSWORD_FILE",
    "RELYTHRA_MANAGEMENT_TOKEN_FILE",
    "DEMO_OWNER_PASSWORD_FILE",
    "DEMO_READER_PASSWORD_FILE",
    "DEMO_OBSERVABILITY_TOKEN_FILE",
    "DEMO_GRAFANA_PASSWORD_FILE",
    "DEMO_GRAFANA_WEBHOOK_SECRET_FILE",
)


class DemoRepeatSmokeTests(unittest.TestCase):
    def run_script(self, *arguments, fail_run=0, cleanup_status=0, scenario="all"):
        with tempfile.TemporaryDirectory(prefix="relythra-demo-repeat-test-") as directory:
            root = Path(directory)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            trace_path = root / "trace.jsonl"
            fake_make = bin_dir / "make"
            fake_make.write_text(
                "#!/usr/bin/env python3\n"
                "import hashlib, json, os, sys\n"
                "if sys.argv[1:] != ['demo-smoke']: sys.exit(2)\n"
                "names = " + repr(SECRET_ENV) + "\n"
                "item = {'kind':'make','project':os.getenv('RELYTHRA_DEMO_SMOKE_PROJECT_NAME'),"
                "'secret_dir':os.getenv('RELYTHRA_DEMO_SMOKE_SECRET_DIR'),"
                "'scenario':os.getenv('RELYTHRA_DEMO_SMOKE_SCENARIO'),"
                "'expect_persisted':os.getenv('RELYTHRA_DEMO_SMOKE_EXPECT_PERSISTED'),"
                "'secret_hashes':[hashlib.sha256(open(os.environ[name], 'rb').read()).hexdigest() "
                "for name in names if os.getenv('RELYTHRA_DEMO_SMOKE_REUSE') == 'true' and name in os.environ]}\n"
                "with open(os.environ['TRACE_PATH'], 'a', encoding='utf-8') as trace: "
                "trace.write(json.dumps(item) + '\\n')\n"
                "count = sum(1 for line in open(os.environ['TRACE_PATH']) "
                "if json.loads(line)['kind'] == 'make')\n"
                "if count == int(os.environ['FAIL_RUN']): sys.exit(23)\n",
                encoding="utf-8",
            )
            fake_make.chmod(0o755)
            fake_docker = bin_dir / "docker"
            fake_docker.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "names = " + repr(SECRET_ENV) + "\n"
                "paths = [os.getenv(name) for name in names]\n"
                "item = {'kind':'docker','args':sys.argv[1:],'secret_paths':paths,"
                "'secret_files_exist':[bool(path) and os.path.isfile(path) for path in paths]}\n"
                "with open(os.environ['TRACE_PATH'], 'a', encoding='utf-8') as trace: "
                "trace.write(json.dumps(item) + '\\n')\n"
                "sys.exit(int(os.environ['CLEANUP_STATUS']))\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment.update({
                "PATH": str(bin_dir) + os.pathsep + environment.get("PATH", ""),
                "TRACE_PATH": str(trace_path),
                "TMPDIR": directory,
                "FAIL_RUN": str(fail_run),
                "CLEANUP_STATUS": str(cleanup_status),
                "RELYTHRA_DEMO_SMOKE_SCENARIO": scenario,
                # Initialization must clear any inherited rerun expectation.
                "RELYTHRA_DEMO_SMOKE_EXPECT_PERSISTED": "true",
            })
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/demo-repeat-smoke.sh"), *arguments],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
            records = []
            if trace_path.exists():
                records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
            runs = [item for item in records if item["kind"] == "make"]
            cleanups = [item for item in records if item["kind"] == "docker"]
            for cleanup in cleanups:
                self.assertIn("--volumes", cleanup["args"])
                self.assertTrue(all(cleanup["secret_files_exist"]), cleanup["secret_paths"])
                self.assertFalse(Path(cleanup["secret_paths"][0]).parent.exists())
            self.assertEqual(list(root.glob("relythra-demo-repeat.*")), [], "temporary secrets leaked")
            return result, runs, cleanups

    def assert_persistent_pair(self, runs, cleanup):
        self.assertEqual(len(runs), 2)
        self.assertEqual(runs[0]["project"], runs[1]["project"])
        self.assertRegex(runs[0]["project"], r"^relythra-demo-smoke-reuse-[a-z0-9-]+$")
        self.assertEqual(runs[0]["secret_dir"], runs[1]["secret_dir"])
        self.assertIsNotNone(runs[0]["secret_dir"])
        self.assertEqual(len(runs[0]["secret_hashes"]), len(SECRET_ENV))
        self.assertEqual(runs[0]["secret_hashes"], runs[1]["secret_hashes"])
        self.assertIsNone(runs[0]["expect_persisted"])
        self.assertEqual(runs[1]["expect_persisted"], "true")
        self.assertIn(runs[0]["project"], cleanup["args"])

    def test_repeats_full_demo_on_fresh_and_existing_persistent_volumes(self):
        result, runs, cleanups = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(runs), 3, result.stdout)
        self.assertIsNone(runs[0]["project"])
        self.assertIsNone(runs[0]["secret_dir"])
        self.assertIsNone(runs[0]["expect_persisted"])
        self.assertEqual(len(cleanups), 1)
        self.assert_persistent_pair(runs[1:], cleanups[0])

    def test_persistent_only_runs_initialization_then_existing_volume(self):
        result, runs, cleanups = self.run_script("--persistent-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(cleanups), 1)
        self.assert_persistent_pair(runs, cleanups[0])

    def test_selected_scenario_is_preserved_in_both_persistent_rounds(self):
        for scenario in ("runtime", "slow-sql"):
            with self.subTest(scenario=scenario):
                result, runs, cleanups = self.run_script("--persistent-only", scenario=scenario)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_persistent_pair(runs, cleanups[0])
                self.assertEqual([run["scenario"] for run in runs], [scenario, scenario])

    def test_invalid_scenario_fails_before_creating_resources(self):
        result, runs, cleanups = self.run_script("--persistent-only", scenario="unknown")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(runs, [])
        self.assertEqual(cleanups, [])

    def test_failed_round_stops_and_cleans_resources(self):
        for arguments, count in [((), 3), (("--persistent-only",), 2)]:
            for fail_run in range(1, count + 1):
                with self.subTest(arguments=arguments, fail_run=fail_run):
                    result, runs, cleanups = self.run_script(*arguments, fail_run=fail_run)
                    self.assertEqual(result.returncode, 23, result.stderr)
                    self.assertEqual(len(runs), fail_run)
                    self.assertEqual(len(cleanups), 1)

    def test_cleanup_failure_fails_success_and_preserves_round_failure(self):
        for fail_run, expected_status in [(0, 1), (1, 23)]:
            with self.subTest(fail_run=fail_run):
                result, _, cleanups = self.run_script(
                    "--persistent-only", fail_run=fail_run, cleanup_status=31,
                )
                self.assertEqual(result.returncode, expected_status, result.stderr)
                self.assertEqual(len(cleanups), 1)

    def test_invalid_arguments_fail_before_creating_resources(self):
        for arguments in [("--unknown",), ("--persistent-only", "extra")]:
            with self.subTest(arguments=arguments):
                result, runs, cleanups = self.run_script(*arguments)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("Usage:", result.stderr)
                self.assertEqual(runs, [])
                self.assertEqual(cleanups, [])


if __name__ == "__main__":
    unittest.main()
