import hashlib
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
    def test_cleans_reused_project_after_first_smoke_fails(self):
        with tempfile.TemporaryDirectory(prefix="relythra-demo-repeat-failure-test-") as directory:
            root = Path(directory)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            trace_path = root / "trace.jsonl"
            fake_make = bin_dir / "make"
            fake_make.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "if sys.argv[1:] != ['demo-smoke']: sys.exit(2)\n"
                "item = {'kind':'make'}\n"
                "with open(os.environ['TRACE_PATH'], 'a', encoding='utf-8') as trace: "
                "trace.write(json.dumps(item) + '\\n')\n"
                "sys.exit(23)\n",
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
                "trace.write(json.dumps(item) + '\\n')\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment.update({
                "PATH": str(bin_dir) + os.pathsep + environment.get("PATH", ""),
                "TRACE_PATH": str(trace_path),
                "TMPDIR": directory,
            })

            result = subprocess.run(
                ["bash", str(ROOT / "scripts/demo-repeat-smoke.sh")],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )

            self.assertEqual(result.returncode, 23, result.stderr)
            records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
            cleanups = [item for item in records if item["kind"] == "docker"]
            self.assertEqual(len(cleanups), 1)
            self.assertIn("--volumes", cleanups[0]["args"])
            self.assertTrue(all(cleanups[0]["secret_files_exist"]), cleanups[0]["secret_paths"])
            self.assertFalse(Path(cleanups[0]["secret_paths"][0]).parent.exists())

    def test_repeats_full_demo_on_fresh_and_existing_persistent_volumes(self):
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
                "'expect_persisted':os.getenv('RELYTHRA_DEMO_SMOKE_EXPECT_PERSISTED'),"
                "'secret_hashes':[hashlib.sha256(open(os.environ[name], 'rb').read()).hexdigest() "
                "for name in names if os.getenv('RELYTHRA_DEMO_SMOKE_REUSE') == 'true' and name in os.environ]}\n"
                "with open(os.environ['TRACE_PATH'], 'a', encoding='utf-8') as trace: "
                "trace.write(json.dumps(item) + '\\n')\n"
                "if os.getenv('FAIL_FIRST') == 'true' and sum(1 for line in open(os.environ['TRACE_PATH']) "
                "if json.loads(line)['kind'] == 'make') == 1: sys.exit(23)\n",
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
                "trace.write(json.dumps(item) + '\\n')\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            environment = os.environ.copy()
            environment.update({
                "PATH": str(bin_dir) + os.pathsep + environment.get("PATH", ""),
                "TRACE_PATH": str(trace_path),
                "TMPDIR": directory,
            })

            result = subprocess.run(
                ["bash", str(ROOT / "scripts/demo-repeat-smoke.sh")],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
            runs = [item for item in records if item["kind"] == "make"]
            self.assertEqual(len(runs), 3, result.stdout)
            self.assertIsNone(runs[0]["project"], "first pass must use the standalone fresh-project path")
            self.assertIsNone(runs[0]["secret_dir"], "first pass must own its temporary credentials")
            self.assertIsNone(runs[0]["expect_persisted"])
            self.assertEqual(runs[1]["project"], runs[2]["project"])
            self.assertRegex(runs[1]["project"], r"^relythra-demo-smoke-reuse-[a-z0-9-]+$")
            self.assertEqual(runs[1]["secret_dir"], runs[2]["secret_dir"])
            self.assertIsNotNone(runs[1]["secret_dir"])
            self.assertEqual(len(runs[1]["secret_hashes"]), len(SECRET_ENV))
            self.assertEqual(runs[1]["secret_hashes"], runs[2]["secret_hashes"])
            self.assertNotEqual(runs[0]["secret_hashes"], runs[1]["secret_hashes"])
            self.assertIsNone(runs[1]["expect_persisted"])
            self.assertEqual(runs[2]["expect_persisted"], "true")
            cleanups = [item for item in records if item["kind"] == "docker"]
            self.assertTrue(any(item["args"][0:2] == ["compose", "--env-file"] for item in cleanups))
            volume_teardowns = [item for item in cleanups if "--volumes" in item["args"]]
            self.assertEqual(len(volume_teardowns), 1)
            self.assertIn(runs[1]["project"], volume_teardowns[0]["args"])
            self.assertFalse(Path(runs[1]["secret_dir"]).exists(), "shared temporary secrets must be deleted")


if __name__ == "__main__":
    unittest.main()
