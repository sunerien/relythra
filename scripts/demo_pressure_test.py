"""Exercise the demo PostgreSQL probe without requiring Linux or a running database."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class DatabasePressureProbeTests(unittest.TestCase):
    def test_optional_pressure_never_replaces_database_health(self):
        script = (Path(__file__).resolve().parents[1] / "deploy/demo/postgres/health.sh").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            volume = root / "volume"
            volume.mkdir()
            probe = (script.replace("/proc/self/cgroup", "./self")
                     .replace("/sys/fs/cgroup", ".").replace("/run/demo-pressure", "./volume"))
            (root / "self").write_text("0::/\n")
            cpu, disk = root / "cpu.pressure", root / "io.pressure"
            cpu.write_text("some avg10=23.45 avg60=0.00\nfull avg10=0.00\n")
            disk.write_text("some avg10=0.00 avg60=1.00\n")
            sample = volume / "sample"

            def run(status=0):
                stub = "pg_isready() { return %d; }\n" % status
                result = subprocess.run(["sh", "-c", stub + probe], cwd=root, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, status, result.stderr)

            run(2)
            self.assertFalse(sample.exists())
            run()
            self.assertRegex(sample.read_text(), r"^\d+ 23\.45 0\.00\n$")
            self.assertEqual(sample.stat().st_mode & 0o777, 0o644)
            self.assertEqual(list(volume.iterdir()), [sample])
            for bad in ("full avg10=2.00\n", "some avg60=0.00\n"):
                disk.write_text(bad)
                run()
                self.assertFalse(sample.exists())
            disk.unlink()
            run()
            self.assertFalse(sample.exists())
            disk.write_text(cpu.read_text())
            (root / "self").write_text("0::/user.slice\n")
            run()
            self.assertFalse(sample.exists())
            (root / "self").write_text("0::/\n")
            volume.rmdir()
            run()
