"""Evaluator only. Exercise versioned inventory releases on a private loopback."""
import argparse
from datetime import datetime, timezone
import difflib
import hashlib
import html
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "test/evaluation/faults"
CASES = ("slow-sql", "memory-growth", "invalid-config")
MIB = 1024 ** 2
DELAY = "internal/demo/queries/delay.sql"


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(*args, timeout=20, env=None):
    # Never echo process output, environment or connection strings on failure.
    result = subprocess.run(args, cwd=ROOT, env=env, text=True, capture_output=True, timeout=timeout)
    require(result.returncode == 0, f"{args[0]} {args[1]} failed ({result.returncode})")
    return result.stdout.strip()


def guard(env, endpoint):
    require(endpoint.startswith("unix://") and not env.get("DOCKER_HOST"), "local Docker context required")
    require(env.get("COMPOSE_PROFILES", "evaluation") == "evaluation"
            and env.get("DEMO_ENVIRONMENT", "demo") == "demo"
            and env.get("DEMO_ENV", "demo") == "demo"
            and env.get("RELYTHRA_ENV", "test") == "test"
            and env.get("RELYTHRA_ENVIRONMENT", "test") == "test", "evaluation profile only")


def cycle(deploy):
    deploy("baseline")
    try:
        deploy("fault")
    finally:
        deploy("recovery")


def verify(sample, scenario):
    slow = scenario == "slow-sql"
    invalid = scenario == "invalid-config"
    status = 503 if invalid else 200
    require(sample["statuses"] == [status] * 3 and sample["metric_count"] == 3, "unexpected HTTP status")
    require(sample["config_errors"] == (3 if invalid else 0), "configuration signal mismatch")
    if slow:
        require(min(sample["http_ms"]) >= 180 and len(sample["delay_ms"]) == 3
                and min(sample["delay_ms"]) >= 180 and sample["sql_total_ms"] >= 540,
                "missing slow query or HTTP delay")
    else:
        require(max(sample["http_ms"]) < 150 and not sample["delay_ms"]
                and sample["sql_total_ms"] < 150, "unexpected query or request latency")
    if scenario == "memory-growth":
        require(sample["working_set"] - sample["before"] >= 16 * MIB, "working set did not grow")
    else:
        require(sample["working_set"] - sample["before"] < 16 * MIB, "unexpected memory growth")


class Trial:
    def __init__(self, directory, scenario, build):
        self.directory = directory
        self.scenario = scenario
        self.project = "relythra-eval-" + secrets.token_hex(8)
        case = json.loads((FIXTURE.parent / "cases" / ("inventory-" + scenario) / "v1.json").read_text())
        self.baseline, self.fault = case["baseline_version"], case["fault_version"]
        self.release = self.baseline
        self.report = dict(build, project=self.project, case=case["case_id"], version=case["version"],
                           started=now(), randomize_order=False, requests=3, phases=[], passed=False)
        self.files = {}
        for release in (self.baseline, self.fault):
            require(release in ("release-100", "release-101", "release-102", "release-103"), "unknown release")
            self.files[release] = (FIXTURE / (release + ".env")).read_text()
        require(case["environment"] == "demo" and case["service"] == "inventory"
                and self.baseline == "release-100" and self.fault != self.baseline, "invalid evaluation target")
        for release, raw in self.files.items():
            lines = raw.splitlines()
            require(len(lines) == 4 and lines[0] == "DEMO_RELEASE=" + release
                    and lines[1] in ("DEMO_ENABLE_FAULTS=true", "DEMO_ENABLE_FAULTS=false")
                    and lines[2] in ("DEMO_MEMORY_GROWTH_ENABLED=true", "DEMO_MEMORY_GROWTH_ENABLED=false")
                    and lines[3] in ("DEMO_STOCK_TIMEOUT=2s", "DEMO_STOCK_TIMEOUT=invalid"),
                    "unexpected release data")
        self.report["diff"] = list(difflib.unified_diff(
            self.files[self.baseline].splitlines(), self.files[self.fault].splitlines(),
            self.baseline + ".env", self.fault + ".env", lineterm=""))

    def compose(self, *args):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "FAULT_"))}
        env.update(FAULT_DIR=str(self.directory), FAULT_RELEASE=self.release)
        return command("docker", "compose", "--env-file", "/dev/null", "--profile", "evaluation",
                       "-p", self.project, "-f", FIXTURE / "compose.yaml", *args, env=env, timeout=90)

    def execute(self, *args):
        return command("docker", "exec", self.container, *args)

    def get(self, path):
        return self.execute("wget", "-T", "4", "-qO-", "http://127.0.0.1:8080" + path)

    def memory(self):
        # Same cgroup v2 working-set definition as the Runtime collector.
        return int(self.execute("sh", "-ec", """
            cd /sys/fs/cgroup
            test "$(cat memory.max)" = 268435456
            echo $(( $(cat memory.current) - $(awk '$1=="inactive_file" {print $2}' memory.stat) ))
        """))

    def capture(self, sample):
        metrics = self.get("/metrics").splitlines()
        status = 503 if self.release == self.fault and self.scenario == "invalid-config" else 200
        count = 'demo_http_requests_total{service="inventory",route="/stock",status="%s"} ' % status
        sample["metric_count"] = sum(int(line.split()[-1]) for line in metrics if line.startswith(count))
        sample["sql_total_ms"] = 1000 * float(next(line.split()[-1] for line in metrics
                                                   if line.startswith("db_client_query_duration_seconds_sum{")))
        sample["working_set"] = self.memory()
        rows = [json.loads(line) for line in command("docker", "logs", self.container).splitlines()]
        require(all(row["release"] == self.release and row["service"] == "inventory"
                    and row["env"] == "demo" for row in rows), "unexpected log identity")
        requests = [r for r in rows if r.get("route") == "/stock"]
        sample.update(statuses=[r["status"] for r in requests], http_ms=[r["duration_ms"] for r in requests],
                      config_errors=sum(r["msg"] == "configuration error: invalid value for key DEMO_STOCK_TIMEOUT"
                                        for r in rows),
                      delay_ms=[r["duration_ms"] for r in rows if r["msg"] == "slow query observed"
                                and r["success"] and r["query_sha256"] == self.report["query_sha256"]])

    def probe(self, sample, scenario):
        sample.update(traffic_start=now(), before=self.memory())
        try:
            if scenario == "memory-growth":
                sample["retained_bytes"] = []
                for n in range(1, 9):
                    data = self.execute("wget", "-T", "4", "-qO-", "--post-data=",
                                        "http://127.0.0.1:8080/internal/test/memory-growth")
                    sample["retained_bytes"].append(json.loads(data)["retained_bytes"])
                    require(sample["retained_bytes"][-1] == n * 4 * MIB, "unexpected retention")
            for _ in range(3):
                if scenario == "invalid-config":
                    self.execute("sh", "-ec", "! wget -T 4 -qO- http://127.0.0.1:8080/stock")
                else:
                    response = json.loads(self.get("/stock"))
                    require(response["available"] == 42 and response["release"] == self.release, "seed mismatch")
            self.get("/health/ready")
        finally:
            sample["traffic_end"] = now()
            self.capture(sample)
        verify(sample, scenario)
        if scenario == "memory-growth":
            sample["restart"] = now()
            self.compose("restart", "--timeout", "5", "inventory")
            self.compose("up", "-d", "--wait", "--wait-timeout", "30", "--no-recreate", "inventory")
            self.get("/health/ready")
            sample["after_restart"] = self.memory()
            require(sample["working_set"] - sample["after_restart"] >= 16 * MIB, "restart did not free memory")

    def deploy(self, phase):
        self.release = self.fault if phase == "fault" else self.baseline
        sample = dict(phase=phase, release=self.release, deploy_start=now(),
                      sha256=digest(self.files[self.release].encode()), passed=False)
        self.report["phases"].append(sample)
        try:
            self.compose("up", "-d", "--wait", "--wait-timeout", "45",
                         "--no-deps", "--force-recreate", "inventory")
            self.container = self.compose("ps", "-q", "inventory")
            sample.update(container=self.container, ready=now())
            applied = self.execute("sh", "-ec", """
                echo DEMO_RELEASE="$DEMO_RELEASE"
                echo DEMO_ENABLE_FAULTS="$DEMO_ENABLE_FAULTS"
                echo DEMO_MEMORY_GROWTH_ENABLED="$DEMO_MEMORY_GROWTH_ENABLED"
                echo DEMO_STOCK_TIMEOUT="$DEMO_STOCK_TIMEOUT"
            """)
            require(applied + "\n" == self.files[self.release] and applied.splitlines()[0] == "DEMO_RELEASE=" + self.release,
                    "deployed configuration differs from release")
            require(self.execute("sha256sum", "/inventory").split()[0] == self.report["binary_sha256"],
                    "unexpected inventory build")
            self.probe(sample, self.scenario if phase == "fault" else None)
            if phase == "recovery" and self.scenario == "memory-growth":
                peak = self.report["phases"][1].get("working_set")
                if peak is not None and self.report["phases"][1]["passed"]:
                    require(peak - sample["working_set"] >= 16 * MIB, "retained memory after rollback")
            sample["passed"] = True
        except Exception as exc:
            sample["error"] = type(exc).__name__
            raise
        finally:
            sample["end"] = now()

    def preflight(self):
        services = json.loads(self.compose("config", "--format", "json"))["services"]
        require(set(services) == {"inventory", "db"}, "unexpected service")
        for name, network in (("db", "none"), ("inventory", "service:db")):
            service = services[name]
            require(service["profiles"] == ["evaluation"] and service["network_mode"] == network
                    and not service.get("ports") and service["read_only"]
                    and not service.get("privileged") and service["cap_drop"] == ["ALL"]
                    and float(service["cpus"]) == 0.5 and int(service["mem_limit"]) == 256 * MIB
                    and service["pids_limit"] == 64, "unsafe evaluation service")
            allowed = {self.directory / "reader", self.directory / "inventory"}
            if name == "db":
                allowed = {self.directory / "reader", self.directory / "owner",
                           ROOT / "deploy/demo/postgres/001-demo.sh"}
            require(all(m["type"] == "bind" and m["read_only"] and Path(m["source"]) in allowed
                        for m in service["volumes"]), "unexpected host mount")

    def run(self):
        self.preflight()
        print("Project:", self.project, flush=True)
        try:
            self.compose("up", "-d", "--wait", "--wait-timeout", "45", "db")
            # Inventory shares the database loopback, so even localhost must authenticate.
            auth = self.compose("exec", "-T", "db", "psql", "-U", "demo_owner", "-d", "demo", "-Atc",
                                "SELECT bool_and(auth_method = 'scram-sha-256') "
                                "FROM pg_hba_file_rules WHERE type LIKE 'host%'")
            require(auth == "t", "database host authentication is not isolated")
            self.report["db_auth"] = "scram-sha-256"
            self.report["db_ready"] = now()
            cycle(self.deploy)
        finally:
            self.report["cleanup_start"] = now()
            self.compose("down", "--timeout", "5")
            require(not self.compose("ps", "--all", "-q"), "project cleanup incomplete")
            self.report["cleaned"] = now()
        self.report["passed"] = True

def prepare(directory):
    require(not command("git", "status", "--porcelain", "--", "cmd/demo-inventory", "internal", "go.mod",
                        "go.sum", "deploy/demo/postgres", "test/evaluation", "scripts/demo_faults.py"),
            "commit fixture and binary inputs before recording release evidence")
    for name in ("owner", "reader"):
        path = directory / name
        path.write_text(secrets.token_hex(32))
        path.chmod(0o444)
    binary = directory / "inventory"
    command("go", "build", "-trimpath", "-o", binary, "./cmd/demo-inventory", timeout=300,
            env=dict(os.environ, CGO_ENABLED="0", GOOS="linux"))
    binary.chmod(0o555)
    return dict(commit=command("git", "rev-parse", "HEAD"), binary_sha256=digest(binary.read_bytes()),
                query_sha256=digest((DELAY + "\n").encode() + (ROOT / DELAY).read_bytes()),
                image=next(line.split()[1] for line in (FIXTURE / "compose.yaml").read_text().splitlines()
                           if line.strip().startswith("image:")),
                limits=dict(cpu=0.5, memory_mib=256, pgdata_mib=192, log_mib=2, pids=64))


def screenshot(path, report):
    chrome = shutil.which("google-chrome") or "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    rows = []
    for p in report["phases"]:
        def cell(value):
            return "<td>" + html.escape(str(value)) + "</td>"

        cells = [p["phase"], p["release"], "PASS" if p["passed"] else "FAIL",
                 ", ".join(map(str, p.get("statuses", []))) or "-",
                 format(max(p.get("http_ms") or [0]), ".2f") if p.get("http_ms") else "-",
                 round(p["sql_total_ms"], 2) if "sql_total_ms" in p else "-",
                 " → ".join(str(round(p[k] / MIB, 1)) for k in ("before", "working_set", "after_restart") if k in p),
                 p.get("config_errors", "-")]
        rows.append("<tr>" + "".join(map(cell, cells)) + "</tr>")
    page = path.with_suffix(".html")
    page.write_text("""<!doctype html><meta charset=utf-8><style>
        body{margin:42px;color:#143449;background:#f2f7fa;font:16px system-ui}
        h1{font-size:24px}table{border-collapse:collapse;width:100%;background:white}
        td,th{padding:15px 12px;text-align:left;border-bottom:1px solid #dae4ea;font-variant-numeric:tabular-nums}
        th{background:#164c59;color:white}p{color:#356079}</style>"""
        + f"<h1>Inventory / {html.escape(report['case'])} · round {report['round']}</h1>"
        + f"<p>{report['started']} · {report['commit'][:12]} · {report['project']}</p>"
        + "<table><tr><th>Phase<th>Release<th>Check<th>HTTP<th>Max ms<th>SQL total ms<th>Working set MiB<th>Config errors</tr>"
        + "".join(rows) + "</table><p>SQL includes readiness probes. Working set includes the restart sample when present.</p>")
    png = path.with_suffix(".png")
    # Only a stalled Chrome launch/render may be repeated. Keep both the
    # profile and any incomplete image outside the uploaded evidence.
    for attempt in range(2):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "observation.png"
            args = [chrome, "--headless", "--no-first-run", "--no-default-browser-check",
                    "--disable-background-networking", "--disable-dev-shm-usage", "--window-size=1180,430",
                    "--user-data-dir=" + str(Path(tmp) / "profile"), "--screenshot=" + str(output), page.as_uri()]
            process = subprocess.Popen(args, cwd=ROOT, start_new_session=True,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                status = process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                # Reap this launch and its helpers before discarding the profile.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                if attempt:
                    raise RuntimeError("observation screenshot timed out twice") from None
                print("Observation screenshot timed out, retrying with a fresh profile", flush=True)
                continue
            require(status == 0 and output.is_file(), "observation screenshot failed")
            data = output.read_bytes()
            require(data.startswith(b"\x89PNG\r\n\x1a\n") and data.endswith(b"\0\0\0\0IEND\xae\x42\x60\x82"),
                    "incomplete observation screenshot")
            png.write_bytes(data)
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=["evaluation"])
    parser.add_argument("--scenario", choices=CASES)
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=1)
    args = parser.parse_args()
    guard(os.environ, command("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"))
    output = Path(tempfile.mkdtemp(prefix="relythra-faults-", dir=os.getenv("RUNNER_TEMP"))).resolve()
    print("Evaluation receipts:", output, flush=True)
    with tempfile.TemporaryDirectory(prefix="relythra-release-") as temporary:
        directory = Path(temporary).resolve()
        build = prepare(directory)
        for number in range(1, args.rounds + 1):
            for scenario in [args.scenario] if args.scenario else CASES:
                trial = Trial(directory, scenario, build)
                trial.report["round"] = number
                path = output / f"{scenario}-{number}.json"
                try:
                    trial.run()
                except Exception as exc:
                    trial.report["error"] = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
                    raise
                finally:
                    path.write_text(json.dumps(trial.report, indent=2) + "\n")
                    screenshot(path, trial.report)
                print("PASS", path.name, flush=True)


if __name__ == "__main__":
    main()
