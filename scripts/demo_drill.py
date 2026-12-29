"""Run a real deployment drill on local, disposable Compose resources."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

from demo_artifacts import NoRedirect, redact
from demo_assertions import loki_mapping_payload, prometheus_mapping_payload
from demo_drill_assertions import (BASE, CONFIG_ERRORS, ERROR_RATIO, INVALID, MEMORY, MIB, READY, TARGET,
                                   check_configuration, check_continuity, check_deployment, check_healthy,
                                   check_memory, check_report,
                                   epoch, find, metric, require, uid)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "test/evaluation/faults"
DEMO = ROOT / "deploy/demo"
PEER = "inventory-peer"
LOCAL = "http://127.0.0.1:"
SECRET_FILES = ("RELYTHRA_POSTGRES_PASSWORD_FILE", "RELYTHRA_MANAGEMENT_TOKEN_FILE",
                "DEMO_OWNER_PASSWORD_FILE", "DEMO_READER_PASSWORD_FILE",
                "DEMO_OBSERVABILITY_TOKEN_FILE", "DEMO_GRAFANA_PASSWORD_FILE",
                "DEMO_GRAFANA_WEBHOOK_SECRET_FILE")


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def release_config(release):
    require(release in (BASE, TARGET, INVALID), "unsupported release")
    enabled = "true" if release == TARGET else "false"
    timeout = "invalid" if release == INVALID else "2s"
    expected = ["DEMO_RELEASE=" + release, "DEMO_ENABLE_FAULTS=false",
                "DEMO_MEMORY_GROWTH_ENABLED=" + enabled, "DEMO_STOCK_TIMEOUT=" + timeout]
    require((FIXTURES / (release + ".env")).read_text().splitlines() == expected, "fixture drift")
    return expected


def encode_receipt(data, private):
    content = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
    require(len(content) <= 65536 and redact(content, private) == content and "://" not in content,
            "unsafe receipt")
    return content


def check_limits(service):
    require(service.get("cgroup") == "private" and not service.get("privileged")
            and int(service["mem_limit"]) == int(service["memswap_limit"]) == 256 * MIB
            and 0 < service["cpus"] <= 0.5 and 0 < service["pids_limit"] <= 128
            and not service.get("ports") and set(service["networks"]) == {"business", "telemetry"}
            and all(v.get("type") == "volume" for v in service.get("volumes", [])), "unsafe replica")


def run(*args, env=None, timeout=45, stdin=None):
    result = subprocess.run(args, cwd=ROOT, env=env, timeout=timeout, capture_output=True,
                            text=True, input=stdin)
    if result.returncode and args[0] == "node" and re.fullmatch(
            r"Browser check failed at (arguments|launch|alert|historical report|supporting evidence|deployment)",
            result.stderr.strip()):
        raise AssertionError(result.stderr.strip())
    require(result.returncode == 0, f"{args[0]} operation failed ({result.returncode})")
    return result.stdout.strip()


def wait_until(check, timeout, reason):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(3)
    raise AssertionError(reason)


class Drill:
    def __init__(self, tmp, output, commit, scenario):
        require(scenario in ("memory-growth", "invalid-config"), "unknown scenario")
        self.target = INVALID if scenario == "invalid-config" else TARGET
        self.tmp = tmp.resolve()
        self.output = output
        self.commit = commit
        self.project = "relythra-drill-" + secrets.token_hex(10)
        self.env = {key: os.environ[key] for key in ("HOME", "PATH", "TMPDIR", "DOCKER_CONFIG", "DOCKER_CONTEXT")
                    if key in os.environ}
        self.secrets = {}
        for key in SECRET_FILES:
            path = self.tmp / key
            self.secrets[key] = secrets.token_hex(32)
            path.write_text(self.secrets[key])
            self.env[key] = str(path)
        self.env.update(DEMO_GRAFANA_ALERTING_DIR=str(self.tmp / "rules"),
                        RELYTHRA_API_PORT="28080", RELYTHRA_WORKER_PORT="28081", RELYTHRA_WEB_PORT="23000",
                        RELYTHRA_POSTGRES_PORT="25432", DEMO_PROMETHEUS_PORT="29090",
                        DEMO_LOKI_PORT="23100", DEMO_GRAFANA_PORT="23001")
        self.release = BASE
        self.stage = "preflight"
        self.previous = None
        self.cleaned = False

    def mark(self, stage):
        self.stage = stage
        print(now(), stage, flush=True)

    def compose(self, *args, **kwargs):
        profile = ["--profile", "logs"] if self.target == INVALID else []
        return run("docker", "compose", *profile, "-p", self.project, "--env-file", FIXTURES / (self.release + ".env"),
                   "-f", "deploy/compose/compose.yaml", "-f", "deploy/compose/demo.yaml",
                   "-f", "deploy/compose/diagnosis.yaml", *args, env=self.env, **kwargs)

    def resources(self):
        return tuple(run("docker", resource, "ls", *flags, "-q", "--filter",
                         "label=com.docker.compose.project=" + self.project, env=self.env)
                     for resource, flags in (("container", ["-a"]), ("network", []), ("volume", [])))

    def prepare(self):
        endpoint = run("docker", "context", "inspect", "--format", '{{(index .Endpoints "docker").Host}}', env=self.env)
        require(not os.getenv("DOCKER_HOST") and endpoint.startswith("unix://"), "local Docker context required")
        require(not any(self.resources()), "project in use")
        (self.tmp / "rules").mkdir()
        (self.tmp / "rules").chmod(0o755)
        for name in ["contact-points.yaml", "notification-policies.yaml"]:
            shutil.copyfile(DEMO / "grafana/alerting" / name, self.tmp / "rules" / name)
        for release in (BASE, self.target):
            release_config(release)
            self.release = release
            config = json.loads(self.compose("config", "--format", "json"))
            for name, service in config["services"].items():
                require(service.get("mem_limit") and service.get("cpus") and service.get("pids_limit")
                        and not service.get("privileged") and not service.get("container_name"),
                        "unbounded service")
                for port in service.get("ports", []):
                    require(port["host_ip"] == "127.0.0.1", "public port")
                for mount in service.get("volumes", []):
                    if mount["type"] == "bind":
                        origin = Path(mount["source"]).resolve()
                        require(mount.get("read_only") and
                                (origin.is_relative_to(DEMO) or origin.is_relative_to(self.tmp)), "unapproved bind")
                if name in ("inventory", PEER):
                    check_limits(service)
            for name in ("business", "telemetry"):
                require(config["networks"][name]["internal"], "open workload network")
            for kind in ("volumes", "networks"):
                for item in config[kind].values():
                    require(not item.get("external") and item["name"].startswith(self.project + "_"), "shared resource")
        self.release = BASE

    def sql(self, statement):
        return self.compose("exec", "-T", "postgres", "psql", "-XAtq", "-U", "relythra",
                            "-d", "relythra", "-v", "ON_ERROR_STOP=1", stdin=statement)

    def api(self, path, body=None, *, admin=False, method=None):
        headers = {"Content-Type": "application/json"}
        if admin:
            headers["Authorization"] = "Bearer " + self.secrets["RELYTHRA_MANAGEMENT_TOKEN_FILE"]
        return self.request("28080/api/v1/" + path, headers, method, body)["data"]

    def request(self, path, headers, method=None, body=None):
        req = urllib.request.Request(LOCAL + path, method=method, headers=headers,
                                     data=None if body is None else json.dumps(body).encode())
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(req, timeout=12) as res:
            raw = res.read(2 * MIB)
        require(len(raw) < 2 * MIB and all(s.encode() not in raw for s in self.secrets.values()), "unsafe API output")
        return json.loads(raw)

    def measured(self, replica, *, at=None):
        # Require a fresh scrape after each rotation. An empty query can also clear a Grafana alert.
        query = 'container_memory_working_set_bytes{job="demo",container="' + replica["container"] + '"}'
        params = {"query": query}
        if at is not None:
            params["time"] = at
        result = self.request("29090/api/v1/query?" + urllib.parse.urlencode(params),
                              {"Authorization": "Bearer " + self.secrets["DEMO_OBSERVABILITY_TOKEN_FILE"]})
        require(result["status"] == "success", "observation query failed")
        rows = result["data"]["result"]
        if not rows:
            return None
        row, = rows
        value = int(row["value"][1])
        labels = row["metric"]
        require(labels["instance"] == "inventory:8080" and labels["container"] == replica["container"]
                and labels["release"] == replica["version"] and 0 < value <= 256 * MIB, "wrong scrape")
        return value

    def register(self):
        project, service = self.sql("""
        INSERT INTO projects(slug,name) VALUES('relythra-demo','Demo') ON CONFLICT DO NOTHING;
        INSERT INTO services(project_id,slug,name)
        SELECT id,'inventory','Inventory' FROM projects WHERE slug='relythra-demo' ON CONFLICT DO NOTHING;
        SELECT p.id,s.id FROM projects p JOIN services s ON s.project_id=p.id
        WHERE p.slug='relythra-demo' AND s.slug='inventory';""").split("|")
        self.project_id, self.service_id = uid(project), uid(service)
        mapping = prometheus_mapping_payload(project, service)
        mapping["template_ids"] = [ERROR_RATIO if self.target == INVALID else MEMORY, READY]
        self.configure(mapping)
        if self.target == INVALID:
            logs = loki_mapping_payload(project, service)
            logs["template_ids"] = [CONFIG_ERRORS]
            self.configure(logs)

    def configure(self, mapping):
        path = "data-source-mappings"
        page = self.api(f"{path}?project_id={self.project_id}&service_id={self.service_id}&environment=demo", admin=True)
        current = [item for item in page["items"] if item["source_type"] == mapping["source_type"]]
        require(len(current) <= 1 and not page.get("next_cursor"), "ambiguous mapping")
        if current:
            path += "/" + uid(current[0]["id"])
            mapping["expected_version"] = current[0]["version"]
        saved = self.api(path, mapping, admin=True, method="PUT" if current else "POST")
        require(saved["secret_status"] == "configured" and saved["service_id"] == self.service_id,
                "invalid source registration")

    def replica(self, name, release):
        identity = self.compose("ps", "-q", name)
        require(re.fullmatch("[0-9a-f]{64}", identity), "unexpected replica count")
        # Do not persist the inspect response or the service environment.
        row, = json.loads(run("docker", "inspect", identity, env=self.env))
        state, config, limits = row["State"], row["Config"], row["HostConfig"]
        require(config["Labels"]["com.docker.compose.project"] == self.project
                and config["Labels"]["com.docker.compose.service"] == name
                and state["Health"]["Status"] == "healthy" and not state["OOMKilled"]
                and row["RestartCount"] == 0 and limits["Memory"] == limits["MemorySwap"] == 256 * MIB
                and limits["CgroupnsMode"] == "private" and 0 < limits["NanoCpus"] <= 500000000
                and 0 < limits["PidsLimit"] <= 128, "unbounded or unhealthy container")
        expected = release_config(release)
        require(all(entry in config["Env"] for entry in expected)
                and "DEMO_OBSERVE_WORKING_SET=true" in config["Env"], "wrong release configuration")
        require(config["Hostname"] == identity[:12], "unexpected container label")
        digest = self.compose("exec", "-T", name, "sha256sum", "/usr/local/bin/relythra").split()[0]
        require(re.fullmatch("[a-f0-9]{64}", digest), "missing binary hash")
        require(re.fullmatch("sha256:[0-9a-f]{64}", row["Image"]), "missing local image ID")
        return dict(container=config["Hostname"], started_at=state["StartedAt"], binary=digest, image_id=row["Image"],
                    version=release, configuration=hashlib.sha256("\n".join(expected).encode()).hexdigest())

    def probe(self, name, release):
        response = self.compose("exec", "-T", name, "wget", "-T", "4", "-qO-", LOCAL + "8080/stock")
        require(json.loads(response) == {"service": "inventory", "release": release, "available": 42},
                "stock probe failed")
        text = self.compose("exec", "-T", name, "wget", "-T", "4", "-qO-", LOCAL + "8080/metrics")
        metric, = [line for line in text.splitlines() if line.startswith("container_memory_working_set_bytes{")]
        value = int(metric.rsplit(" ", 1)[-1])
        require(0 < value <= 256 * MIB, "invalid local reading")
        return value

    def deploy(self, release, name="inventory"):
        require((name == "inventory" and release in (BASE, self.target))
                or (name == PEER and self.target == INVALID and release == BASE), "unexpected rollout")
        self.mark("deploy " + name + " " + release)
        started = now()
        if name == "inventory":
            self.release = release
        self.compose("up", "--wait", "--wait-timeout", "90", "--no-deps", "--no-build",
                     "--force-recreate", name, timeout=115)
        finished = now()
        replica = self.replica(name, release)
        rid = self.sql(f"SELECT id FROM releases WHERE service_id='{self.service_id}' AND version='{release}'")
        registration = dict(register_release=True, project_id=self.project_id, service_id=self.service_id,
                            release_id=uid(rid) if rid else str(uuid.uuid4()), environment="demo",
                            status="SUCCEEDED", version=release, external_deployment_id=str(uuid.uuid4()),
                            commit_sha=self.commit, instance_count=1, started_at=started, finished_at=finished)
        receipt = self.api("deployment-events", registration, admin=True)
        for key in ("service_id", "project_id", "release_id", "status", "environment"):
            require(receipt[key] == registration[key], "wrong deployment receipt")
        return dict(**replica, id=uid(receipt["id"]), release_id=receipt["release_id"],
                    rollout_start=started, rollout_end=finished)

    def inject(self):
        start = time.monotonic()
        phases = []
        for seconds in (90, 210):
            time.sleep(max(0, start + seconds - time.monotonic()))
            self.mark("apply bounded allocation")
            phase = {"at": now()}
            for count in range(1, 5):
                reply = self.compose("exec", "-T", "inventory", "wget", "-T", "5", "-qO-", "--post-data=",
                                     LOCAL + "8080/internal/test/memory-growth")
                expected = (len(phases) * 4 + count) * 4 * MIB
                require(json.loads(reply)["retained_bytes"] == expected, "unexpected retained count")
            phase.update(finished=now(), retained_bytes=expected, target_bytes=self.probe("inventory", TARGET),
                         control_bytes=self.probe(PEER, BASE))
            phases.append(phase)
        self.compose("exec", "-T", "inventory", "sh", "-ec", """
            result=$(wget -T 5 -S -O /dev/null --post-data= http://127.0.0.1:8080/internal/test/memory-growth 2>&1) && exit 1
            echo "$result" | grep -q '409 Conflict'
        """)
        return phases

    def find_alert(self, run_id):
        row = self.sql(f"""SELECT DISTINCT i.id FROM alerts a
            JOIN incidents n ON n.alert_id=a.id JOIN investigations i ON i.incident_id=n.id
            JOIN alert_deliveries d ON d.alert_id=a.id
            WHERE d.mapping_status='MATCHED' AND d.delivery_status='FIRING'
            AND a.labels->>'smoke_run_id'='{uid(run_id)}' AND a.service_id='{self.service_id}'""")
        return uid(row) if row else None

    def terminal(self, path, expected):
        status = self.api(path)["status"]
        if status in ("FAILED", "INSUFFICIENT_EVIDENCE", "COMPLETED"):
            require(status == expected, "unexpected worker outcome")
            return True
        return False

    def start(self, mode):
        self.mark(mode + " startup")
        run_id = str(uuid.uuid4())
        template = "request-alerts.yaml" if self.target == INVALID else "working-set.yaml"
        self.control_id = str(uuid.uuid4())
        alert = (DEMO / "drills" / template).read_text().replace("demo-manual", run_id)
        alert = alert.replace("demo-control", self.control_id)
        (self.tmp / "rules/demo.yaml").write_text(alert)
        # Linux mounts preserve ownership. Only public templates go to the Grafana UID.
        for file in (self.tmp / "rules").iterdir():
            file.chmod(0o644)
        self.compose("up", "--build", "--wait", "--wait-timeout", "180", timeout=600)
        require(self.compose("port", "api", "8080") == "127.0.0.1:28080"
                and self.compose("port", "web", "80") == "127.0.0.1:23000", "unexpected published address")
        require(self.compose("port", "observability-gateway", "9090") == "127.0.0.1:29090",
                "unexpected gateway address")
        self.register()
        return run_id

    def snapshot(self, investigation, status, *, healthy=False):
        expected = "INSUFFICIENT_EVIDENCE" if healthy else "COMPLETED"
        path = "investigations/" + uid(investigation)
        context = self.api(path)
        alert = context["alert"]
        require(context["investigation_id"] == investigation and context["mapping_status"] == "MATCHED"
                and context["project"]["id"] == self.project_id and context["service"]["id"] == self.service_id
                and context["environment"] == "demo" and context["status"] == expected
                and alert["status"] == status and alert["severity"] == "WARNING", "wrong alert or scope")
        page = self.api(path + "/timeline?limit=100")
        items = page["items"]
        require(page["investigation_id"] == investigation and not page["has_more"]
                and page["total"] == len(items) == len({uid(i["id"]) for i in items})
                and not page["deployment_match"]["truncated"], "incomplete timeline")
        for item in items:
            require(item["investigation_id"] == investigation and item["entity_id"] == self.service_id
                    and item["entity_type"] == "SERVICE", "wrong evidence scope")
            detail = self.api("evidence/" + item["id"])
            require(detail["id"] == item["id"] and detail["content_hash"] == item["content_hash"]
                    and detail["investigation_id"] == investigation, "broken evidence link")
        delivery = find(items, "GRAFANA", lambda e: e["value_summary"]["status"] == status)
        require(delivery["value_summary"]["alert_id"] == uid(alert["id"])
                and delivery["value_summary"]["mapping_status"] == "MATCHED"
                and delivery["completeness"] == "COMPLETE" and delivery["raw_reference"] == alert["source_reference"]
                and delivery["raw_reference"].startswith(LOCAL + "23001/alerting/")
                and epoch(delivery["observed_start"]) == epoch(alert["starts_at"]), "missing signed transition")
        if status == "RESOLVED":
            require(epoch(delivery["observed_end"]) == epoch(alert["ends_at"]), "wrong recovery time")
        return alert, items, self.api(path + "/diagnosis/report"), delivery["id"]

    def browser(self, folder, alert, record, *, healthy=False):
        self.mark("browser " + alert["status"])
        # No credentials, proxy configuration, saved profile or raw response files.
        env = {key: self.env[key] for key in ("PATH", "HOME", "TMPDIR") if key in self.env}
        kind = "healthy" if healthy else ("invalid-config" if self.target == INVALID else "memory-growth")
        run("node", "web/browser/drill.ts", folder, kind, record["investigation"], alert["id"], alert["status"],
            record["deployment_evidence"], record.get("confidence", ""), record.get("support", ""),
            record.get("unrelated", ""), record.get("error_ratio", ""), env=env, timeout=90)

    def collect(self, token, timeout, *, healthy=False):
        investigation = wait_until(lambda: self.find_alert(token), timeout, "missing firing delivery")
        path = "investigations/" + investigation
        expected = "INSUFFICIENT_EVIDENCE" if healthy else "COMPLETED"
        wait_until(lambda: self.terminal(path, expected), 100, "worker timeout")
        self.mark("worker evidence")
        require(self.sql(f"SELECT status FROM investigation_collection_jobs WHERE investigation_id='{investigation}'")
                == "COMPLETED", "collection job not completed")
        alert, items, report, firing = self.snapshot(investigation, "FIRING", healthy=healthy)
        record = dict(run_id=token, investigation=investigation, alert=alert["id"], starts_at=alert["starts_at"],
                      firing=firing, report=uid(report["report_id"]), report_sha256=digest(report))
        return record, alert, items, report

    def resolution(self, record, items, rollout, *, healthy=False):
        path = "investigations/" + record["investigation"]
        wait_until(lambda: self.api(path)["alert"]["status"] == "RESOLVED", 115, "missing resolved delivery")
        resolved, after, sealed, delivery = self.snapshot(record["investigation"], "RESOLVED", healthy=healthy)
        require(resolved["id"] == record["alert"] and delivery != record["firing"]
                and self.find_alert(record["run_id"]) == record["investigation"]
                and epoch(resolved["ends_at"]) >= epoch(rollout["rollout_start"])
                and {e["id"] for e in after} == {e["id"] for e in items} | {delivery}
                and digest(sealed) == record["report_sha256"], "recovery changed the sealed report")
        record.update(resolved=delivery, ends_at=resolved["ends_at"], timeline_sha256=digest(after))
        return resolved

    def verify_snapshot(self, previous, *, healthy=False):
        alert, items, report, delivery = self.snapshot(previous["investigation"], "RESOLVED", healthy=healthy)
        require(previous["alert"] == alert["id"] and delivery == previous["resolved"]
                and digest(report) == previous["report_sha256"]
                and digest(items) == previous["timeline_sha256"], "previous investigation changed")

    def check_history(self):
        if not self.previous:
            return
        if self.target == INVALID:
            self.verify_snapshot(self.previous["healthy"], healthy=True)
        else:
            point = self.previous["growth"]["target"][-1]
            require(self.measured(self.previous["target"], at=point["timestamp"]) == point["value"],
                    "previous working-set sample missing from retained storage")
        self.verify_snapshot(self.previous)

    def stock_totals(self, name, ok, failed):
        metrics = self.compose("exec", "-T", name, "wget", "-T", "4", "-qO-", LOCAL + "8080/metrics")
        counts = {}
        for line in metrics.splitlines():
            if line.startswith("demo_http_requests_total{"):
                match = re.fullmatch(r'demo_http_requests_total\{service="inventory",route="/stock",status="(200|503)"\} (\d+)', line)
                require(match and match[1] not in counts, "unexpected request counter")
                counts[match[1]] = int(match[2])
        require(counts.get("200", 0) == ok and counts.get("503", 0) == failed, "wrong stock outcomes")

    def observe_healthy(self, folder, base):
        self.mark("healthy traffic control")
        # Allow a current readiness sample and keep old failures outside this five-minute log query.
        wait = 70
        if self.previous:
            wait = max(wait, epoch(self.previous["phases"][-1]["finished"]) + 310 - time.time())
        require(wait <= 320, "invalid control clock")
        time.sleep(wait)
        for _ in range(2):
            self.probe("inventory", BASE)
        self.stock_totals("inventory", 3, 0)
        record, alert, items, report = self.collect(self.control_id, 80, healthy=True)
        deployment = check_deployment(items, base, self.commit, self.project_id)
        empty = check_healthy(items, report, record["investigation"], {record["firing"], deployment["id"]})
        record.update(empty_log=empty, stock_200=3, stock_503=0, diagnosis="INCONCLUSIVE",
                      deployment_evidence=deployment["id"])
        self.browser(folder, alert, record, healthy=True)
        return record, items

    def failed_requests(self, since):
        phases = []
        # Keep each logged failure between grid samples 1 and 2. The counter
        # needs a scrape between increases for the fixed rate query.
        for seconds in (80, 115, 130):
            time.sleep(max(0, since + seconds - time.monotonic()))
            self.mark("check failed stock request")
            at = now()
            self.compose("exec", "-T", "inventory", "sh", "-ec", """
                result=$(wget -T 4 -S -O /dev/null http://127.0.0.1:8080/stock 2>&1) && exit 1
                echo "$result" | grep -q 'HTTP/1.1 503'
            """)
            phases.append(dict(at=at, finished=now(), status=503))
            self.probe(PEER, BASE)
        self.stock_totals("inventory", 0, 3)
        self.stock_totals(PEER, 3, 0)
        return phases

    def exercise(self, mode):
        folder = self.output / mode
        folder.mkdir()
        token = self.start(mode)
        self.mark("healthy baseline")
        self.check_history()
        config = self.target == INVALID
        base = self.deploy(BASE) if config else self.replica("inventory", BASE)
        peer = self.replica(PEER, BASE)
        self.probe("inventory", BASE)
        control = self.probe(PEER, BASE)
        baseline = wait_until(lambda: self.measured(base), 60, "no baseline scrape")
        if config:
            healthy, benign_items = self.observe_healthy(folder, base)
            healthy.update(control=peer, control_bytes=control)
        require(not self.find_alert(token), "unexpected baseline alert")
        target = self.deploy(self.target)
        require(target["binary"] == peer["binary"] == base["binary"]
                and target["container"] != base["container"] and target["image_id"] == base["image_id"],
                "unexpected rollout binary or replica")
        if config:
            # A later, harmless rollout of the same service is a real distractor.
            previous_peer = peer
            peer = self.deploy(BASE, PEER)
            require(previous_peer["container"] != peer["container"] and peer["binary"] == target["binary"]
                    and previous_peer["configuration"] == peer["configuration"], "invalid peer rollout")
            since = time.monotonic()
            self.resolution(healthy, benign_items, target, healthy=True)
            phases = self.failed_requests(since)
        else:
            phases = self.inject()
        self.mark("wait for signed alert")
        record, alert, items, report = self.collect(token, 280 if config else 210)
        require(epoch(target["rollout_end"]) < epoch(alert["starts_at"]) - 300, "deployment outside observation")
        deployment = check_deployment(items, target, self.commit, self.project_id)
        ready = metric(items, READY)
        record.update(source_commit=self.commit, volume_mode=mode, baseline=base, baseline_bytes=baseline,
                      target=target, control=peer, phases=phases, service=self.service_id,
                      deployment_evidence=deployment["id"], readiness=ready["id"], trigger_change="unknown",
                      previous=self.previous["investigation"] if self.previous else None)
        required = {record["firing"], deployment["id"], ready["id"]}
        if config:
            other = check_deployment(items, peer, self.commit, self.project_id)
            record.update(check_configuration(items, record, ready), healthy=healthy, unrelated=other["id"])
            required.update([other["id"], record["error_ratio"]])
        else:
            memory = metric(items, MEMORY)
            growth = check_memory(memory["value_summary"]["series"], ready["value_summary"]["series"],
                                  target["container"], peer["container"], alert["starts_at"], phases)
            record.update(growth=growth, support=memory["id"], satisfied="same_container_memory_growth",
                          control_before=control, cap_rejected=True, fault_type="CONTAINER_MEMORY_GROWTH_SIGNAL")
        record["confidence"] = check_report(report, record["investigation"], self.service_id, required,
                                            record["support"], CONFIG_ERRORS if config else MEMORY)
        check_continuity(target, self.replica("inventory", self.target))
        check_continuity(peer, self.replica(PEER, BASE))
        self.browser(folder, alert, record)
        rollback = self.deploy(BASE)
        require(rollback["container"] not in {target["container"], base["container"]}
                and rollback["binary"] == base["binary"] and rollback["image_id"] == base["image_id"]
                and rollback["configuration"] == base["configuration"],
                "baseline not restored")
        self.mark("recovery")
        self.probe("inventory", BASE)
        restored = wait_until(lambda: self.measured(rollback), 60, "missing restored metric")
        resolved = self.resolution(record, items, rollback)
        control_after = self.probe(PEER, BASE)
        check_continuity(peer, self.replica(PEER, BASE))
        if config:
            self.stock_totals("inventory", 1, 0)
            self.stock_totals(PEER, 4, 0)
            self.verify_snapshot(healthy, healthy=True)
            record.update(peer_200=4, restored_200=1)
        else:
            require(abs(control_after - control) <= 8 * MIB
                    and growth["target"][-1]["value"] - restored >= 16 * MIB and restored <= baseline + 8 * MIB,
                    "failed recovery or control drift")
        self.browser(folder, resolved, record)
        check_continuity(rollback, self.replica("inventory", BASE))
        self.check_history()
        require(record["previous"] != record["investigation"], "reused investigation")
        record.update(rollback=rollback, restored_bytes=restored, control_after=control_after, browser=["FIRING", "RESOLVED"])
        (folder / "receipt.json").write_text(encode_receipt(record, self.secrets.values()))
        self.previous = record
        self.mark(mode + " passed")


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, allow_nan=False).encode()).hexdigest()


def execute(drill, volumes):
    drill.prepare()
    try:
        if volumes == "clean":
            drill.exercise("clean")
        else:
            drill.exercise("persistent-first")
            before = drill.resources()[2].splitlines()
            # Leave the last successful scrape on disk without a final failed scrape
            # of the removed replicas. This deliberately exercises lookback on restart.
            drill.compose("stop", "prometheus-store", timeout=60)
            drill.compose("down", timeout=180)
            containers, networks, retained = drill.resources()
            require(before and not containers and not networks and sorted(before) == sorted(retained.splitlines()),
                    "persistent volumes not retained")
            drill.exercise("existing-volume")
    finally:
        drill.compose("down", "--volumes", "--rmi", "local", timeout=180)
        require(not any(drill.resources()), "incomplete project cleanup")
        drill.cleaned = True


def interrupt(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=["memory-growth", "invalid-config"], required=True)
    parser.add_argument("--volumes", choices=["clean", "persistent"], required=True)
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupt)
    commit = run("git", "rev-parse", "HEAD")
    if run("git", "status", "--porcelain", "--untracked-files=all"):
        sys.exit("Use a clean checkout to bind deployment evidence to its source.")
    output = Path(tempfile.mkdtemp(prefix="relythra-drill-receipts-", dir=os.getenv("RUNNER_TEMP") or None))
    print("Drill receipts:", output, flush=True)
    with tempfile.TemporaryDirectory(prefix="relythra-private-") as tmp:
        drill = Drill(Path(tmp), output, commit, args.scenario)
        print("Isolated project:", drill.project, flush=True)
        passed = False
        try:
            execute(drill, args.volumes)
            passed = True
        except (Exception, KeyboardInterrupt) as err:
            reason = str(err) if isinstance(err, AssertionError) else type(err).__name__
            print("Drill failed at", drill.stage, reason, file=sys.stderr)
        summary = dict(scenario=args.scenario, volumes=args.volumes, source_commit=commit,
                       passed=passed, stage=drill.stage, cleaned=drill.cleaned)
        (output / "summary.json").write_text(encode_receipt(summary, drill.secrets.values()))
        if not drill.cleaned:
            print("Check project cleanup for", drill.project, file=sys.stderr)
        return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
