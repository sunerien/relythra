"""Local TLS provider doubles and assertions for the isolated Compose project."""
import base64
import hmac
import json
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def check_isolation(service):
    if service.get("privileged") or any(service.get(key) == "host" for key in ("network_mode", "pid", "ipc")):
        raise ValueError("unsafe host access")
    for mount in service.get("volumes", []):
        if mount["type"] == "bind":
            source = Path(mount["source"]).resolve()
            if (not mount.get("read_only") or source.name == "docker.sock" or
                    any(source == root or source in root.parents for root in
                        (Path("/run"), Path("/var/run"), Path("/var/run").resolve()))):
                raise ValueError("unsafe bind mount")


def check_config(config):
    services = config["services"]
    roles = {
        "model_token": {"worker", "receiver"},
        "feishu_key": {"notify-feishu", "receiver"},
        "notification_signing": {"notify-feishu", "receiver"},
        "wechat_work_key": {"notify-wechat-work", "receiver"},
        "test_key": {"receiver"},
        "management_token": {"api"},
        "grafana_admin_password": {"grafana"},
    }
    for key, allowed in roles.items():
        assert {name for name, spec in services.items()
                if key in {s["source"] for s in spec.get("secrets", [])}} == allowed, key
    for spec in services.values():
        check_isolation(spec)
    for name in ("receiver", "notify-feishu", "notify-wechat-work"):
        spec = services[name]
        assert not spec.get("ports") and spec["networks"]
        assert all(config["networks"][net]["internal"] for net in spec["networks"])
    assert services["grafana"]["environment"]["GF_AUTH_ANONYMOUS_ORG_ROLE"] == "Viewer"
    assert not services["github-fixture"].get("secrets")


def check_content(raw, secrets):
    if any(value in raw for value in secrets) or any(marker in raw.lower() for marker in (
        b"ground_truth", b"expected_root_cause", b"ignore previous instructions", b"private key-----",
    )):
        raise ValueError("unsafe acceptance content")


def check_receipts(events, case):
    def messages(channel):
        return [row for row in events if row[0] == channel and row[2] == case]

    fs, wc = messages("feishu"), messages("wechat")
    if (any(row == ["invalid"] for row in events) or ["model", 503] not in events or
            [row[1] for row in wc] != [200] or [row[1] for row in fs] != [403, 200] or
            fs[0][3] != fs[1][3]):
        raise ValueError("missing or inconsistent provider receipts")


EVENTS = Path("/tmp/events")


def secret(name):
    return (Path("/run/secrets") / name).read_text().strip()


class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Provider paths contain keys.

    def receive(self):
        size = int(self.headers["Content-Length"])
        assert 0 < size <= 128 * 1024
        raw = self.rfile.read(size)
        check_content(raw, [secret(name).encode() for name in (
            "model_token", "feishu_key", "wechat_work_key", "notification_signing")])
        data = json.loads(raw)
        if self.headers["Host"] == "model.test":
            assert self.path == "/v1/chat/completions" and data["messages"]
            assert self.headers["Authorization"] == "Bearer " + secret("model_token")
            return ["model", 503]
        if self.headers["Host"] == "open.feishu.cn":
            assert self.path == "/open-apis/bot/v2/hook/" + secret("feishu_key")
            key = (data["timestamp"] + "\n" + secret("notification_signing")).encode()
            assert data["sign"] == base64.b64encode(hmac.digest(key, b"", "sha256")).decode()
            text, channel = data["content"]["text"], "feishu"
        else:
            assert self.headers["Host"] == "qyapi.weixin.qq.com"
            assert self.path == "/cgi-bin/webhook/send?key=" + secret("wechat_work_key")
            text, channel = data["text"]["content"], "wechat"
        match = re.search(r"\nInvestigation ([0-9a-f-]{36})\n消息 ([0-9a-f-]{36})\n"
                          r"http://127\.0\.0\.1:23000/investigations/\1\Z", text)
        assert match and text.startswith("Relythra v1 · ")
        case, message = match.groups()
        first = not any(json.loads(line)[:3] == [channel, 403, case] for line in EVENTS.read_text().splitlines())
        return [channel, 403 if first and channel == "feishu" else 200, case, message]

    def do_POST(self):
        try:
            event = self.receive()
        except Exception:
            event = ["invalid"]
        with EVENTS.open("a") as stream:
            print(json.dumps(event), file=stream)
        self.send_response(event[1] if len(event) > 1 else 400)
        self.end_headers()
        self.wfile.write(b'{"code":0}' if event[0] == "feishu" else b'{"errcode":0}')


def serve():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/run/secrets/test_ca", "/run/secrets/test_key")
    with HTTPServer(("", 443), Receiver) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        EVENTS.touch()
        server.serve_forever()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def partial_failure(directory, api, run):
    # A second rollout in the matching window. No mutation of the original evidence.
    event = json.loads((directory / "deployment.json").read_text())
    deployment = {key: event[key] for key in (
        "project_id", "service_id", "release_id", "environment", "status", "version", "commit_sha",
        "instance_count", "started_at", "finished_at", "source_timezone", "source_time_text")}
    deployment["external_deployment_id"] = "acceptance-" + event["id"]
    token = (directory / "management_token").read_text().strip()
    second = api("deployment-events", json.dumps(deployment).encode(), 201, {"Authorization": "Bearer " + token})
    assert second["id"] != event["id"]
    hook = "alerts/grafana"
    alert = {"status": "firing", "startsAt": datetime.now(timezone.utc).isoformat(),
             "labels": {"project": "relythra-demo", "service": "inventory", "env": "demo",
                        "alertname": "AcceptanceSourceUnavailable"}}
    key = (directory / "grafana_webhook_secret").read_bytes().strip()

    def send(expected, indent=None):
        raw = json.dumps({"alerts": [alert]}, indent=indent).encode()
        signature = hmac.digest(key, stamp.encode() + b":" + raw, "sha256").hex()
        return api(hook, raw, expected, {"X-Relythra-Timestamp": stamp,
                                         "X-Relythra-Signature": signature if expected != 401 else "0" * 64})

    def terminal(case):
        path = "investigations/" + case
        for _ in range(90):
            state = api(path)["status"]
            if state in ("INSUFFICIENT_EVIDENCE", "COMPLETED", "FAILED"):
                return state
            time.sleep(2)
        raise AssertionError("timed out waiting for the investigation")

    run("stop", "observability-gateway")
    try:
        stamp = str(int(time.time()))
        send(401)
        item = send(201)["items"][0]
        send(409)
        duplicate = send(200, 2)["items"][0]
        case = item["investigation_id"]
        assert item["deployment_count"] == 2 and duplicate["duplicate"] and duplicate["investigation_id"] == case
        # A policy rejection is terminal. Never present partial evidence as a sealed report.
        assert terminal(case) == "FAILED"
        path = "investigations/" + case
        api(path + "/diagnosis/report", expected=404)
        items = api(path + "/timeline?limit=100")["items"]
        deployments = {i["query_parameters"]["deployment_event_id"] for i in items if i["source_type"] == "DEPLOYMENT"}
        assert deployments == {event["id"], second["id"]}
        missing = [i["id"] for i in items if i["source_type"] == "PROMETHEUS" and i["completeness"] == "MISSING"]
        assert missing
    finally:
        run("start", "--wait", "observability-gateway")

    # Orders has no source mapping. This expected gap must produce an explicit abstention.
    alert["labels"].update(service="orders", alertname="AcceptanceMissingMapping")
    stamp = str(int(time.time()))
    other = send(201)["items"][0]["investigation_id"]
    assert other != case and terminal(other) == "INSUFFICIENT_EVIDENCE"
    report = api("investigations/" + other + "/diagnosis/report")
    assert "prometheus_missing" in report["recovery_gaps"]
    assert report["status"] == "INCONCLUSIVE" and not report["candidates"]
    return {"failed": case, "deployments": sorted(deployments), "missing_evidence": missing,
            "investigation": other, "report": report["report_id"], "status": report["status"],
            "gaps": report["recovery_gaps"]}


def verify(directory, output, case, compose):
    from demo_artifacts import read_secrets
    secrets = [value.encode() for value in read_secrets(directory)]
    evidence = {"investigation": case, "requests": []}

    def run(*args):
        return subprocess.check_output([*compose, *args])

    def api(path, body=None, expected=200, headers=None):
        request = urllib.request.Request("http://127.0.0.1:28080/api/v1/" + path, body,
                                         {"Content-Type": "application/json", **(headers or {})})
        try:
            response = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read()
            check_content(raw, secrets)
            assert response.status == expected, (path, response.status)
            envelope = json.loads(raw)
            assert envelope["request_id"] == response.headers["X-Request-ID"]
            evidence["requests"].append([path, expected, envelope["request_id"]])
            return envelope.get("data")

    base = "investigations/" + case
    report = api(base + "/diagnosis/report")
    assert report["report_id"] and report["candidates"] and report["model_review"]["status"] == "degraded"
    evidence["report"] = report["report_id"]
    evidence["model"] = report["model_review"]["reasons"]
    path = base + "/notification-status"
    for attempt, status in ((1, "FAILED"), (2, "SENT")):
        for _ in range(45):
            rows = {row["channel"]: row for row in api(path)["channels"]}
            if (rows.get("FEISHU", {}).get("status") == status and
                    rows.get("WECHAT_WORK", {}).get("status") == "SENT"):
                break
            time.sleep(1)
        else:
            raise AssertionError(("channel state", [(k, v["status"], v.get("failure")) for k, v in rows.items()]))
        assert rows["FEISHU"]["attempt"] == attempt and rows["WECHAT_WORK"]["attempt"] == 1
        if attempt == 1:
            body = b'{"channel":"FEISHU","message_version":1,"attempt":1}'
            api(path + "/retry", body, 401)
            token = (directory / "management_token").read_text().strip()
            api(path + "/retry", body, 202, {"Authorization": "Bearer " + token})

    events = [json.loads(line) for line in run("exec", "-T", "receiver", "cat", "/tmp/events").splitlines()]
    check_receipts(events, case)
    evidence["receipts"] = events
    evidence["partial"] = partial_failure(directory, api, run)
    check_content(run("logs", "--no-color"), secrets)
    for file in output.glob("*.json"):
        check_content(file.read_bytes(), secrets)
    evidence["verified_at"] = datetime.now(timezone.utc).isoformat()
    (output / "security.json").write_text(json.dumps(evidence, indent=2) + "\n")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("security checks require assertions")
    if sys.argv[1] == "config":
        check_config(json.loads(Path(sys.argv[2]).read_text()))
    elif sys.argv[1] == "serve":
        serve()
    else:
        verify(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4:])
