"""Local-only replica for the Compose Runtime smoke. No Docker access."""
import json
import os
import signal
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

CGROUP = Path("/sys/fs/cgroup")
START = time.time_ns() // 1_000_000
blocks = []


def grow(*_):
    if len(blocks) < 2:
        # Touch every page, with a hard ceiling of 24 MiB per process.
        blocks.append(b"x" * (12 * 1024 * 1024))


def shutdown(*_):
    print(json.dumps({"exit_ms": time.time_ns() // 1_000_000, "message": "process exiting on SIGTERM"}), flush=True)
    raise SystemExit(0)


def field(path, key):
    for row in path.read_text().splitlines():
        name, value, *_ = row.split()
        if name == key:
            return int(value)
    raise ValueError(key)


class Probe(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/ready":
            self.send_error(404)
            return
        current = int((CGROUP / "memory.current").read_text())
        data = json.dumps({
            "id": os.uname().nodename,
            "started_ms": START,
            "sample_ms": time.time_ns() // 1_000_000,
            "working_set": current - field(CGROUP / "memory.stat", "inactive_file"),
            "host_available": field(Path("/proc/meminfo"), "MemAvailable:") * 1024,
            "oom_kill": field(CGROUP / "memory.events", "oom_kill"),
            "increments": len(blocks),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    if (CGROUP / "memory.max").read_text().strip() != str(96 * 1024 * 1024):
        raise SystemExit("An isolated 96 MiB cgroup v2 is required")
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGUSR1, grow)
    HTTPServer(("127.0.0.1", 8080), Probe).serve_forever()
