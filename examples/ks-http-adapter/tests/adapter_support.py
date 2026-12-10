"""Shared helpers for the ks-http-adapter tests. No tests live here."""

import http.client
import importlib.util
import json
import os
import sys
import threading
from pathlib import Path

ADAPTER_PATH = Path(__file__).resolve().parents[1] / "ks_http_adapter.py"
TOKEN = "stand-in-run-value-0123456789abcdef"


def load_adapter():
    spec = importlib.util.spec_from_file_location("ks_http_adapter", ADAPTER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def env_for(work: Path, **extra) -> dict:
    env = dict(os.environ)
    env["HOME"] = str(work)
    env["TMPDIR"] = str(work)
    env.update(extra)
    return env


STANDIN_MODES = ("ok", "fail11", "garbage", "late-fail")


def write_standin(directory: Path) -> Path:
    """Stand-in client: logs the call, then behaves by STANDIN_MODE."""
    script = directory / "standin_client.py"
    body = f"""#!{sys_executable()}
import json, os, sys

log_path = os.environ["STANDIN_LOG"]
data = sys.stdin.buffer.read() if sys.stdin is not None else b""
entry = {{"argv": sys.argv, "stdin": data.decode("latin-1")}}
with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(entry) + "\\n")

mode = os.environ.get("STANDIN_MODE", "ok")
if mode == "fail11":
    sys.stderr.write("STANDIN-STDERR-MARKER\\n")
    sys.exit(11)
if mode == "garbage":
    sys.stdout.write("not json\\n")
    sys.exit(0)
head = os.environ.get(
    "STANDIN_HEAD",
    '{{"ok": true, "status": 200, "headers": {{"content-type": "application/json"}}}}',
)
sys.stdout.write(head + "\\n")
if mode == "late-fail":
    sys.stdout.write("partial-")
    sys.stdout.flush()
    sys.exit(1)
body_file = os.environ.get('STANDIN_BODY_FILE')
if body_file:
    sys.stdout.flush()
    sys.stdout.buffer.write(open(body_file, 'rb').read())
else:
    sys.stdout.write(os.environ.get('STANDIN_BODY', '{{"answer": 1}}'))
sys.stdout.flush()
sys.exit(0)
"""
    script.write_text(body, encoding="utf-8")
    script.chmod(0o755)
    return script


def sys_executable() -> str:
    return sys.executable


def read_log(path: Path) -> list[dict]:
    if not path.exists():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            entries.append(json.loads(line))
    return entries


class Running:
    """A started adapter server, queried over loopback only."""

    def __init__(self, module, allow, client):
        self.server = module.make_server("127.0.0.1", 0, "svc", allow, client, TOKEN)
        self.host, self.port = self.server.server_address[:2]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @classmethod
    def start(cls, module, allow, client):
        return cls(module, allow, client)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(
        self,
        method,
        target,
        headers=None,
        body=None,
        token=TOKEN,
        auth="bearer",
        timeout=10,
    ):
        merged = {}
        if token is not None:
            if auth == "bearer":
                merged["Authorization"] = f"Bearer {token}"
            elif auth in ("x-api-key", "x-goog-api-key"):
                merged[auth] = token
            elif auth is not None:
                raise ValueError(f"unknown auth {auth!r}")
        if headers:
            merged.update(headers)
        payload = body if body is not None else b""
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        try:
            conn.request(method, target, body=payload, headers=merged)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()
