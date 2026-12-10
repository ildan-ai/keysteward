"""End-to-end tests for the ks-http-adapter example (runs the file as a subprocess)."""

import contextlib
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from adapter_support import (
    ADAPTER_PATH,
    env_for,
    read_log,
    write_standin,
)

CHILD = """\
import hashlib, ipaddress, json, os, sys, time, urllib.parse, urllib.request, urllib.error
url = os.environ["KS_ADAPTER_URL"]
tok = os.environ["KS_ADAPTER_TOKEN"]
host = urllib.parse.urlparse(url).hostname
def get(target, send=True):
    req = urllib.request.Request(url + target)
    if send:
        req.add_header("Authorization", "Bearer " + tok)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
if os.environ.get("CHILD_MODE") == "sleep":
    ok, _ = get("/v1/models")
    assert ok == 200, ok
    with open(sys.argv[1], "w") as fh:
        fh.write(f"{os.getpid()}\\n")
    time.sleep(60)
    sys.exit(0)
st, body = get("/v1/models")
out = {
    "url": url,
    "toklen": len(tok),
    "sha": hashlib.sha256(tok.encode()).hexdigest(),
    "loop": ipaddress.ip_address(host).is_loopback,
    "argv": sys.argv,
    "status": st,
    "body": body,
    "notok": get("/v1/models", send=False)[0],
    "other": get("/other")[0],
}
print(json.dumps(out))
sys.exit(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
"""


def write_child(work: Path, mode: str = "probe") -> Path:
    path = work / f"child_{mode}.py"
    path.write_text(f"#!{sys.executable}\n{CHILD}")
    path.chmod(0o755)
    return path


def adapter_cmd(standin: Path, child: Path, *args: str) -> list[str]:
    return [
        sys.executable,
        str(ADAPTER_PATH),
        "--client",
        str(standin),
        "--service",
        "svc",
        "--allow-path",
        "/v1/",
        "--",
        str(child),
        *args,
    ]


def run_adapter(work: Path, standin: Path, child: Path, *args: str, timeout: int = 30):
    return subprocess.run(
        adapter_cmd(standin, child, *args),
        capture_output=True,
        text=True,
        env=env_for(work, STANDIN_LOG=str(work / "calls.jsonl")),
        timeout=timeout,
    )


def wait_for(check, timeout: float = 10.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return False


def holds_token(data: bytes, length: int, digest: str) -> bool:
    """Whether the run's token, known here only by its length and hash, is in data."""
    for run in re.findall(rb"[A-Za-z0-9_-]+", data):
        for start in range(len(run) - length + 1):
            if hashlib.sha256(run[start : start + length]).hexdigest() == digest:
                return True
    return False


def assert_token_nowhere(work: Path, proc, out: dict) -> None:
    places = [proc.stdout.encode(), proc.stderr.encode()]
    places += [path.read_bytes() for path in work.rglob("*") if path.is_file()]
    assert read_log(work / "calls.jsonl"), "the client's own record is one place"
    for data in places:
        assert not holds_token(data, out["toklen"], out["sha"])


def test_the_token_scan_finds_a_planted_token():
    digest = hashlib.sha256(b"planted-value").hexdigest()
    assert holds_token(b"x=abcplanted-valuexyz\n", 13, digest)
    assert not holds_token(b"x=abcplanted-valu\n", 13, digest)


@pytest.fixture()
def standin(tmp_path):
    return write_standin(tmp_path)


@pytest.mark.parametrize("code", [0, 7])
def test_end_to_end(tmp_path, standin, code):
    child = write_child(tmp_path)
    proc = run_adapter(tmp_path, standin, child, str(code))
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["toklen"] >= 32
    assert out["loop"] is True
    assert out["argv"] == [str(child), str(code)]
    assert out["status"] == 200
    assert json.loads(out["body"]) == {"answer": 1}
    assert out["notok"] == 401
    assert out["other"] == 403
    assert proc.returncode == code
    assert_token_nowhere(tmp_path, proc, out)


def test_two_runs_different_tokens(tmp_path, standin):
    child = write_child(tmp_path)
    digests = set()
    for _ in range(2):
        proc = run_adapter(tmp_path, standin, child)
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        digests.add(out["sha"])
        assert_token_nowhere(tmp_path, proc, out)
    assert len(digests) == 2


def test_server_stops_with_child(tmp_path, standin):
    child = write_child(tmp_path)
    proc = run_adapter(tmp_path, standin, child)
    assert proc.returncode == 0
    url = json.loads(proc.stdout.strip().splitlines()[-1])["url"]
    port = int(url.rsplit(":", 1)[1])
    import socket

    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=3)


def test_sigterm_stops_child(tmp_path, standin):
    child = write_child(tmp_path, "sleep")
    marker = tmp_path / "marker"
    env = env_for(
        tmp_path, STANDIN_LOG=str(tmp_path / "calls.jsonl"), CHILD_MODE="sleep"
    )
    proc = subprocess.Popen(
        adapter_cmd(standin, child, str(marker)),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    pid = None
    try:
        assert wait_for(lambda: marker.exists() and marker.read_text().endswith("\n"))
        pid = int(marker.read_text())
        os.kill(pid, 0)  # raises if the child is not running before the signal
        proc.send_signal(signal.SIGTERM)
        assert wait_for(lambda: proc.poll() is not None, timeout=15), "adapter hung"
        assert proc.returncode == 128 + signal.SIGTERM
        # The adapter waited for its child, so no process has the pid now.
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
        pid = None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        if pid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


def test_the_child_may_not_dump_core(tmp_path, standin):
    child = tmp_path / "child_core.py"
    child.write_text(
        f"#!{sys.executable}\n"
        "import resource\n"
        "print(resource.getrlimit(resource.RLIMIT_CORE))\n"
    )
    child.chmod(0o755)
    done = run_adapter(tmp_path, standin, child)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "(0, 0)"
