import io
import json
import os
import socket
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from keysteward import proxy as px
from keysteward import server as kserver
from keysteward.ratelimit import RateLimiter
from keysteward.table import KeyTable
from test_broker import FIVE, AllowAll, loaded_table  # noqa: F401
from test_contract import GOLDEN, Refuse, raw_exchange
from test_unix_proxy import Setup, ask_raw, ask_v2, decode
from test_win_proxy import proxy_config

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix socket")


def build(
    short_dir,
    name,
    *,
    table=None,
    verifier=None,
    limiter=None,
    max_seconds=3600.0,
    elapsed=lambda: 0.0,
):
    """The contract rig with the proxy on: one place, kept short."""
    table = table or loaded_table()
    config = proxy_config()
    server = kserver.Server(
        table,
        verifier or AllowAll(),
        str(short_dir / name / "b.sock"),
        services=FIVE,
        log=lambda line: None,
        elapsed=elapsed,
        max_seconds=max_seconds,
        limiter=limiter,
        scopes={"my-llm-cli": FIVE},
        get_services=FIVE,
        proxy_factory=lambda log: px.ProxyHandler(
            config, table, log=log, stamp=lambda: "T"
        ),
    )
    server.acquire()
    server.bind()
    return server


@pytest.mark.parametrize("code", sorted(GOLDEN["answers"]))
def test_each_golden_answer_is_unchanged_with_the_proxy_enabled(short_dir, code):
    payload = {
        "unknown-service": b'{"v": 1, "service": "NOPE"}\n',
        "malformed": b"x" * 600 + b"\n",
    }.get(code, GOLDEN["request_line"].encode())
    expired = code == "expired"
    server = build(
        short_dir,
        f"p-{code}",
        table=KeyTable() if code == "not-loaded" else None,
        verifier=Refuse() if code == "peer-refused" else None,
        limiter=RateLimiter(total=0) if code == "rate-limited" else None,
        max_seconds=1.0 if expired else 3600.0,
        elapsed=(lambda: 5.0) if expired else (lambda: 0.0),
    )
    try:
        got = raw_exchange(server._path, payload)
    finally:
        server.stop()
    assert got.decode() == GOLDEN["answers"][code]


def test_a_get_for_a_proxy_service_is_proxy_only_and_audited_and_a_request_for_a_get_service_is_not_proxy_only(
    short_dir,
):
    setup = Setup(short_dir)
    try:
        assert ask_raw(setup, b'{"v": 1, "service": "alpha"}\n') == (
            b'{"ok": false, "code": "proxy-only"}\n'
        )
        assert any("result=proxy-only" in line for line in setup.lines)
        head, _, _ = decode(ask_v2(setup, service="gamma"))
        assert head["code"] != "proxy-only" and head.get("reason")
    finally:
        setup.server.stop()


CODE = """\
import sys; sys.path.insert(0, sys.argv[2])
import keysteward.server as ks, keysteward.table as kt
from keysteward.peer.base import PeerVerdict
print(ks.__file__, flush=True)
class V:
    def verify(self, conn): return PeerVerdict("tool", 1)
table = kt.KeyTable(); table.load("alpha", b"old-value")
try:
    server = ks.Server(table, V(), sys.argv[1], services=("alpha",),
        log=lambda line: print(line, file=sys.stderr, flush=True),
        elapsed=lambda: 0.0, max_seconds=3600.0)
except TypeError as exc:
    print("ctor:" + str(exc), flush=True); raise SystemExit(3)
server.acquire(); server.bind()
print("ready", flush=True); sys.stdin.buffer.read()
"""
NO_OLD_SOURCE = "no 0.1.0 source: set KS_OLD_SRC or fetch the tag"


@pytest.fixture
def old_tree(tmp_path):
    named = os.environ.get("KS_OLD_SRC")
    if named and (Path(named) / "keysteward" / "server.py").exists():
        yield Path(named)
        return
    root = tmp_path / "old"
    got = subprocess.run(
        ["git", "archive", "0.1.0"],
        capture_output=True,
        cwd=Path(__file__).resolve().parent.parent,
        check=False,
    )
    if got.returncode != 0:
        pytest.skip(NO_OLD_SOURCE)
    with tarfile.open(fileobj=io.BytesIO(got.stdout)) as tar:
        tar.extractall(root)
    src = root / "src"
    if not (src / "keysteward" / "server.py").exists():
        pytest.skip(NO_OLD_SOURCE)
    yield src


def one_answer(path, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(path)
        conn.sendall(payload)
        return conn.makefile("rb").readline()


def test_the_old_daemon_answers_a_v2_line_malformed(old_tree, short_dir):
    sock = str(short_dir / "old.sock")
    child = subprocess.Popen(
        [sys.executable, "-I", "-c", CODE, sock, str(old_tree)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        first = child.stdout.readline().decode()
        if first.startswith("ctor:"):
            pytest.fail("the old Server rejected the new-style call: " + first)
        assert Path(first.strip()).resolve().is_relative_to(Path(old_tree).resolve())
        ready = child.stdout.readline().strip()
        if ready != b"ready":
            child.kill()
            child.wait(timeout=5)
            pytest.fail(
                "the old daemon never reported ready: " + child.stderr.read().decode()
            )
        assert (
            one_answer(
                sock,
                b'{"v": 2, "op": "request", "service": "alpha", '
                b'"method": "GET", "path": "/x", "headers": {}, "body_len": 0}\n',
            )
            == b'{"ok": false, "code": "malformed"}\n'
        )
        got = json.loads(one_answer(sock, b'{"v": 1, "service": "alpha"}\n'))
        assert got == {"ok": True, "value": "old-value"}
    finally:
        child.kill()
        child.wait(timeout=5)
