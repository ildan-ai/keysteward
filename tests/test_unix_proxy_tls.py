"""The v2 proxy request over the Unix socket against a real local TLS upstream.

The whole chain is real: an AF_UNIX client, the socket server, the proxy handler
and a local TLS server with a test root. Nothing is installed anywhere; these
tests need the `openssl` command and a Unix socket, and skip without either.
"""

import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time

import pytest

from keysteward import config as cfg
from keysteward import proxy as px
from keysteward import server as kserver
from keysteward.peer.base import PeerVerdict
from keysteward.table import KeyTable
from test_unix_proxy import decode
from test_win_tls import (
    HOST,
    KEY,
    Authority,
    find_openssl,
    read_request,
    respond,
    self_signed,
    start,
)
from winfakes import USER_SID

pytestmark = [
    pytest.mark.skipif(sys.platform == "win32", reason="Unix socket"),
    pytest.mark.skipif(find_openssl() is None, reason="no openssl command"),
]


class Allow:
    def verify(self, conn):
        return PeerVerdict("tool", 4242)


class Rig:
    def __init__(self, server, path, lines, table):
        self.server, self.path, self.lines, self.table = server, path, lines, table


def tls_rig(servers, pki, tls_server, tmp, limits=None, resolver=None) -> Rig:
    lines = []
    table = KeyTable()
    table.load("alpha", KEY.encode())
    context = px.tls_context()
    context.load_verify_locations(str(pki.pem))
    config = cfg.Config(
        services=("alpha",), sanctioned={}, vault="V", account=None, op="",
        max_seconds=3600.0, socket_override=None, user_sid=USER_SID,
        proxies={"alpha": cfg.ProxyService(
            host=HOST, port=tls_server.port, header="Authorization",
            value_format="Bearer {key}", pass_headers=())},
        limits=limits or cfg.ProxyLimits(),
    )  # fmt: skip
    handler = lambda log: px.ProxyHandler(  # noqa: E731
        config,
        table,
        connector=lambda proxy, address, lim: px.HttpsConnection(
            proxy, "127.0.0.1", lim, context
        ),
        resolver=resolver or (lambda h, p: ["93.184.216.34"]),
        log=log,
        stamp=lambda: "T",
    )
    directory = tempfile.mkdtemp(dir="/tmp")
    path = os.path.join(directory, "b.sock")
    server = kserver.Server(
        table,
        Allow(),
        path,
        services=("alpha",),
        scopes={"tool": ("alpha",)},
        get_services=(),
        log=lines.append,
        elapsed=lambda: 0.0,
        max_seconds=3600.0,
        proxy_factory=handler,
    )
    server.acquire()
    server.bind()
    return Rig(server, path, lines, table)


@pytest.fixture
def rigs(servers):
    made = []
    yield made
    for rig in made:
        rig.server.stop()
        shutil.rmtree(os.path.dirname(rig.path), ignore_errors=True)


def ask(rig, path="/v1/x", headers=None, body=b"", method="GET") -> bytes:
    line = json.dumps(
        {
            "v": 2,
            "op": "request",
            "service": "alpha",
            "method": method,
            "path": path,
            "headers": headers or {},
            "body_len": len(body),
        }
    )
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(30)
        sock.connect(rig.path)
        try:
            sock.sendall(line.encode() + b"\n" + body)
        except OSError:
            pass
        try:
            return sock.makefile("rb").read()
        except OSError:
            return b""


def settled(made, servers, pki, tls_server, tmp=None, **kwargs) -> Rig:
    built = tls_rig(servers, pki, tls_server, tmp, **kwargs)
    made.append(built)
    return built


def head_of(data: bytes) -> dict:
    return json.loads(data.split(b"\n", 1)[0])


def test_a_good_chain_is_served_and_the_key_is_added_upstream(pki, servers, rigs):
    seen = []

    def handler(conn):
        seen.append(read_request(conn))
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        )

    server = start(servers, *pki.leaf("good", HOST), handler)
    raw = ask(settled(rigs, servers, pki, server))
    head, body, trailer = decode(raw)
    assert head["ok"] is True and head["status"] == 200
    assert (body, trailer) == (b"hello", {"result": "ok"})
    request = seen[0].decode()
    assert f"Authorization: Bearer {KEY}" in request
    assert f"Host: {HOST}:{server.port}" in request
    assert "Accept-Encoding: identity" in request and "Connection: close" in request
    assert KEY.encode() not in raw


@pytest.mark.parametrize(
    "case", ["wrong-name", "untrusted-root", "self-signed", "expired"]
)
def test_a_bad_certificate_is_upstream_tls_and_no_request_is_sent(
    pki, servers, rigs, tmp_path, case
):
    other = Authority(tmp_path, "other")
    seen = []
    if case == "wrong-name":
        cert, key = pki.leaf("c", "other.example.net")
    elif case == "untrusted-root":
        cert, key = other.leaf("c", HOST)
    elif case == "self-signed":
        cert, key = self_signed(tmp_path, "c", HOST)
    else:
        cert, key = pki.leaf("c", HOST, expired=True)
    server = start(servers, cert, key, lambda conn: seen.append(read_request(conn)))
    raw = ask(settled(rigs, servers, pki, server, tmp_path))
    assert head_of(raw) == {"ok": False, "code": "upstream-tls"}
    assert seen == []


@pytest.mark.parametrize(
    "path,headers,reached",
    [
        ("/x", {}, 1),
        ("http://evil.example/x", {}, 0),
        ("/x", {"Host": HOST}, 0),
        ("/x", {"Authorization": "Bearer x"}, 0),
    ],
)
def test_a_path_cannot_choose_the_host(pki, servers, rigs, path, headers, reached):
    server = start(servers, *pki.leaf("good", HOST), respond(b"ok"))
    raw = ask(settled(rigs, servers, pki, server), path=path, headers=headers)
    head = head_of(raw)
    assert head["ok"] is (reached == 1)
    if not reached:
        assert head == {"ok": False, "code": "malformed"}
    time.sleep(0.3)
    assert server.accepted == reached


@pytest.mark.parametrize(
    "method,path,headers",
    [
        ("GET", "/a\rb", {}),
        ("GET", "/a\nb", {}),
        ("GET", "/" + "x" * 2049, {}),
        ("TRACE", "/x", {}),
        ("GET", "/x", {"X-A": "a\rb"}),
        ("GET", "/x", {"X-A": "a\nb"}),
    ],
    ids=["cr-path", "lf-path", "long-path", "trace", "cr-value", "lf-value"],
)
def test_a_bad_path_header_or_method_is_malformed_and_connects_nowhere(
    pki, servers, rigs, method, path, headers
):
    server = start(servers, *pki.leaf("good", HOST), respond(b"ok"))
    raw = ask(
        settled(rigs, servers, pki, server), path=path, headers=headers, method=method
    )
    assert head_of(raw) == {"ok": False, "code": "malformed"}
    time.sleep(0.3)
    assert server.accepted == 0


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.5", "169.254.1.1", "0.0.0.0", "224.0.0.1"],
)
def test_a_name_that_resolves_inside_the_machine_is_upstream_unreachable(
    pki, servers, rigs, address
):
    server = start(servers, *pki.leaf("good", HOST), respond(b"ok"))
    rig = settled(rigs, servers, pki, server, resolver=lambda h, p: [address])
    assert head_of(ask(rig)) == {"ok": False, "code": "upstream-unreachable"}
    time.sleep(0.3)
    assert server.accepted == 0


def test_proxy_environment_variables_are_ignored(pki, servers, rigs, monkeypatch):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    hits = []
    done = []

    def loop():
        while not done:
            try:
                listener.accept()
                hits.append(1)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "HTTP_PROXY"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{port}")
    server = start(servers, *pki.leaf("good", HOST), respond(b"hello"))
    head, body, _ = decode(ask(settled(rigs, servers, pki, server)))
    done.append(1)
    listener.close()
    assert (head["status"], body) == (200, b"hello")
    assert hits == []
