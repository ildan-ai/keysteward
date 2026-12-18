"""The v2 proxy over the Unix socket: redirects, limits, streaming and reflection."""

import base64
import json
import re
import socket
import sys
import time

import pytest

from keysteward import config as cfg
from keysteward import proxy as px
from test_unix_proxy import decode
from test_unix_proxy_tls import ask, settled  # noqa: F401
from test_win_tls import (
    HOST,
    KEY,
    find_openssl,
    read_request,
    respond,
    self_signed,
    start,
)

pytestmark = [
    pytest.mark.skipif(sys.platform == "win32", reason="Unix socket"),
    pytest.mark.skipif(find_openssl() is None, reason="no openssl command"),
]


def chunked_head(conn):
    read_request(conn)
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    conn.sendall(head)


def respond_after_body(body: bytes):
    """Answer like respond, but drain the announced request body first.

    A TCP close with unread received data resets the connection, so an
    upstream that never reads the body makes the proxy report
    upstream-unreachable instead of the answer.
    """

    def handler(conn) -> None:
        data = read_request(conn)
        head, _, rest = data.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n"):
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(value.strip() or b"0")
        remaining = length - len(rest)
        while remaining > 0:
            chunk = conn.recv(min(remaining, 4096))
            if not chunk:
                break
            remaining -= len(chunk)
        head = (
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        )
        conn.sendall(head.encode() + body)

    return handler


def send_chunks(conn, parts, pause=0.0):
    for part in parts:
        conn.sendall(f"{len(part):x}\r\n".encode() + part + b"\r\n")
        if pause:
            time.sleep(pause)


def test_a_redirect_is_returned_and_the_second_host_is_never_reached(
    pki, servers, rigs
):
    cert, key = pki.leaf("good", HOST)
    second = start(servers, cert, key, respond(b"second"))
    where = f"https://{HOST}:{second.port}/next"
    first = start(
        servers, cert, key, respond(b"", "302 Found", f"Location: {where}\r\n")
    )
    head, _, _ = decode(ask(settled(rigs, servers, pki, first)))
    assert head["status"] == 302 and head["headers"]["Location"] == where
    time.sleep(0.3)
    assert second.accepted == 0


def test_limits_over_the_socket(pki, servers, rigs):
    big = start(servers, *pki.leaf("good", HOST), respond(b"x" * 5000))
    rig = settled(rigs, servers, pki, big, limits=cfg.ProxyLimits(response_bytes=1000))
    head, _, trailer = decode(ask(rig))
    assert head["ok"] is True and trailer == {"result": "limit"}
    small = start(servers, *pki.leaf("good", HOST), respond(b"y" * 11))
    rig = settled(rigs, servers, pki, small, limits=cfg.ProxyLimits(request_bytes=10))
    assert ask(rig, body=b"z" * 11) == b'{"ok": false, "code": "malformed"}\n'
    time.sleep(0.3)
    assert small.accepted == 0
    slow = start(
        servers,
        *pki.leaf("good", HOST),
        lambda conn: chunked_head(conn) or time.sleep(3),
    )
    rig = settled(rigs, servers, pki, slow, limits=cfg.ProxyLimits(idle_seconds=0.5))
    assert decode(ask(rig))[2] == {"result": "limit"}


def test_three_chunks_one_second_apart_reach_the_client_while_the_upstream_is_still_producing(
    pki, servers, rigs
):
    stamps = []

    def dribble(conn):
        chunked_head(conn)
        send_chunks(conn, [b"part-0\n", b"part-1\n"], 1.0)
        stamps.append(time.monotonic())
        send_chunks(conn, [b"part-2\n"])
        conn.sendall(b"0\r\n\r\n")

    rig = settled(rigs, servers, pki, start(servers, *pki.leaf("good", HOST), dribble))
    line = json.dumps(
        {
            "v": 2,
            "op": "request",
            "service": "alpha",
            "method": "GET",
            "path": "/s",
            "headers": {},
            "body_len": 0,
        }
    ).encode()
    raw, first_frame = b"", None
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(15)
        sock.connect(rig.path)
        sock.sendall(line + b"\n")
        while True:
            piece = sock.recv(4096)
            if not piece:
                break
            raw += piece
            if first_frame is None and b"\n" in raw and len(raw) >= raw.find(b"\n") + 5:
                first_frame = time.monotonic()
    assert first_frame < stamps[0]
    assert decode(raw)[1] == b"part-0\npart-1\npart-2\n"


@pytest.mark.parametrize("offset", range(1, len(KEY)))
def test_a_key_echoed_split_at_every_offset_is_reflected_and_never_sent(
    pki, servers, rigs, offset
):
    def splitter(conn):
        chunked_head(conn)
        send_chunks(conn, [KEY[:offset].encode(), KEY[offset:].encode()], 0.05)
        conn.sendall(b"0\r\n\r\n")

    rig = settled(rigs, servers, pki, start(servers, *pki.leaf("good", HOST), splitter))
    raw = ask(rig)
    _, _, trailer = decode(raw)
    assert trailer == {"result": "reflected"} and KEY.encode() not in raw
    if offset >= 6:
        assert KEY[:offset].encode() not in raw


def test_every_output_is_free_of_the_key_and_the_audit_lines_carry_no_request_text(
    pki, servers, rigs, tmp_path
):
    server = start(servers, *pki.leaf("good", HOST), respond_after_body(b"allclear"))
    rig = settled(rigs, servers, pki, server)
    raws = [
        ask(
            rig,
            path="/v1/x?secret=ZZZ",
            headers={"Content-Type": "application/json"},
            body=b"bodytext",
        ),
        ask(rig, method="TRACE"),
    ]
    bad = start(servers, *self_signed(tmp_path, "bad", HOST), respond(b"no"))
    raws.append(ask(settled(rigs, servers, pki, bad, tmp_path)))
    marks = [
        KEY.encode(),
        base64.b64encode(KEY.encode()),
        base64.urlsafe_b64encode(KEY.encode()),
        KEY.encode().hex().encode(),
        b"ZZZ",
        b"bodytext",
        b"application/json",
    ]
    text_marks = [mark.decode() for mark in marks]
    assert all(not any(mark in raw for mark in marks) for raw in raws)
    # The handler thread writes the audit line; poll for it instead of reading at once.
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not any(
        "result=ok" in line for line in rig.lines
    ):
        time.sleep(0.05)
    assert not any(any(mark in line for mark in text_marks) for line in rig.lines)
    shape = re.compile(
        r"audit \S+ service=\S+ pid=\d+ ppid=\d+ mode=proxy tool=\S+ method=\S+ "
        r"host=\S+ path=/v1/x status=\d+ req=\d+ resp=\d+ ms=\d+ result=ok session=\S+"
    )
    handled = [line for line in rig.lines if "result=ok" in line]
    assert handled and all(shape.fullmatch(line) for line in handled)


def test_a_connector_exception_with_the_key_in_its_text_leaves_only_the_class_name(
    pki, servers, rigs, monkeypatch
):
    def blow(proxy, address, lim, context=None):
        raise RuntimeError(KEY)

    monkeypatch.setattr(px, "HttpsConnection", blow)
    server = start(servers, *pki.leaf("good", HOST), respond(b"ok"))
    rig = settled(rigs, servers, pki, server)
    note = "internal error in a request (RuntimeError)"
    lines = rig.lines
    assert (
        ask(rig) == b""
        and any(note in line for line in lines)
        and all(KEY not in line for line in lines)
    )
