"""The `request` command over the Unix socket: the wire, refusals, the answer."""

import io
import json
import os
import socket
import sys
import threading
from types import SimpleNamespace

import pytest

from keysteward import client, proxy
from transport import socket_transport_only

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the socket transport does not exist on Windows"
)

SENTINEL = "win-sentinel-0xD4E5F6"


class Stub:
    """A stand-in broker socket: record what arrives, send one answer."""

    def __init__(self, path, answer: bytes, hold=None) -> None:
        self.received = b""
        self.accepts = 0
        self._answer = answer
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if os.path.exists(str(path)):
            os.unlink(str(path))
        self._listener.bind(str(path))
        self._listener.listen(4)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        self._listener.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except OSError:
                continue
            self.accepts += 1
            data = b""
            conn.settimeout(0.5)
            while True:
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
            if self.accepts == 1:
                self.received = data
                try:
                    conn.sendall(self._answer)
                except OSError:
                    pass
            conn.close()
        self._listener.close()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(2.0)


def answer_bytes(status=200, headers=None, chunks=(), result="ok") -> bytes:
    head = json.dumps(
        {"ok": True, "status": status, "headers": headers or {}, "stream": True}
    )
    out = head.encode() + b"\n"
    for chunk in chunks:
        out += proxy.frame(chunk)
    out += proxy.END_OF_BODY + json.dumps({"result": result}).encode() + b"\n"
    return out


class _Terminal:
    """Standard input that claims to be a screen and refuses to be read."""

    def __init__(self) -> None:
        self.read_count = 0

    def read(self, *a):
        self.read_count += 1
        raise AssertionError("the body reader touched a terminal")

    readline = read

    def isatty(self) -> bool:
        return True


def run(argv, monkeypatch, short_dir, stdin=b"", tty_in=False, answer=b"", stub=True):
    path = short_dir / "broker.sock"
    handle = Stub(path, answer) if stub else None
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
    real_stdin = (
        _Terminal()
        if tty_in
        else SimpleNamespace(buffer=io.BytesIO(stdin), isatty=lambda: False)
    )
    out, err = io.BytesIO(), io.BytesIO()
    monkeypatch.setattr(sys, "stdin", real_stdin, raising=False)
    monkeypatch.setattr(
        sys, "stdout", SimpleNamespace(buffer=out, isatty=lambda: False)
    )
    monkeypatch.setattr(
        sys,
        "stderr",
        io.TextIOWrapper(err, encoding="utf-8", write_through=True),
    )
    from keysteward import client_request

    code = client_request.main(argv)
    if handle:
        handle.stop()
    return SimpleNamespace(
        code=code,
        out=out.getvalue(),
        err=err.getvalue().decode(),
        stub=handle,
        stdin=real_stdin,
    )


GOOD = [
    "alpha",
    "POST",
    "/v1/things",
    "--header",
    "Content-Type:application/json",
    "--header",
    "X-One: two",
]


@socket_transport_only
def test_one_request_round_trip(short_dir, monkeypatch):
    got = run(
        GOOD,
        monkeypatch,
        short_dir,
        stdin=b'{"a":1}',
        answer=answer_bytes(status=201, chunks=[b"ab", b"cd"]),
    )
    line, body = got.stub.received.split(b"\n", 1)
    assert json.loads(line) == {
        "v": 2,
        "op": "request",
        "service": "alpha",
        "method": "POST",
        "path": "/v1/things",
        "headers": {"Content-Type": "application/json", "X-One": "two"},
        "body_len": 7,
    }
    assert body == b'{"a":1}'
    want = json.dumps({"ok": True, "status": 201, "headers": {}, "stream": True}) + "\n"
    assert got.out == want.encode() + b"abcd"
    assert got.code == 0 and got.err == ""


@socket_transport_only
def test_an_upstream_error_status_still_exits_zero(short_dir, monkeypatch):
    assert run(GOOD, monkeypatch, short_dir, answer=answer_bytes(status=500)).code == 0


@pytest.mark.parametrize(
    ("answer", "expected", "code"),
    [
        (
            b'{"ok": false, "code": "peer-refused"}\n',
            "key broker refused the request (peer-refused)",
            11,
        ),
        (
            b'{"ok": false, "code": "proxy-only"}\n',
            "key broker refused the request (proxy-only)",
            11,
        ),
        (
            b'{"ok": false, "code": "unknown-service", "reason": '
            b'"gamma is a get service; ask with get"}\n',
            "key broker refused the request (unknown-service): "
            "gamma is a get service; ask with get",
            11,
        ),
        (
            b'{"ok": false, "code": "not-loaded"}\n',
            f"key broker holds no usable key (not-loaded); {client.START_HINT}",
            12,
        ),
        (
            b'{"ok": false, "code": "expired"}\n',
            f"key broker holds no usable key (expired); {client.START_HINT}",
            12,
        ),
        (
            b'{"ok": false, "code": "nope"}\n',
            "key broker sent an unreadable answer",
            13,
        ),
        (b"this is not json\n", "key broker sent an unreadable answer", 13),
    ],
)
@socket_transport_only
def test_refusal_lines(short_dir, monkeypatch, answer, expected, code):
    got = run(GOOD, monkeypatch, short_dir, stdin=b"x", answer=answer)
    assert got.code == code and got.out == b"" and got.err == expected + "\n"


@socket_transport_only
def test_no_daemon_gives_the_start_hint(short_dir, monkeypatch):
    got = run(GOOD, monkeypatch, short_dir, stub=False)
    assert got.code == 10 and got.out == b""
    assert got.err == client.START_HINT + "\n"


@socket_transport_only
def test_an_error_result_trailer_is_refused(short_dir, monkeypatch):
    got = run(
        GOOD,
        monkeypatch,
        short_dir,
        answer=answer_bytes(chunks=[b"zz"], result="reflected"),
    )
    assert got.code == 14
    assert got.out.startswith(b'{"ok": true') and b"zz" in got.out
    assert got.err.count("\n") == 1 and "reflected" in got.err


@socket_transport_only
def test_a_terminal_standard_input_sends_no_body(short_dir, monkeypatch):
    got = run(GOOD, monkeypatch, short_dir, tty_in=True, answer=answer_bytes())
    assert json.loads(got.stub.received.split(b"\n", 1)[0])["body_len"] == 0
    assert got.code == 0 and got.stdin.read_count == 0


@pytest.mark.parametrize("reason", [("x" * 201), "bad\x07reason"])
@socket_transport_only
def test_an_unusable_reason_is_not_echoed(short_dir, monkeypatch, reason):
    head = json.dumps({"ok": False, "code": "peer-refused", "reason": reason})
    got = run(GOOD, monkeypatch, short_dir, answer=head.encode() + b"\n")
    assert got.code == 11 and got.out == b""
    assert got.err == "key broker refused the request (peer-refused)\n"


def test_the_sentinel_never_appears(short_dir, monkeypatch):
    for got in (
        run(GOOD, monkeypatch, short_dir, answer=answer_bytes(chunks=[b"ab"])),
        run(GOOD, monkeypatch, short_dir, answer=b'{"ok": false}\n'),
    ):
        assert SENTINEL not in got.out.decode(errors="replace")
        assert SENTINEL not in got.err
