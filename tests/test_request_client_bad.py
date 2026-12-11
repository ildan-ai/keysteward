"""Hostile answers and local refusals of the `request` command: one line, no value."""

import io
import json
import struct
import sys
from types import SimpleNamespace

import pytest

from keysteward import client
from test_request_client import GOOD, SENTINEL, Stub, run
from transport import socket_transport_only

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the socket transport does not exist on Windows"
)


def _head(status=200, headers=None) -> bytes:
    head = {"ok": True, "status": status, "headers": headers or {}, "stream": True}
    return json.dumps(head).encode() + b"\n"


HEAD_CASES = [
    pytest.param(b"x" * 17000 + b"\n", id="head-line-over-16k"),
    pytest.param(b"x" * 300, id="head-line-unterminated"),
    pytest.param(
        b'{"ok": true, "status": 200, "headers": {}, "stream": true, "x": '
        + b"[" * 1000
        + b"]" * 1000
        + b"}\n",
        id="head-nested-1000-deep",
    ),
    pytest.param(
        _head(headers={f"h{i:02d}": "v" for i in range(33)}), id="33-answer-headers"
    ),
    pytest.param(_head(headers={"n" * 65: "v"}), id="answer-header-name-of-65"),
    pytest.param(_head(headers={"n": "v" * 8193}), id="answer-header-value-of-8193"),
    pytest.param(_head(99), id="status-99"),
    pytest.param(_head(600), id="status-600"),
    pytest.param(_head(True), id="status-true"),
]

CHUNK_CASES = [
    pytest.param(_head() + struct.pack(">I", 200 * 1024 * 1024), id="chunk-of-200mib"),
    pytest.param(_head() + struct.pack(">I", 10) + b"abc", id="chunk-cut-short"),
]


@socket_transport_only
@pytest.mark.parametrize("answer", HEAD_CASES)
def test_a_hostile_answer_head_is_one_stderr_line_and_no_output(
    short_dir, monkeypatch, answer
):
    got = run(GOOD, monkeypatch, short_dir, stdin=b"x", answer=answer)
    assert got.code != 0 and got.out == b""
    assert got.err.count("\n") == 1 and got.err.endswith("\n")
    assert "Traceback" not in got.err and SENTINEL not in got.err


@pytest.mark.parametrize("answer", CHUNK_CASES)
@socket_transport_only
def test_a_hostile_chunk_keeps_the_head_line_and_one_stderr_line(
    short_dir, monkeypatch, answer
):
    got = run(GOOD, monkeypatch, short_dir, stdin=b"x", answer=answer)
    want = (
        json.dumps({"ok": True, "status": 200, "headers": {}, "stream": True}).encode()
        + b"\n"
    )
    assert got.code != 0 and got.out == want
    assert got.err.count("\n") == 1 and got.err.endswith("\n")
    assert "Traceback" not in got.err and SENTINEL not in got.err


def test_a_body_over_the_limit_is_refused_before_anything_is_sent(
    short_dir, monkeypatch
):
    from keysteward import client_request

    monkeypatch.setattr(client_request, "MAX_BODY", 10)
    got = run(GOOD, monkeypatch, short_dir, stdin=b"12345678901", answer=b"")
    assert got.code == 1 and got.out == b""
    assert got.err.count("\n") == 1 and "10" in got.err
    assert got.stub.accepts == 0


def test_a_repeated_header_name_in_another_case_is_refused_locally(
    short_dir, monkeypatch
):
    argv = GOOD + ["--header", "X-A:1", "--header", "x-a:2"]
    got = run(argv, monkeypatch, short_dir, stdin=b"x", answer=b"")
    assert got.code in (1, 2) and got.out == b"" and got.err.count("\n") == 1
    assert got.stub.accepts == 0


@pytest.mark.parametrize(
    "argv",
    [
        ("alpha", "POST", "/x", "--header", "nocolon"),
        ("alpha", "POST"),
        ("alpha", "POST", "/x", "extra"),
        (),
        ("alpha", "POST", "/x", "--header"),
    ],
    ids=["no-colon", "no-path", "extra-word", "empty", "dangling-flag"],
)
def test_a_header_with_no_colon_and_a_wrong_argument_count_are_usage_errors(
    short_dir, monkeypatch, argv
):
    got = run(list(argv), monkeypatch, short_dir, stdin=b"", answer=b"")
    assert got.code == 2 and got.out == b""
    assert got.err.splitlines()[0].startswith("usage:")
    if got.stub:
        assert got.stub.accepts == 0


class _Deaf(Stub):
    """Answers at once and closes without reading anything the client sends."""

    def _run(self) -> None:
        self._listener.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except OSError:
                continue
            self.accepts += 1
            try:
                conn.sendall(self._answer)
            except OSError:
                pass
            conn.close()
        self._listener.close()


@socket_transport_only
def test_a_refusal_sent_before_the_body_is_read_still_reaches_the_client(
    short_dir, monkeypatch
):
    path = short_dir / "deaf.sock"
    handle = _Deaf(path, b'{"ok": false, "code": "peer-refused"}\n')
    monkeypatch.setenv("KEYSTEWARD_SOCKET", str(path))
    stdin = SimpleNamespace(
        buffer=io.BytesIO(b"z" * (3 * 1024 * 1024)), isatty=lambda: False
    )
    out, err = io.BytesIO(), io.BytesIO()
    monkeypatch.setattr(sys, "stdin", stdin, raising=False)
    monkeypatch.setattr(
        sys, "stdout", SimpleNamespace(buffer=out, isatty=lambda: False)
    )
    monkeypatch.setattr(
        sys, "stderr", io.TextIOWrapper(err, encoding="utf-8", write_through=True)
    )
    from keysteward import client_request

    code = client_request.main(GOOD)
    handle.stop()
    assert code == 11 and out.getvalue() == b""
    assert err.getvalue().decode() == "keysteward refused the request (peer-refused)\n"
    assert handle.accepts == 1 and client.START_HINT


@socket_transport_only
def test_a_failed_connect_closes_its_socket(short_dir, monkeypatch):
    import gc
    import warnings

    from keysteward import client_request
    from keysteward.client_request import RequestError

    monkeypatch.setenv("KEYSTEWARD_SOCKET", str(short_dir / "nothing.sock"))
    gc.collect()
    for _ in range(50):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with pytest.raises(RequestError) as raised:
                client_request.send("alpha", "GET", "/x")
            assert str(raised.value) == client.START_HINT
            gc.collect()
        assert not [w for w in caught if w.category is ResourceWarning]
