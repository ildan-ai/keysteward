"""The macOS client over the service: get, the checked hello and the stream.

`keysteward.client_mach` does not exist yet, so on the current code every test
here fails with an import error; the module lands in the next step.
"""

from __future__ import annotations

import os
import struct
import sys
import threading
from typing import Any, List, Sequence, Tuple

import pytest

from keysteward import client, client_mach, mach
from keysteward import proxy as px
from mach_support import MachSetup  # noqa: F401
from test_broker import SENTINEL
from test_unix_proxy import ToolVerifier, v2_line
from test_win_proxy import decode

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")


@pytest.fixture
def instance(short_dir, monkeypatch):
    path = str(short_dir / "x" / "b.sock")
    monkeypatch.setenv("KEY_BROKER_SOCKET", path)
    return path


@mac_only
def test_a_get_returns_the_value_and_shows_the_token(mach_setup, instance):
    setup = mach_setup(path=instance, get_services=("gamma",))
    seen: List[Tuple[int, ...]] = []
    try:
        value = client_mach.fetch("gamma", check=lambda words: seen.append(words))
    finally:
        setup.stop()
    assert value == f"{SENTINEL}-gamma"
    assert seen and seen[0][5] == os.getpid()


@mac_only
def test_a_refusing_check_never_shows_a_value(mach_setup, instance):
    setup = mach_setup(path=instance, get_services=("gamma",))
    try:
        with pytest.raises(RuntimeError) as raised:
            client_mach.fetch("gamma", check=lambda words: "pid")
    finally:
        setup.stop()
    assert str(raised.value) == "the answer did not come from the key broker (pid)"
    assert SENTINEL not in str(raised.value)


@mac_only
def test_a_refusal_code_becomes_its_stderr_line(mach_setup, instance):
    setup = mach_setup(path=instance, get_services=("gamma",))
    try:
        with pytest.raises(RuntimeError) as unknown:
            client_mach.fetch("nope", check=lambda words: None)
        setup.stop()
        setup = mach_setup(
            path=instance,
            verifier=ToolVerifier(allow=False),
            get_services=("gamma",),
        )
        with pytest.raises(RuntimeError) as refused:
            client_mach.fetch("gamma", check=lambda words: None)
    finally:
        setup.stop()
    assert str(unknown.value) == "key broker refused the request (unknown-service)"
    assert str(refused.value) == "key broker refused the request (peer-refused)"


@mac_only
def test_no_service_under_the_name_says_how_to_start(instance):
    with pytest.raises(RuntimeError) as raised:
        client_mach.fetch("gamma", check=lambda words: None)
    text = str(raised.value)
    lines = text.split("\n")
    assert lines[0] == client.START_HINT
    assert lines[1].startswith("session: ")
    assert lines[1][len("session: ") :]
    assert len(lines) == 2


@mac_only
def test_twenty_fetches_leave_no_port_name_behind(mach_setup, instance):
    setup = mach_setup(path=instance, get_services=("gamma",))
    kernel = mach.Mach()
    try:
        before = kernel.port_name_count()
        for _ in range(20):
            with pytest.raises(RuntimeError, match="unknown-service"):
                client_mach.fetch("nope", kernel=kernel, check=lambda words: None)
        assert kernel.port_name_count() == before
    finally:
        setup.stop()


@mac_only
def test_a_checked_request_streams_to_the_end(mach_setup, instance):
    setup = mach_setup(path=instance)
    try:
        source = client_mach.open_request(
            v2_line(b"{}"), b"{}", check=lambda words: None
        )
        try:
            data = b""
            while True:
                piece = source.read(65536, 5.0)
                if not piece:
                    break
                data += piece
        finally:
            source.close()
    finally:
        setup.stop()
    head, body, trailer = decode(data)
    assert head == {
        "ok": True,
        "status": 200,
        "headers": {"Content-Type": "text/plain"},
        "stream": True,
    }
    assert body == b"hello"
    assert trailer == {"result": "ok"}


class FakeService:
    """A stand-in service under the instance name that records what arrived."""

    def __init__(self, kernel: Any, name: str, reply_body: bytes) -> None:
        self.kernel = kernel
        self.ids: List[int] = []
        self.inline: List[bytes] = []
        self.reply_body = reply_body
        self.live = threading.Event()
        kr, port = kernel.check_in(name)
        if kr != 0:
            port = kernel.new_port(16, send_right=True)
            if kernel.register(name, port) != 0:
                pytest.skip("this session cannot hold a service name")
        self.port = port
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.live.set()
        self.thread.start()

    def _serve(self) -> None:
        while self.live.is_set():
            got = self.kernel.receive(self.port, 100)
            if not isinstance(got, mach.Received):
                continue
            try:
                self.ids.append(got.msg_id)
                self.inline.append(got.inline)
                if got.msg_id in (mach.MSG_HELLO, mach.MSG_GET):
                    self._answer(got.take_reply())
            finally:
                got.destroy()

    def _answer(self, right: int) -> None:
        if not right:
            return
        out = mach.Outgoing(
            dest=right,
            dest_right=mach.MOVE_SEND_ONCE,
            msg_id=mach.MSG_ANSWER,
            body=self.reply_body,
        )
        assert self.kernel.send(out, 2000) == 0

    def stop(self) -> None:
        self.live.clear()
        self.thread.join(timeout=5)
        self.kernel.destroy_port(self.port)


@mac_only
def test_a_refused_hello_never_sends_the_request(instance):
    kernel = mach.Mach()
    fake = FakeService(kernel, mach.service_name(instance), b'{"ok": true, "v": 3}\n')
    try:
        with pytest.raises(RuntimeError) as raised:
            client_mach.open_request(
                v2_line(b"secret"),
                b"secret",
                kernel=kernel,
                check=lambda words: "pid",
            )
    finally:
        fake.stop()
    assert str(raised.value) == "the answer did not come from the key broker (pid)"
    assert fake.ids == [mach.MSG_HELLO]
    assert all(b"secret" not in data for data in fake.inline)


@mac_only
def test_a_refused_get_never_shows_the_made_up_value(instance):
    kernel = mach.Mach()
    fake = FakeService(
        kernel,
        mach.service_name(instance),
        b'{"ok": true, "value": "made-up"}\n',
    )
    try:
        with pytest.raises(RuntimeError) as raised:
            client_mach.fetch("gamma", kernel=kernel, check=lambda words: "program")
    finally:
        fake.stop()
    assert str(raised.value) == "the answer did not come from the key broker (program)"
    assert "made-up" not in str(raised.value)


TOKEN = tuple(range(1, 9))


class ScriptedKernel:
    """A stand-in kernel whose receive pops scripted items in order."""

    def __init__(self, items: Sequence[Any]) -> None:
        self.items = list(items)
        self.destroyed: List[int] = []
        self.dropped: List[int] = []

    def receive(self, port: int, timeout_ms: int) -> Any:
        if not self.items:
            return mach.KR_RCV_TIMED_OUT
        return self.items.pop(0)

    def destroy_port(self, port: int) -> None:
        self.destroyed.append(port)

    def drop_send(self, port: int) -> None:
        self.dropped.append(port)


def message(msg_id: int, body: bytes, token: Any = TOKEN) -> mach.Received:
    return mach.Received(
        msg_id=msg_id,
        reply=0,
        reply_right=0,
        descriptors=[],
        ports=[],
        ool=[],
        inline=struct.pack("<I", len(body)) + body + b"\x00" * (-len(body) % 4),
        token=token,
        well_formed=True,
    )


def test_head_chunks_and_end_become_one_answer_then_nothing():
    head = b'{"ok": true, "v": 3}\n'
    kernel = ScriptedKernel(
        [
            message(mach.MSG_ANSWER, head),
            message(mach.MSG_CHUNK, b"alpha"),
            message(mach.MSG_CHUNK, b"be"),
            message(mach.MSG_END, b'{"result": "ok"}\n'),
        ]
    )
    source = client_mach.MachSource(kernel, 11, 12, TOKEN, 5.0)
    expected = (
        head
        + struct.pack(">I", 5)
        + b"alpha"
        + struct.pack(">I", 2)
        + b"be"
        + px.END_OF_BODY
        + b'{"result": "ok"}\n'
    )
    data = b""
    while True:
        piece = source.read(65536, 5.0)
        if not piece:
            break
        data += piece
    assert data == expected
    assert source.read(65536, 5.0) == b""


def test_a_piece_smaller_than_the_ask_comes_in_several_reads():
    kernel = ScriptedKernel(
        [
            message(mach.MSG_ANSWER, b"head\n"),
            message(mach.MSG_CHUNK, b"xy"),
            message(mach.MSG_END, b""),
        ]
    )
    source = client_mach.MachSource(kernel, 11, 12, TOKEN, 5.0)
    expected = b"head\n" + struct.pack(">I", 2) + b"xy" + px.END_OF_BODY
    data = b""
    while True:
        piece = source.read(1, 5.0)
        if not piece:
            break
        data += piece
    assert data == expected


def test_a_chunk_with_another_token_raises_and_stops_the_piece():
    words = list(TOKEN)
    words[5] += 1
    kernel = ScriptedKernel(
        [
            message(mach.MSG_ANSWER, b"head\n"),
            message(mach.MSG_CHUNK, b"zz", token=tuple(words)),
            message(mach.MSG_CHUNK, b"more"),
        ]
    )
    source = client_mach.MachSource(kernel, 11, 12, TOKEN, 5.0)
    assert source.read(65536, 5.0) == b"head\n"
    with pytest.raises(OSError):
        source.read(65536, 5.0)
    # The error ends the piece; no further message is asked for.
    assert len(kernel.items) == 1


def test_a_headless_chunk_a_dead_note_and_an_unknown_id_raise():
    for bad in (
        message(mach.MSG_CHUNK, b"zz", token=None),
        message(mach.NOTIFY_SEND_ONCE, b""),
        message(mach.MSG_GET, b"zz"),
    ):
        kernel = ScriptedKernel([message(mach.MSG_ANSWER, b"head\n"), bad])
        source = client_mach.MachSource(kernel, 11, 12, TOKEN, 5.0)
        assert source.read(65536, 5.0) == b"head\n"
        with pytest.raises(OSError):
            source.read(65536, 5.0)


def test_a_receive_that_times_out_raises_timeout():
    kernel = ScriptedKernel([mach.KR_RCV_TIMED_OUT])
    source = client_mach.MachSource(kernel, 11, 12, TOKEN, 5.0)
    with pytest.raises(TimeoutError):
        source.read(65536, 5.0)


def test_close_destroys_both_ports_exactly_once():
    kernel = ScriptedKernel([])
    source = client_mach.MachSource(kernel, 3, 4, TOKEN, 5.0)
    source.close()
    source.close()
    assert kernel.destroyed == [3, 4]


def test_a_missing_kernel_function_is_one_stderr_line_from_the_client(
    monkeypatch, capsys
):
    from keysteward.errors import BrokerError

    def boom(*a: Any, **k: Any) -> None:
        raise BrokerError(
            "the macOS request path needs mach_msg, which this system does not"
            " export; refusing to serve"
        )

    monkeypatch.setattr(mach, "Mach", boom)
    monkeypatch.setenv("KEY_BROKER_SOCKET", "/nonexistent/sock")
    with pytest.raises(RuntimeError, match="needs mach_msg"):
        client_mach.fetch("alpha")
