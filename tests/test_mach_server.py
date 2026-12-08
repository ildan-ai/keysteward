"""The macOS request path server: wire behaviour, refusals and registration."""

import json
import os
import sys
import threading
import time
from typing import Optional, Tuple

import pytest

from keysteward import mach
from keysteward.errors import BrokerError
from mach_support import MachSetup, RawClient  # noqa: F401
from test_broker import SENTINEL, loaded_table
from test_unix_proxy import ToolVerifier

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
pytestmark = [mac_only]

SERVICES = ("ALPHA_API_KEY", "BRAVO_API_KEY")
GET_SERVICE = "ALPHA_API_KEY"


def answer(client: RawClient, reply_port: int) -> dict:
    """The one answer a request drew, as JSON, or a failing assertion."""
    got = client.answer(reply_port) if reply_port else None
    assert got is not None, "no answer came back"
    try:
        return json.loads((got.body() or b"").decode())
    finally:
        got.destroy()


def test_a_get_answers_the_value_and_audits_ok_once(mach_setup):
    setup = mach_setup(services=SERVICES, get_services=(GET_SERVICE,))
    client = RawClient(setup)
    try:
        reply = client.get(GET_SERVICE)
    finally:
        client.close()
    assert reply == {"ok": True, "value": f"{SENTINEL}-{GET_SERVICE}"}
    audits = [line for line in setup.lines if line.startswith("audit ")]
    assert len(audits) == 1
    assert "service=ALPHA_API_KEY " in audits[0]
    assert "result=ok" in audits[0]
    assert all(SENTINEL not in line for line in setup.lines)


def test_each_refusal_is_answered_with_its_code_and_never_a_value(mach_setup):
    setup = mach_setup()
    client = RawClient(setup)
    try:
        replies = {
            "unknown": client.get("nope"),
            "no-terminator": answer(
                client, client.send(mach.MSG_GET, b'{"v": 1, "service": "gamma"}')
            ),
            "long-line": answer(client, client.send(mach.MSG_GET, b"a" * 600 + b"\n")),
            "bad-json": answer(client, client.send(mach.MSG_GET, b"{not json}\n")),
        }
    finally:
        client.close()
    assert replies["unknown"] == {"ok": False, "code": "unknown-service"}
    for name in ("no-terminator", "long-line", "bad-json"):
        assert replies[name] == {"ok": False, "code": "malformed"}, name
    assert all(SENTINEL not in line for line in setup.lines)


def test_a_refused_peer_gets_peer_refused_with_the_reason(mach_setup):
    setup = mach_setup(
        verifier=ToolVerifier(allow=False, why="not-listed"),
        services=SERVICES,
        get_services=(GET_SERVICE,),
    )
    client = RawClient(setup)
    try:
        reply = client.get(GET_SERVICE)
    finally:
        client.close()
    assert reply == {"ok": False, "code": "peer-refused"}
    audits = [line for line in setup.lines if line.startswith("audit ")]
    assert any(
        "result=peer-refused" in line and "why=not-listed" in line for line in audits
    )
    assert all(SENTINEL not in line for line in setup.lines)


def test_fifty_hellos_are_all_answered_and_leave_no_log(mach_setup):
    setup = mach_setup()
    client = RawClient(setup)
    try:
        replies = [client.hello() for _ in range(50)]
    finally:
        client.close()
    assert replies == [{"ok": True, "v": 3}] * 50
    assert setup.lines == []


def wait_for_audit(setup: MachSetup, want: str, seconds: float = 5.0) -> None:
    """Waits until the log holds an audit line that contains `want`."""
    import time

    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if any(line.startswith("audit ") and want in line for line in setup.lines):
            return
        time.sleep(0.05)
    raise AssertionError(f"no audit line holding {want!r} appeared")


def test_an_unknown_message_id_is_answered_malformed_and_audited(mach_setup):
    setup = mach_setup()
    client = RawClient(setup)
    try:
        reply = answer(client, client.send(mach.MSG_ANSWER, b"junk\n"))
    finally:
        client.close()
    assert reply == {"ok": False, "code": "malformed"}
    audits = [line for line in setup.lines if line.startswith("audit ")]
    assert any("result=malformed" in line for line in audits)
    assert all(SENTINEL not in line for line in setup.lines)


def test_a_request_whose_descriptors_come_out_of_order_is_not_shaped(
    mach_setup,
):
    import struct

    setup = mach_setup(start=False)
    reversed_order = mach.Received(
        msg_id=mach.MSG_REQUEST,
        reply=0,
        reply_right=0,
        descriptors=["ool", "port"],
        ports=[(7, mach.RIGHT_SEND)],
        ool=[(0, 0)],
        inline=struct.pack("<I", 2) + b"x\n\x00\x00",
        token=None,
        well_formed=True,
    )
    natural_order = mach.Received(
        msg_id=mach.MSG_REQUEST,
        reply=0,
        reply_right=0,
        descriptors=["port", "ool"],
        ports=[(7, mach.RIGHT_SEND)],
        ool=[(0, 0)],
        inline=struct.pack("<I", 2) + b"x\n\x00\x00",
        token=None,
        well_formed=True,
    )
    assert setup.server._shape(reversed_order) is None
    # Shaping judges the region by its size only; its bytes are read after the
    # sender is allowed, so the natural order is shaped with the body still unread.
    assert setup.server._shape(natural_order) == (b"x", None)


def test_misshapen_messages_are_malformed_and_the_loop_stays_alive(mach_setup):
    from test_unix_proxy import v2_line

    setup = mach_setup(services=SERVICES, get_services=(GET_SERVICE,))
    client = RawClient(setup)
    kernel = client.kernel
    port = kernel.new_port(5)
    stream = kernel.new_port(mach.STREAM_QUEUE_LIMIT)
    line = json.dumps({"v": 1, "service": GET_SERVICE}).encode() + b"\n"
    try:
        replies = {
            "get-port": answer(
                client,
                client.send(mach.MSG_GET, line, ports=[(port, mach.MAKE_SEND)]),
            ),
            "get-ool": answer(client, client.send(mach.MSG_GET, line, ool=[b"x"])),
            "two-ool": answer(
                client,
                client.send(
                    mach.MSG_REQUEST,
                    v2_line(),
                    ool=[b"{}", b"{}"],
                    ports=[(stream, mach.MAKE_SEND)],
                ),
            ),
            "ool-only": answer(
                client,
                client.send(mach.MSG_REQUEST, v2_line(), ool=[b"{}"]),
            ),
            "wrong-kind": answer(
                client,
                client.send(
                    mach.MSG_REQUEST, v2_line(), ports=[(port, mach.MAKE_SEND_ONCE)]
                ),
            ),
        }
        assert all(SENTINEL not in line for line in setup.lines)
        assert client.get(GET_SERVICE) == {
            "ok": True,
            "value": f"{SENTINEL}-{GET_SERVICE}",
        }
    finally:
        kernel.destroy_port(port)
        kernel.destroy_port(stream)
        client.close()
    assert all(replies[name] == {"ok": False, "code": "malformed"} for name in replies)


class CountingVerifier:
    """A verifier that counts how often it was asked and allows the tool."""

    def __init__(self) -> None:
        self.inner = ToolVerifier()
        self.calls = 0

    def verify(self, conn: object) -> object:
        self.calls += 1
        return self.inner.verify(conn)


def test_a_valid_get_with_no_reply_right_is_audited_and_never_answered(mach_setup):
    verifier = CountingVerifier()
    setup = mach_setup(
        verifier=verifier, services=SERVICES, get_services=(GET_SERVICE,)
    )
    client = RawClient(setup)
    try:
        line = json.dumps({"v": 1, "service": GET_SERVICE}).encode() + b"\n"
        client.send(mach.MSG_GET, line, reply="none")
        wait_for_audit(setup, "why=no-reply")
        audits = [line for line in setup.lines if line.startswith("audit ")]
        assert any(
            "result=malformed" in line and "why=no-reply" in line for line in audits
        )
        assert all(SENTINEL not in line for line in setup.lines)
        assert verifier.calls == 1
        assert client.get(GET_SERVICE) == {
            "ok": True,
            "value": f"{SENTINEL}-{GET_SERVICE}",
        }
        assert verifier.calls == 2
    finally:
        client.close()


def test_a_plain_send_right_reply_is_never_answered_and_the_loop_recovers(mach_setup):
    import time

    setup = mach_setup(services=SERVICES, get_services=(GET_SERVICE,))
    client = RawClient(setup)
    kernel = client.kernel
    target = 0
    try:
        target = kernel.new_port(1, send_right=True)
        seed = mach.Outgoing(
            dest=target, dest_right=mach.COPY_SEND, msg_id=mach.MSG_GET, body=b"seed"
        )
        assert kernel.send(seed, 2000) == 0
        line = json.dumps({"v": 1, "service": GET_SERVICE}).encode() + b"\n"
        out = mach.Outgoing(
            dest=client._service,
            dest_right=mach.COPY_SEND,
            msg_id=mach.MSG_GET,
            body=line,
            reply=target,
            reply_right=mach.COPY_SEND,
        )
        assert kernel.send(out, 2000) == 0
        got = kernel.receive(target, 200)
        try:
            assert isinstance(got, mach.Received)
            assert got.body() == b"seed"
        finally:
            if isinstance(got, mach.Received):
                got.destroy()
        assert not isinstance(kernel.receive(target, 200), mach.Received)
        wait_for_audit(setup, "result=malformed")
        assert all(SENTINEL not in line for line in setup.lines)
        started = time.monotonic()
        reply = client.get(GET_SERVICE)
        assert reply == {"ok": True, "value": f"{SENTINEL}-{GET_SERVICE}"}
        assert time.monotonic() - started < 2.0
    finally:
        if target:
            kernel.destroy_port(target)
        client.close()


def test_every_send_the_server_makes_carries_a_timeout(mach_setup):
    setup = mach_setup()
    recorded = []
    real = setup.server.mach.send

    def record(out: mach.Outgoing, timeout_ms: int) -> int:
        recorded.append(timeout_ms)
        return real(out, timeout_ms)

    setup.server.mach.send = record
    client = RawClient(setup)
    try:
        assert client.get("gamma") == {"ok": True, "value": f"{SENTINEL}-gamma"}
        assert client.get("nope") == {"ok": False, "code": "unknown-service"}
        assert client.request(b"{}").startswith(b'{"ok": true')
    finally:
        client.close()
    assert recorded
    assert all(isinstance(mark, int) and 1 <= mark <= 120000 for mark in recorded)


def test_the_trailer_is_judged_before_the_verifier(mach_setup):
    verifier = CountingVerifier()
    setup = mach_setup(start=False, verifier=verifier)
    kernel = setup.server.mach
    port = kernel.new_port(16, send_right=True)
    line = json.dumps({"v": 1, "service": "gamma"}).encode() + b"\n"
    try:
        for word in (None, 1, 3):
            reply_port = kernel.new_port(5)
            out = mach.Outgoing(
                dest=port,
                dest_right=mach.COPY_SEND,
                msg_id=mach.MSG_GET,
                body=line,
                reply=reply_port,
                reply_right=mach.MAKE_SEND_ONCE,
            )
            assert kernel.send(out, 2000) == 0
            got = kernel.receive(port, 2000)
            assert isinstance(got, mach.Received)
            if word is None:
                got.token = None
            else:
                words = list(got.token or ())
                while len(words) < 8:
                    words.append(0)
                words[word] = os.getuid() + 1
                got.token = tuple(words)
            setup.server.handle_message(got)
            answer = kernel.receive(reply_port, 2000)
            assert isinstance(answer, mach.Received)
            try:
                assert json.loads((answer.body() or b"").decode()) == {
                    "ok": False,
                    "code": "peer-refused",
                }
            finally:
                answer.destroy()
            kernel.destroy_port(reply_port)
        assert verifier.calls == 0
        audits = [line for line in setup.lines if line.startswith("audit ")]
        assert len(audits) == 3
        assert all(
            "result=peer-refused" in mark and "why=no-token" in mark for mark in audits
        )
        reply_port = kernel.new_port(5)
        out = mach.Outgoing(
            dest=port,
            dest_right=mach.COPY_SEND,
            msg_id=mach.MSG_GET,
            body=line,
            reply=reply_port,
            reply_right=mach.MAKE_SEND_ONCE,
        )
        assert kernel.send(out, 2000) == 0
        got = kernel.receive(port, 2000)
        assert isinstance(got, mach.Received)
        setup.server.handle_message(got)
        answer = kernel.receive(reply_port, 2000)
        assert isinstance(answer, mach.Received)
        try:
            assert json.loads((answer.body() or b"").decode()) == {
                "ok": True,
                "value": f"{SENTINEL}-gamma",
            }
        finally:
            answer.destroy()
        kernel.destroy_port(reply_port)
        assert verifier.calls == 1
    finally:
        kernel.destroy_port(port)


class StubMach(mach.Mach):
    """The real binding with the registration routes a test can force."""

    def __init__(self) -> None:
        super().__init__()
        self.check_in_calls = 0
        self.force_check_in: Optional[int] = None
        self.force_register: Optional[int] = None
        self.force_look_up: Optional[Tuple[int, int]] = None

    def check_in(self, name: str) -> Tuple[int, int]:
        self.check_in_calls += 1
        if self.force_check_in is not None:
            return self.force_check_in, 0
        return super().check_in(name)

    def register(self, name: str, port: int) -> int:
        if self.force_register is not None:
            return self.force_register
        return super().register(name, port)

    def look_up(self, name: str) -> Tuple[int, int]:
        if self.force_look_up is not None:
            return self.force_look_up
        return super().look_up(name)


def test_registration_fails_when_both_routes_refuse(mach_setup):
    kernel = StubMach()
    kernel.force_check_in = 5
    kernel.force_register = 6
    setup = mach_setup(start=False, mach=kernel)
    with pytest.raises(BrokerError) as raised:
        setup.server.bind()
    text = str(raised.value)
    assert setup.server.name in text
    assert "0x5" in text
    assert "0x6" in text


def test_a_failed_check_in_falls_back_to_register_and_serves(mach_setup):
    kernel = StubMach()
    kernel.force_check_in = 5
    setup = mach_setup(mach=kernel, services=SERVICES, get_services=(GET_SERVICE,))
    assert kernel.check_in_calls == 1
    client = RawClient(setup)
    try:
        assert client.get(GET_SERVICE) == {
            "ok": True,
            "value": f"{SENTINEL}-{GET_SERVICE}",
        }
    finally:
        client.close()


def test_a_name_that_already_resolves_refuses_before_any_read(mach_setup):
    kernel = StubMach()
    held = kernel.new_port(5, send_right=True)
    kernel.force_look_up = (0, held)
    setup = mach_setup(start=False, mach=kernel)
    try:
        with pytest.raises(BrokerError) as raised:
            setup.server.acquire()
        text = str(raised.value)
        assert "another process holds the service name" in text
        assert setup.server.name in text
        assert "nothing was read" in text
        assert kernel.check_in_calls == 0
        # The refusal released the lock, so the same instance can start over
        # once the name is free.
        kernel.force_look_up = None
        setup.server.acquire()
    finally:
        kernel.destroy_port(held)


def test_a_second_server_on_the_same_instance_path_is_refused_by_the_lock(
    mach_setup,
):
    import keysteward.server_mach as server_mach

    setup = mach_setup(services=SERVICES)
    kernel = StubMach()
    held = kernel.new_port(5, send_right=True)
    # The name resolves, so only the lock can stop the second server.
    kernel.force_look_up = (0, held)
    try:
        second = server_mach.MachServer(
            loaded_table(SERVICES),
            ToolVerifier(),
            setup.path,
            services=SERVICES,
            scopes={"tool": SERVICES},
            get_services=("gamma",),
            log=setup.lines.append,
            elapsed=lambda: 0.0,
            max_seconds=3600.0,
            mach=kernel,
        )
        with pytest.raises(BrokerError) as raised:
            second.acquire()
        assert "another key broker holds this socket" in str(raised.value)
    finally:
        kernel.destroy_port(held)


def test_no_socket_file_is_made_and_stop_leaves_no_thread_or_name(mach_setup):
    setup = mach_setup(services=SERVICES)
    instance = os.path.dirname(setup.path)
    assert not os.path.exists(setup.path)
    assert os.listdir(instance) == [os.path.basename(setup.path) + ".lock"]
    assert any(t.name == "mach-receive" for t in threading.enumerate())
    setup.stop()
    assert not any(t.name == "mach-receive" for t in threading.enumerate())
    kr, _port = setup.server.mach.look_up(setup.server.name)
    assert kr != 0


def test_a_broken_mach_binding_refuses_to_start(mach_setup, monkeypatch):
    import keysteward.server_mach as server_mach

    def broken(*args: object, **kwargs: object) -> object:
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(server_mach, "Mach", broken)
    with pytest.raises(BrokerError) as raised:
        mach_setup(start=False)
    assert str(raised.value).startswith("the macOS request path could not start")


def test_a_handler_thread_that_cannot_start_leaves_no_rights_behind(
    mach_setup, monkeypatch
):
    from test_unix_proxy import v2_line

    class Boom:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def is_alive(self) -> bool:
            return False

        def start(self) -> None:
            raise RuntimeError("no threads")

    setup = mach_setup(services=SERVICES)
    client = RawClient(setup)
    try:
        assert client.hello() == {"ok": True, "v": 3}
        import keysteward.server_mach as server_mach

        monkeypatch.setattr(server_mach.threading, "Thread", Boom)
        before = setup.server.mach.port_name_count()
        for _ in range(20):
            stream = client._keep(client.kernel.new_port(mach.STREAM_QUEUE_LIMIT))
            client.send(
                mach.MSG_REQUEST,
                v2_line(b"{}") + b"{}",
                ports=[(stream, mach.MAKE_SEND)],
            )
        monkeypatch.undo()
        assert setup.server._handlers == [], (
            "a thread that never started must not wait in the handler list"
        )
        deadline = time.monotonic() + 5.0
        while client.hello() != {"ok": True, "v": 3}:
            assert time.monotonic() < deadline, "service never answered again"
            time.sleep(0.05)
        assert setup.server.mach.port_name_count() - before - len(client._owned) <= 2
    finally:
        client.close()


class RecordingKernel:
    """A kernel stand-in that records the rights given up and fails sends on demand."""

    def __init__(self, kr: int) -> None:
        self.kr = kr
        self.sent: list = []
        self.dropped: list = []

    def send(self, out: mach.Outgoing, timeout_ms: int) -> int:
        self.sent.append((out, timeout_ms))
        return self.kr

    def drop_send(self, port: int) -> None:
        self.dropped.append(port)


@pytest.mark.parametrize(
    ("kr", "dropped"),
    # A timed-out send destroys its own buffer, which gives the right back; the
    # dead name a refused one leaves is the exchange's to release.
    [(0, []), (0x10000003, [77]), (0x10000004, [])],
)
def test_a_failed_answer_gives_the_reply_name_back_and_a_sent_one_does_not(
    kr: int, dropped: list
) -> None:
    from keysteward import server_mach

    kernel = RecordingKernel(kr)
    exchange = server_mach.Exchange(kernel, b"", 77, 0)  # type: ignore[arg-type]
    exchange.answer(b"x")
    assert exchange.reply == 0
    assert kernel.dropped == dropped
    out, timeout_ms = kernel.sent[0]
    assert out.dest == 77
    assert out.dest_right == mach.MOVE_SEND_ONCE
    assert timeout_ms == server_mach.REPLY_SEND_MS


def test_a_request_over_the_handler_limit_is_audited_with_the_senders_pid(
    mach_setup, monkeypatch
):
    import keysteward.server_mach as server_mach
    from test_unix_proxy import v2_line

    monkeypatch.setattr(server_mach, "MAX_CONCURRENT_HANDLERS", 0)
    setup = mach_setup(services=SERVICES)
    client = RawClient(setup)
    try:
        stream = client._keep(client.kernel.new_port(mach.STREAM_QUEUE_LIMIT))
        client.send(
            mach.MSG_REQUEST,
            v2_line(b"{}") + b"{}",
            ports=[(stream, mach.MAKE_SEND)],
        )
        wait_for_audit(setup, "why=handlers")
        lines = [item for item in setup.lines if "why=handlers" in item]
        assert len(lines) == 1
        assert "result=limit" in lines[0]
        assert f"pid={os.getpid()} " in lines[0]
        assert "pid=0 " not in lines[0]
    finally:
        client.close()


@pytest.mark.parametrize(
    ("kr", "failure"),
    [(0x10000004, TimeoutError), (0x10000003, BrokenPipeError)],
)
def test_a_head_that_cannot_be_sent_fails_the_write_and_nothing_reaches_the_stream(
    kr: int, failure: type
) -> None:
    from keysteward import server_mach

    kernel = RecordingKernel(kr)
    exchange = server_mach.Exchange(kernel, b"", 77, 99)  # type: ignore[arg-type]
    sink = server_mach.MachSink(exchange, 1000)
    with pytest.raises(failure):
        sink.write(b'{"ok": true}\n', 1.0)
    assert [out.dest for out, _ in kernel.sent] == [77]


def test_a_head_with_no_reply_right_fails_the_write() -> None:
    from keysteward import server_mach

    kernel = RecordingKernel(0)
    exchange = server_mach.Exchange(kernel, b"", 0, 99)  # type: ignore[arg-type]
    sink = server_mach.MachSink(exchange, 1000)
    with pytest.raises(OSError):
        sink.write(b'{"ok": true}\n', 1.0)
    assert kernel.sent == []


def test_a_refusal_answer_that_cannot_be_sent_is_still_swallowed() -> None:
    from keysteward import server_mach

    kernel = RecordingKernel(0x10000003)
    exchange = server_mach.Exchange(kernel, b"", 77, 0)  # type: ignore[arg-type]
    exchange.answer(b"x")
    assert kernel.dropped == [77]
