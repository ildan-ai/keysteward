"""The macOS receive loop: what it forgives, what it fails closed on."""

from __future__ import annotations

import json
import sys
import time
from typing import Any, Callable, List, Union

import pytest

from keysteward import mach
from mach_support import MachSetup, RawClient  # noqa: F401

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
pytestmark = [mac_only]


class ScriptedMach(mach.Mach):
    """The real binding whose next receive result a test can pin.

    A test appends a code once the server is up; the loop picks it up
    within one poll, so no traffic is needed to reach the branch.
    """

    def __init__(self) -> None:
        super().__init__()
        self.script: List[int] = []
        self.explode = False

    def receive(self, port: int, timeout_ms: int) -> Union[mach.Received, int]:
        if self.explode:
            raise RuntimeError("boom")
        if self.script:
            return self.script.pop(0)
        return super().receive(port, timeout_ms)


class CountingLibc:
    """A wrapper that counts the destroys the binding asks the kernel for."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.destroyed = 0

    def __getattr__(self, name: str) -> Any:
        real = getattr(self._inner, name)
        if name != "mach_msg_destroy":
            return real

        def destroy(buffer: Any) -> None:
            self.destroyed += 1
            real(buffer)

        return destroy


class SpyMach(ScriptedMach):
    """A binding whose mach_msg_destroy calls a test can count."""

    def __init__(self) -> None:
        super().__init__()
        self._libc = CountingLibc(self._libc)

    @property
    def destroyed(self) -> int:
        return self._libc.destroyed


def wait_for(check: Callable[[], bool], seconds: float = 5.0) -> bool:
    """Polls check often until it holds or the time runs out."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.02)
    return check()


def audit_count(setup: MachSetup, word: str) -> int:
    """How many audit lines carry result=`word`."""
    return sum(1 for line in setup.lines if f"result={word}" in line)


def name_is_free(name: str) -> bool:
    """True when the name no longer resolves; a found right is dropped.

    Every look-up here takes a send right it must give back, so the check
    itself never keeps the name alive.
    """
    kernel = mach.Mach()
    kr, right = kernel.look_up(name)
    if kr == 0:
        kernel.drop_send(right)
        return False
    return True


@pytest.mark.parametrize(
    "code",
    [0x10004004, 0x1000400B, 0x1000600B, 0x1000400C, 0x1000500C],
)
def test_a_message_the_kernel_consumed_is_counted_malformed_and_the_loop_serves_on(
    code: int, mach_setup
):
    kernel = ScriptedMach()
    setup = mach_setup(mach=kernel)
    client = RawClient(setup)
    try:
        kernel.script.append(code)
        assert wait_for(lambda: audit_count(setup, "malformed") == 1)
        assert client.hello() == {"ok": True, "v": 3}
        assert not setup.server.failed.is_set()
        assert setup.server._receiver.is_alive()
    finally:
        client.close()


@pytest.mark.parametrize(
    "code",
    [0x10004002, 0x10004009, 0x10004008, 0x10004013, 0x1000400F, 0x10004FFF],
)
def test_a_receive_code_that_means_the_port_is_dead_or_the_call_wrong_stops_the_server_closed(
    code: int, mach_setup
):
    kernel = ScriptedMach()
    setup = mach_setup(mach=kernel)
    kernel.script.append(code)
    assert setup.server.failed.wait(5)
    assert setup.table.names() == []
    assert wait_for(lambda: name_is_free(setup.server.name))
    assert wait_for(lambda: not setup.server._receiver.is_alive())
    lines = [line for line in setup.lines if "the service port failed" in line]
    assert len(lines) == 1
    assert f"kr {code:#x}" in lines[0]
    assert "stopping the broker" in lines[0]
    # The fixture stops the server again at teardown, so stop must be safe
    # to call after the loop already gave up.
    setup.server.stop()


def test_an_exception_from_the_receive_call_stops_the_server_closed(mach_setup):
    kernel = ScriptedMach()
    setup = mach_setup(mach=kernel)
    kernel.explode = True
    assert setup.server.failed.wait(5)
    assert setup.table.names() == []
    lines = [line for line in setup.lines if "RuntimeError" in line]
    assert len(lines) == 1
    assert "stopping the broker" in lines[0]
    # The type name is logged, never the message: an exception text could
    # carry a value from the request.
    assert "boom" not in lines[0]


def test_a_log_that_cannot_be_written_does_not_keep_the_server_alive(mach_setup):
    kernel = ScriptedMach()
    setup = mach_setup(mach=kernel)

    def broken_log(line: str) -> None:
        raise OSError("the log cannot be written")

    setup.server._log = broken_log
    kernel.script.append(0x10004009)
    assert setup.server.failed.wait(5)
    assert setup.table.names() == []
    assert wait_for(lambda: name_is_free(setup.server.name))


def test_a_message_that_cannot_be_parsed_is_destroyed_counted_malformed_and_the_loop_serves_on(
    mach_setup, monkeypatch
):
    kernel = SpyMach()
    setup = mach_setup(mach=kernel)
    real_parse = mach.parse
    seen: List[int] = []

    def flaky(buffer: Any, libc: Any, task: int) -> mach.Received:
        if not seen:
            seen.append(1)
            raise ValueError("bad")
        return real_parse(buffer, libc, task)

    monkeypatch.setattr(mach, "parse", flaky)
    client = RawClient(setup)
    try:
        before = kernel.destroyed
        line = json.dumps({"v": 1, "service": "gamma"}).encode() + b"\n"
        reply_port = client.send(mach.MSG_GET, line)
        assert wait_for(lambda: audit_count(setup, "malformed") == 1)
        delta = kernel.destroyed - before
        got = client.answer(reply_port, 500)
        if got is not None:
            try:
                assert got.msg_id != mach.MSG_ANSWER
            finally:
                got.destroy()
        reply = client.get("gamma")
    finally:
        client.close()
    assert delta == 1
    assert reply["ok"] is True


def test_a_stopped_server_is_not_marked_failed(mach_setup):
    setup = mach_setup()
    setup.stop()
    assert not setup.server.failed.is_set()
