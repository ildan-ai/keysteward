"""Two stops at once: the second must find nothing left to release, and must not fail."""

import os
import sys
import threading
from typing import List

import pytest

from keysteward import server as kserver
from test_unix_proxy import make  # noqa: F401

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the Unix server does not exist on Windows"
)


def run_in_thread(target, failures: List[BaseException]) -> threading.Thread:
    def body() -> None:
        try:
            target()
        except BaseException as exc:  # noqa: BLE001 - the test reports it
            failures.append(exc)

    thread = threading.Thread(target=body, daemon=True)
    thread.start()
    return thread


def test_two_stops_at_once_close_the_lock_descriptor_once(make, monkeypatch):  # noqa: F811
    server = make().server
    held = server._lock_fd
    assert held >= 0
    real_close = os.close
    closes: List[int] = []
    inside, proceed = threading.Event(), threading.Event()

    def gated_close(fd: int) -> None:
        if fd != held:
            real_close(fd)
            return
        closes.append(fd)
        if len(closes) == 1:
            # The first closer is held here until the second stop has run.
            inside.set()
            assert proceed.wait(10)
        real_close(fd)

    monkeypatch.setattr(kserver.os, "close", gated_close)
    failures: List[BaseException] = []
    first = run_in_thread(server._release_lock, failures)
    assert inside.wait(10), "the first release never reached the close"
    second = run_in_thread(server._release_lock, failures)
    second.join(timeout=10)
    proceed.set()
    first.join(timeout=10)
    assert failures == []
    assert closes == [held]
    assert server._lock_fd == -1
