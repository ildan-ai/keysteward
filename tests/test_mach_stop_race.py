"""Two stops of the Mach server at once: the second must not fail on the first's work."""

import sys
import threading
from typing import List, Optional

import pytest

from mach_support import MachSetup  # noqa: F401

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
pytestmark = [mac_only]


def test_a_second_stop_that_read_the_receive_thread_before_the_first_cleared_it(
    mach_setup, monkeypatch
):
    from keysteward import server_mach

    first_reader = threading.Event()
    other_done = threading.Event()
    gated: List[threading.Thread] = []

    class Gated(server_mach.MachServer):
        """Pauses one thread right after it reads the receive thread."""

        _thread: Optional[threading.Thread] = None

        @property
        def _receiver(self) -> Optional[threading.Thread]:
            value = self._thread
            if gated and threading.current_thread() is gated[0] and value is not None:
                gated.clear()
                first_reader.set()
                other_done.wait(2)
            return value

        @_receiver.setter
        def _receiver(self, value: Optional[threading.Thread]) -> None:
            self._thread = value

    monkeypatch.setattr(server_mach, "MachServer", Gated)
    server = mach_setup().server
    failures: List[BaseException] = []

    def stop() -> None:
        try:
            server.stop()
        except BaseException as exc:  # noqa: BLE001 - the test reports it
            failures.append(exc)

    slow = threading.Thread(target=stop, daemon=True)
    gated.append(slow)
    slow.start()
    assert first_reader.wait(10), "the first stop never read the receive thread"
    quick = threading.Thread(target=stop, daemon=True)
    quick.start()
    quick.join(timeout=15)
    other_done.set()
    slow.join(timeout=15)
    assert failures == []
