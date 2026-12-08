"""Peer layers: one per operating system, chosen by `make_inspector`."""

from __future__ import annotations

import os
from typing import FrozenSet, List, Optional

from keysteward import config
from keysteward.errors import BrokerError
from keysteward.peer import launch, linux
from keysteward.peer.base import Inspector
from keysteward.peer.darwin import DarwinInspector
from keysteward.peer.linux import LinuxInspector
from keysteward.peer.none import NoInspector


def make_inspector(
    platform: Optional[str] = None,
    measured: Optional[FrozenSet[str]] = None,
    launcher_folder: Optional[str] = None,
    peerpidfd: Optional[bool] = None,
) -> Inspector:
    """The peer layer for this machine; an OS that has not been measured serves nobody."""
    platform = config.PLATFORM if platform is None else platform
    measured = config.MEASURED_PLATFORMS if measured is None else measured
    if platform.startswith("linux"):
        if "linux" not in measured:
            return NoInspector(
                "Linux serves nobody until the peer check has been measured on a "
                "real Linux machine"
            )
        # Ask through the module attribute, so a test can patch the probe.
        has_peerpidfd = (
            linux._kernel_has_peerpidfd() if peerpidfd is None else peerpidfd
        )
        if not has_peerpidfd:
            return NoInspector(
                f"Linux kernel {os.uname().release} has no SO_PEERPIDFD; "
                "keysteward needs Linux 6.5 or later",
                refusal_why="kernel",
            )
        try:
            pin = launch.load_pin(os.getuid(), launcher_folder)
        except BrokerError as exc:
            return NoInspector(f"Linux serves nobody without a trusted launcher: {exc}")
        return LinuxInspector(pin=pin)
    if platform == "darwin" and "darwin" in measured:
        try:
            return DarwinInspector()
        except BrokerError as exc:
            # A missing symbol serves nobody on this system.
            return NoInspector(str(exc), refusal_why="symbol")
        except Exception as exc:
            # Every failure to build the inspector must refuse to serve
            # before any key is read.
            return NoInspector(
                f"the macOS peer check could not start "
                f"({type(exc).__name__}: {exc}); refusing to serve",
                refusal_why="inspector",
            )
    return NoInspector()


def start_notes(inspector: Inspector) -> List[str]:
    """What the operator should see at start about the peer check in force."""
    if isinstance(inspector, NoInspector):
        return [f"serving nobody: {inspector.reason}"]
    if isinstance(inspector, LinuxInspector):
        notes = []
        if inspector.pin is not None:
            notes.append(f"launcher {inspector.pin.path} sha256 {inspector.pin.digest}")
        return notes
    return []
