"""Peer layers: one per operating system, chosen by `make_inspector`."""

from __future__ import annotations

import os
from typing import FrozenSet, List, Optional

from keysteward import config
from keysteward.errors import BrokerError
from keysteward.peer import launch
from keysteward.peer.base import Inspector
from keysteward.peer.darwin import DarwinInspector
from keysteward.peer.linux import LinuxInspector
from keysteward.peer.none import NoInspector


def make_inspector(
    platform: Optional[str] = None,
    measured: Optional[FrozenSet[str]] = None,
    launcher_folder: Optional[str] = None,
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
        try:
            pin = launch.load_pin(os.getuid(), launcher_folder)
        except BrokerError as exc:
            return NoInspector(f"Linux serves nobody without a trusted launcher: {exc}")
        return LinuxInspector(pin=pin)
    if platform == "darwin" and "darwin" in measured:
        return DarwinInspector()
    return NoInspector()


def start_notes(inspector: Inspector) -> List[str]:
    """What the operator should see at start about the peer check in force."""
    if isinstance(inspector, NoInspector):
        return [f"serving nobody: {inspector.reason}"]
    if isinstance(inspector, LinuxInspector):
        notes = []
        if inspector.pin is not None:
            notes.append(f"launcher {inspector.pin.path} sha256 {inspector.pin.digest}")
        if not inspector.has_pidfd:
            notes.append(
                "residual R11: this kernel has no SO_PEERPIDFD, so a pid reused "
                "between accept and the /proc reads is not detected (Linux 6.5 closes it)"
            )
        return notes
    return []
