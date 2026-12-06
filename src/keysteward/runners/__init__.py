"""Backend program runners: one per operating system."""

from __future__ import annotations

import os
import sys
from typing import Optional

from keysteward.errors import BrokerError
from keysteward.runners.base import OpRunner
from keysteward.runners.darwin import DarwinOpSpawner, OpChecker
from keysteward.runners.linux import LinuxOpRunner
from keysteward.runners.windows import make_windows_runner
from keysteward.winapi import Win32, real_win32


def make_op_checker(
    op: str, platform: str = sys.platform, win: Optional[Win32] = None
) -> OpRunner:
    """The op runner for this machine; no other platform runs op, so none serves."""
    real = os.path.realpath(op) if op else ""
    if platform == "darwin" and real:
        return OpChecker(DarwinOpSpawner(), real)
    if platform.startswith("linux") and real:
        return LinuxOpRunner(real)
    if platform == "win32":
        return make_windows_runner(win or real_win32(), os.path.isfile)
    raise BrokerError(
        "cannot check the op program: macOS or Linux with op on PATH is required"
    )
