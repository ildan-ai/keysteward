"""Per-OS hardening that runs before any key is read."""

from __future__ import annotations

import ctypes
import ctypes.util
from typing import Any, Optional

from keysteward import config
from keysteward.errors import BrokerError
from keysteward.winapi import SID_SYSTEM, Win32

PT_DENY_ATTACH = 31
PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4
# Yama level 2 admits ptrace only to a process holding CAP_SYS_PTRACE, which is
# what keeps a same-user process off the `op` child.
YAMA_PTRACE_SCOPE = "/proc/sys/kernel/yama/ptrace_scope"
MIN_PTRACE_SCOPE = 2


def harden(libc: Any = None) -> None:
    """Denies debugger attach and core dumps for this process.

    On Linux it also makes the process non-dumpable, so a same-user process
    cannot trace it or read its memory without CAP_SYS_PTRACE.
    """
    import resource  # POSIX only; Windows hardening is `harden_windows`

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if config.PLATFORM == "darwin":
        deny_debugger_attach(
            libc or ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        )
    elif config.PLATFORM.startswith("linux"):
        set_non_dumpable(libc or ctypes.CDLL(None, use_errno=True))


def set_non_dumpable(libc: Any) -> None:
    """A broker that cannot make itself non-dumpable does not serve keys."""
    if (
        libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
        or libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0
    ):
        raise BrokerError("cannot make the broker process non-dumpable")


def refuse_weak_ptrace_scope(path: Optional[str] = None) -> None:
    """Yama must be at level 2, because the `op` child is an ordinary dumpable process.

    At level 1 a same-user process that made itself an ancestor of the broker
    could trace `op` while it holds the keys. A missing file means no Yama, and
    that is refused too.
    """
    shown = path or YAMA_PTRACE_SCOPE
    try:
        with open(shown) as fh:
            text = fh.read().strip()
    except OSError:
        raise BrokerError(
            f"cannot read {shown}: Yama ptrace_scope must be {MIN_PTRACE_SCOPE} or more"
        ) from None
    if not text.isdigit():
        raise BrokerError(f"{shown} does not hold a ptrace_scope level")
    if int(text) < MIN_PTRACE_SCOPE:
        raise BrokerError(
            f"Yama ptrace_scope is {int(text)}; the broker needs "
            f"{MIN_PTRACE_SCOPE} or more (sysctl kernel.yama.ptrace_scope)"
        )


def deny_debugger_attach(libc: Any) -> None:
    """A broker that cannot refuse a debugger does not serve keys."""
    if libc.ptrace(PT_DENY_ATTACH, 0, 0, 0) != 0:
        raise BrokerError("cannot deny debugger attach to the broker process")


def harden_windows(win: Win32, service_sid: str) -> None:
    """Sets the service process's own descriptor and turns crash dumps off.

    The descriptor allows only the service's account and the system, so a user
    process cannot read the service's memory. A failed call stops the service.
    """
    try:
        win.harden_process([service_sid, SID_SYSTEM])
    except OSError as exc:
        raise BrokerError(
            f"cannot harden the service process: {exc.strerror}"
        ) from None
