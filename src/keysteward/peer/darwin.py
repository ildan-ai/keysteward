"""macOS peer facts, read from the kernel."""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import socket
import struct
import sys
from typing import FrozenSet, Optional, Tuple

from keysteward.peer.base import DUPLICATE_LAUNCHER, PYTHON_LAUNCHER_ENV, ProcInfo

SOL_LOCAL = 0
LOCAL_PEERCRED = 0x001
LOCAL_PEERPID = 0x002
CTL_KERN = 1
KERN_PROCARGS2 = 49
PROC_PIDTBSDINFO = 3


class DarwinInspector:
    """The macOS kernel's view of a connection and of a process."""

    def __init__(self) -> None:
        self._libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        self._libproc = ctypes.CDLL(ctypes.util.find_library("proc"), use_errno=True)
        # The parser leans on a measured kernel layout. If this process's own
        # buffer does not parse back to the argv it was started with, the layout
        # differs on this system and no peer can be told apart safely.
        own = self._arguments(os.getpid())
        self._layout_understood = own is not None and own[0] == tuple(sys.orig_argv)

    def peer(self, conn: socket.socket) -> Optional[Tuple[int, int]]:
        try:
            cred = conn.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, 76)
            pid = conn.getsockopt(SOL_LOCAL, LOCAL_PEERPID)
            uid = struct.unpack("=IIh", cred[:10])[1]
        except (OSError, struct.error):
            return None
        return uid, pid

    def info(self, pid: int) -> Optional[ProcInfo]:
        if not self._layout_understood:
            return None
        bsd = _BsdInfo()
        size = ctypes.sizeof(bsd)
        if (
            self._libproc.proc_pidinfo(
                pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bsd), size
            )
            != size
        ):
            return None
        path = ctypes.create_string_buffer(4096)
        if self._libproc.proc_pidpath(pid, path, 4096) <= 0:
            return None
        args = self._arguments(pid)
        if args is None:
            return None
        argv, env_names, launcher = args
        return ProcInfo(
            pid=pid,
            ppid=bsd.ppid,
            uid=bsd.uid,
            started=(bsd.start_sec, bsd.start_usec),
            exec_path=path.value.decode(errors="replace"),
            argv=argv,
            env_names=env_names,
            launcher=launcher,
        )

    def _arguments(
        self, pid: int
    ) -> Optional[Tuple[Tuple[str, ...], FrozenSet[str], Optional[str]]]:
        mib = (ctypes.c_int * 3)(CTL_KERN, KERN_PROCARGS2, pid)
        size = ctypes.c_size_t(0)
        if self._libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if self._libc.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
            return None
        return parse_procargs(buf.raw[: size.value])

    def release(self) -> None:
        pass


class _BsdInfo(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint32),
        ("status", ctypes.c_uint32),
        ("xstatus", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("ruid", ctypes.c_uint32),
        ("rgid", ctypes.c_uint32),
        ("svuid", ctypes.c_uint32),
        ("svgid", ctypes.c_uint32),
        ("rfu1", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("name", ctypes.c_char * 32),
        ("nfiles", ctypes.c_uint32),
        ("pgid", ctypes.c_uint32),
        ("pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("nice", ctypes.c_int32),
        ("start_sec", ctypes.c_uint64),
        ("start_usec", ctypes.c_uint64),
    ]


# The kernel pads the executable path with NULs up to a multiple of this many bytes.
PATH_ALIGNMENT = 8


def parse_procargs(
    raw: bytes,
) -> Optional[Tuple[Tuple[str, ...], FrozenSet[str], Optional[str]]]:
    """argv, environment variable NAMES and the Python launcher value from a KERN_PROCARGS2 buffer.

    Layout: argc, the executable path, NUL padding to an eight byte boundary, argv,
    then the environment. A value is never kept, except the Python launcher's. An environment the kernel withholds
    (a system binary) is empty here, and those binaries ignore the injection
    variables anyway.

    An empty first argument is a bare NUL right after the padding, so stripping
    every leading NUL would drop it and shift each later argument one place left.
    The padding is therefore cut at its known length and the rest is split without
    discarding empty parts, so argc and the positions stay true. A buffer holding
    fewer strings than argc says is refused.
    """
    if len(raw) < 4:
        return None
    argc = struct.unpack("=i", raw[:4])[0]
    rest = raw[4:]
    end = rest.find(b"\0")
    if end < 0 or argc < 0:
        return None
    start = -(-(end + 1) // PATH_ALIGNMENT) * PATH_ALIGNMENT
    parts = rest[start:].split(b"\0")
    if len(parts) <= argc:
        return None
    argv = tuple(p.decode(errors="replace") for p in parts[:argc])
    names = frozenset(
        p.split(b"=", 1)[0].decode(errors="replace") for p in parts[argc:] if b"=" in p
    )
    launcher = None
    prefix = PYTHON_LAUNCHER_ENV.encode() + b"="
    for entry in parts[argc:]:
        if entry.startswith(prefix):
            # Two records could be read differently by the interpreter, so neither is trusted.
            launcher = (
                DUPLICATE_LAUNCHER
                if launcher is not None
                else entry[len(prefix) :].decode(errors="replace")
            )
    return argv, names, launcher
