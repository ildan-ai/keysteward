"""macOS peer facts, read from the kernel: the kernel's view of a message
sender and of a process.

The argument vector and the environment names are not a fixed record from the
program's start and are not proof of what it runs.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import struct
import sys
import threading
from typing import Any, FrozenSet, Optional, Sequence, Tuple

from keysteward.errors import BrokerError
from keysteward.peer.base import (
    DUPLICATE_LAUNCHER,
    PYTHON_LAUNCHER_ENV,
    PidRace,
    ProcInfo,
)

CTL_KERN = 1
KERN_PROCARGS2 = 49
PROC_PIDTBSDINFO = 3
PROC_PIDUNIQIDENTIFIERINFO = 17
TOKEN_SIZE = 32


def _not_exported(symbol: str) -> str:
    return (
        f"the macOS peer check needs {symbol}, which this system does not "
        "export; refusing to serve"
    )


def executable_path(pid: int) -> Optional[str]:
    """The executable path the kernel reports for the pid."""
    try:
        libproc = ctypes.CDLL(ctypes.util.find_library("proc"), use_errno=True)
    except (OSError, AttributeError):
        return None
    try:
        proc_pidpath = libproc.proc_pidpath
    except AttributeError:
        return None
    path = ctypes.create_string_buffer(4096)
    if proc_pidpath(pid, path, 4096) <= 0:
        return None
    return path.value.decode(errors="replace")


class DarwinInspector:
    """The kernel's view of a message sender and of a process."""

    def __init__(
        self,
        libc: Optional[Any] = None,
        libproc: Optional[Any] = None,
    ) -> None:
        self._libc = libc or ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        self._libproc = libproc or ctypes.CDLL(
            ctypes.util.find_library("proc"), use_errno=True
        )
        # Every symbol the reads need must be present; a system without one
        # cannot identify a peer at all.
        for holder, name in (
            (self._libproc, "proc_pidpath_audittoken"),
            (self._libproc, "proc_pidinfo"),
            (self._libproc, "proc_pidpath"),
            (self._libc, "sysctl"),
        ):
            if not hasattr(holder, name):
                raise BrokerError(_not_exported(name))
        # Per-connection state: the audit token and pid `peer` held, and the
        # parent links the unique-id reads have recorded.
        self._state = threading.local()
        # The parser leans on a measured kernel layout. If this process's own
        # buffer does not parse back to the argv it was started with, the layout
        # differs on this system and no peer can be told apart safely.
        own = self._arguments(os.getpid())
        self._layout_understood = own is not None and own[0] == tuple(sys.orig_argv)

    def peer(self, conn: Any) -> Optional[Tuple[int, int]]:
        self.release()
        token = getattr(conn, "token", None)
        if not isinstance(token, bytes) or len(token) != TOKEN_SIZE:
            return None
        words = struct.unpack("=8I", token)
        # The kernel stamps the audit token on the message; word 1 is the
        # sender's effective uid and word 5 the pid the token was minted for.
        self._state.token = token
        self._state.pid = words[5]
        self._state.links = {}
        return words[1], words[5]

    def path_of_token(self, words: Sequence[int]) -> Optional[str]:
        """The executable path an audit token names, read by the token."""
        if len(words) != 8:
            return None
        return self._token_path(struct.pack("=8I", *words))

    def argv_of(self, pid: int) -> Optional[Tuple[str, ...]]:
        """The argument vector of a process, or None without a measured layout."""
        if not self._layout_understood:
            return None
        args = self._arguments(pid)
        if args is None:
            return None
        return args[0]

    def info(self, pid: int) -> Optional[ProcInfo]:
        if not self._layout_understood:
            return None
        if pid == getattr(self._state, "pid", None) and getattr(
            self._state, "token", None
        ):
            return self._peer_info(pid)
        return self._other_info(pid)

    def _peer_info(self, pid: int) -> Optional[ProcInfo]:
        """The held peer: every read is pinned by its audit token."""
        token = self._state.token
        path1 = self._token_path(token)
        if path1 is None:
            raise PidRace(pid)
        ids1 = self._unique_ids(pid)
        if ids1 is None:
            raise PidRace(pid)
        self._check_link(pid, ids1[0])
        bsd = _BsdInfo()
        size = ctypes.sizeof(bsd)
        if (
            self._libproc.proc_pidinfo(
                pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bsd), size
            )
            != size
        ):
            # A recycled pid would also fail this read, so the closing reads
            # must still confirm the identity before calling it unreadable.
            self._confirm_peer(pid, token, path1, ids1)
            return None
        args = self._arguments(pid)
        if args is None:
            self._confirm_peer(pid, token, path1, ids1)
            return None
        ids2 = self._confirm_peer(pid, token, path1, ids1)
        self._record_link(bsd.ppid, ids2[1])
        argv, env_names, launcher = args
        return ProcInfo(
            pid=pid,
            ppid=bsd.ppid,
            uid=bsd.uid,
            started=(bsd.start_sec, bsd.start_usec),
            exec_path=path1,
            argv=argv,
            env_names=env_names,
            launcher=launcher,
        )

    def _other_info(self, pid: int) -> Optional[ProcInfo]:
        """A pid the token does not name (an ancestor), read by pid twice."""
        ids1 = self._unique_ids(pid)
        if ids1 is None:
            if pid in getattr(self._state, "links", {}):
                # This pid was read once already and pinned by a child's link;
                # that it is now unreadable means it changed under the reads.
                raise PidRace(pid)
            return None
        self._check_link(pid, ids1[0])
        bsd = _BsdInfo()
        size = ctypes.sizeof(bsd)
        if (
            self._libproc.proc_pidinfo(
                pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bsd), size
            )
            != size
        ):
            # A recycled pid would also fail this read, so the closing read
            # must still confirm the identity before calling it unreadable.
            self._confirm_other(pid, ids1)
            return None
        path = ctypes.create_string_buffer(4096)
        if self._libproc.proc_pidpath(pid, path, 4096) <= 0:
            self._confirm_other(pid, ids1)
            return None
        args = self._arguments(pid)
        if args is None:
            self._confirm_other(pid, ids1)
            return None
        ids2 = self._confirm_other(pid, ids1)
        self._record_link(bsd.ppid, ids2[1])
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

    def _unique_ids(self, pid: int) -> Optional[Tuple[int, int]]:
        """(p_uniqueid, p_puniqueid): a number minted once per process, and its parent's."""
        buf = (ctypes.c_ubyte * 56)()
        if (
            self._libproc.proc_pidinfo(
                pid, PROC_PIDUNIQIDENTIFIERINFO, 0, ctypes.byref(buf), 56
            )
            != 56
        ):
            return None
        return struct.unpack_from("=QQ", bytes(buf), 16)

    def _confirm_peer(
        self,
        pid: int,
        token: bytes,
        path1: str,
        ids1: Tuple[int, int],
    ) -> Tuple[int, int]:
        """The closing reads by token; a changed identity is a race, not a gap."""
        path2 = self._token_path(token)
        if path2 is None or path2 != path1:
            raise PidRace(pid)
        ids2 = self._unique_ids(pid)
        if ids2 is None or ids2[0] != ids1[0]:
            raise PidRace(pid)
        return ids2

    def _confirm_other(self, pid: int, ids1: Tuple[int, int]) -> Tuple[int, int]:
        """The closing read by pid; a changed identity is a race, not a gap."""
        ids2 = self._unique_ids(pid)
        if ids2 is None or ids2[0] != ids1[0]:
            raise PidRace(pid)
        return ids2

    def _token_path(self, token: bytes) -> Optional[str]:
        """The executable path the audit token names, by the token, not a pid."""
        token_array = (ctypes.c_uint32 * 8).from_buffer_copy(token)
        path = ctypes.create_string_buffer(4096)
        if (
            self._libproc.proc_pidpath_audittoken(ctypes.byref(token_array), path, 4096)
            <= 0
        ):
            return None
        return path.value.decode(errors="replace")

    def _check_link(self, pid: int, uniqueid: int) -> None:
        expected = getattr(self._state, "links", {}).get(pid)
        if expected is not None and expected != uniqueid:
            raise PidRace(pid)

    def _record_link(self, ppid: int, puniqueid: int) -> None:
        # The child's p_puniqueid is what its parent's p_uniqueid must still be.
        if puniqueid != 0:
            links = getattr(self._state, "links", None)
            if links is None:
                links = self._state.links = {}
            links[ppid] = puniqueid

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
        self._state.token = None
        self._state.pid = None
        self._state.links = {}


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
