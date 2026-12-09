"""A stand-in macOS kernel for the Darwin peer layer.

The stand-ins accept exactly the ctypes calling conventions
``keysteward.peer.darwin.DarwinInspector`` uses (proc_pidinfo filling the
structure via ``arg._obj``, proc_pidpath, proc_pidpath_audittoken with the pid
in word 5 and the pid version in word 7, and libc sysctl KERN_PROCARGS2 built
with ``procargs_buffer``), so any host can exercise the peer code. Unknown pids
return 0 / -1 with errno ESRCH. The libc and libproc stand-ins are plain
classes: a test pretending a function was removed deletes the method with
``delattr`` (``monkeypatch.delattr(kernel.libproc, "proc_pidpath")``), and the
stand-in then raises AttributeError like a library without the symbol.
"""

from __future__ import annotations

import ctypes
import dataclasses
import errno
import os
import socket
import struct
import sys
import uuid
from typing import Callable, Dict, List, Optional, Tuple

from keysteward.peer.darwin import DarwinInspector
from test_broker import procargs_buffer

SELF_PID = os.getpid()

PROC_PIDTBSDINFO = 3
PROC_PIDUNIQIDENTIFIERINFO = 17
SOL_LOCAL = 0
LOCAL_PEERCRED = 0x001
LOCAL_PEERPID = 0x002
LOCAL_PEERTOKEN = 0x006


def make_token(pid: int, version: int = 1, uid: Optional[int] = None) -> bytes:
    """32 bytes, eight native uint32 words; zero-based word 5 is the pid, word
    7 the pid version."""
    words = [0] * 8
    words[5] = pid
    words[7] = version
    raw = struct.pack("=8I", *words)
    if uid is not None:
        words[1] = uid  # effective uid
        words[3] = uid  # real uid
        raw = struct.pack("=8I", *words)
    return raw


def fake_socketpair(monkeypatch, ok: bool = True) -> tuple:
    """Patch ``socket.socketpair``; ``ok=False`` makes the token probe fail."""

    class End:
        def getsockopt(self, level, optname, buflen=None):
            if buflen is None:
                return 0
            if ok and optname == LOCAL_PEERTOKEN and buflen == 32:
                return make_token(1, 1)
            raise OSError(errno.ENOPROTOOPT)

        def close(self):
            pass

    pair = (End(), End())
    monkeypatch.setattr(socket, "socketpair", lambda *a, **k: pair)
    return pair


@dataclasses.dataclass
class FakeProc:
    pid: int
    path: str
    ppid: int = 1
    uid: int = dataclasses.field(default_factory=os.getuid)
    uniqueid: int = 0
    puniqueid: int = 0
    version: int = 1
    argv: Tuple[str, ...] = ()
    env: Tuple[str, ...] = ()
    start: Tuple[int, int] = (1, 0)


class FakeConn:
    """A connection whose socket options the inspector reads."""

    def __init__(self, pid, token_pid=None, version=1, uid=None, token=None):
        self.pid = pid
        self._token_pid = pid if token_pid is None else token_pid
        self._version = version
        self._uid = os.getuid() if uid is None else uid
        self._token = token

    def getsockopt(self, level, optname, buflen=None):
        if level != SOL_LOCAL:
            raise OSError(errno.ENOPROTOOPT)
        if optname == LOCAL_PEERCRED and buflen == 76:
            cred = struct.pack("=IIh", 0, self._uid, 0)
            return cred + b"\0" * (76 - len(cred))
        if optname == LOCAL_PEERPID and buflen is None:
            return self.pid
        if optname == LOCAL_PEERTOKEN and buflen == 32:
            return self._token or make_token(self._token_pid, self._version, self._uid)
        raise OSError(errno.ENOPROTOOPT)

    def close(self):
        pass


class _FakeLibproc:
    def __init__(self, kernel: "FakeKernel"):
        self._kernel = kernel

    def _known(self, pid: int, name: str):
        kernel = self._kernel
        proc = kernel.procs.get(pid)
        if proc is not None and kernel._failing(name, pid):
            proc = None
        if proc is None:
            ctypes.set_errno(errno.ESRCH)
        return proc

    def proc_pidinfo(self, pid, flavor, arg, byref_struct, size):
        kernel = self._kernel
        proc = self._known(pid, "pidinfo")
        result = 0
        if proc is not None and flavor == PROC_PIDTBSDINFO:
            bsd = byref_struct._obj
            bsd.pid = pid
            bsd.ppid = proc.ppid
            for field in ("uid", "gid", "ruid", "rgid", "svuid", "svgid"):
                setattr(bsd, field, proc.uid)
            bsd.comm = os.path.basename(proc.path).encode()[:16]
            bsd.start_sec, bsd.start_usec = proc.start
            result = size
        elif proc is not None and flavor == PROC_PIDUNIQIDENTIFIERINFO:
            buf = byref_struct._obj
            body = struct.pack(
                "=QQiIQQ", proc.uniqueid, proc.puniqueid, proc.version, 0, 0, 0
            )
            raw = uuid.uuid5(uuid.NAMESPACE_DNS, str(pid)).bytes + body
            ctypes.memmove(ctypes.addressof(buf), raw, min(len(raw), size))
            result = 56
        elif proc is not None:
            ctypes.set_errno(errno.ENOTSUP)
        kernel._record(("pidinfo", pid, flavor))
        kernel._hook("pidinfo", pid)
        return result

    def proc_pidpath(self, pid, buf, size):
        kernel = self._kernel
        proc = self._known(pid, "pidpath")
        result = 0
        if proc is not None:
            data = proc.path.encode() + b"\0"
            ctypes.memmove(buf, data, min(len(data), size))
            result = len(proc.path)
        kernel._record(("pidpath", pid))
        kernel._hook("pidpath", pid)
        return result

    def proc_pidpath_audittoken(self, byref_token, buf, size):
        kernel = self._kernel
        words = struct.unpack("=8I", bytes(bytearray(byref_token._obj)))
        pid, version = words[5], words[7]
        proc = kernel.procs.get(pid)
        if proc is not None and (
            proc.version != version or kernel._failing("pidpath_token", pid)
        ):
            proc = None
        if proc is None:
            ctypes.set_errno(errno.ESRCH)
            result = 0
        else:
            data = proc.path.encode() + b"\0"
            ctypes.memmove(buf, data, min(len(data), size))
            result = len(proc.path)
        kernel._record(("pidpath_token", pid, version))
        kernel._hook("pidpath_token", pid)
        return result


class _FakeLibc:
    def __init__(self, kernel: "FakeKernel"):
        self._kernel = kernel

    def sysctl(self, mib, namelen, buf, byref_size, arg, arglen):
        kernel = self._kernel
        pid = mib[2]
        proc = kernel.procs.get(pid)
        if proc is not None and kernel._failing("sysctl", pid):
            proc = None
        if proc is None:
            ctypes.set_errno(errno.ESRCH)
            kernel._record(("sysctl", pid))
            kernel._hook("sysctl", pid)
            return -1
        raw = procargs_buffer(proc.path, proc.argv, proc.env)
        if buf is not None:
            ctypes.memmove(buf, raw, min(len(raw), byref_size._obj.value))
        byref_size._obj.value = len(raw)
        kernel._record(("sysctl", pid))
        kernel._hook("sysctl", pid)
        return 0


class FakeKernel:
    """A process table plus stand-in libc and libproc objects.

    Calls made by the stand-ins are recorded in ``calls`` as
    ``("pidpath_token", pid, version)``, ``("pidpath", pid)``,
    ``("pidinfo", pid, flavor)`` and ``("sysctl", pid)``.
    """

    def __init__(self):
        self.procs: Dict[int, FakeProc] = {}
        self.calls: List[Tuple] = []
        self.hooks: Dict[Tuple[str, int, int], Callable[[], None]] = {}
        self._failures: set = set()
        self.libc = _FakeLibc(self)
        self.libproc = _FakeLibproc(self)

    def _record(self, call: Tuple) -> None:
        self.calls.append(call)

    def _nth(self, name: str, pid: int) -> int:
        return sum(1 for c in self.calls if c[0] == name and c[1] == pid)

    def _hook(self, name: str, pid: int) -> None:
        hook = self.hooks.get((name, pid, self._nth(name, pid)))
        if hook is not None:
            hook()

    def _failing(self, name: str, pid: int) -> bool:
        return (name, pid, self._nth(name, pid) + 1) in self._failures

    def add(self, pid: int, path: str, ppid: int = 1, **fields) -> FakeProc:
        fields.setdefault("argv", (path,))
        fields.setdefault("uniqueid", 1000 + pid)
        proc = FakeProc(pid, path, ppid=ppid, **fields)
        self.procs[pid] = proc
        return proc

    def replace(self, pid: int, path: str, **fields) -> FakeProc:
        """Another process takes the pid: new uniqueid and version."""
        old = self.procs[pid]
        fields.setdefault("ppid", old.ppid)
        return self.add(
            pid, path, uniqueid=old.uniqueid + 7000, version=old.version + 1, **fields
        )

    def fail(self, name: str, pid: int, nth: int = 1) -> None:
        # The nth call of ``name`` for ``pid`` fails (0 / -1 with ESRCH).
        self._failures.add((name, pid, nth))

    def add_self(self) -> FakeProc:
        # Register this process, so the inspector's layout self-test passes.
        return self.add(SELF_PID, sys.executable, argv=tuple(sys.orig_argv))


def make_inspector(kernel, monkeypatch, libc=None, libproc=None, probe_ok=True):
    """A DarwinInspector wired to the stand-ins, with its token probe satisfied."""
    fake_socketpair(monkeypatch, ok=probe_ok)
    if SELF_PID not in kernel.procs:
        kernel.add_self()
    return DarwinInspector(libc=libc or kernel.libc, libproc=libproc or kernel.libproc)
