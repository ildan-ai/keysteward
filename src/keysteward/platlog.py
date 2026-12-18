"""Every audit and grant line also goes to the platform's own log.

The file log stays and is written first. The platform log is a second copy a
process of the same user cannot edit or erase entry by entry: unified logging
on macOS, the system journal on Linux where it is present. The request path
only enqueues the finished line; one writer thread makes the platform call, so
a stalled or failing sink changes no request's outcome and adds no wait.
Delivery is best effort: a full queue or a failing sink drops the line, and the
count is reported by the heartbeat.
"""

from __future__ import annotations

import ctypes
import os
import queue
import socket
import stat
import struct
import sys
import threading
import time
from typing import Callable, Optional, Tuple

# A few hundred lines: more than a burst of requests, small enough to bound memory.
QUEUE_DEPTH = 256
# How often the drop count is written to the file log, at most.
DROP_REPORT_SECONDS = 60.0
SUBSYSTEM = b"ai.ildan.keysteward"
IDENTIFIER = "keysteward"
JOURNAL_SOCKET = "/run/systemd/journal/socket"
# One journal entry stays well inside a datagram, and no audit line is longer.
MAX_LINE = 4096

Sink = Callable[[str, str], None]


def public_string_args(text: "ctypes.Array[ctypes.c_char]") -> bytes:
    """The argument buffer of an os_log call carrying one public string.

    The summary byte marks public data, the descriptor says string and public,
    and the argument is the pointer to the text. Without the public mark the
    system replaces the whole string with `<private>`.
    """
    return struct.pack("BBBB", 2, 1, 0x22, 8) + struct.pack(
        "=Q", ctypes.addressof(text)
    )


def _find_format(lib: ctypes.CDLL, literal: bytes) -> Optional[Tuple[int, int]]:
    """(image header, address) of `literal` in a loaded image's log-string section.

    The system decodes a call's format from the image it names, so the format
    must be a string that image holds.
    """
    lib._dyld_get_image_header.restype = ctypes.c_void_p
    lib._dyld_get_image_header.argtypes = [ctypes.c_uint32]
    lib._dyld_image_count.restype = ctypes.c_uint32
    lib.getsectiondata.restype = ctypes.c_void_p
    lib.getsectiondata.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_ulong),
    ]
    for index in range(lib._dyld_image_count()):
        header = lib._dyld_get_image_header(index)
        size = ctypes.c_ulong(0)
        start = lib.getsectiondata(
            header, b"__TEXT", b"__oslogstring", ctypes.byref(size)
        )
        if not start:
            continue
        at = ctypes.string_at(start, size.value).find(b"\0" + literal + b"\0")
        if at >= 0:
            return header, start + at + 1
    return None


def darwin_sink() -> Optional[Sink]:
    """A sink through unified logging at the default level, or None when it cannot be built."""
    if sys.platform != "darwin":
        return None
    try:
        lib = ctypes.CDLL(None)
        lib.os_log_create.restype = ctypes.c_void_p
        lib.os_log_create.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        found = _find_format(lib, b"%{public}s")
        if found is None:
            return None
        header, fmt = found
        impl = lib._os_log_impl
    except (AttributeError, OSError):
        return None
    impl.restype = None
    impl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint8,
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_uint32,
    ]
    logs = {
        category: lib.os_log_create(SUBSYSTEM, category.encode())
        for category in ("audit", "grant")
    }
    if not all(logs.values()):
        return None

    def write(category: str, line: str) -> None:
        text = ctypes.create_string_buffer(line.encode("utf-8", "replace")[:MAX_LINE])
        args = public_string_args(text)
        # Default level (0), which is persisted; info and debug are not.
        impl(header, logs[category], 0, fmt, args, len(args))

    return write


def journal_present(path: Optional[str] = None) -> bool:
    """True when the system journal's native datagram socket exists; opens nothing."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        return stat.S_ISSOCK(os.stat(path or JOURNAL_SOCKET).st_mode)
    except OSError:
        return False


class JournalSink:
    """A sink through the system journal's native datagram, which it holds open."""

    def __init__(self, path: str) -> None:
        self._path = path
        self._link = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)

    def __call__(self, category: str, line: str) -> None:
        text = line.replace("\n", " ").encode("utf-8", "replace")[:MAX_LINE]
        entry = (
            b"PRIORITY=6\nSYSLOG_IDENTIFIER=" + IDENTIFIER.encode() + b"\n"
            b"KEYSTEWARD_CATEGORY=" + category.encode() + b"\nMESSAGE=" + text + b"\n"
        )
        self._link.sendto(entry, self._path)

    def close(self) -> None:
        self._link.close()


def journal_sink(path: Optional[str] = None) -> Optional[Sink]:
    """A sink through the system journal's native datagram, or None when it is absent."""
    if not journal_present(path):
        return None
    return JournalSink(path or JOURNAL_SOCKET)


def make_sink() -> Optional[Sink]:
    """The platform's sink, or None when it has none; the service starts either way."""
    return darwin_sink() or journal_sink()


def platform_present() -> bool:
    """Whether the platform has a log to write, found without opening any socket."""
    return darwin_sink() is not None or journal_present()


class PlatformLog:
    """A bounded queue and one writer thread in front of a sink."""

    def __init__(
        self,
        sink: Optional[Sink],
        depth: int = QUEUE_DEPTH,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        self._sink = sink
        self._queue: "queue.Queue[Optional[Tuple[str, str]]]" = queue.Queue(depth)
        self._now = now
        self._dropped = 0
        self._reported = float("-inf")
        self._lock = threading.Lock()
        self._writer: Optional[threading.Thread] = None
        if sink is not None:
            self._writer = threading.Thread(target=self._run, daemon=True)
            self._writer.start()

    @property
    def present(self) -> bool:
        return self._sink is not None

    @property
    def status_word(self) -> str:
        """What `status` prints: whether a platform log is written."""
        return "none" if self._sink is None else "on"

    @property
    def dropped(self) -> int:
        with self._lock:
            return self._dropped

    def _drop(self) -> None:
        with self._lock:
            self._dropped += 1

    def emit(self, category: str, line: str) -> None:
        """Enqueues a finished line without waiting; a full queue drops it."""
        if self._sink is None:
            return
        try:
            self._queue.put_nowait((category, line))
        except queue.Full:
            self._drop()

    def _run(self) -> None:
        assert self._sink is not None
        while True:
            item = self._queue.get()
            if item is None:
                return
            try:
                self._sink(*item)
            except Exception:
                # A sink that raises costs this one entry, never the request.
                self._drop()

    def report(self, log: Callable[[str], None]) -> None:
        """Writes one drop line to the file log, at most once a minute, when any was dropped."""
        count = self.dropped
        now = self._now()
        if count and now - self._reported >= DROP_REPORT_SECONDS:
            self._reported = now
            log(f"platform-log-drop count={count}")

    def close(self, wait: float = 1.0) -> None:
        if self._writer is None:
            return
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            return
        self._writer.join(timeout=wait)
        # A writer still blocked in the sink keeps it: closing the socket under it
        # would turn its next send into a bad-descriptor error.
        release = getattr(self._sink, "close", None)
        if release is not None and not self._writer.is_alive():
            release()


def category_of(line: str) -> Optional[str]:
    """`audit` or `grant` for the lines the platform log carries; None for any other."""
    for word in ("audit", "grant"):
        if line.startswith(word + " "):
            return word
    return None
