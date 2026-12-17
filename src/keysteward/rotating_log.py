"""A log that rotates by size and never drops a line.

The active file is renamed to a numbered sibling when the next line would pass
the size, and a fresh file is opened in its place. Nothing here deletes a rotated
file: every line the broker wrote stays on disk until the operator removes it.
A rotation that fails keeps writing to a file that exists and says so in the log,
so auditing never stops quietly.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import threading
from typing import Callable, List, Optional, Tuple

from keysteward.audit import utc_stamp

# Large enough that a healthy broker, which writes a few lines an hour, never
# rotates; small enough that one file is easy to open and a flood is cut into
# pieces that a pager can still read.
MAX_BYTES = 10 * 1024 * 1024

# About one hundred full files. A healthy broker never reaches one rotation, so a
# total near this means a flood that the operator should look at and clear.
WARN_TOTAL_BYTES = 1024**3

_SUFFIX_WIDTH = 6
_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)

# A new log is owner-only whatever the umask, since the umask can only narrow a
# mode and a common 022 would leave a 0666 request world-readable.
LOG_MODE = 0o600


def open_log_fd(path: str) -> int:
    """Opens the log for appending, owner-only if new and never open to others.

    A file that already exists keeps the mode its owner gave it, except that any
    access for others is removed: a log an older version made world-readable is
    closed on the next open. A file that belongs to another account is not touched.
    """
    fd = os.open(path, _FLAGS, LOG_MODE)
    # Python 3.13 has fchmod on Windows, where file modes mean nothing and there
    # is no effective user id: the folder's access list is the control there.
    if hasattr(os, "fchmod") and hasattr(os, "geteuid"):
        info = os.fstat(fd)
        if info.st_uid == os.geteuid() and info.st_mode & stat.S_IRWXO:
            os.fchmod(fd, stat.S_IMODE(info.st_mode) & ~stat.S_IRWXO)
    return fd


def _rotated_pattern(path: str) -> "re.Pattern[str]":
    return re.compile(re.escape(os.path.basename(path)) + r"\.(\d+)")


def rotated_files(path: str) -> List[Tuple[int, str]]:
    """The rotated siblings of the active log, oldest first, as (number, path)."""
    pattern = _rotated_pattern(path)
    folder = os.path.dirname(path) or "."
    found = []
    try:
        names = os.listdir(folder)
    except OSError:
        return []
    for name in names:
        match = pattern.fullmatch(name)
        if match:
            found.append((int(match.group(1)), os.path.join(folder, name)))
    return sorted(found)


def _size(path: str) -> int:
    try:
        return os.stat(path).st_size
    except OSError:
        return 0


def summary(path: str) -> Optional[Tuple[int, int]]:
    """(rotated file count, bytes in all files), or None when nothing has rotated."""
    rotated = rotated_files(path)
    if not rotated:
        return None
    return len(rotated), _size(path) + sum(_size(p) for _, p in rotated)


def status_lines(path: str) -> List[str]:
    """What `status` prints about the log; empty until the first rotation."""
    found = summary(path)
    if found is None:
        return []
    count, total = found
    mib = total / (1024 * 1024)
    lines = [f"log: {count} rotated file(s), {mib:.1f} MiB in all, at {path}"]
    if total > WARN_TOTAL_BYTES:
        lines.append(
            "warning: the log files are past "
            f"{WARN_TOTAL_BYTES // (1024 * 1024)} MiB; the broker never deletes "
            "them, so remove the oldest rotated files yourself once you have read them"
        )
    return lines


class RotatingLog:
    """Appends whole lines to `path`, rotating before a line would pass `max_bytes`.

    A line is written with one append call, so a line is never split between two
    files. The lock makes the check, the rotation and the write one step.
    """

    def __init__(
        self,
        path: str,
        *,
        max_bytes: Optional[int] = None,
        terminator: bytes = b"\n",
        encoding: str = "utf-8",
        on_reopen: Optional[Callable[[int], None]] = None,
    ) -> None:
        self._path = path
        self._max = MAX_BYTES if max_bytes is None else max_bytes
        self._terminator = terminator
        self._encoding = encoding
        self._on_reopen = on_reopen
        self._lock = threading.Lock()
        self._fd: Optional[int] = None
        self._size = 0
        self._retry_at = 0

    def __call__(self, line: str) -> None:
        data = line.encode(self._encoding, "replace") + self._terminator
        with self._lock:
            self._ensure_open()
            # Read the size back: the process's own stderr is the same file and
            # a traceback or warning written there never passes through here.
            assert self._fd is not None
            self._size = os.fstat(self._fd).st_size
            if self._size > 0 and self._size + len(data) > max(self._max, 1):
                if self._size >= self._retry_at:
                    self._rotate()
            self._append(data)

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None

    def _ensure_open(self) -> None:
        if self._fd is None:
            os.makedirs(os.path.dirname(self._path) or ".", exist_ok=True)
            self._fd = open_log_fd(self._path)
            self._size = os.fstat(self._fd).st_size

    def _append(self, data: bytes) -> None:
        assert self._fd is not None
        view = memoryview(data)
        while view:
            view = view[os.write(self._fd, view) :]
        self._size += len(data)

    def _note(self, text: str) -> None:
        # The log's own lines carry a time after the prefix, like the daemon's.
        prefix, sep, rest = text.partition(": ")
        if sep:
            text = f"{prefix}: {utc_stamp()} {rest}"
        self._append(text.encode(self._encoding, "replace") + self._terminator)

    def _rotation_failed(self, problem: str) -> None:
        """Say so in the log that is still being written, and try again later."""
        assert self._fd is not None
        self._size = os.fstat(self._fd).st_size
        # After another file's worth of lines, not on every line.
        self._retry_at = self._size + self._max
        self._note(
            f"keysteward: log rotation failed ({problem}); "
            "still writing to the current file"
        )

    def _rotate(self) -> None:
        """Rename the active file and open a new one with the same mode.

        The old descriptor is closed first because Windows will not rename a file
        that is open. Every write is complete before this runs, so a stop at any
        point leaves whole lines in the renamed file. If a step fails, the log goes
        on in a file that exists and the failure is written to it. A file that
        belongs to another account is not rotated: its replacement would be ours.
        """
        assert self._fd is not None
        before = os.fstat(self._fd)
        if hasattr(os, "geteuid") and before.st_uid != os.geteuid():
            self._rotation_failed("the log file belongs to another account")
            return
        os.close(self._fd)
        self._fd = None
        numbers = [n for n, _ in rotated_files(self._path)]
        target = f"{self._path}.{max(numbers, default=0) + 1:0{_SUFFIX_WIDTH}d}"
        keep = self._path
        try:
            os.rename(self._path, target)
            keep = target
            # Created with the old mode, never wider: a reader who opened a wider
            # file before the chmod would keep reading every later line.
            self._fd = os.open(self._path, _FLAGS, stat.S_IMODE(before.st_mode))
            if hasattr(os, "fchmod"):
                os.fchmod(self._fd, stat.S_IMODE(before.st_mode))
            keep = self._path
        except OSError as exc:
            if self._fd is not None:
                os.close(self._fd)
            self._fd = open_log_fd(keep)
            self._rotation_failed(f"{type(exc).__name__}: {exc.strerror or exc}")
            return
        self._size = 0
        self._retry_at = 0
        name = os.path.basename(target)
        self._note(f"keysteward: log rotated; earlier lines are in {name}")
        if self._on_reopen is not None:
            try:
                self._on_reopen(self._fd)
            except Exception as exc:  # any failure here must not drop the audit line
                detail = getattr(exc, "strerror", None) or exc
                self._note(
                    "keysteward: log rotated but standard output and error could not "
                    f"follow the new file ({type(exc).__name__}: {detail})"
                )


def follow_stdio(fd: int) -> None:
    """Point the process's own stdout and stderr at the new file.

    A traceback or a library warning that bypasses the log writer then lands in
    the file that is active, and not in the rotated one. Each write is one append,
    so no line is split; a multi-line traceback that is mid-write at the moment of
    rotation can have its lines in both files, in order, with none lost.
    """
    if sys.platform != "win32":
        os.dup2(fd, 1)
        os.dup2(fd, 2)
