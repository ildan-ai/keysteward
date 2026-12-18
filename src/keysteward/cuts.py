"""The cut file: the one channel that can only take a session's access away.

The operator's verb appends a line naming a session by its root process (the
process id and its start identity) or a whole pool; the daemon reads the file
and latches what it finds in memory. A line can only add a cut, so no write to
the file can raise a limit or restore a session.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from typing import List, Optional, Tuple

from keysteward.errors import BrokerError

# The file's own size bound, and the one the verb stops appending at. Past it
# the daemon treats the file as padding and cuts every session.
MAX_BYTES = 3584
# Pools a line may name without a root process.
CUTTABLE_POOLS = ("detached", "overflow")
SESSION_LABEL = re.compile(r"s[0-9]{1,6}")
# Digits only, and short enough that no number is a memory or time hazard.
_NUMBER = re.compile(r"[0-9]{1,20}")

Started = Tuple[int, int]


class CutFileError(BrokerError):
    """The file cannot be trusted; the daemon cuts every session on it."""


@dataclass(frozen=True)
class Cut:
    """One entry: a session by its root's identity, or a pool by name."""

    label: str
    pid: int = 0
    started: Optional[Started] = None

    @property
    def is_pool(self) -> bool:
        return self.started is None

    @property
    def identity(self) -> Tuple[int, Started]:
        assert self.started is not None
        return (self.pid, self.started)


def start_parts() -> int:
    """How many integers a start identity has on this platform."""
    import sys

    return 2 if sys.platform == "darwin" else 1


def format_line(cut: Cut, parts: int) -> str:
    """The line for one entry, without its line feed."""
    if cut.started is None:
        return cut.label
    numbers = (cut.started[0], cut.started[1])[:parts]
    return " ".join([cut.label, str(cut.pid), *(str(n) for n in numbers)])


def parse_line(line: str, parts: int) -> Cut:
    """One entry, or a refusal for any line outside the grammar."""
    if line in CUTTABLE_POOLS:
        return Cut(line)
    fields = line.split(" ")
    if (
        len(fields) != 2 + parts
        or not SESSION_LABEL.fullmatch(fields[0])
        or not all(_NUMBER.fullmatch(item) for item in fields[1:])
    ):
        raise CutFileError("the cut file holds a line outside its grammar")
    numbers = [int(item) for item in fields[2:]]
    started = (numbers[0], numbers[1] if parts == 2 else 0)
    return Cut(fields[0], int(fields[1]), started)


def parse(text: str, parts: int) -> List[Cut]:
    """Every entry of a file's text; a missing final line feed is a fault."""
    if not text:
        return []
    if not text.endswith("\n"):
        raise CutFileError("the cut file does not end with a line feed")
    return [parse_line(line, parts) for line in text[:-1].split("\n")]


def _open_checked(path: str, flags: int, uid: int) -> int:
    """The descriptor of a regular file this user owns at mode 0600, never through a link."""
    flags |= os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise CutFileError(f"the cut file cannot be opened: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CutFileError("the cut file is not a regular file")
        if info.st_uid != uid:
            raise CutFileError("the cut file is owned by another user")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise CutFileError("the cut file is not mode 0600")
    except BaseException:
        os.close(fd)
        raise
    return fd


@dataclass(frozen=True)
class Seen:
    """The file as it was last read: what a later stat is compared with."""

    inode: int
    size: int
    mtime_ns: int


def read(path: str, uid: int, parts: int) -> Optional[Tuple[List[Cut], Seen]]:
    """The entries and the file's state, None when there is no file.

    Every fault is a `CutFileError`: a link, another owner, a mode other than
    0600, a size past the bound, or a line outside the grammar.
    """
    try:
        fd = _open_checked(path, os.O_RDONLY, uid)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if info.st_size > MAX_BYTES:
            raise CutFileError("the cut file is over its size bound")
        data = os.read(fd, MAX_BYTES + 1)
    except OSError as exc:
        raise CutFileError(f"the cut file cannot be read: {exc.strerror}") from None
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        raise CutFileError("the cut file is over its size bound")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise CutFileError("the cut file holds a byte outside ASCII") from None
    return parse(text, parts), Seen(info.st_ino, info.st_size, info.st_mtime_ns)


def rewrite(path: str, cuts: List[Cut], parts: int) -> None:
    """Replaces the file with exactly these entries, through a new file at mode 0600."""
    tmp = f"{path}.tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, "w") as out:
        for cut in cuts:
            out.write(format_line(cut, parts) + "\n")
    os.replace(tmp, path)


def same_entry(one: Cut, other: Cut) -> bool:
    """The same pool, or the same root process: the label is only a hint."""
    if one.is_pool or other.is_pool:
        return one.is_pool and other.is_pool and one.label == other.label
    return one.identity == other.identity


def append(path: str, uid: int, cut: Cut, parts: int) -> bool:
    """Adds one entry unless the file holds it; False when it was already there.

    Refuses when the new line would take the file past its bound, because the
    daemon latches every session on an oversize file and one more cut must not
    turn into that.
    """
    existing = read(path, uid, parts)
    if existing is not None and any(same_entry(cut, held) for held in existing[0]):
        return False
    line = (format_line(cut, parts) + "\n").encode("ascii")
    held_size = existing[1].size if existing is not None else 0
    if held_size + len(line) > MAX_BYTES:
        raise CutFileError("the cut file is over its size bound")
    try:
        fd = _open_checked(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, uid)
    except FileNotFoundError:
        raise CutFileError("the cut file could not be created") from None
    try:
        os.write(fd, line)
    finally:
        os.close(fd)
    return True
