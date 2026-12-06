"""The trusted-path walk: a file is trusted only if no one else could have put it there."""

from __future__ import annotations

import ntpath
import os
import stat
from typing import Collection

from keysteward.errors import BrokerError
from keysteward.winapi import TRUSTED_WRITERS, Win32


def check_trusted_path(
    path: str, uid: int, what: str, *, allow_sticky: bool = True
) -> str:
    """The real path, after checking the file and every ancestor folder up to the root.

    Each must be owned by the user or root and not writable by group or others;
    a root-owned sticky folder (such as /tmp) is accepted as an ancestor unless
    `allow_sticky` is off. With `uid` 0 only root counts as an owner. A later
    change to a parent folder's mode would otherwise go unseen.
    """
    real = os.path.realpath(path)
    current = real
    while True:
        info = os.lstat(current)
        sticky_root_dir = (
            allow_sticky
            and current != real
            and info.st_uid == 0
            and stat.S_ISDIR(info.st_mode)
            and bool(info.st_mode & stat.S_ISVTX)
        )
        if info.st_uid not in (uid, 0) or (
            info.st_mode & 0o022 and not sticky_root_dir
        ):
            owner = "root" if uid == 0 else "this user or root"
            raise BrokerError(
                f"{what}: {current} must be owned by {owner} "
                "and not writable by group or others"
            )
        parent = os.path.dirname(current)
        if parent == current:
            return real
        current = parent


def check_trusted_path_windows(
    path: str,
    win: Win32,
    what: str,
    *,
    extra_trusted: Collection[str] = (),
) -> str:
    """The real path, after checking the file and every ancestor folder to the drive root.

    Each must be writable only by the system, administrators, the OS installer
    and `extra_trusted` (the one allowed user, for a sanctioned tool). Owners
    count as writers, because an owner can rewrite the access list. This is the
    Windows form of `check_trusted_path`."""
    allowed = TRUSTED_WRITERS | frozenset(extra_trusted)
    real = win.realpath(path)
    current = real
    while True:
        outsiders = win.write_principals(current, ancestor=current != real) - allowed
        if outsiders:
            raise BrokerError(
                f"{what}: {current} can be changed by {', '.join(sorted(outsiders))}"
            )
        parent = ntpath.dirname(current)
        if parent == current:
            return real
        current = parent
