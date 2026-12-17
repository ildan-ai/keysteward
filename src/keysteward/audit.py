"""The run clock and the status file. Neither ever holds a key value."""

from __future__ import annotations

import json
import os
import time
from typing import Any, Callable, Dict, List, Optional


def utc_stamp() -> str:
    """The time of a log line, in UTC to the second."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def make_elapsed(
    now: Callable[[], float], ticks: Callable[[], float]
) -> Callable[[], float]:
    """Seconds since this call, by whichever clock has run further.

    A wall clock set back can only shorten the cap, never extend it, and a jump
    forward past the cap ends the run. The monotonic leg is CLOCK_MONOTONIC,
    which keeps counting while the machine sleeps.
    """
    wall0, ticks0 = now(), ticks()
    seen = [0.0]

    def elapsed() -> float:
        seen[0] = max(seen[0], now() - wall0, ticks() - ticks0)
        return seen[0]

    return elapsed


def beat_writer(
    path: str,
    now: Callable[[], float],
    names: Callable[[], List[str]],
    cap_at: Callable[[], float],
    budget: Optional[Callable[[], Dict[str, Any]]] = None,
) -> Callable[[], None]:
    """Writes the beat time, the cap time and service names, never a value.

    `budget`, when given, adds the read limits and how much of them is used: counts
    only, so the file still holds no value.
    """

    def write() -> None:
        tmp = f"{path}.tmp"
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            # A fresh file that is never a followed link: a planted name is
            # removed (a link is removed, not its target) and then created
            # exclusively, so a name planted in between refuses the beat.
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(tmp, flags, 0o600)
            with os.fdopen(fd, "w") as out:
                record: Dict[str, Any] = {
                    "beat": now(),
                    "cap_at": cap_at(),
                    "services": names(),
                }
                if budget is not None:
                    record.update(budget())
                json.dump(record, out)
            os.replace(tmp, path)
        except OSError:
            pass

    return write
