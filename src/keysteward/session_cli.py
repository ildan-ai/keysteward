"""The session lines of `status` and the operator's `cut-session` verb."""

from __future__ import annotations

import json
import math
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from keysteward import cuts as cutfile
from keysteward.errors import BrokerError
from keysteward.ratelimit import SESSION_CEILING

USAGE = "usage: keysteward cut-session <LABEL>"
LABEL = re.compile(r"s[0-9]{1,6}|p[0-9]{1,2}|detached|none|overflow")
KINDS = ("claude", "opencode", "agent", "-")
# How long the verb waits to see the daemon show the cut.
CONFIRM_SECONDS = 5.0
POLL_SECONDS = 0.1


def _whole(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("not a count in range")
    return value


def read_sessions(data: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The session entries of a status file, None when it reports none.

    The file is one a user can write, so every field is checked and a bad one
    is a ValueError, as for the other status fields.
    """
    if "sessions" not in data:
        return None
    raw = data["sessions"]
    if not isinstance(raw, list) or len(raw) > 64:
        raise ValueError("sessions is not a short list")
    from keysteward.config import SANCTIONED_NAME, SERVICE_NAME

    seen = set()
    entries: List[Dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("a session is not a table")
        label = item.get("label")
        if not isinstance(label, str) or not LABEL.fullmatch(label) or label in seen:
            raise ValueError("a session has no valid label")
        seen.add(label)
        if item.get("kind") not in KINDS:
            raise ValueError("a session has an unknown kind")
        root, started = item.get("root"), item.get("started")
        if (root is None) != (started is None):
            raise ValueError("a session has a root without a start, or the reverse")
        if root is not None:
            _whole(root, 1, 2**31)
            if not isinstance(started, list) or len(started) != 2:
                raise ValueError("a start identity is two numbers")
            for number in started:
                _whole(number, 0, 2**63)
        made = item.get("made")
        if isinstance(made, bool) or not isinstance(made, (int, float)):
            raise ValueError("made is not a time")
        if not math.isfinite(made):
            raise ValueError("made is not finite")
        _whole(item.get("used"), 0, 10**9)
        cap = item.get("cap")
        if cap is not None:
            _whole(cap, 1, SESSION_CEILING)
        services = item.get("services")
        if not isinstance(services, list) or not all(
            isinstance(name, str) and SERVICE_NAME.fullmatch(name) for name in services
        ):
            raise ValueError("services is not a list of names")
        if type(item.get("cut")) is not bool:
            raise ValueError("cut is not a flag")
        program = item.get("program")
        if program is not None and (
            not isinstance(program, str) or not SANCTIONED_NAME.fullmatch(program)
        ):
            raise ValueError("a program is not a plain name")
        entries.append(item)
    return entries


def session_lines(data: Dict[str, Any]) -> List[str]:
    """One line per session or pool, then the platform log line; empty when none is reported."""
    lines: List[str] = []
    for item in read_sessions(data) or []:
        label = item["label"]
        if item.get("program"):
            label += f" ({item['program']})"
        cap = item["cap"]
        used = f"{item['used']} of {cap}" if cap is not None else f"{item['used']}"
        where = f"root {item['root']}" if item["root"] is not None else "no root"
        names = ", ".join(item["services"]) or "none"
        lines.append(
            f"session {label}: {item['kind']}, {where}, {used} an hour"
            f"{'' if cap is not None else ' (no cap)'}, services {names}"
            f"{', CUT' if item['cut'] else ''}"
        )
    word = data.get("platform_log")
    if word is not None:
        if word not in ("none", "on"):
            raise ValueError("platform_log is not a known word")
        lines.append(f"platform log: {word}")
    return lines


def _refusal(why: str) -> int:
    from keysteward.cli import _say

    _say(f"refusing: {why}", err=True)
    return 1


def _entry(label: str, item: Dict[str, Any], parts: int) -> cutfile.Cut:
    if label in cutfile.CUTTABLE_POOLS:
        return cutfile.Cut(label)
    started: Tuple[int, int] = (item["started"][0], item["started"][1])
    if parts == 1:
        started = (started[0], 0)
    return cutfile.Cut(label, item["root"], started)


def _shows_cut(path: str, label: str, root: Any, since: float) -> bool:
    """True when a status the daemon wrote after `since` shows this very session cut.

    The age is the daemon's own `beat` time, not the file's modification time, which a
    coarse file system rounds down past a status written just after `since`. The label
    alone is not enough: a status file left by an earlier run of the service can carry
    the same label for another process.
    """
    try:
        with open(path) as fh:
            data = json.load(fh)
        beat = float(data["beat"])
        if not math.isfinite(beat) or beat < since:
            return False
        entries = read_sessions(data) or []
    except (OSError, ValueError, RecursionError, KeyError, TypeError, OverflowError):
        return False
    return any(
        item["label"] == label and item["cut"] and item["root"] == root
        for item in entries
    )


def cut_session(args: List[str]) -> int:
    """`keysteward cut-session <LABEL>`: the operator cuts one session off.

    The verb only appends to the cut file. No verb lifts a cut and nothing a
    session can send restores one.
    """
    from keysteward import cli, session
    from keysteward import config as cfg

    if len(args) != 1 or not LABEL.fullmatch(args[0]):
        cli._say(USAGE, err=True)
        return 2
    label = args[0]
    refusal = "cutting a session is the operator's act; run it in a terminal"
    if cli._in_agent_session():
        return _refusal(refusal)
    loaded = None
    try:
        loaded = cfg.load_config(cfg.config_path(None))
    except BrokerError:
        loaded = None
    try:
        session.verify_start(
            getattr(loaded, "agent_programs", ()) if loaded is not None else ()
        )
    except session.SessionRefusal as exc:
        return _refusal(f"{refusal} (why={exc.why})")
    if label == "none" or label.startswith("p"):
        return _refusal(
            f"{label} is the operator's own terminal or a program's pool; "
            "stopping the service is the way to end that"
        )
    status_file = cli._paths()["status"]
    try:
        with open(status_file) as fh:
            entries = read_sessions(json.load(fh)) or []
    except (OSError, ValueError, RecursionError):
        return _refusal("the status file cannot be read; is the service running?")
    listed = {item["label"]: item for item in entries}
    if label not in listed:
        return _refusal(f"status does not list {label}")
    parts = cutfile.start_parts()
    began = time.time()
    try:
        added = cutfile.append(
            cfg.cuts_path(), os.getuid(), _entry(label, listed[label], parts), parts
        )
    except cutfile.CutFileError as exc:
        return _refusal(f"{exc}; if the file is over its bound, restart the service")
    except OSError as exc:
        return _refusal(f"the cut file cannot be written: {exc.strerror}")
    cli._say(f"cut {label}" if added else f"{label} is already in the cut file")
    deadline = time.monotonic() + CONFIRM_SECONDS
    while time.monotonic() < deadline:
        # A cut already in the file was applied by an earlier beat, so only a
        # status file from the last two minutes is read for it.
        since = began if added else time.time() - 120
        if _shows_cut(status_file, label, listed[label]["root"], since):
            cli._say(f"cut applied: {label}")
            return 0
        time.sleep(POLL_SECONDS)
    cli._say(
        "the cut is written but not confirmed: the daemon has not reported it yet and "
        "applies it at its next check; stop the service to end the session's access now",
        err=True,
    )
    return 1
