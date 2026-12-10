"""The two file families and the one resolver every path user goes through.

The new family names its files `keysteward`; the old family used `key-broker`
and stays as the fallback until the next major version. Every caller - the
daemon, the start and stop commands, status, check and every client - asks this
module, so processes that share the same files and variables also share one
family, one socket and one macOS service name. This module imports nothing from
`config`; `config` imports it.
"""

from __future__ import annotations

import ntpath
import os
import sys
from dataclasses import dataclass
from typing import Mapping, Optional, Tuple

from keysteward.errors import BrokerError
from keysteward.trust import check_trusted_path
from keysteward.winapi import PIPE_NAME, WINDOWS_SERVICE

LABELS = ("config", "socket", "status", "log")
# The variable names spelled out, so a reader (and the contract test) finds each.
NEW_VARIABLES = (
    "KEYSTEWARD_SOCKET",
    "KEYSTEWARD_CONFIG",
    "KEYSTEWARD_STATUS",
    "KEYSTEWARD_LOG",
)
OLD_VARIABLES = (
    "KEY_BROKER_SOCKET",
    "KEY_BROKER_CONFIG",
    "KEY_BROKER_STATUS",
    "KEY_BROKER_LOG",
)
NEW_FOLDER = "keysteward"
OLD_FOLDER = "key-broker"
# The per-family leaf names, keyed by the family name `resolve` reports.
FOLDERS = {"new": NEW_FOLDER, "old": OLD_FOLDER}
SOCKET_LEAVES = {"new": "keysteward.sock", "old": "broker.sock"}
LOG_LEAVES = {"new": "keysteward.log", "old": "key-broker.log"}
# The variable prefixes, in the order one loses to the other: the new name wins.
PREFIXES = {"new": "KEYSTEWARD_", "fallback": "KEY_BROKER_"}


@dataclass(frozen=True)
class Choice:
    """One path and where it came from: a variable of one family, or the default."""

    value: str
    name: Optional[str]  # the variable that supplied it, None for a default
    origin: str  # "new" (a KEYSTEWARD_ variable), "fallback" (KEY_BROKER_), "default"


@dataclass(frozen=True)
class Resolution:
    """Every path one family gives a process, and where each came from."""

    family: str  # "new" or "old"
    config: Choice
    state: str
    pid: str
    status: Choice
    log: Choice
    # The socket variable or the family default; the config file's own `socket`
    # field is applied by the callers, which keep the client's order.
    socket: Choice
    conflicts: Tuple[str, ...]
    # The new-family and old-family default config paths, whatever was chosen.
    default_config: str
    other_config: str


def variable(label: str, environ: Mapping[str, str]) -> Optional[Choice]:
    """The path one label names: the new variable wins, then the fallback name.

    An empty value counts as unset, so an operator clearing a variable falls
    back to the default rather than to an empty path.
    """
    for origin, prefix in PREFIXES.items():
        value = environ.get(f"{prefix}{label.upper()}", "")
        if value:
            return Choice(value, f"{prefix}{label.upper()}", origin)
    return None


def conflicts(environ: Mapping[str, str]) -> Tuple[str, ...]:
    """The labels where both names are set, non-empty and differ."""
    differing = []
    for label in LABELS:
        new = environ.get(f"KEYSTEWARD_{label.upper()}", "")
        old = environ.get(f"KEY_BROKER_{label.upper()}", "")
        if new and old and new != old:
            differing.append(label)
    return tuple(differing)


def _config_default(environ: Mapping[str, str], platform: str, folder: str) -> str:
    if platform == "win32":
        # One fixed install folder: the folder argument has no meaning here.
        return ntpath.join(_install_dir(environ), "config.toml")
    base = environ.get("XDG_CONFIG_HOME") or os.path.join(_home(environ), ".config")
    return os.path.join(base, folder, "config.toml")


def _home(environ: Mapping[str, str]) -> str:
    """The home folder of the environment being resolved, not of this process.

    A mapping passed by a caller (or a test) names its own HOME; falling back to
    the process home only when it names none keeps the answer a function of the
    mapping, so two callers given the same mapping resolve the same family.
    """
    return environ.get("HOME") or os.path.expanduser("~")


def _program_data(environ: Mapping[str, str]) -> str:
    return environ.get("ProgramData") or "C:\\ProgramData"


def _install_dir(environ: Mapping[str, str]) -> str:
    return ntpath.join(_program_data(environ), WINDOWS_SERVICE)


def resolve(
    environ: Optional[Mapping[str, str]] = None, platform: str = ""
) -> Resolution:
    """The family and every path for this process.

    Defaults to the process environment and `sys.platform`; the `platform`
    argument exists so tests can name another one. The home and XDG roots are
    read on every call, so a changed HOME or XDG_* is seen without a reload.
    """
    if environ is None:
        environ = os.environ
    if not platform:
        platform = sys.platform
    new_config = _config_default(environ, platform, NEW_FOLDER)
    old_config = _config_default(environ, platform, OLD_FOLDER)
    family_name = _family_name(environ, new_config, old_config, platform)
    folder = FOLDERS[family_name]
    if platform == "win32":
        # Windows keeps its fixed service layout; only the variables gained
        # fallback names, so there is one family and no existence test. The
        # state folder sits apart from the config folder: the service writes
        # there and cannot be allowed into the folder that holds what it trusts.
        state = ntpath.join(_install_dir(environ), "state")
        log_default = ntpath.join(state, LOG_LEAVES[family_name])
        socket_default = PIPE_NAME
    else:
        state_root = environ.get("XDG_STATE_HOME") or os.path.join(
            _home(environ), ".local", "state"
        )
        state = os.path.join(state_root, folder)
        if platform == "darwin":
            log_default = os.path.join(
                _home(environ), "Library", "Logs", LOG_LEAVES[family_name]
            )
        else:
            log_default = os.path.join(state, LOG_LEAVES[family_name])
        socket_default = os.path.join(state, "run", SOCKET_LEAVES[family_name])
    config_choice = variable("config", environ) or Choice(
        new_config if family_name == "new" else old_config, None, "default"
    )
    socket_choice = variable("socket", environ) or Choice(
        socket_default, None, "default"
    )
    status_choice = variable("status", environ) or Choice(
        _join(state, "status", platform), None, "default"
    )
    log_choice = variable("log", environ) or Choice(log_default, None, "default")
    return Resolution(
        family=family_name,
        config=config_choice,
        state=state,
        pid=_join(state, "pid", platform),
        status=status_choice,
        log=log_choice,
        socket=socket_choice,
        conflicts=conflicts(environ),
        default_config=new_config,
        other_config=old_config,
    )


def _family_name(
    environ: Mapping[str, str], new_config: str, old_config: str, platform: str
) -> str:
    """Which family the files on disk name, ignoring every path variable.

    The family is a property of the files, so a daemon and its clients under
    the same files resolve the same one. Only the default config locations are
    looked at: a path variable moves one path and never moves the family. A
    planted link counts as present (lexists), so the trust check can then
    refuse it instead of the name silently pointing elsewhere.
    """
    if platform == "win32":
        return "new"
    new_there = os.path.lexists(new_config)
    old_there = os.path.lexists(old_config)
    if old_there and not new_there:
        return "old"
    return "new"


def _join(state: str, leaf: str, platform: str) -> str:
    if platform == "win32":
        return ntpath.join(state, leaf)
    return os.path.join(state, leaf)


def default_socket(resolution: Resolution, platform: str) -> str:
    """The family's own socket default, without any variable or config field."""
    if platform == "win32":
        return PIPE_NAME
    return os.path.join(resolution.state, "run", SOCKET_LEAVES[resolution.family])


def named_path_problem(label: str, path: str) -> Optional[str]:
    """Why a variable-named path must not be written, or None when it is trusted.

    The parent folder passes the same walk a config file passes - the folder and
    every ancestor owned by this user or root, not writable by group or others,
    a root sticky folder accepted as an ancestor - and the final component, if
    it exists, is not a symbolic link: the path is used exactly as named, so a
    link could move the write to a file the operator never named.

    POSIX only: `start` and `check` run on macOS and Linux, where this is
    reached; the Windows service has its own fixed, access-listed folders.
    """
    parent = os.path.dirname(path) or "."
    # `start` creates missing folders itself, so the nearest folder that exists
    # is the one an outsider could use to plant what gets created beneath it.
    while not os.path.lexists(parent):
        above = os.path.dirname(parent)
        if above == parent:
            break
        parent = above
    try:
        check_trusted_path(parent, os.getuid(), label)
    except BrokerError as exc:
        return str(exc)
    try:
        linked = os.path.islink(path)
    except OSError:
        linked = False
    if linked:
        return (
            f"{label}: {path} is a symbolic link; the path is used as named, "
            "so it must not be one"
        )
    return None
