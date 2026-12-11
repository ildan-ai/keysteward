"""The one set of files and the one resolver every path user goes through.

Every caller - the daemon, the start and stop commands, status, check and every
client - asks this module, so processes that share the same files and variables
also share one socket and one macOS service name. This module imports nothing
from `config`; `config` imports it.
"""

from __future__ import annotations

import ntpath
import os
import sys
from dataclasses import dataclass
from typing import Mapping, Optional

from keysteward.errors import BrokerError
from keysteward.trust import check_trusted_path
from keysteward.winapi import PIPE_NAME, WINDOWS_SERVICE

LABELS = ("config", "socket", "status", "log")
# The variable names spelled out, so a reader (and the contract test) finds each.
VARIABLES = (
    "KEYSTEWARD_SOCKET",
    "KEYSTEWARD_CONFIG",
    "KEYSTEWARD_STATUS",
    "KEYSTEWARD_LOG",
)
FOLDER = "keysteward"
SOCKET_LEAF = "keysteward.sock"
LOG_LEAF = "keysteward.log"
PREFIX = "KEYSTEWARD_"
# The folder a release before 3.0.0 could have written its config to. Nothing
# reads or writes it; `previous_config_exists` looks at the one default path.
PREVIOUS_FOLDER = "key-broker"


@dataclass(frozen=True)
class Choice:
    """One path and where it came from: a variable, the config file, or the default."""

    value: str
    name: Optional[str]  # the variable that supplied it, None otherwise
    origin: str  # "variable", "config" or "default"


@dataclass(frozen=True)
class Resolution:
    """Every path a process uses, and where each came from."""

    config: Choice
    state: str
    pid: str
    status: Choice
    log: Choice
    # The socket variable or the default; the config file's own `socket` field is
    # applied by the callers, which keep the client's order.
    socket: Choice
    # The default config path, whatever was chosen.
    default_config: str


def variable(label: str, environ: Mapping[str, str]) -> Optional[Choice]:
    """The path one label names, or None when its variable is unset.

    An empty value counts as unset, so an operator clearing a variable falls
    back to the default rather than to an empty path.
    """
    name = f"{PREFIX}{label.upper()}"
    value = environ.get(name, "")
    if value:
        return Choice(value, name, "variable")
    return None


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
    mapping, so two callers given the same mapping resolve the same paths.
    """
    return environ.get("HOME") or os.path.expanduser("~")


def _program_data(environ: Mapping[str, str]) -> str:
    return environ.get("ProgramData") or "C:\\ProgramData"


def _install_dir(environ: Mapping[str, str]) -> str:
    return ntpath.join(_program_data(environ), WINDOWS_SERVICE)


def resolve(
    environ: Optional[Mapping[str, str]] = None, platform: str = ""
) -> Resolution:
    """Every path for this process.

    Defaults to the process environment and `sys.platform`; the `platform`
    argument exists so tests can name another one. The home and XDG roots are
    read on every call, so a changed HOME or XDG_* is seen without a reload.
    """
    if environ is None:
        environ = os.environ
    if not platform:
        platform = sys.platform
    default_config = _config_default(environ, platform, FOLDER)
    if platform == "win32":
        # Windows keeps its fixed service layout. The state folder sits apart
        # from the config folder: the service writes there and cannot be allowed
        # into the folder that holds what it trusts.
        state = ntpath.join(_install_dir(environ), "state")
        log_default = ntpath.join(state, LOG_LEAF)
        socket_default = PIPE_NAME
    else:
        state_root = environ.get("XDG_STATE_HOME") or os.path.join(
            _home(environ), ".local", "state"
        )
        state = os.path.join(state_root, FOLDER)
        if platform == "darwin":
            log_default = os.path.join(_home(environ), "Library", "Logs", LOG_LEAF)
        else:
            log_default = os.path.join(state, LOG_LEAF)
        socket_default = os.path.join(state, "run", SOCKET_LEAF)
    return Resolution(
        config=variable("config", environ) or Choice(default_config, None, "default"),
        state=state,
        pid=_join(state, "pid", platform),
        status=variable("status", environ)
        or Choice(_join(state, "status", platform), None, "default"),
        log=variable("log", environ) or Choice(log_default, None, "default"),
        socket=variable("socket", environ) or Choice(socket_default, None, "default"),
        default_config=default_config,
    )


def previous_config_exists(
    environ: Optional[Mapping[str, str]] = None, platform: str = ""
) -> bool:
    """Whether a config sits at the default path of a release before 3.0.0.

    One `lstat` of that path and nothing else: the file is never opened, read or
    trust-checked, so a planted link or an unreadable file changes nothing. Only
    `start`, `check`, `status` and `stop` ask, to tell an operator where the
    config has to be copied; Windows has no earlier layout to find.
    """
    if environ is None:
        environ = os.environ
    if not platform:
        platform = sys.platform
    if platform == "win32":
        return False
    return os.path.lexists(_config_default(environ, platform, PREVIOUS_FOLDER))


def _join(state: str, leaf: str, platform: str) -> str:
    if platform == "win32":
        return ntpath.join(state, leaf)
    return os.path.join(state, leaf)


def default_socket(resolution: Resolution, platform: str) -> str:
    """The default socket, without any variable or config field."""
    if platform == "win32":
        return PIPE_NAME
    return os.path.join(resolution.state, "run", SOCKET_LEAF)


def named_path_problem(label: str, path: str) -> Optional[str]:
    """Why a variable-named path must not be written, or None when it is trusted.

    The parent folder passes the same walk a config file passes - the folder and
    every ancestor owned by this user or root, not writable by group or others, a
    root sticky folder accepted as an ancestor - and the final component, if it
    exists, is not a symbolic link: the path is used exactly as named, so a link
    could move the write to a file the operator never named.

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
