"""The Windows peer check: who is on the other end of the pipe, by impersonation.

A service in another account cannot open a standard user's process, so it asks the
client's own rights to do it: it impersonates the client, reads the token and the
process under that identity, and reverts in a `finally`. Then the same rules as the
other layers apply with one difference: the peer itself must run a sanctioned
program, and no ancestor counts, because a process's recorded parent is not
evidence of who created it. The parent is read and logged, never used to admit.
"""

from __future__ import annotations

import ntpath
import re
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from keysteward.config import BUILTIN_AGENT_MARKERS
from keysteward.errors import BrokerError
from keysteward.peer.base import (
    INJECTION_ENV,
    harmless_flags,
    is_python_env_refused,
)
from keysteward.trust import check_trusted_path_windows
from keysteward.winapi import INTEGRITY_MEDIUM, PipeConnection, ProcessFacts, Win32
from keysteward.winproc import split_command_line

# The existing list plus the .NET and Java startup hooks; LD_* and DYLD_* do not
# exist on Windows.
WINDOWS_INJECTION_ENV = INJECTION_ENV | frozenset(
    {"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS"}
)
WINDOWS_INJECTION_PREFIXES = ("DOTNET_", "COR_", "CORECLR_")
INTERPRETER = re.compile(r"^(python[\d.]*w?|node|ruby|perl)$")

TOOL = "tool"
ENTRY = "entry"
USER = "user"


@dataclass(frozen=True)
class WindowsVerdict:
    """The outcome of the check for one request. `tool` names what matched."""

    allowed: bool
    tool: str
    pid: int
    ppid: int
    # The peer's own environment carries an agent-session marker.
    agent_session: bool
    # Why a refusal happened, for tests and logs; never sent to a client.
    reason: str = ""


def _refused(pid: int, ppid: int, reason: str, agent: bool = False) -> WindowsVerdict:
    return WindowsVerdict(False, "none", pid, ppid, agent, reason)


class WindowsPeerVerifier:
    """Decides whether a pipe client may ask for one kind of operation."""

    def __init__(
        self,
        win: Win32,
        user_sid: str,
        sanctioned: Dict[str, str],
        entry_paths: Tuple[str, ...],
        agent_markers: Tuple[str, ...] = (),
    ) -> None:
        self._win = win
        self._user_sid = user_sid
        self._sanctioned = dict(sanctioned)
        self._entries = frozenset(self._same(path) for path in entry_paths)
        self._markers = frozenset(
            name.upper() for name in (*BUILTIN_AGENT_MARKERS, *agent_markers)
        )

    def verify(self, conn: PipeConnection, mode: str) -> WindowsVerdict:
        """`mode` is TOOL (a sanctioned program), ENTRY (the installed entry) or USER."""
        pid = conn.client_pid()
        read = self._read_under_impersonation(conn, pid)
        if isinstance(read, WindowsVerdict):
            return read
        first, second = read
        if (second.created, second.image_path) != (first.created, first.image_path):
            return _refused(pid, first.ppid, "the process changed during the check")
        agent = bool(first.env_names & self._markers)
        if mode == USER:
            return WindowsVerdict(True, USER, pid, first.ppid, agent)
        program = self._program(first)
        if program is None:
            return _refused(
                pid, first.ppid, "the program is not one that can be named", agent
            )
        if mode == ENTRY:
            if self._same(program) not in self._entries:
                return _refused(pid, first.ppid, "not the installed entry", agent)
            if agent:
                return _refused(pid, first.ppid, "an agent session", agent)
            return WindowsVerdict(True, ENTRY, pid, first.ppid, agent)
        tool = self._sanctioned_tool(program)
        if tool is None:
            return _refused(pid, first.ppid, "not a sanctioned program", agent)
        return WindowsVerdict(True, tool, pid, first.ppid, agent)

    def _read_under_impersonation(
        self, conn: PipeConnection, pid: int
    ) -> "Tuple[ProcessFacts, ProcessFacts] | WindowsVerdict":
        """Token and process facts read as the client; always reverted afterwards."""
        try:
            conn.impersonate()
        except OSError:
            return _refused(pid, 0, "the client cannot be impersonated")
        try:
            token = self._win.token_facts()
            if token.user_sid != self._user_sid:
                return _refused(pid, 0, "not the configured account")
            if token.elevated:
                return _refused(pid, 0, "an elevated token")
            if token.integrity_rid > INTEGRITY_MEDIUM:
                return _refused(pid, 0, "above medium integrity")
            first = self._win.process_facts(pid)
            second = self._win.process_facts(pid)
            return first, second
        except OSError:
            return _refused(pid, 0, "the process could not be read")
        finally:
            try:
                conn.revert()
            except BaseException:
                # A thread that cannot stop being the client must not go on.
                raise BrokerError("cannot revert the impersonation") from None

    def _program(self, info: ProcessFacts) -> Optional[str]:
        """The real path of what the process runs, or None when it cannot be trusted."""
        names = info.env_names
        if names & WINDOWS_INJECTION_ENV or any(
            name.startswith(WINDOWS_INJECTION_PREFIXES) or is_python_env_refused(name)
            for name in names
        ):
            return None
        executable = self._win.realpath(info.image_path)
        base = ntpath.basename(executable).lower().removesuffix(".exe")
        if not INTERPRETER.match(base):
            return executable
        allowed = harmless_flags(base)
        for argument in split_command_line(info.command_line)[1:]:
            if not argument.startswith("-"):
                # A relative script path cannot be tied to a file safely.
                return self._win.realpath(argument) if ntpath.isabs(argument) else None
            if argument not in allowed:
                return None
        return None

    def _same(self, path: str) -> str:
        return ntpath.normcase(self._win.realpath(path))

    def _sanctioned_tool(self, program: str) -> Optional[str]:
        wanted = ntpath.normcase(program)
        for name, configured in self._sanctioned.items():
            if self._same(configured) != wanted:
                continue
            try:
                check_trusted_path_windows(
                    program,
                    self._win,
                    f"sanctioned tool {name}",
                    extra_trusted=(self._user_sid,),
                )
            except (BrokerError, OSError):
                return None
            return name
        return None


class RefuseAll:
    """Where Windows has not been measured the service serves nobody and says why."""

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def verify(self, conn: PipeConnection, mode: str) -> WindowsVerdict:
        return _refused(conn.client_pid(), 0, self.reason)
