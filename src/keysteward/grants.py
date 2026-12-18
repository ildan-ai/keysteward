"""Session grants: a label, an hourly budget and a cut-off for each agent session.

A session is the outermost agent program above the listed program that made a
request, known by its process id and start identity. A grant is a row in this
process's memory and not a token, so the agent holds nothing to steal or replay.
Callers with no agent ancestor are counted in a pool instead. This layer only
adds refusals: it cannot admit a request the peer check, the program scope or
an existing limit refuses, and a fault in it fails closed.
"""

from __future__ import annotations

import os
import stat
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Deque,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Set,
    Tuple,
)

from keysteward import cuts as cutfile
from keysteward.audit import utc_stamp
from keysteward.config import BUILTIN_AGENT_MARKERS
from keysteward.peer.base import PeerVerdict, ProcInfo
from keysteward.session import MAX_ANCESTORS, is_agent_path

# Live sessions the table holds; the next root shares the `overflow` pool.
MAX_ROWS = 32
# The highest counter a label can carry: the label grammar allows six digits.
MAX_COUNTER = 999999
HOUR = 3600.0
# How often a full table is said so in the log, at most.
FULL_SECONDS = 60.0
# The bounds a refusal by a budget names, in the closed `limit=` list.
SESSION_BOUND = "session-hour"
POOL_BOUND = "pool-hour"
# The pools that always exist, and which of them a latch cuts.
DETACHED, NONE, OVERFLOW = "detached", "none", "overflow"

Info = Callable[[int], Optional[ProcInfo]]
Started = Tuple[int, int]


@dataclass
class Account:
    """One row or pool: its label, its cap and the calls it admitted in the hour."""

    label: str
    kind: str
    cap: Optional[int]
    bound: str
    # A daemon-wide latch cuts this account; the operator's terminal and a
    # program's own pool are never latched.
    latchable: bool
    made: float
    pid: int = 0
    started: Optional[Started] = None
    program: str = ""
    calls: Deque[float] = field(default_factory=deque)
    services: Set[str] = field(default_factory=set)
    cut: bool = False


class Placement:
    """Where one request landed: its label, its cut state and its budget."""

    def __init__(self, grants: "Grants", account: Account, cut: bool = False) -> None:
        self._grants = grants
        self._account = account
        self._forced = cut

    @property
    def label(self) -> str:
        return self._account.label

    @property
    def cut(self) -> bool:
        """Read live, so a cut during a streamed answer is seen at its next chunk."""
        return self._forced or self._grants.is_cut(self._account)

    def admit_through(
        self, service: str, other: Callable[[], Optional[str]]
    ) -> Optional[str]:
        """None when admitted, else the bound that refused; see `Grants.admit_through`."""
        return self._grants.admit_through(self._account, service, other)


def _kind(path: str) -> str:
    parts = path.split("/")
    if "claude" in parts:
        return "claude"
    if "opencode" in parts:
        return "opencode"
    return "agent"


class Grants:
    """The table of sessions and pools, their budgets, and the cut state."""

    def __init__(
        self,
        *,
        info: Info,
        own_uid: int,
        log: Callable[[str], None],
        changed: Callable[[], None] = lambda: None,
        agent_programs: Tuple[str, ...] = (),
        extra_markers: Tuple[str, ...] = (),
        session_cap: Optional[int] = None,
        none_cap: Optional[int] = None,
        programs: Tuple[str, ...] = (),
        program_caps: Optional[Mapping[str, int]] = None,
        cuts_path: Optional[str] = None,
        parts: Optional[int] = None,
        now: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
        stamp: Callable[[], str] = utc_stamp,
    ) -> None:
        self._info = info
        self._uid = own_uid
        self._log = log
        self._changed = changed
        self._agent_programs = agent_programs
        self._markers: FrozenSet[str] = frozenset(
            (*BUILTIN_AGENT_MARKERS, *extra_markers)
        )
        self._cuts_path = cuts_path
        self._parts = parts if parts is not None else cutfile.start_parts()
        self._now = now
        self._wall = wall
        self._stamp = stamp
        # Reentrant: the status writer reads the table while an event is written.
        self._lock = threading.RLock()
        self._rows: Dict[Tuple[int, Started], Account] = {}
        self._counter = 0
        self._cut_ids: Set[Tuple[int, Started]] = set()
        self._latched = False
        self._seen: Optional[cutfile.Seen] = None
        self._full_logged = float("-inf")
        made = self._wall()
        self._pools: Dict[str, Account] = {
            DETACHED: Account(DETACHED, "-", session_cap, SESSION_BOUND, True, made),
            NONE: Account(NONE, "-", none_cap, POOL_BOUND, False, made),
            OVERFLOW: Account(OVERFLOW, "-", session_cap, SESSION_BOUND, True, made),
        }
        # A program's own pool is named by its 1-based place in the config, so
        # the log carries a counter and never a name taken from a process.
        self._program_pools: Dict[str, Account] = {}
        for name, cap in (program_caps or {}).items():
            label = f"p{programs.index(name) + 1}"
            self._program_pools[name] = Account(
                label, "-", cap, POOL_BOUND, False, made, program=name
            )

    # ------------------------------ placing ------------------------------

    def place(self, verdict: PeerVerdict, tool: str) -> Placement:
        """The row or pool of a request whose peer and scope already passed."""
        self.check_cuts()
        root, marked = self._find_root(verdict)
        with self._lock:
            if root is None:
                return Placement(self, self._pool_for(tool, marked))
            ident = (root.pid, root.started)
            carried = ident in self._cut_ids
            account = self._rows.get(ident)
            if account is None:
                if len(self._rows) >= MAX_ROWS or self._counter >= MAX_COUNTER:
                    self._say_full()
                    return Placement(self, self._pools[OVERFLOW], cut=carried)
                account = self._make_row(root)
            return Placement(self, account)

    def _pool_for(self, tool: str, marked: bool) -> Account:
        if marked:
            return self._pools[DETACHED]
        return self._program_pools.get(tool, self._pools[NONE])

    def _marks(self, info: ProcInfo) -> bool:
        return bool(info.env_names & self._markers)

    def _find_root(self, verdict: PeerVerdict) -> Tuple[Optional[ProcInfo], bool]:
        """The outermost agent program above the matched one, and whether any process is marked.

        The second walk starts at the matched program's parent and goes up as
        far as it can read, to pid 1, to a process of another user, or to one
        it cannot read. The matched program itself is not tested, so a listed
        program installed under a folder named for an agent is not a root.
        """
        marked = any(self._marks(item) for item in verdict.chain)
        matched = verdict.matched
        if matched is None:
            return None, marked
        root: Optional[ProcInfo] = None
        seen: Set[int] = {matched.pid}
        pid = matched.ppid
        for _ in range(MAX_ANCESTORS):
            if pid <= 1 or pid in seen:
                break
            seen.add(pid)
            above = self._info(pid)
            if above is None or above.uid != self._uid:
                break
            marked = marked or self._marks(above)
            if is_agent_path(above.exec_path, self._agent_programs):
                root = above
            pid = above.ppid
        if root is not None:
            # Read again, as the peer is: a changed start or path drops the
            # candidate and the request is classed by the marker instead.
            again = self._info(root.pid)
            if (
                again is None
                or again.started != root.started
                or again.exec_path != root.exec_path
            ):
                root = None
        return root, marked

    def _make_row(self, root: ProcInfo) -> Account:
        self._counter += 1
        account = Account(
            f"s{self._counter}",
            _kind(root.exec_path),
            self._pools[DETACHED].cap,
            SESSION_BOUND,
            True,
            self._wall(),
            pid=root.pid,
            started=root.started,
        )
        ident = (root.pid, root.started)
        self._rows[ident] = account
        account.cut = ident in self._cut_ids
        self._event(account, "open")
        self._changed()
        return account

    def _say_full(self) -> None:
        now = self._now()
        if now - self._full_logged < FULL_SECONDS:
            return
        self._full_logged = now
        self._event(self._pools[OVERFLOW], "full")

    # ------------------------------ budgets ------------------------------

    def admit_through(
        self, account: Account, service: str, other: Callable[[], Optional[str]]
    ) -> Optional[str]:
        """None when the call is admitted, else the bound that refused it.

        The cap is read first, then `other` (the shared limits, which count and
        name their refusing bound), then the call is counted here, all under
        one lock. A call that `other` refuses uses none of this budget and a
        call this cap refuses uses none of the shared hour.
        """
        with self._lock:
            now = self._now()
            calls = account.calls
            while calls and now - calls[0] >= HOUR:
                calls.popleft()
            if account.cap is not None and len(calls) >= account.cap:
                return account.bound
            why = other()
            if why is None:
                calls.append(now)
                account.services.add(service)
            return why

    # --------------------------------- cuts ---------------------------------

    def is_cut(self, account: Account) -> bool:
        return account.cut or (self._latched and account.latchable)

    def check_cuts(self) -> None:
        """One stat of the cut file; it is read only when it changed."""
        path = self._cuts_path
        if path is None:
            return
        with self._lock:
            if self._latched:
                return
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                return
            except OSError:
                self.latch()
                return
            seen = self._seen
            if seen is not None:
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_ino != seen.inode
                    or info.st_size < seen.size
                ):
                    self.latch()
                    return
                if info.st_size == seen.size and info.st_mtime_ns == seen.mtime_ns:
                    return
            self._read_cuts()

    def _read_cuts(self) -> None:
        assert self._cuts_path is not None
        try:
            found = cutfile.read(self._cuts_path, self._uid, self._parts)
        except cutfile.CutFileError:
            self.latch()
            return
        if found is None:
            return
        entries, self._seen = found
        for entry in entries:
            self._apply(entry)

    def _apply(self, entry: cutfile.Cut) -> None:
        if entry.is_pool:
            pool = self._pools[entry.label]
            if not pool.cut:
                pool.cut = True
                self._event(pool, "cut")
                self._changed()
            return
        ident = entry.identity
        self._cut_ids.add(ident)
        row = self._rows.get(ident)
        if row is not None and not row.cut:
            row.cut = True
            self._event(row, "cut")
            self._changed()

    def latch(self) -> None:
        """Cuts every session, `detached` and `overflow` until the service restarts."""
        with self._lock:
            if self._latched:
                return
            self._latched = True
            self._log(
                "session cut file cannot be trusted; every agent session is cut "
                "until the service restarts"
            )
            self._log(f"grant {self._stamp()} session=- event=cut kind=- root=-")
            self._changed()

    @property
    def latched(self) -> bool:
        return self._latched

    def carry(self) -> List[cutfile.Cut]:
        """Reads the cut file at start; a cut whose process lives is carried.

        An entry is carried when the root process is alive, is the operator's
        and has the same start identity. Every other entry, and every pool
        line, is dropped. The file is rewritten with the carried entries only.
        A file that cannot be read cuts every session instead of stopping the
        service.
        """
        path = self._cuts_path
        if path is None:
            return []
        with self._lock:
            try:
                found = cutfile.read(path, self._uid, self._parts)
            except cutfile.CutFileError:
                self.latch()
                return []
            if found is None:
                return []
            carried = [
                entry for entry in found[0] if not entry.is_pool and self._alive(entry)
            ]
            self._cut_ids.update(entry.identity for entry in carried)
            try:
                cutfile.rewrite(path, carried, self._parts)
                again = cutfile.read(path, self._uid, self._parts)
            except (OSError, cutfile.CutFileError):
                self.latch()
                return []
            if again is not None:
                self._seen = again[1]
            return carried

    def _alive(self, entry: cutfile.Cut) -> bool:
        current = self._info(entry.pid)
        return (
            current is not None
            and current.uid == self._uid
            and current.started == entry.started
        )

    # ------------------------------ the sweep ------------------------------

    def sweep(self) -> None:
        """Drops the row of every root that is gone, and reads the cut file."""
        self.check_cuts()
        with self._lock:
            held = list(self._rows.items())
        gone = []
        for ident, account in held:
            current = self._info(account.pid)
            if current is None or current.started != account.started:
                gone.append((ident, account))
        if not gone:
            return
        with self._lock:
            for ident, account in gone:
                if self._rows.pop(ident, None) is not None:
                    self._cut_ids.discard(ident)
                    self._event(account, "end")
            self._changed()

    # ------------------------------ reporting ------------------------------

    def _event(self, account: Account, event: str) -> None:
        root = str(account.pid) if account.started is not None else "-"
        self._log(
            f"grant {self._stamp()} session={account.label} event={event} "
            f"kind={account.kind} root={root}"
        )

    def snapshot(self) -> List[Dict[str, Any]]:
        """Counts, labels and names only, for the status file."""
        with self._lock:
            now = self._now()
            accounts = [
                *self._rows.values(),
                self._pools[DETACHED],
                self._pools[NONE],
                self._pools[OVERFLOW],
                *self._program_pools.values(),
            ]
            out: List[Dict[str, Any]] = []
            for account in accounts:
                calls = account.calls
                while calls and now - calls[0] >= HOUR:
                    calls.popleft()
                entry: Dict[str, Any] = {
                    "label": account.label,
                    "kind": account.kind,
                    "root": account.pid if account.started is not None else None,
                    "started": (
                        list(account.started) if account.started is not None else None
                    ),
                    "made": account.made,
                    "used": len(calls),
                    "cap": account.cap,
                    "services": sorted(account.services),
                    "cut": self.is_cut(account),
                }
                if account.program:
                    entry["program"] = account.program
                out.append(entry)
            return out
