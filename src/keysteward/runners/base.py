"""How the backend program is started: the shared plumbing."""

from __future__ import annotations

import os
import selectors
import signal
import time
from typing import Dict, Iterable, List, Mapping, NamedTuple, Protocol, Tuple

from keysteward.errors import BrokerError


class OpResult(NamedTuple):
    returncode: int
    stdout: bytes
    stderr: bytes


class OpRunner(Protocol):
    def run(self, args: List[str], stdin: bytes, timeout: float) -> OpResult: ...


# What `op` is given on macOS and Linux, and nothing else. Everything the broker
# was started with beyond these is dropped, so a loader variable (LD_PRELOAD,
# DYLD_*), an `OP_*` setting, a proxy or a certificate path in the operator's
# shell cannot reach the process that holds the keys.
# - HOME, USER, LOGNAME: `op` finds its config folder and the desktop app's
#   socket under the home folder, and names the account that asks.
# - XDG_CONFIG_HOME, XDG_DATA_HOME, XDG_CACHE_HOME, XDG_RUNTIME_DIR: where `op`
#   and the app keep their files when the account moved them off the defaults.
# - TMPDIR: the per-user temporary folder (a macOS per-user folder is not /tmp).
# - LANG, LC_ALL: so `op` writes the same text the broker already parses.
# - OP_ACCOUNT: which signed-in account to read from. With more than one
#   account and no choice, `op` exits 1 before any prompt.
# - OP_BIOMETRIC_UNLOCK_ENABLED: whether `op` unlocks through the desktop app.
# Other OP_* settings (a Connect host, a service account token, a session, a
# config folder) change where `op` reads from, so they stay dropped.
OP_ENV_KEEP: Tuple[str, ...] = ("OP_ACCOUNT", "OP_BIOMETRIC_UNLOCK_ENABLED")

POSIX_ENV_KEEP: Tuple[str, ...] = OP_ENV_KEEP + (
    "HOME",
    "USER",
    "LOGNAME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "TMPDIR",
    "LANG",
    "LC_ALL",
)

# A fixed search path in place of the operator's: `op` runs no helper that the
# operator's folders could stand in for.
POSIX_SAFE_PATH = "/usr/bin:/bin"


def backend_environment(
    environ: Mapping[str, str],
    keep: Iterable[str] = POSIX_ENV_KEEP,
    path: str = POSIX_SAFE_PATH,
    fold_case: bool = False,
) -> Dict[str, str]:
    """The environment `op` runs with: the named variables, plus a fixed PATH.

    `fold_case` matches names without regard to case, as Windows does; a variable
    keeps the spelling it has in `environ`.
    """

    def norm(name: str) -> str:
        return name.upper() if fold_case else name

    wanted = {norm(name) for name in keep} - {"PATH"}
    kept = {name: value for name, value in environ.items() if norm(name) in wanted}
    kept["PATH"] = path
    return kept


class _OpProcess:
    """`op` on three pipes the broker made, so the template goes in and the keys
    come out through no file and no argument. A platform names how `op` is
    started and what must hold before it reads a byte.
    """

    def _start(self, args: List[str], stdio: Tuple[int, int, int]) -> int:
        """Starts `op` on these streams and returns its pid."""
        raise NotImplementedError

    def _admit(self, pid: int) -> None:
        """Raises unless the started process may run; a refusal leaves it stopped."""
        raise NotImplementedError

    def run(self, args: List[str], stdin: bytes, timeout: float) -> OpResult:
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        parent_ends = [in_w, out_r, err_r]
        try:
            try:
                pid = self._start(args, (in_r, out_w, err_w))
            finally:
                for fd in (in_r, out_w, err_w):
                    os.close(fd)
            try:
                self._admit(pid)
            except BaseException:
                self._reap(pid)
                raise
            # From here _collect owns the three parent ends and closes each.
            parent_ends = []
            return self._collect(pid, stdin, timeout, in_w, out_r, err_r)
        finally:
            for fd in parent_ends:
                os.close(fd)

    def _wait(self, pid: int, deadline: float) -> int:
        """The exit status; a process that closed its streams and lives on is killed."""
        while True:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                return status
            if time.monotonic() >= deadline:
                self._reap(pid)
                raise BrokerError("op did not finish in time")
            time.sleep(0.02)

    @staticmethod
    def _reap(pid: int) -> None:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)

    def _collect(
        self, pid: int, stdin: bytes, timeout: float, in_w: int, out_r: int, err_r: int
    ) -> OpResult:
        deadline = time.monotonic() + timeout
        chunks: Dict[int, List[bytes]] = {out_r: [], err_r: []}
        open_fds = {in_w, out_r, err_r}

        def close(fd: int) -> None:
            if fd in open_fds:
                open_fds.discard(fd)
                os.close(fd)

        pending = memoryview(stdin)
        try:
            os.set_blocking(in_w, False)
            with selectors.DefaultSelector() as ready:
                for fd in chunks:
                    ready.register(fd, selectors.EVENT_READ)
                # The write is bounded by the same deadline as the reads: an op
                # that never reads its input cannot hold the start.
                ready.register(in_w, selectors.EVENT_WRITE)
                while ready.get_map():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise BrokerError("op did not finish in time")
                    for event, _ in ready.select(left):
                        if event.fd == in_w:
                            try:
                                pending = pending[os.write(in_w, pending[:65536]) :]
                            except BlockingIOError:
                                continue
                            except BrokenPipeError:
                                # op closed its input early; what it says next decides.
                                pending = pending[len(pending) :]
                            except OSError:
                                raise BrokerError(
                                    "could not give op its input"
                                ) from None
                            if not pending:
                                ready.unregister(in_w)
                                close(in_w)
                            continue
                        data = os.read(event.fd, 65536)
                        if data:
                            chunks[event.fd].append(data)
                        else:
                            ready.unregister(event.fd)
                            close(event.fd)
        except BaseException:
            self._reap(pid)
            raise
        finally:
            for fd in list(open_fds):
                close(fd)
        status = self._wait(pid, deadline)
        return OpResult(
            os.waitstatus_to_exitcode(status),
            b"".join(chunks[out_r]),
            b"".join(chunks[err_r]),
        )
