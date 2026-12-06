"""Linux: the backend program is a root-owned file run as a plain child."""

from __future__ import annotations

import os
import subprocess
from typing import Callable, List, Tuple

from keysteward.errors import BrokerError
from keysteward.runners.base import _OpProcess, backend_environment
from keysteward.trust import check_trusted_path


def check_root_owned_path(path: str, owner: int = 0) -> str:
    """The real path of `op` on Linux, trusted only if root could have put it there.

    The file and every ancestor folder must be owned by root and writable by
    neither group nor others, with no sticky exception, so a same-user process
    cannot replace it between this check and the run. `owner` is
    root outside tests.
    """
    return check_trusted_path(path, owner, "op", allow_sticky=False)


class LinuxOpRunner(_OpProcess):
    """Runs the root-owned `op` as a plain child.

    There is no check-then-run window to close: a path only root can change is
    the program that runs, so no suspended start is needed. The
    walk still runs right before each start.
    """

    def __init__(
        self,
        path: str,
        trust: Callable[[str], str] = check_root_owned_path,
    ) -> None:
        self.path = path
        self._trust = trust

    def _start(self, args: List[str], stdio: Tuple[int, int, int]) -> int:
        # The judged real path is what runs: a link at self.path could be
        # re-pointed between the check and the start.
        judged = self._trust(self.path)
        try:
            # close_fds: op inherits the three streams and nothing else.
            child = subprocess.Popen(
                [judged, *args],
                stdin=stdio[0],
                stdout=stdio[1],
                stderr=stdio[2],
                close_fds=True,
                env=backend_environment(os.environ),
            )
        except OSError as exc:
            raise BrokerError(f"cannot start op: {exc.strerror}") from None
        # The pid is reaped with waitpid by the caller, so Popen must not.
        child.returncode = 0
        return child.pid

    def _admit(self, pid: int) -> None:
        """Nothing to wait for: the path was trusted before the start."""
