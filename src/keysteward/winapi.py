"""The Windows seam: every Win32 call the broker makes, behind one interface.

The logic of the Windows layer (the peer check, the trust walk, the backend program check,
the pipe loop) is written against `Win32` and is tested on any host with a fake.
`winapi_ctypes.RealWin32` is the one implementation that calls the operating
system; it is loaded only on Windows.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from typing import Callable, ContextManager, FrozenSet, Optional, Protocol, Sequence

from keysteward.errors import BrokerError

WINDOWS_SERVICE = "keysteward"
PIPE_PREFIX = "\\\\.\\pipe\\"
PIPE_NAME = PIPE_PREFIX + WINDOWS_SERVICE
# The pipe rights a client may ask for. Never GENERIC_WRITE, which includes the
# right to create a pipe instance.
FILE_READ_DATA = 0x0001
FILE_WRITE_DATA = 0x0002
SYNCHRONIZE = 0x00100000
CLIENT_PIPE_RIGHTS = FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE

SID_SYSTEM = "S-1-5-18"
SID_ADMINISTRATORS = "S-1-5-32-544"
SID_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
# Principals that may change a file the service runs: the system, administrators
# and the OS installer. Nothing else.
TRUSTED_WRITERS = frozenset({SID_SYSTEM, SID_ADMINISTRATORS, SID_TRUSTED_INSTALLER})
# Mandatory integrity levels (the relative id of the integrity SID).
INTEGRITY_MEDIUM = 0x2000


def service_sid(name: str = WINDOWS_SERVICE) -> str:
    """The well-known SID of a service's virtual account, derived from its name.

    It is the SHA-1 of the upper-cased name in UTF-16LE, read as five little-endian
    32-bit values under S-1-5-80. No lookup is needed, so the client can compute
    the identity it expects the pipe's server to have.
    """
    digest = hashlib.sha1(name.upper().encode("utf-16-le")).digest()
    parts = [int.from_bytes(digest[i : i + 4], "little") for i in range(0, 20, 4)]
    return "S-1-5-80-" + "-".join(str(part) for part in parts)


@dataclass(frozen=True)
class TokenFacts:
    """What the client's own token says, read while impersonating it."""

    user_sid: str
    elevated: bool
    integrity_rid: int


@dataclass(frozen=True)
class ProcessFacts:
    """One read of a process: the facts the peer check needs, names only for the environment."""

    pid: int
    ppid: int
    created: int
    image_path: str
    command_line: str
    env_names: FrozenSet[str]


@dataclass(frozen=True)
class SignerFacts:
    """What WinVerifyTrust and the signer certificate say about one file.

    The identity is pinned by the pair (identity EKU OID, root key SHA-256)
    rather than the leaf key, because Microsoft ID Verified code signing
    issues a new leaf key on every certificate (every three days). The leaf
    key (``key_sha256``) is recorded for information only and is not compared.
    """

    trusted: bool
    subject: str
    key_sha256: str
    identity_ekus: FrozenSet[str] = frozenset()
    root_key_sha256: str = ""


class PipeConnection(Protocol):
    """One client of the pipe, on the service side."""

    def read(self, size: int, timeout: float) -> bytes:
        """Up to `size` bytes; b"" at end of input. `TimeoutError` after `timeout`."""
        ...

    def write(self, data: bytes, timeout: float) -> None:
        """All of `data`, or `TimeoutError`: the write is cancelled at the deadline."""
        ...

    def client_pid(self) -> int: ...

    def impersonate(self) -> None:
        """Runs this thread as the client; `OSError` when that is refused."""
        ...

    def revert(self) -> None: ...

    def close(self) -> None: ...


class PipeListener(Protocol):
    def accept(self, timeout: float) -> Optional[PipeConnection]:
        """The next client, or None when `timeout` passed with none."""
        ...

    def close(self) -> None: ...


class PipeClient(Protocol):
    """The client end, opened for exactly the three rights the pipe grants."""

    def read(self, size: int, timeout: float) -> bytes: ...

    def write(self, data: bytes, timeout: float) -> None: ...

    def server_owner_sid(self) -> str:
        """The owner of the pipe object, which is the account that created it."""
        ...

    def close(self) -> None: ...


class Win32(Protocol):
    """Everything the broker asks of Windows."""

    # Identity and files.
    def process_user_sid(self) -> str:
        """The account SID this process runs as."""
        ...

    def has_privilege(self, name: str) -> bool:
        """Whether this process token holds the privilege, enabled or not."""
        ...

    def write_principals(self, path: str, ancestor: bool = False) -> FrozenSet[str]:
        """SIDs that could change the object, and its owner.

        For the object itself that is any right to write, add an entry, delete or
        change the access list. For a folder on the way to it (`ancestor`) it is
        only the rights that can replace or remove what is inside: adding a new
        entry to a folder cannot swap an existing one.
        """
        ...

    def realpath(self, path: str) -> str: ...

    def machine_path(self) -> Sequence[str]:
        """The folders of the machine-level PATH, in order."""
        ...

    # Pipe.
    def create_pipe(self, name: str, allowed_sid: str) -> PipeListener:
        """Creates the first instance, or raises `OSError` if the name is taken."""
        ...

    def open_pipe(self, name: str, timeout: float) -> PipeClient: ...

    # Peer facts, read while the pipe client is impersonated.
    def token_facts(self) -> TokenFacts: ...

    def process_facts(self, pid: int) -> ProcessFacts:
        """`OSError` on any failed or malformed read."""
        ...

    # The backend program.
    def signer_facts(self, path: str) -> SignerFacts: ...

    def open_locked(self, path: str) -> ContextManager[None]:
        """Holds the file open with sharing that denies writes and deletes."""
        ...

    # Service control and hardening.
    def run_service(self, name: str, main: Callable[[Callable[[], bool]], int]) -> int:
        """Runs under the service control manager; `main` gets a stop test."""
        ...

    def install_service(self, name: str, command: str, account: str) -> None: ...

    def start_service(self, name: str) -> None: ...

    def service_state(self, name: str) -> str:
        """`running`, `stopped`, `pending` or `absent`."""
        ...

    def remove_service(self, name: str) -> None:
        """Stops the service if it runs, then deletes it."""
        ...

    def service_exists(self, name: str) -> bool: ...

    def secure_folder(
        self, path: str, writers: Sequence[str], readers: Sequence[str]
    ) -> None:
        """Replaces the folder's access list: full control for `writers`, read for `readers`."""
        ...

    def harden_process(self, allowed_sids: Sequence[str]) -> None:
        """Sets this process's own descriptor and turns crash dumps off.

        Raises `BrokerError` when any step fails: a failed call stops the service.
        """
        ...


def real_win32() -> Win32:
    """The operating-system implementation; only on Windows."""
    if sys.platform != "win32":
        raise BrokerError("the Windows layer runs only on Windows")
    from keysteward.winapi_ctypes import RealWin32

    return RealWin32()
