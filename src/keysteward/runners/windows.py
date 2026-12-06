"""Windows: the backend program is run by the service, after it is proved to be the vendor's.

The program runs as the service principal, so its process descriptor comes from the
service token and the user's processes cannot open it. It is trusted when its
folder and every ancestor can be written only by trusted principals, the file is
held open with sharing that denies writes and deletes across the check and the
spawn, `WinVerifyTrust` returns zero, the signer subject is the one the vendor
publishes and the signer carries a pinned (identity EKU OID, root key SHA-256)
pair. The leaf key is recorded for information and is not compared (Microsoft
ID Verified code signing issues a new leaf key on every certificate).
"""

from __future__ import annotations

import ntpath
import os
import subprocess
from typing import Callable, Dict, FrozenSet, List, Mapping, Tuple

from keysteward.errors import BrokerError
from keysteward.runners.base import OP_ENV_KEEP, OpResult, backend_environment
from keysteward.runners.pins import OP_IDENTITY_PINS, OP_SIGNER_SUBJECT
from keysteward.trust import check_trusted_path_windows
from keysteward.winapi import Win32

PROGRAM = "op.exe"
CREATE_NO_WINDOW = 0x08000000

# What `op.exe` is given, and nothing else (names match without regard to case).
# The service's own environment is machine-level, so this is defense in depth;
# the list is what a Windows process and the app integration need to find the
# profile, the config folder and the system folders. It is not measured against
# a serving host yet: see docs/windows-measurements.md.
# - SystemRoot, SystemDrive, windir, ComSpec, PATHEXT: the system folders every
#   Windows process, including a Go program, resolves DLLs and shells from.
# - USERPROFILE, APPDATA, LOCALAPPDATA, ProgramData, TEMP, TMP: where `op` keeps
#   its config and cache, and its temporary files.
# - USERNAME, USERDOMAIN, COMPUTERNAME: the account that asks.
# - PROCESSOR_ARCHITECTURE, PROCESSOR_ARCHITEW6432: the emulation layer picks
#   the matching system folder from these.
# - OP_ACCOUNT, OP_BIOMETRIC_UNLOCK_ENABLED: as on macOS and Linux (base.py).
WINDOWS_ENV_KEEP: Tuple[str, ...] = OP_ENV_KEEP + (
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "TEMP",
    "TMP",
    "USERNAME",
    "USERDOMAIN",
    "COMPUTERNAME",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_ARCHITEW6432",
)


def windows_backend_environment(environ: Mapping[str, str]) -> Dict[str, str]:
    """The environment `op.exe` runs with; PATH is the system folder alone."""
    root = next((v for k, v in environ.items() if k.upper() == "SYSTEMROOT"), None)
    path = ntpath.join(root, "System32") if root else ""
    return backend_environment(environ, WINDOWS_ENV_KEEP, path, fold_case=True)


def find_program(win: Win32, isfile: Callable[[str], bool], name: str = PROGRAM) -> str:
    """The first `op.exe` on the machine-level search path, never the user's.

    The first match must pass every check; an untrusted one earlier on the path
    is a refusal and not a reason to try the next.
    """
    for folder in win.machine_path():
        candidate = ntpath.join(folder, name)
        if isfile(candidate):
            return candidate
    raise BrokerError(f"{name} was not found on the machine search path")


class WindowsOpRunner:
    """Runs `op.exe` as a child of the service, only after every check holds."""

    def __init__(
        self,
        win: Win32,
        path: str,
        *,
        pins: FrozenSet[Tuple[str, str]] = OP_IDENTITY_PINS,
        subject: str = OP_SIGNER_SUBJECT,
        spawn: Callable[..., "subprocess.Popen[bytes]"] = subprocess.Popen,
    ) -> None:
        self._win = win
        self._path = path
        self._pins = pins
        self._subject = subject
        self._spawn = spawn

    def run(self, args: List[str], stdin: bytes, timeout: float) -> OpResult:
        if not self._pins:
            raise BrokerError(
                "no signer pin is recorded for op.exe, so it is not run; "
                "see docs/windows-measurements.md"
            )
        real = check_trusted_path_windows(self._path, self._win, "op")
        try:
            with self._win.open_locked(real):
                self._check_signature(real)
                return self._run_held(real, args, stdin, timeout)
        except OSError as exc:
            raise BrokerError(f"cannot hold or check op.exe: {exc.strerror}") from None

    def _check_signature(self, path: str) -> None:
        signer = self._win.signer_facts(path)
        if not signer.trusted:
            raise BrokerError("op.exe has no valid signature")
        if signer.subject != self._subject:
            raise BrokerError("op.exe is signed by another subject")
        if not any(
            oid in signer.identity_ekus and root == signer.root_key_sha256
            for oid, root in self._pins
        ):
            raise BrokerError("op.exe is signed by an identity that is not pinned")

    def _run_held(
        self, path: str, args: List[str], stdin: bytes, timeout: float
    ) -> OpResult:
        try:
            child = self._spawn(
                [path, *args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                creationflags=CREATE_NO_WINDOW,
                env=windows_backend_environment(os.environ),
            )
        except OSError as exc:
            raise BrokerError(f"cannot start op: {exc.strerror}") from None
        try:
            out, err = child.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise BrokerError("op did not finish in time") from None
        except BaseException:
            child.kill()
            raise
        return OpResult(child.returncode, out, err)


def make_windows_runner(win: Win32, isfile: Callable[[str], bool]) -> WindowsOpRunner:
    return WindowsOpRunner(win, find_program(win, isfile))
