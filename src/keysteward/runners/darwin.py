"""macOS: the backend program is started suspended and checked as the running process."""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import signal
from typing import Any, List, Optional, Protocol, Tuple

from keysteward.errors import BrokerError
from keysteward.runners.base import _OpProcess, backend_environment

# The code of the running `op` process must satisfy this requirement. The
# identifier is pinned as well as the team, so another program signed by the
# same team does not pass.
OP_REQUIREMENT = (
    'identifier "com.1password.op" and anchor apple generic '
    'and certificate leaf[subject.OU] = "2BUA8C4S2C"'
)


class OpSpawner(Protocol):
    """Starts `op` stopped and says whether the stopped process is the real one."""

    def spawn_suspended(
        self, path: str, argv: List[str], stdio: Tuple[int, int, int]
    ) -> int:
        """Starts the program, streams on `stdio`, before its first instruction."""
        ...

    def code_matches(self, pid: int) -> bool:
        """Whether the code the kernel loaded into this process meets OP_REQUIREMENT."""
        ...


# posix_spawn, task_info and Core Foundation values from the macOS headers.
POSIX_SPAWN_START_SUSPENDED = 0x0080
POSIX_SPAWN_CLOEXEC_DEFAULT = 0x4000
TASK_AUDIT_TOKEN = 15
AUDIT_TOKEN_WORDS = 8
CF_STRING_ENCODING_UTF8 = 0x08000100


class OpChecker(_OpProcess):
    """Runs `op` only after the process itself has been checked.

     The program is started stopped, its loaded code is checked by the kernel's
     audit token, and only then is it resumed. A failed check kills it before it has
     read a byte, so a file swapped after any earlier look cannot run
    .
    """

    def __init__(self, spawner: OpSpawner, path: str) -> None:
        self._spawner = spawner
        self._path = path

    def _start(self, args: List[str], stdio: Tuple[int, int, int]) -> int:
        return self._spawner.spawn_suspended(self._path, [self._path, *args], stdio)

    def _admit(self, pid: int) -> None:
        if not self._spawner.code_matches(pid):
            raise BrokerError("the op process is not the password manager's op")
        os.kill(pid, signal.SIGCONT)


class DarwinOpSpawner:
    """posix_spawn with START_SUSPENDED, and the Security framework's check by audit token."""

    def __init__(self) -> None:
        names = [
            ctypes.util.find_library(n) for n in ("c", "CoreFoundation", "Security")
        ]
        if not all(names):
            raise BrokerError("cannot load the macOS Security framework")
        self._libc = ctypes.CDLL(names[0], use_errno=True)
        self._cf = ctypes.CDLL(names[1])
        self._sec = ctypes.CDLL(names[2])
        ptr = ctypes.c_void_p
        u32 = ctypes.c_uint32
        self._libc.mach_task_self.restype = u32
        self._libc.task_name_for_pid.argtypes = [u32, ctypes.c_int, ctypes.POINTER(u32)]
        self._libc.task_info.argtypes = [u32, u32, ptr, ctypes.POINTER(u32)]
        self._libc.posix_spawn.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_char_p,
            ptr,
            ptr,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_char_p),
        ]
        self._libc.posix_spawnattr_setflags.argtypes = [ptr, ctypes.c_short]
        self._libc.posix_spawn_file_actions_adddup2.argtypes = [
            ptr,
            ctypes.c_int,
            ctypes.c_int,
        ]
        self._cf.CFDataCreate.restype = ptr
        self._cf.CFDataCreate.argtypes = [ptr, ctypes.c_char_p, ctypes.c_long]
        self._cf.CFStringCreateWithCString.restype = ptr
        self._cf.CFStringCreateWithCString.argtypes = [ptr, ctypes.c_char_p, u32]
        self._cf.CFDictionaryCreate.restype = ptr
        self._cf.CFDictionaryCreate.argtypes = [
            ptr,
            ctypes.POINTER(ptr),
            ctypes.POINTER(ptr),
            ctypes.c_long,
            ptr,
            ptr,
        ]
        self._cf.CFRelease.argtypes = [ptr]
        self._sec.SecCodeCopyGuestWithAttributes.argtypes = [
            ptr,
            ptr,
            u32,
            ctypes.POINTER(ptr),
        ]
        self._sec.SecCodeCopyGuestWithAttributes.restype = ctypes.c_int32
        self._sec.SecRequirementCreateWithString.argtypes = [
            ptr,
            u32,
            ctypes.POINTER(ptr),
        ]
        self._sec.SecRequirementCreateWithString.restype = ctypes.c_int32
        self._sec.SecCodeCheckValidity.argtypes = [ptr, u32, ptr]
        self._sec.SecCodeCheckValidity.restype = ctypes.c_int32

    def spawn_suspended(
        self, path: str, argv: List[str], stdio: Tuple[int, int, int]
    ) -> int:
        libc = self._libc
        attr = ctypes.c_void_p()
        actions = ctypes.c_void_p()
        if libc.posix_spawnattr_init(ctypes.byref(attr)) != 0:
            raise BrokerError("cannot prepare to start op")
        if libc.posix_spawn_file_actions_init(ctypes.byref(actions)) != 0:
            libc.posix_spawnattr_destroy(ctypes.byref(attr))
            raise BrokerError("cannot prepare to start op")
        try:
            # CLOEXEC_DEFAULT: op inherits the three streams and nothing else.
            flags = POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_CLOEXEC_DEFAULT
            ready = libc.posix_spawnattr_setflags(ctypes.byref(attr), flags) == 0
            for target, source in enumerate(stdio):
                ready = (
                    libc.posix_spawn_file_actions_adddup2(
                        ctypes.byref(actions), source, target
                    )
                    == 0
                    and ready
                )
            if not ready:
                # Without the suspend flag op would run before it is checked.
                raise BrokerError("cannot prepare to start op")
            c_argv = (ctypes.c_char_p * (len(argv) + 1))(
                *[a.encode() for a in argv], None
            )
            environment = [
                f"{k}={v}".encode() for k, v in backend_environment(os.environ).items()
            ]
            c_env = (ctypes.c_char_p * (len(environment) + 1))(*environment, None)
            pid = ctypes.c_int()
            status = libc.posix_spawn(
                ctypes.byref(pid),
                path.encode(),
                ctypes.byref(actions),
                ctypes.byref(attr),
                c_argv,
                c_env,
            )
        finally:
            libc.posix_spawn_file_actions_destroy(ctypes.byref(actions))
            libc.posix_spawnattr_destroy(ctypes.byref(attr))
        if status != 0:
            raise BrokerError(f"cannot start op: {os.strerror(status)}")
        return pid.value

    def _audit_token(self, pid: int) -> Optional[bytes]:
        """The kernel's audit token for the process, which a pid reuse cannot fake."""
        name_port = ctypes.c_uint32()
        if (
            self._libc.task_name_for_pid(
                self._libc.mach_task_self(), pid, ctypes.byref(name_port)
            )
            != 0
        ):
            return None
        token = (ctypes.c_uint32 * AUDIT_TOKEN_WORDS)()
        count = ctypes.c_uint32(AUDIT_TOKEN_WORDS)
        if (
            self._libc.task_info(
                name_port.value, TASK_AUDIT_TOKEN, token, ctypes.byref(count)
            )
            != 0
        ):
            return None
        return bytes(token)

    def code_matches(self, pid: int) -> bool:
        token = self._audit_token(pid)
        if token is None:
            return False
        ptr = ctypes.c_void_p
        cf, sec = self._cf, self._sec
        created: List[Any] = []
        try:
            data = cf.CFDataCreate(None, token, len(token))
            created.append(data)
            key = ptr.in_dll(sec, "kSecGuestAttributeAudit")
            keys = (ptr * 1)(key.value)
            values = (ptr * 1)(data)
            key_callbacks = ptr.in_dll(cf, "kCFTypeDictionaryKeyCallBacks")
            value_callbacks = ptr.in_dll(cf, "kCFTypeDictionaryValueCallBacks")
            attributes = cf.CFDictionaryCreate(
                None,
                keys,
                values,
                1,
                ctypes.addressof(key_callbacks),
                ctypes.addressof(value_callbacks),
            )
            created.append(attributes)
            code = ptr()
            if sec.SecCodeCopyGuestWithAttributes(
                None, attributes, 0, ctypes.byref(code)
            ):
                return False
            created.append(code)
            text = cf.CFStringCreateWithCString(
                None, OP_REQUIREMENT.encode(), CF_STRING_ENCODING_UTF8
            )
            created.append(text)
            requirement = ptr()
            if sec.SecRequirementCreateWithString(text, 0, ctypes.byref(requirement)):
                return False
            created.append(requirement)
            return bool(sec.SecCodeCheckValidity(code, 0, requirement) == 0)
        finally:
            for item in created:
                if item:
                    cf.CFRelease(item)
