"""The operating-system implementation of the Windows seam, in `ctypes` and nothing else.

Only `winapi.real_win32` imports this, and only on Windows. Every call checks its
return value and turns a failure into `OSError` carrying the Windows error code, so
the logic above the seam can refuse by catching one exception type. The code here is
kept thin: the decisions are made in modules the tests run on any host.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.wintypes as wt
import hashlib
import os
import struct
import threading
import time
from typing import Any, Callable, FrozenSet, Iterator, Optional, Sequence, Set

from keysteward import winproc
from keysteward.errors import BrokerError
from keysteward.winapi import (
    CLIENT_PIPE_RIGHTS,
    PipeClient,
    PipeConnection,
    PipeListener,
    ProcessFacts,
    SignerFacts,
    TokenFacts,
)

# ------------------------------- constants ---------------------------------

INVALID_HANDLE = ctypes.c_void_p(-1).value
ERROR_PIPE_BUSY = 231
ERROR_PIPE_CONNECTED = 535
ERROR_IO_PENDING = 997
ERROR_BROKEN_PIPE = 109
ERROR_NO_DATA = 232
ERROR_OPERATION_ABORTED = 995
ERROR_SERVICE_DOES_NOT_EXIST = 1060
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 0x102

PIPE_ACCESS_DUPLEX = 0x3
FILE_FLAG_OVERLAPPED = 0x40000000
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_BYTE = 0
PIPE_READMODE_BYTE = 0
PIPE_WAIT = 0
PIPE_REJECT_REMOTE_CLIENTS = 0x8
PIPE_UNLIMITED_INSTANCES = 255
PIPE_BUFFER = 65536
# How long a finished connection waits for the client to take the last of the answer.
DRAIN_SECONDS = 5.0
OPEN_EXISTING = 3
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IMPERSONATION = 0x00020000
READ_CONTROL = 0x00020000
# The three individual pipe rights of the client, and the right to read the pipe's
# owner so the client can tell the service from a squatter.
PIPE_CLIENT_ACCESS = CLIENT_PIPE_RIGHTS | READ_CONTROL
FILE_READ_ATTRIBUTES = 0x0080
# What the pipe's access list grants the one allowed user. CreateFileW adds
# FILE_READ_ATTRIBUTES to every open, so without it a user who is not the pipe's
# owner is refused with error 5.
PIPE_CLIENT_GRANT = PIPE_CLIENT_ACCESS | FILE_READ_ATTRIBUTES


def client_pipe_entry(sid: str) -> str:
    """The access list entry that lets the allowed user open the pipe as a client."""
    return f"(A;;0x{PIPE_CLIENT_GRANT:x};;;{sid})"


GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x1

TOKEN_QUERY = 0x8
TOKEN_USER, TOKEN_PRIVILEGES, TOKEN_ELEVATION, TOKEN_INTEGRITY = 1, 3, 20, 25

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_ALL_ACCESS = 0x1FFFFF

SE_FILE_OBJECT = 1
SE_KERNEL_OBJECT = 6
OWNER_SECURITY_INFORMATION = 0x1
DACL_SECURITY_INFORMATION = 0x4
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
SDDL_REVISION_1 = 1
# Rights that let a principal change a file or folder or what guards it.
WRITE_CLASS_MASK = (
    0x0002  # FILE_WRITE_DATA, FILE_ADD_FILE
    | 0x0004  # FILE_APPEND_DATA, FILE_ADD_SUBDIRECTORY
    | 0x0010  # FILE_WRITE_EA
    | 0x0040  # FILE_DELETE_CHILD
    | 0x0100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x40000000  # GENERIC_WRITE
    | 0x10000000  # GENERIC_ALL
)
# On a folder above the object, only what can remove or replace an entry inside it.
ANCESTOR_MASK = (
    0x0040  # FILE_DELETE_CHILD
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x40000000  # GENERIC_WRITE
    | 0x10000000  # GENERIC_ALL
)
ACCESS_ALLOWED_ACE_TYPE = 0
INHERIT_ONLY_ACE = 0x08
SID_EVERYONE = "S-1-1-0"

SEM_FAILCRITICALERRORS = 0x1
SEM_NOGPFAULTERRORBOX = 0x2
SEM_NOOPENFILEERRORBOX = 0x8000
EXCEPTION_EXECUTE_HANDLER = 1

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_REVOCATION_CHECK_NONE = 0x10
X509_ASN_ENCODING = 1
PKCS_7_ASN_ENCODING = 0x10000
X509_PUBLIC_KEY_INFO = 8
CRYPT_ENCODE_ALLOC_FLAG = 0x8000
CERT_X500_NAME_STR = 3
CERT_NAME_STR_REVERSE_FLAG = 0x02000000
CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG = 0x2
# The Microsoft identity validation OID prefix.
MS_IDENTITY_OID_PREFIX = "1.3.6.1.4.1.311.97."
# The generic marker placed on every Microsoft identity-validated certificate.
MS_IDENTITY_GENERIC_MARKER = "1.3.6.1.4.1.311.97.1.0"

SC_MANAGER_CONNECT = 0x1
SC_MANAGER_CREATE_SERVICE = 0x2
SERVICE_QUERY_STATUS = 0x4
SERVICE_START = 0x10
SERVICE_STOP = 0x20
DELETE = 0x10000
SERVICE_WIN32_OWN_PROCESS = 0x10
SERVICE_AUTO_START = 2
SERVICE_ERROR_NORMAL = 1
SERVICE_CONTROL_STOP = 1
SERVICE_CONTROL_SHUTDOWN = 5
SERVICE_START_PENDING, SERVICE_STOPPED, SERVICE_RUNNING = 2, 1, 4
SERVICE_ACCEPT_STOP, SERVICE_ACCEPT_SHUTDOWN = 0x1, 0x4
SERVICE_STATE_NAMES = {SERVICE_RUNNING: "running", SERVICE_STOPPED: "stopped"}

# GUID {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}: the generic verify action.
WINTRUST_ACTION_GENERIC_VERIFY_V2 = (
    0x00AAC56B,
    0xCD44,
    0x11D0,
    bytes([0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE]),
)


# -------------------------------- structures -------------------------------


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wt.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wt.BOOL),
    ]


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", wt.DWORD),
        ("OffsetHigh", wt.DWORD),
        ("hEvent", wt.HANDLE),
    ]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("LowPart", wt.DWORD), ("HighPart", wt.LONG), ("Attributes", wt.DWORD)]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wt.DWORD)]


class ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AceCount", wt.DWORD),
        ("AclBytesInUse", wt.DWORD),
        ("AclBytesFree", wt.DWORD),
    ]


class ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", wt.WORD),
    ]


class ACCESS_ALLOWED_ACE(ctypes.Structure):
    _fields_ = [("Header", ACE_HEADER), ("Mask", wt.DWORD), ("SidStart", wt.DWORD)]


class FILETIME(ctypes.Structure):
    _fields_ = [("Low", wt.DWORD), ("High", wt.DWORD)]


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", ctypes.c_long),
        ("PebBaseAddress", ctypes.c_void_p),
        ("AffinityMask", ctypes.c_void_p),
        ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
    ]


class CRYPT_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


class CRYPT_BIT_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wt.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ("cUnusedBits", wt.DWORD),
    ]


class CRYPT_ALGORITHM_IDENTIFIER(ctypes.Structure):
    _fields_ = [("pszObjId", ctypes.c_char_p), ("Parameters", CRYPT_BLOB)]


class CERT_PUBLIC_KEY_INFO(ctypes.Structure):
    _fields_ = [
        ("Algorithm", CRYPT_ALGORITHM_IDENTIFIER),
        ("PublicKey", CRYPT_BIT_BLOB),
    ]


class CERT_ENHKEY_USAGE(ctypes.Structure):
    _fields_ = [
        ("cUsageIdentifier", wt.DWORD),
        ("rgpszUsageIdentifier", ctypes.POINTER(ctypes.c_char_p)),
    ]


class CERT_INFO(ctypes.Structure):
    _fields_ = [
        ("dwVersion", wt.DWORD),
        ("SerialNumber", CRYPT_BLOB),
        ("SignatureAlgorithm", CRYPT_ALGORITHM_IDENTIFIER),
        ("Issuer", CRYPT_BLOB),
        ("NotBefore", FILETIME),
        ("NotAfter", FILETIME),
        ("Subject", CRYPT_BLOB),
        ("SubjectPublicKeyInfo", CERT_PUBLIC_KEY_INFO),
        ("IssuerUniqueId", CRYPT_BIT_BLOB),
        ("SubjectUniqueId", CRYPT_BIT_BLOB),
        ("cExtension", wt.DWORD),
        ("rgExtension", ctypes.c_void_p),
    ]


class CERT_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("dwCertEncodingType", wt.DWORD),
        ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCertEncoded", wt.DWORD),
        ("pCertInfo", ctypes.POINTER(CERT_INFO)),
        ("hCertStore", ctypes.c_void_p),
    ]


class CRYPT_PROVIDER_CERT(ctypes.Structure):
    # Only the leading fields are declared, so its size is wrong: never index an
    # array of these. Reach each one through WTHelperGetProvCertFromChain.
    _fields_ = [("cbStruct", wt.DWORD), ("pCert", ctypes.POINTER(CERT_CONTEXT))]


class CRYPT_PROVIDER_SGNR(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wt.DWORD),
        ("sftVerifyAsOf", FILETIME),
        ("csCertChain", wt.DWORD),
        ("pasCertChain", ctypes.POINTER(CRYPT_PROVIDER_CERT)),
    ]


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wt.DWORD),
        ("pcwszFilePath", wt.LPCWSTR),
        ("hFile", wt.HANDLE),
        ("pgKnownSubject", ctypes.c_void_p),
    ]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wt.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wt.DWORD),
        ("fdwRevocationChecks", wt.DWORD),
        ("dwUnionChoice", wt.DWORD),
        ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
        ("dwStateAction", wt.DWORD),
        ("hWVTStateData", wt.HANDLE),
        ("pwszURLReference", wt.LPCWSTR),
        ("dwProvFlags", wt.DWORD),
        ("dwUIContext", wt.DWORD),
    ]


class SERVICE_TABLE_ENTRY(ctypes.Structure):
    _fields_ = [("lpServiceName", wt.LPWSTR), ("lpServiceProc", ctypes.c_void_p)]


class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wt.DWORD),
        ("dwCurrentState", wt.DWORD),
        ("dwControlsAccepted", wt.DWORD),
        ("dwWin32ExitCode", wt.DWORD),
        ("dwServiceSpecificExitCode", wt.DWORD),
        ("dwCheckPoint", wt.DWORD),
        ("dwWaitHint", wt.DWORD),
    ]


# --------------------------------- plumbing --------------------------------


def _dll(name: str) -> Any:
    """A system library. `WinDLL` exists only on Windows, so it is looked up by name."""
    return getattr(ctypes, "WinDLL")(name, use_last_error=True)


def _last_error() -> int:
    return int(getattr(ctypes, "get_last_error")())


def _fail(what: str, code: Optional[int] = None) -> OSError:
    number = _last_error() if code is None else code
    return OSError(None, f"{what} failed", None, number)


def _prototype(lib: Any, name: str, restype: Any, *argtypes: Any) -> Any:
    function = getattr(lib, name)
    function.restype = restype
    function.argtypes = list(argtypes)
    return function


class _Libs:
    """The functions this layer calls, each with its argument types set so that
    64-bit handles and pointers are never truncated."""

    def __init__(self) -> None:
        k, a = _dll("kernel32"), _dll("advapi32")
        nt, wintrust, crypt = _dll("ntdll"), _dll("wintrust"), _dll("crypt32")
        H, P, D, B = wt.HANDLE, ctypes.c_void_p, wt.DWORD, wt.BOOL
        self.kernel32, self.advapi32 = k, a
        self.CloseHandle = _prototype(k, "CloseHandle", B, H)
        self.GetCurrentProcess = _prototype(k, "GetCurrentProcess", H)
        self.GetCurrentThread = _prototype(k, "GetCurrentThread", H)
        self.LocalFree = _prototype(k, "LocalFree", P, P)
        self.CreateEventW = _prototype(k, "CreateEventW", H, P, B, B, wt.LPCWSTR)
        self.ResetEvent = _prototype(k, "ResetEvent", B, H)
        self.SetEvent = _prototype(k, "SetEvent", B, H)
        self.WaitForSingleObject = _prototype(k, "WaitForSingleObject", D, H, D)
        self.CancelIoEx = _prototype(k, "CancelIoEx", B, H, ctypes.POINTER(OVERLAPPED))
        self.GetOverlappedResult = _prototype(
            k,
            "GetOverlappedResult",
            B,
            H,
            ctypes.POINTER(OVERLAPPED),
            ctypes.POINTER(D),
            B,
        )
        self.ReadFile = _prototype(
            k, "ReadFile", B, H, P, D, ctypes.POINTER(D), ctypes.POINTER(OVERLAPPED)
        )
        self.WriteFile = _prototype(
            k, "WriteFile", B, H, P, D, ctypes.POINTER(D), ctypes.POINTER(OVERLAPPED)
        )
        self.CreateNamedPipeW = _prototype(
            k, "CreateNamedPipeW", H, wt.LPCWSTR, D, D, D, D, D, D, P
        )
        self.ConnectNamedPipe = _prototype(
            k, "ConnectNamedPipe", B, H, ctypes.POINTER(OVERLAPPED)
        )
        self.DisconnectNamedPipe = _prototype(k, "DisconnectNamedPipe", B, H)
        self.GetNamedPipeClientProcessId = _prototype(
            k, "GetNamedPipeClientProcessId", B, H, ctypes.POINTER(D)
        )
        self.CreateFileW = _prototype(k, "CreateFileW", H, wt.LPCWSTR, D, D, P, D, D, H)
        self.WaitNamedPipeW = _prototype(k, "WaitNamedPipeW", B, wt.LPCWSTR, D)
        self.OpenProcess = _prototype(k, "OpenProcess", H, D, B, D)
        self.ReadProcessMemory = _prototype(
            k,
            "ReadProcessMemory",
            B,
            H,
            P,
            P,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        )
        self.QueryFullProcessImageNameW = _prototype(
            k, "QueryFullProcessImageNameW", B, H, D, wt.LPWSTR, ctypes.POINTER(D)
        )
        self.GetProcessTimes = _prototype(
            k, "GetProcessTimes", B, H, P, P, P, ctypes.POINTER(FILETIME)
        )
        self.IsWow64Process2 = _prototype(
            k,
            "IsWow64Process2",
            B,
            H,
            ctypes.POINTER(wt.USHORT),
            ctypes.POINTER(wt.USHORT),
        )
        self.SetErrorMode = _prototype(k, "SetErrorMode", wt.UINT, wt.UINT)
        self.SetUnhandledExceptionFilter = _prototype(
            k, "SetUnhandledExceptionFilter", P, P
        )
        self.NtQueryInformationProcess = _prototype(
            nt,
            "NtQueryInformationProcess",
            ctypes.c_long,
            H,
            wt.ULONG,
            P,
            wt.ULONG,
            ctypes.POINTER(wt.ULONG),
        )
        self.OpenProcessToken = _prototype(
            a, "OpenProcessToken", B, H, D, ctypes.POINTER(H)
        )
        self.OpenThreadToken = _prototype(
            a, "OpenThreadToken", B, H, D, B, ctypes.POINTER(H)
        )
        self.GetTokenInformation = _prototype(
            a, "GetTokenInformation", B, H, ctypes.c_int, P, D, ctypes.POINTER(D)
        )
        self.ConvertSidToStringSidW = _prototype(
            a, "ConvertSidToStringSidW", B, P, ctypes.POINTER(wt.LPWSTR)
        )
        self.GetSidSubAuthority = _prototype(a, "GetSidSubAuthority", P, P, D)
        self.GetSidSubAuthorityCount = _prototype(a, "GetSidSubAuthorityCount", P, P)
        self.LookupPrivilegeValueW = _prototype(
            a,
            "LookupPrivilegeValueW",
            B,
            wt.LPCWSTR,
            wt.LPCWSTR,
            ctypes.POINTER(LUID_AND_ATTRIBUTES),
        )
        self.GetNamedSecurityInfoW = _prototype(
            a,
            "GetNamedSecurityInfoW",
            D,
            wt.LPCWSTR,
            ctypes.c_int,
            D,
            ctypes.POINTER(P),
            ctypes.POINTER(P),
            ctypes.POINTER(P),
            ctypes.POINTER(P),
            ctypes.POINTER(P),
        )
        self.GetSecurityInfo = _prototype(
            a,
            "GetSecurityInfo",
            D,
            H,
            ctypes.c_int,
            D,
            ctypes.POINTER(P),
            ctypes.POINTER(P),
            ctypes.POINTER(P),
            ctypes.POINTER(P),
            ctypes.POINTER(P),
        )
        self.SetNamedSecurityInfoW = _prototype(
            a, "SetNamedSecurityInfoW", D, wt.LPWSTR, ctypes.c_int, D, P, P, P, P
        )
        self.SetSecurityInfo = _prototype(
            a, "SetSecurityInfo", D, H, ctypes.c_int, D, P, P, P, P
        )
        self.GetAclInformation = _prototype(
            a,
            "GetAclInformation",
            B,
            P,
            ctypes.POINTER(ACL_SIZE_INFORMATION),
            D,
            ctypes.c_int,
        )
        self.GetAce = _prototype(a, "GetAce", B, P, D, ctypes.POINTER(P))
        self.ConvertStringSecurityDescriptorToSecurityDescriptorW = _prototype(
            a,
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            B,
            wt.LPCWSTR,
            D,
            ctypes.POINTER(P),
            ctypes.POINTER(D),
        )
        self.GetSecurityDescriptorDacl = _prototype(
            a,
            "GetSecurityDescriptorDacl",
            B,
            P,
            ctypes.POINTER(B),
            ctypes.POINTER(P),
            ctypes.POINTER(B),
        )
        self.ImpersonateNamedPipeClient = _prototype(
            a, "ImpersonateNamedPipeClient", B, H
        )
        self.RevertToSelf = _prototype(a, "RevertToSelf", B)
        self.OpenSCManagerW = _prototype(
            a, "OpenSCManagerW", H, wt.LPCWSTR, wt.LPCWSTR, D
        )
        self.CreateServiceW = _prototype(
            a,
            "CreateServiceW",
            H,
            H,
            wt.LPCWSTR,
            wt.LPCWSTR,
            D,
            D,
            D,
            D,
            wt.LPCWSTR,
            wt.LPCWSTR,
            P,
            wt.LPCWSTR,
            wt.LPCWSTR,
            wt.LPCWSTR,
        )
        self.OpenServiceW = _prototype(a, "OpenServiceW", H, H, wt.LPCWSTR, D)
        self.StartServiceW = _prototype(a, "StartServiceW", B, H, D, P)
        self.ControlService = _prototype(
            a, "ControlService", B, H, D, ctypes.POINTER(SERVICE_STATUS)
        )
        self.QueryServiceStatus = _prototype(
            a, "QueryServiceStatus", B, H, ctypes.POINTER(SERVICE_STATUS)
        )
        self.DeleteService = _prototype(a, "DeleteService", B, H)
        self.CloseServiceHandle = _prototype(a, "CloseServiceHandle", B, H)
        self.StartServiceCtrlDispatcherW = _prototype(
            a, "StartServiceCtrlDispatcherW", B, ctypes.POINTER(SERVICE_TABLE_ENTRY)
        )
        self.SetServiceStatus = _prototype(
            a, "SetServiceStatus", B, H, ctypes.POINTER(SERVICE_STATUS)
        )
        self.WinVerifyTrust = _prototype(
            wintrust, "WinVerifyTrust", ctypes.c_long, wt.HWND, ctypes.POINTER(GUID), P
        )
        self.WTHelperProvDataFromStateData = _prototype(
            wintrust, "WTHelperProvDataFromStateData", P, H
        )
        self.WTHelperGetProvSignerFromChain = _prototype(
            wintrust, "WTHelperGetProvSignerFromChain", P, P, D, B, D
        )
        self.WTHelperGetProvCertFromChain = _prototype(
            wintrust, "WTHelperGetProvCertFromChain", P, P, D
        )
        self.CertNameToStrW = _prototype(
            crypt, "CertNameToStrW", D, D, ctypes.POINTER(CRYPT_BLOB), D, wt.LPWSTR, D
        )
        self.CryptEncodeObjectEx = _prototype(
            crypt, "CryptEncodeObjectEx", B, D, P, P, D, P, P, ctypes.POINTER(D)
        )
        self.CertGetEnhancedKeyUsage = _prototype(
            crypt,
            "CertGetEnhancedKeyUsage",
            B,
            ctypes.POINTER(CERT_CONTEXT),
            D,
            ctypes.POINTER(CERT_ENHKEY_USAGE),
            ctypes.POINTER(D),
        )


_libs: Optional[_Libs] = None


def libs() -> _Libs:
    global _libs
    if _libs is None:
        _libs = _Libs()
    return _libs


def _check(ok: Any, what: str) -> None:
    if not ok:
        raise _fail(what)


def _sid_string(sid: Any) -> str:
    text = wt.LPWSTR()
    _check(
        libs().ConvertSidToStringSidW(sid, ctypes.byref(text)), "ConvertSidToStringSid"
    )
    try:
        return str(text.value)
    finally:
        libs().LocalFree(ctypes.cast(text, ctypes.c_void_p))


def _token_info(token: Any, kind: int) -> Any:
    size = wt.DWORD(0)
    libs().GetTokenInformation(token, kind, None, 0, ctypes.byref(size))
    buffer = ctypes.create_string_buffer(size.value)
    _check(
        libs().GetTokenInformation(token, kind, buffer, size, ctypes.byref(size)),
        "GetTokenInformation",
    )
    return buffer


@contextlib.contextmanager
def _handle(value: Any, what: str) -> Iterator[Any]:
    """A kernel handle that is closed when the block ends; a null or invalid one is an error."""
    if not value or value == INVALID_HANDLE:
        raise _fail(what)
    try:
        yield value
    finally:
        libs().CloseHandle(value)


def _own_token() -> Any:
    token = wt.HANDLE()
    _check(
        libs().OpenProcessToken(
            libs().GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
        ),
        "OpenProcessToken",
    )
    return token


def _filetime(value: FILETIME) -> int:
    return (int(value.High) << 32) | int(value.Low)


def _sddl_to_dacl(sddl: str) -> "tuple[Any, Any]":
    """(security descriptor, its DACL), both owned by the caller until freed with LocalFree."""
    descriptor = ctypes.c_void_p()
    _check(
        libs().ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, ctypes.byref(descriptor), None
        ),
        "ConvertStringSecurityDescriptor",
    )
    present, defaulted = wt.BOOL(), wt.BOOL()
    dacl = ctypes.c_void_p()
    _check(
        libs().GetSecurityDescriptorDacl(
            descriptor,
            ctypes.byref(present),
            ctypes.byref(dacl),
            ctypes.byref(defaulted),
        ),
        "GetSecurityDescriptorDacl",
    )
    return descriptor, dacl


# ------------------------------- the pipe -----------------------------------


def _wait(event: Any, overlapped: OVERLAPPED, handle: Any, timeout: float) -> int:
    """Waits for one overlapped operation; cancels it at the deadline. Bytes moved."""
    done = wt.DWORD(0)
    millis = max(0, int(timeout * 1000))
    outcome = libs().WaitForSingleObject(event, millis)
    if outcome == WAIT_TIMEOUT:
        libs().CancelIoEx(handle, ctypes.byref(overlapped))
        libs().GetOverlappedResult(
            handle, ctypes.byref(overlapped), ctypes.byref(done), True
        )
        raise TimeoutError()
    if not libs().GetOverlappedResult(
        handle, ctypes.byref(overlapped), ctypes.byref(done), False
    ):
        code = _last_error()
        if code in (ERROR_BROKEN_PIPE, ERROR_NO_DATA):
            return 0
        raise _fail("overlapped result", code)
    return int(done.value)


class _PipeIO:
    """Overlapped reads and writes on one pipe handle, each bounded by a deadline."""

    def __init__(self, handle: Any) -> None:
        self._handle = handle
        self._event = libs().CreateEventW(None, True, False, None)
        if not self._event:
            raise _fail("CreateEvent")
        self._lock = threading.Lock()

    def read(self, size: int, timeout: float) -> bytes:
        buffer = ctypes.create_string_buffer(size)
        overlapped = OVERLAPPED()
        overlapped.hEvent = self._event
        libs().ResetEvent(self._event)
        done = wt.DWORD(0)
        ok = libs().ReadFile(
            self._handle, buffer, size, ctypes.byref(done), ctypes.byref(overlapped)
        )
        if not ok:
            code = _last_error()
            if code in (ERROR_BROKEN_PIPE, ERROR_NO_DATA):
                return b""
            if code != ERROR_IO_PENDING:
                raise _fail("ReadFile", code)
            moved = _wait(self._event, overlapped, self._handle, timeout)
            return buffer.raw[:moved]
        return buffer.raw[: done.value]

    def write(self, data: bytes, timeout: float) -> None:
        view = memoryview(data)
        deadline = _now() + timeout
        sent = 0
        while sent < len(data):
            chunk = bytes(view[sent : sent + PIPE_BUFFER])
            buffer = ctypes.create_string_buffer(chunk, len(chunk))
            overlapped = OVERLAPPED()
            overlapped.hEvent = self._event
            libs().ResetEvent(self._event)
            done = wt.DWORD(0)
            ok = libs().WriteFile(
                self._handle,
                buffer,
                len(chunk),
                ctypes.byref(done),
                ctypes.byref(overlapped),
            )
            if ok:
                moved = int(done.value)
            else:
                code = _last_error()
                if code != ERROR_IO_PENDING:
                    raise _fail("WriteFile", code)
                moved = _wait(
                    self._event, overlapped, self._handle, max(0.0, deadline - _now())
                )
            if moved == 0:
                raise _fail("WriteFile", ERROR_BROKEN_PIPE)
            sent += moved

    def close(self) -> None:
        libs().CloseHandle(self._event)


def _now() -> float:
    return time.monotonic()


class _Connection:
    """One connected pipe instance on the service side."""

    def __init__(self, handle: Any) -> None:
        self._handle = handle
        self._io = _PipeIO(handle)

    def read(self, size: int, timeout: float) -> bytes:
        return self._io.read(size, timeout)

    def write(self, data: bytes, timeout: float) -> None:
        self._io.write(data, timeout)

    def client_pid(self) -> int:
        pid = wt.DWORD(0)
        _check(
            libs().GetNamedPipeClientProcessId(self._handle, ctypes.byref(pid)),
            "GetNamedPipeClientProcessId",
        )
        return int(pid.value)

    def impersonate(self) -> None:
        _check(
            libs().ImpersonateNamedPipeClient(self._handle),
            "ImpersonateNamedPipeClient",
        )

    def revert(self) -> None:
        _check(libs().RevertToSelf(), "RevertToSelf")

    def close(self) -> None:
        # Disconnecting throws away what the client has not read yet, so wait,
        # for a bounded time, for the client to read it all and close its end.
        with contextlib.suppress(OSError):
            self._io.read(1, DRAIN_SECONDS)
        libs().DisconnectNamedPipe(self._handle)
        self._io.close()
        libs().CloseHandle(self._handle)


class _Listener:
    """The pipe: a pending instance is always waiting for the next client."""

    def __init__(self, name: str, sddl: str) -> None:
        self._name = name
        self._descriptor, self._dacl = _sddl_to_dacl(sddl)
        # A security-attributes block for each instance made, pointing at the descriptor.
        self._attributes = SECURITY_ATTRIBUTES(
            ctypes.sizeof(SECURITY_ATTRIBUTES), self._descriptor.value, False
        )
        self._pending: Optional[Any] = None
        self._event = libs().CreateEventW(None, True, False, None)
        self._overlapped = OVERLAPPED()
        self._first = True
        self._arm()

    def _instance(self) -> Any:
        flags = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        if self._first:
            flags |= FILE_FLAG_FIRST_PIPE_INSTANCE
        handle = libs().CreateNamedPipeW(
            self._name,
            flags,
            PIPE_TYPE_BYTE
            | PIPE_READMODE_BYTE
            | PIPE_WAIT
            | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            ctypes.addressof(self._attributes),
        )
        if not handle or handle == INVALID_HANDLE:
            raise _fail("CreateNamedPipe")
        self._first = False
        return handle

    def _arm(self) -> None:
        self._pending = self._instance()
        self._overlapped = OVERLAPPED()
        self._overlapped.hEvent = self._event
        libs().ResetEvent(self._event)
        ok = libs().ConnectNamedPipe(self._pending, ctypes.byref(self._overlapped))
        if not ok:
            code = _last_error()
            if code == ERROR_PIPE_CONNECTED:
                libs().SetEvent(self._event)
            elif code != ERROR_IO_PENDING:
                raise _fail("ConnectNamedPipe", code)

    def accept(self, timeout: float) -> Optional[PipeConnection]:
        if (
            libs().WaitForSingleObject(self._event, int(timeout * 1000))
            != WAIT_OBJECT_0
        ):
            return None
        ready = self._pending
        self._arm()
        return _Connection(ready)

    def close(self) -> None:
        if self._pending is not None:
            libs().CancelIoEx(self._pending, ctypes.byref(self._overlapped))
            libs().CloseHandle(self._pending)
            self._pending = None
        libs().CloseHandle(self._event)
        libs().LocalFree(self._descriptor)


class _Client:
    def __init__(self, handle: Any) -> None:
        self._handle = handle
        self._io = _PipeIO(handle)

    def read(self, size: int, timeout: float) -> bytes:
        return self._io.read(size, timeout)

    def write(self, data: bytes, timeout: float) -> None:
        self._io.write(data, timeout)

    def server_owner_sid(self) -> str:
        owner = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        code = libs().GetSecurityInfo(
            self._handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            ctypes.byref(owner),
            None,
            None,
            None,
            ctypes.byref(descriptor),
        )
        if code:
            raise _fail("GetSecurityInfo", int(code))
        try:
            return _sid_string(owner)
        finally:
            libs().LocalFree(descriptor)

    def close(self) -> None:
        self._io.close()
        libs().CloseHandle(self._handle)


# -------------------------------- the service -------------------------------


class _ServiceHost:
    """Runs one service under the service control manager."""

    def __init__(self, name: str, main: Callable[[Callable[[], bool]], int]) -> None:
        self._name = name
        self._main = main
        self._stop = threading.Event()
        self._status_handle: Any = None
        self.exit_code = 0
        # The callbacks must outlive the dispatcher call.
        functype = getattr(ctypes, "WINFUNCTYPE")
        self._handler_type = functype(
            wt.DWORD, wt.DWORD, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p
        )
        self._main_type = functype(None, wt.DWORD, ctypes.POINTER(wt.LPWSTR))
        self._handler = self._handler_type(self._control)
        self._service_main = self._main_type(self._run)

    def _report(self, state: int, accepted: int = 0, exit_code: int = 0) -> None:
        status = SERVICE_STATUS(
            SERVICE_WIN32_OWN_PROCESS, state, accepted, exit_code, 0, 0, 3000
        )
        libs().SetServiceStatus(self._status_handle, ctypes.byref(status))

    def _control(self, control: int, event: int, data: Any, context: Any) -> int:
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            self._stop.set()
        return 0

    def _run(self, argc: int, argv: Any) -> None:
        register = _prototype(
            libs().advapi32,
            "RegisterServiceCtrlHandlerExW",
            wt.HANDLE,
            wt.LPCWSTR,
            ctypes.c_void_p,
            ctypes.c_void_p,
        )
        self._status_handle = register(
            self._name, ctypes.cast(self._handler, ctypes.c_void_p), None
        )
        self._report(SERVICE_START_PENDING)
        self._report(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        try:
            self.exit_code = self._main(self._stop.is_set)
        except BaseException:
            self.exit_code = 1
            raise
        finally:
            self._report(SERVICE_STOPPED, 0, self.exit_code)

    def dispatch(self) -> int:
        table = (SERVICE_TABLE_ENTRY * 2)(
            SERVICE_TABLE_ENTRY(
                self._name, ctypes.cast(self._service_main, ctypes.c_void_p)
            ),
            SERVICE_TABLE_ENTRY(None, None),
        )
        _check(libs().StartServiceCtrlDispatcherW(table), "StartServiceCtrlDispatcher")
        return self.exit_code


# --------------------------------- the seam ---------------------------------


class RealWin32:
    """The seam, backed by the operating system."""

    # Identity and files.

    def process_user_sid(self) -> str:
        with _handle(_own_token(), "OpenProcessToken") as token:
            buffer = _token_info(token, TOKEN_USER)
            user = ctypes.cast(buffer, ctypes.POINTER(SID_AND_ATTRIBUTES))[0]
            return _sid_string(user.Sid)

    def has_privilege(self, name: str) -> bool:
        luid = LUID_AND_ATTRIBUTES()
        _check(
            libs().LookupPrivilegeValueW(None, name, ctypes.byref(luid)),
            "LookupPrivilegeValue",
        )
        with _handle(_own_token(), "OpenProcessToken") as token:
            raw = _token_info(token, TOKEN_PRIVILEGES).raw
            (count,) = struct.unpack_from("<I", raw, 0)
            # Each entry: LUID (low, high) then its attributes, 12 bytes.
            return any(
                struct.unpack_from("<Ii", raw, 4 + 12 * index)
                == (luid.LowPart, luid.HighPart)
                for index in range(count)
            )

    def write_principals(self, path: str, ancestor: bool = False) -> FrozenSet[str]:
        mask = ANCESTOR_MASK if ancestor else WRITE_CLASS_MASK
        owner, dacl = ctypes.c_void_p(), ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        code = libs().GetNamedSecurityInfoW(
            path,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(descriptor),
        )
        if code:
            raise _fail("GetNamedSecurityInfo", int(code))
        try:
            found = {_sid_string(owner)}
            if not dacl.value:
                # A missing access list grants everyone full control.
                return frozenset(found | {SID_EVERYONE})
            info = ACL_SIZE_INFORMATION()
            _check(
                libs().GetAclInformation(
                    dacl, ctypes.byref(info), ctypes.sizeof(info), 2
                ),
                "GetAclInformation",
            )
            for index in range(info.AceCount):
                ace = ctypes.c_void_p()
                _check(libs().GetAce(dacl, index, ctypes.byref(ace)), "GetAce")
                header = ctypes.cast(ace, ctypes.POINTER(ACE_HEADER))[0]
                if (
                    header.AceType != ACCESS_ALLOWED_ACE_TYPE
                    or header.AceFlags & INHERIT_ONLY_ACE
                ):
                    continue
                allowed = ctypes.cast(ace, ctypes.POINTER(ACCESS_ALLOWED_ACE))[0]
                if allowed.Mask & mask:
                    sid = ctypes.c_void_p(
                        (ace.value or 0) + ACCESS_ALLOWED_ACE.SidStart.offset
                    )
                    found.add(_sid_string(sid))
            return frozenset(found)
        finally:
            libs().LocalFree(descriptor)

    def realpath(self, path: str) -> str:
        return os.path.realpath(path)

    def machine_path(self) -> Sequence[str]:
        return [entry for entry in os.environ.get("PATH", "").split(";") if entry]

    # Pipe.

    def create_pipe(self, name: str, allowed_sid: str) -> PipeListener:
        me = self.process_user_sid()
        sddl = f"O:{me}D:P{client_pipe_entry(allowed_sid)}(A;;FA;;;{me})"
        return _Listener(name, sddl)

    def open_pipe(self, name: str, timeout: float) -> PipeClient:
        deadline = _now() + timeout
        while True:
            handle = libs().CreateFileW(
                name,
                PIPE_CLIENT_ACCESS,
                0,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                None,
            )
            if handle and handle != INVALID_HANDLE:
                return _Client(handle)
            code = _last_error()
            left = deadline - _now()
            if code != ERROR_PIPE_BUSY or left <= 0:
                raise _fail("CreateFile on the pipe", code)
            libs().WaitNamedPipeW(name, max(1, int(left * 1000)))

    # Peer facts, read while the pipe client is impersonated.

    def token_facts(self) -> TokenFacts:
        token = wt.HANDLE()
        # Opened as the service itself: the impersonated client may not be allowed
        # to open its own token, and the service is the one reading it.
        _check(
            libs().OpenThreadToken(
                libs().GetCurrentThread(), TOKEN_QUERY, True, ctypes.byref(token)
            ),
            "OpenThreadToken",
        )
        with _handle(token, "OpenThreadToken") as opened:
            user = ctypes.cast(
                _token_info(opened, TOKEN_USER), ctypes.POINTER(SID_AND_ATTRIBUTES)
            )[0]
            elevated = bool(
                ctypes.cast(
                    _token_info(opened, TOKEN_ELEVATION), ctypes.POINTER(wt.DWORD)
                )[0]
            )
            label = ctypes.cast(
                _token_info(opened, TOKEN_INTEGRITY), ctypes.POINTER(SID_AND_ATTRIBUTES)
            )[0]
            count = ctypes.cast(
                libs().GetSidSubAuthorityCount(label.Sid),
                ctypes.POINTER(ctypes.c_ubyte),
            )[0]
            rid = ctypes.cast(
                libs().GetSidSubAuthority(label.Sid, count - 1),
                ctypes.POINTER(wt.DWORD),
            )[0]
            return TokenFacts(_sid_string(user.Sid), elevated, int(rid))

    def process_facts(self, pid: int) -> ProcessFacts:
        handle = libs().OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
        )
        with _handle(handle, "OpenProcess") as process:
            machine, native = wt.USHORT(0), wt.USHORT(0)
            _check(
                libs().IsWow64Process2(
                    process, ctypes.byref(machine), ctypes.byref(native)
                ),
                "IsWow64Process2",
            )
            if machine.value != 0:
                raise OSError(0, "the client is not a native process")
            info = PROCESS_BASIC_INFORMATION()
            status = libs().NtQueryInformationProcess(
                process, 0, ctypes.byref(info), ctypes.sizeof(info), None
            )
            if status != 0 or not info.PebBaseAddress:
                raise OSError(0, "cannot query the process")

            def read_memory(address: int, size: int) -> bytes:
                buffer = ctypes.create_string_buffer(size)
                got = ctypes.c_size_t(0)
                _check(
                    libs().ReadProcessMemory(
                        process, address, buffer, size, ctypes.byref(got)
                    ),
                    "ReadProcessMemory",
                )
                return buffer.raw[: got.value]

            command, names = winproc.read_blocks(read_memory, int(info.PebBaseAddress))
            size = wt.DWORD(32768)
            image = ctypes.create_unicode_buffer(size.value)
            _check(
                libs().QueryFullProcessImageNameW(
                    process, 0, image, ctypes.byref(size)
                ),
                "QueryFullProcessImageName",
            )
            created = FILETIME()
            scratch = (FILETIME * 3)()
            _check(
                libs().GetProcessTimes(
                    process,
                    ctypes.byref(created),
                    ctypes.byref(scratch[0]),
                    ctypes.byref(scratch[1]),
                    ctypes.byref(scratch[2]),
                ),
                "GetProcessTimes",
            )
            return ProcessFacts(
                pid=pid,
                ppid=int(info.InheritedFromUniqueProcessId or 0),
                created=_filetime(created),
                image_path=image.value,
                command_line=command,
                env_names=names,
            )

    # The backend program.

    def signer_facts(self, path: str) -> SignerFacts:
        file_info = WINTRUST_FILE_INFO(
            ctypes.sizeof(WINTRUST_FILE_INFO), path, None, None
        )
        data = WINTRUST_DATA()
        data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        data.dwUIChoice = WTD_UI_NONE
        data.fdwRevocationChecks = WTD_REVOKE_NONE
        data.dwUnionChoice = WTD_CHOICE_FILE
        data.pFile = ctypes.pointer(file_info)
        data.dwStateAction = WTD_STATEACTION_VERIFY
        data.dwProvFlags = WTD_REVOCATION_CHECK_NONE
        action = GUID(
            WINTRUST_ACTION_GENERIC_VERIFY_V2[0],
            WINTRUST_ACTION_GENERIC_VERIFY_V2[1],
            WINTRUST_ACTION_GENERIC_VERIFY_V2[2],
            (ctypes.c_ubyte * 8)(*WINTRUST_ACTION_GENERIC_VERIFY_V2[3]),
        )
        result = libs().WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data))
        try:
            subject, key, identity_ekus, root_key = self._signer_of(data)
            return SignerFacts(
                trusted=result == 0,
                subject=subject,
                key_sha256=key,
                identity_ekus=identity_ekus,
                root_key_sha256=root_key,
            )
        finally:
            data.dwStateAction = WTD_STATEACTION_CLOSE
            libs().WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data))

    @staticmethod
    def _key_sha256(info: CERT_INFO) -> str:
        """SHA-256 hex digest of the DER SubjectPublicKeyInfo in *info*."""
        encoded = ctypes.c_void_p()
        size = wt.DWORD(0)
        _check(
            libs().CryptEncodeObjectEx(
                X509_ASN_ENCODING,
                X509_PUBLIC_KEY_INFO,
                ctypes.byref(info.SubjectPublicKeyInfo),
                CRYPT_ENCODE_ALLOC_FLAG,
                None,
                ctypes.byref(encoded),
                ctypes.byref(size),
            ),
            "CryptEncodeObjectEx",
        )
        try:
            der = ctypes.string_at(encoded.value or 0, size.value)
        finally:
            libs().LocalFree(encoded)
        return hashlib.sha256(der).hexdigest()

    @staticmethod
    def _identity_ekus(cert: CERT_CONTEXT) -> "FrozenSet[str]":
        """Identity-validation EKU OIDs from the leaf certificate.

        Returns only OIDs under ``MS_IDENTITY_OID_PREFIX``, excluding the
        generic marker ``MS_IDENTITY_GENERIC_MARKER``. A failed read gives
        an empty set (fail closed).
        """
        # The call writes the OID strings after the structure in the caller's
        # buffer, so it is asked for the size first and then read into that size.
        needed = wt.DWORD(0)
        flag = CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG
        if not libs().CertGetEnhancedKeyUsage(
            ctypes.byref(cert), flag, None, ctypes.byref(needed)
        ) or needed.value < ctypes.sizeof(CERT_ENHKEY_USAGE):
            return frozenset()
        buffer = ctypes.create_string_buffer(needed.value)
        usage = ctypes.cast(buffer, ctypes.POINTER(CERT_ENHKEY_USAGE))[0]
        if (
            not libs().CertGetEnhancedKeyUsage(
                ctypes.byref(cert), flag, ctypes.byref(usage), ctypes.byref(needed)
            )
            or usage.cUsageIdentifier == 0
        ):
            return frozenset()
        ids: Set[str] = set()
        for i in range(usage.cUsageIdentifier):
            oid = usage.rgpszUsageIdentifier[i]
            if oid and isinstance(oid, bytes):
                decoded = oid.decode("ascii", errors="replace")
                if (
                    decoded.startswith(MS_IDENTITY_OID_PREFIX)
                    and decoded != MS_IDENTITY_GENERIC_MARKER
                ):
                    ids.add(decoded)
        return frozenset(ids)

    @staticmethod
    def _name_str(info: CERT_INFO) -> str:
        """The subject string from a certificate info block."""
        encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
        flags = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG
        needed = libs().CertNameToStrW(
            encoding, ctypes.byref(info.Subject), flags, None, 0
        )
        text = ctypes.create_unicode_buffer(needed)
        libs().CertNameToStrW(encoding, ctypes.byref(info.Subject), flags, text, needed)
        return text.value

    @classmethod
    def _signer_of(cls, data: WINTRUST_DATA) -> "tuple[str, str, FrozenSet[str], str]":
        """(subject, leaf_key_sha256, identity_ekus, root_key_sha256).

        Returns empty values when the chain cannot be read (fail closed).
        """
        provider = libs().WTHelperProvDataFromStateData(data.hWVTStateData)
        if not provider:
            return "", "", frozenset(), ""
        signer = libs().WTHelperGetProvSignerFromChain(provider, 0, False, 0)
        if not signer:
            return "", "", frozenset(), ""
        count = ctypes.cast(signer, ctypes.POINTER(CRYPT_PROVIDER_SGNR))[0].csCertChain
        leaf_cert = cls._chain_cert(signer, 0) if count >= 1 else None
        # The chain runs from the signer to the root; the root is its last entry.
        root_cert = cls._chain_cert(signer, count - 1) if count >= 2 else None
        if leaf_cert is None or root_cert is None:
            return "", "", frozenset(), ""
        leaf_info = leaf_cert.pCertInfo[0]
        subject = cls._name_str(leaf_info)
        leaf_key = cls._key_sha256(leaf_info)
        identity_ekus = cls._identity_ekus(leaf_cert)
        root_key = cls._key_sha256(root_cert.pCertInfo[0])
        return subject, leaf_key, identity_ekus, root_key

    @staticmethod
    def _chain_cert(signer: Any, index: int) -> Optional[CERT_CONTEXT]:
        """The certificate at index in the signer's chain, or None if absent."""
        entry = libs().WTHelperGetProvCertFromChain(signer, index)
        if not entry:
            return None
        cert = ctypes.cast(entry, ctypes.POINTER(CRYPT_PROVIDER_CERT))[0].pCert
        if not cert or not cert[0].pCertInfo:
            return None
        context: CERT_CONTEXT = cert[0]
        return context

    @contextlib.contextmanager
    def open_locked(self, path: str) -> Iterator[None]:
        # Shared for reading only: a write or a delete fails with a sharing violation.
        handle = libs().CreateFileW(
            path, GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, 0x80, None
        )
        with _handle(handle, "CreateFile for the program"):
            yield

    # Service control and hardening.

    def run_service(self, name: str, main: Callable[[Callable[[], bool]], int]) -> int:
        return _ServiceHost(name, main).dispatch()

    def _scm(self, access: int) -> Any:
        handle = libs().OpenSCManagerW(None, None, access)
        if not handle:
            raise _fail("OpenSCManager")
        return handle

    def install_service(self, name: str, command: str, account: str) -> None:
        manager = self._scm(SC_MANAGER_CREATE_SERVICE)
        try:
            service = libs().CreateServiceW(
                manager,
                name,
                name,
                SERVICE_START | SERVICE_QUERY_STATUS | DELETE,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                command,
                None,
                None,
                None,
                account,
                None,
            )
            if not service:
                raise _fail("CreateService")
            libs().CloseServiceHandle(service)
        finally:
            libs().CloseServiceHandle(manager)

    def _open_service(self, name: str, access: int) -> Optional[Any]:
        manager = self._scm(SC_MANAGER_CONNECT)
        try:
            service = libs().OpenServiceW(manager, name, access)
            if not service:
                if _last_error() == ERROR_SERVICE_DOES_NOT_EXIST:
                    return None
                raise _fail("OpenService")
            return service
        finally:
            libs().CloseServiceHandle(manager)

    def start_service(self, name: str) -> None:
        service = self._open_service(name, SERVICE_START)
        if service is None:
            raise OSError(ERROR_SERVICE_DOES_NOT_EXIST, "no such service")
        try:
            _check(libs().StartServiceW(service, 0, None), "StartService")
        finally:
            libs().CloseServiceHandle(service)

    def service_state(self, name: str) -> str:
        service = self._open_service(name, SERVICE_QUERY_STATUS)
        if service is None:
            return "absent"
        try:
            status = SERVICE_STATUS()
            _check(
                libs().QueryServiceStatus(service, ctypes.byref(status)),
                "QueryServiceStatus",
            )
            return SERVICE_STATE_NAMES.get(int(status.dwCurrentState), "pending")
        finally:
            libs().CloseServiceHandle(service)

    def service_exists(self, name: str) -> bool:
        return self.service_state(name) != "absent"

    def remove_service(self, name: str) -> None:
        service = self._open_service(name, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)
        if service is None:
            return
        try:
            status = SERVICE_STATUS()
            libs().ControlService(service, SERVICE_CONTROL_STOP, ctypes.byref(status))
            for _ in range(100):
                libs().QueryServiceStatus(service, ctypes.byref(status))
                if status.dwCurrentState == SERVICE_STOPPED:
                    break
                threading.Event().wait(0.1)
            _check(libs().DeleteService(service), "DeleteService")
        finally:
            libs().CloseServiceHandle(service)

    def secure_folder(
        self, path: str, writers: Sequence[str], readers: Sequence[str]
    ) -> None:
        os.makedirs(path, exist_ok=True)
        sddl = "D:P" + "".join(f"(A;OICI;FA;;;{sid})" for sid in writers)
        sddl += "".join(f"(A;OICI;0x1200a9;;;{sid})" for sid in readers)
        descriptor, dacl = _sddl_to_dacl(sddl)
        try:
            code = libs().SetNamedSecurityInfoW(
                path,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl,
                None,
            )
            if code:
                raise _fail("SetNamedSecurityInfo", int(code))
        finally:
            libs().LocalFree(descriptor)

    def harden_process(self, allowed_sids: Sequence[str]) -> None:
        sddl = "D:P" + "".join(
            f"(A;;0x{PROCESS_ALL_ACCESS:x};;;{sid})" for sid in allowed_sids
        )
        descriptor, dacl = _sddl_to_dacl(sddl)
        try:
            code = libs().SetSecurityInfo(
                libs().GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl,
                None,
            )
            if code:
                raise _fail("SetSecurityInfo on the process", int(code))
        finally:
            libs().LocalFree(descriptor)
        self._no_crash_dumps()

    def _no_crash_dumps(self) -> None:
        """No error box and no report: an unhandled fault ends the process quietly.

        A filter that returns "handled" keeps the fault from reaching the error
        reporting service, which is what writes a dump. W9 measures that none lands.
        """
        libs().SetErrorMode(
            SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
        )
        functype = getattr(ctypes, "WINFUNCTYPE")
        filter_type = functype(ctypes.c_long, ctypes.c_void_p)
        quiet = filter_type(lambda info: EXCEPTION_EXECUTE_HANDLER)
        # Kept alive for the life of the process.
        self._quiet = quiet
        libs().SetUnhandledExceptionFilter(ctypes.cast(quiet, ctypes.c_void_p))
        try:
            crt = _dll("ucrtbase")
            # Abort neither writes a message nor calls the error reporter.
            crt._set_abort_behavior(0, 0x1 | 0x2)
        except OSError as exc:
            raise BrokerError(f"cannot turn off crash reports: {exc}") from None
