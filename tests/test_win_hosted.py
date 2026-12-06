"""The Win32 seam on a real Windows machine: what only the hosted runner can show.

These run on `windows-latest` and are skipped everywhere else. They prove the
`ctypes` calls do what the fakes assume: the pipe is a first instance, the access
list reads back, impersonation works and reverts, the process blocks of a real
process parse, a held file refuses a writer. They are not the measurements W1, W4,
W11, W12 and W14, which need a real machine with a person and a second account.
"""

import os
import re
import subprocess
import sys
import threading
import uuid

import pytest

from keysteward import winproc
from keysteward.errors import BrokerError
from keysteward.trust import check_trusted_path_windows
from keysteward.winapi import (
    PIPE_PREFIX,
    SID_ADMINISTRATORS,
    SID_SYSTEM,
    service_sid,
)

pytestmark = [
    pytest.mark.windows_only,
    pytest.mark.skipif(
        sys.platform != "win32", reason="needs the Windows kernel interfaces"
    ),
]

SID = re.compile(r"S-1-[0-9]+(-[0-9]+)+")


@pytest.fixture(scope="module")
def win():
    from keysteward.winapi_ctypes import RealWin32

    return RealWin32()


def pipe_name() -> str:
    return PIPE_PREFIX + "keysteward-test-" + uuid.uuid4().hex[:12]


# ------------------------------ identity and files ---------------------------


def test_the_process_user_is_an_account_sid(win):
    assert SID.fullmatch(win.process_user_sid())


def test_a_privilege_every_process_holds_is_found_and_a_made_up_one_is_an_error(win):
    assert win.has_privilege("SeChangeNotifyPrivilege") is True
    with pytest.raises(OSError):
        win.has_privilege("SeNoSuchPrivilege")


def test_the_system_folder_is_changeable_only_by_trusted_principals(win):
    path = os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe")
    assert check_trusted_path_windows(path, win, "cmd") == win.realpath(path)


def test_a_world_writable_folder_is_refused_and_names_who(win, tmp_path):
    target = tmp_path / "open"
    target.mkdir()
    subprocess.run(
        ["icacls", str(target), "/grant", "*S-1-1-0:(OI)(CI)F"],
        check=True,
        capture_output=True,
    )
    with pytest.raises(BrokerError, match="can be changed by"):
        check_trusted_path_windows(str(target), win, "folder")


def test_secure_folder_leaves_the_named_writers_and_the_owner_and_no_one_else(
    win, tmp_path
):
    folder = tmp_path / "state"
    me = win.process_user_sid()
    win.secure_folder(str(folder), [me, SID_SYSTEM, SID_ADMINISTRATORS], ["S-1-1-0"])
    writers = win.write_principals(str(folder))
    assert "S-1-1-0" not in writers
    assert writers <= {me, SID_SYSTEM, SID_ADMINISTRATORS}


def test_a_held_file_refuses_a_writer_and_a_delete_until_it_is_released(win, tmp_path):
    target = tmp_path / "held.exe"
    target.write_bytes(b"MZ")
    with win.open_locked(str(target)):
        with pytest.raises(PermissionError):
            open(target, "ab").close()
        with pytest.raises(PermissionError):
            os.remove(target)
        assert open(target, "rb").read() == b"MZ"
    os.remove(target)


def test_a_file_with_no_signature_is_not_trusted(win, tmp_path):
    target = tmp_path / "plain.exe"
    target.write_bytes(b"MZ not a program")
    facts = win.signer_facts(str(target))
    assert facts.trusted is False


def test_an_unsigned_file_has_empty_identity_and_root_key(win, tmp_path):
    """An unsigned file gives empty identity EKUs and root key (fail closed)."""
    target = tmp_path / "unsigned.exe"
    target.write_bytes(b"MZ not a program")
    facts = win.signer_facts(str(target))
    assert facts.identity_ekus == frozenset()
    assert facts.root_key_sha256 == ""


def test_a_signed_file_gives_a_leaf_and_a_distinct_root_key(win):
    """Positive control for the chain reading: a file with an embedded signature."""
    candidates = [
        sys.executable,
        os.path.expandvars(r"%ProgramFiles%\PowerShell\7\pwsh.exe"),
        os.path.expandvars(r"%ProgramFiles%\Git\cmd\git.exe"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            facts = win.signer_facts(path)
            if facts.trusted:
                break
    else:
        pytest.skip("no file with an embedded signature on this runner")
    assert re.fullmatch(r"[0-9a-f]{64}", facts.key_sha256)
    assert re.fullmatch(r"[0-9a-f]{64}", facts.root_key_sha256)
    assert facts.root_key_sha256 != facts.key_sha256


# ----------------------------- the process blocks (W3) -----------------------


def test_this_process_reads_back_as_itself(win):
    facts = win.process_facts(os.getpid())
    assert os.path.normcase(facts.image_path) == os.path.normcase(sys.executable)
    assert facts.created > 0 and facts.ppid > 0
    assert "PATH" in facts.env_names
    arguments = winproc.split_command_line(facts.command_line)
    assert os.path.normcase(arguments[0]).endswith(("python.exe", "pytest.exe"))


def test_a_child_with_a_known_environment_and_command_line_reads_back(win):
    # The child says it is running before its blocks are read: a process read
    # while it is still being set up can fail with a partial copy.
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import time; print('ready', flush=True); time.sleep(30)",
            "marker-arg",
        ],
        env={**os.environ, "KEYSTEWARD_TEST_NAME": "value-never-read"},
        stdout=subprocess.PIPE,
    )
    try:
        assert child.stdout is not None
        assert child.stdout.readline().strip() == b"ready"
        facts = win.process_facts(child.pid)
        assert "KEYSTEWARD_TEST_NAME" in facts.env_names
        assert "marker-arg" in winproc.split_command_line(facts.command_line)
        assert facts.ppid == os.getpid()
        assert "value-never-read" not in repr(facts)
    finally:
        child.kill()


def test_a_process_that_does_not_exist_is_an_error(win):
    with pytest.raises(OSError):
        win.process_facts(0x7FFFFFF0)


# ----------------------------- the pipe (W2, W5) ----------------------------


def serve_one(listener, handler):
    result = {}

    def run():
        conn = None
        for _ in range(100):
            conn = listener.accept(0.1)
            if conn is not None:
                break
        result["conn"] = conn
        if conn is not None:
            try:
                handler(conn, result)
            finally:
                conn.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, result


def test_the_first_instance_cannot_be_taken_twice(win):
    name = pipe_name()
    first = win.create_pipe(name, win.process_user_sid())
    try:
        with pytest.raises(OSError):
            win.create_pipe(name, win.process_user_sid())
    finally:
        first.close()


def test_a_request_round_trips_and_the_client_sees_the_service_as_the_owner(win):
    name = pipe_name()
    me = win.process_user_sid()
    listener = win.create_pipe(name, me)

    def handler(conn, result):
        result["data"] = conn.read(64, 5)
        conn.write(b"pong\n", 5)

    thread, result = serve_one(listener, handler)
    try:
        client = win.open_pipe(name, 5)
        # In this test the creator is the test's own account.
        assert client.server_owner_sid() == me
        client.write(b"ping\n", 5)
        assert client.read(16, 5) == b"pong\n"
        client.close()
        thread.join(5)
        assert result["data"] == b"ping\n"
    finally:
        listener.close()


def test_the_client_end_is_the_client_pid_and_impersonation_reverts(win):
    name = pipe_name()
    me = win.process_user_sid()
    listener = win.create_pipe(name, me)
    seen = {}

    def handler(conn, result):
        conn.read(8, 5)
        seen["pid"] = conn.client_pid()
        conn.impersonate()
        try:
            seen["token"] = win.token_facts()
            seen["facts"] = win.process_facts(conn.client_pid())
        finally:
            conn.revert()
        conn.write(b"done\n", 5)

    thread, _ = serve_one(listener, handler)
    try:
        client = win.open_pipe(name, 5)
        client.write(b"hello\n", 5)
        assert client.read(8, 5) == b"done\n"
        client.close()
        thread.join(5)
    finally:
        listener.close()
    assert seen["pid"] == os.getpid()
    assert seen["token"].user_sid == me
    assert seen["facts"].pid == os.getpid()


def test_a_read_that_gets_nothing_times_out_and_the_pipe_still_works(win):
    name = pipe_name()
    listener = win.create_pipe(name, win.process_user_sid())

    def handler(conn, result):
        with pytest.raises(TimeoutError):
            conn.read(8, 0.3)
        conn.write(b"alive\n", 5)

    thread, _ = serve_one(listener, handler)
    try:
        client = win.open_pipe(name, 5)
        assert client.read(8, 5) == b"alive\n"
        client.close()
        thread.join(5)
    finally:
        listener.close()


def test_a_write_to_a_client_that_never_reads_is_cancelled_at_the_deadline(win):
    name = pipe_name()
    listener = win.create_pipe(name, win.process_user_sid())
    outcome = {}

    def handler(conn, result):
        try:
            conn.write(b"x" * (8 * 1024 * 1024), 0.5)
            outcome["raised"] = None
        except TimeoutError:
            outcome["raised"] = "timeout"

    thread, _ = serve_one(listener, handler)
    try:
        client = win.open_pipe(name, 5)
        thread.join(15)
        client.close()
    finally:
        listener.close()
    assert outcome["raised"] == "timeout"


def test_a_user_granted_only_the_client_entry_can_open_the_pipe(win):
    """The allowed user is not the pipe's owner, so the client entry alone must let it in."""
    from keysteward.winapi_ctypes import _Listener, client_pipe_entry

    name = pipe_name()
    me = win.process_user_sid()
    # No full-control entry: this process opens the pipe with only what the allowed
    # user gets (its owner rights add read-control and change-permissions, nothing more).
    listener = _Listener(
        name, f"O:{me}D:P{client_pipe_entry(me)}{listener_extra_entry(me)}"
    )

    def handler(conn, result):
        conn.write(b"open\n", 5)

    thread, _ = serve_one(listener, handler)
    try:
        client = win.open_pipe(name, 5)
        assert client.read(8, 5) == b"open\n"
        client.close()
        thread.join(5)
    finally:
        listener.close()


def test_a_client_entry_without_read_attributes_is_refused(win):
    """Control for the test above: the same pipe, less read-attributes, refuses the open."""
    from keysteward.winapi_ctypes import PIPE_CLIENT_ACCESS, _Listener

    name = pipe_name()
    me = win.process_user_sid()
    entry = f"(A;;0x{PIPE_CLIENT_ACCESS:x};;;{me})"
    listener = _Listener(name, f"O:{me}D:P{entry}{listener_extra_entry(me)}")
    try:
        with pytest.raises(PermissionError):
            win.open_pipe(name, 5)
    finally:
        listener.close()


def listener_extra_entry(sid):
    """What the listener needs beyond the client entry to make each next instance.

    The real service has these through its full-control entry. A new instance of an
    existing pipe asks for full read and write, so besides FILE_CREATE_PIPE_INSTANCE
    (0x4) it needs the extended-attribute rights (0x8, 0x10) and FILE_WRITE_ATTRIBUTES
    (0x100). None of them is read-attributes, so a client's open is still decided by
    the client entry alone.
    """
    return f"(A;;0x11c;;;{sid})"


def test_a_missing_pipe_is_an_error_not_a_hang(win):
    with pytest.raises(OSError):
        win.open_pipe(pipe_name(), 0.5)


# --------------------------- hardening and the service ------------------------


def test_hardening_runs_in_a_child_and_leaves_that_process_working(tmp_path):
    code = (
        "from keysteward.winapi_ctypes import RealWin32\n"
        "w = RealWin32()\n"
        "me = w.process_user_sid()\n"
        "w.harden_process([me, 'S-1-5-18'])\n"
        "print(w.process_user_sid() == me)\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", code], capture_output=True, text=True, check=False
    )
    assert result.stdout.strip() == "True", result.stderr[-300:]


def test_the_service_sid_matches_the_one_the_system_derives():
    result = subprocess.run(
        ["sc.exe", "showsid", "keysteward"], capture_output=True, text=True, check=False
    )
    found = re.search(r"SERVICE SID:\s+(S-1-5-80-[0-9-]+)", result.stdout)
    assert found, result.stdout
    assert found.group(1) == service_sid("keysteward")


def test_the_structures_have_the_sizes_the_operating_system_expects():
    import ctypes

    from keysteward import winapi_ctypes as w

    # Sizes on 64-bit Windows (x64 and ARM64 alike).
    assert ctypes.sizeof(w.OVERLAPPED) == 32
    assert ctypes.sizeof(w.SERVICE_STATUS) == 28
    assert ctypes.sizeof(w.WINTRUST_DATA) == 80
    assert ctypes.sizeof(w.WINTRUST_FILE_INFO) == 32
    assert ctypes.sizeof(w.PROCESS_BASIC_INFORMATION) == 48
    assert ctypes.sizeof(w.ACL_SIZE_INFORMATION) == 12
    assert ctypes.sizeof(w.ACE_HEADER) == 4
    assert ctypes.sizeof(w.ACCESS_ALLOWED_ACE) == 12
    assert ctypes.sizeof(w.LUID_AND_ATTRIBUTES) == 12
    assert ctypes.sizeof(w.FILETIME) == 8


def test_the_security_attributes_have_the_size_and_offset_the_system_expects():
    import ctypes

    from keysteward import winapi_ctypes as w

    assert ctypes.sizeof(w.SECURITY_ATTRIBUTES) == 24
    assert w.SECURITY_ATTRIBUTES.lpSecurityDescriptor.offset == 8


def test_a_failed_call_carries_the_windows_error_code_not_a_stale_one(win):
    # Opening a pipe that does not exist is ERROR_FILE_NOT_FOUND (2).
    with pytest.raises(OSError) as caught:
        win.open_pipe(pipe_name(), 0.2)
    assert caught.value.winerror == 2
