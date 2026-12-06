"""The pure parts of the Windows layer: service SID, command lines, parameter blocks, trust walk."""

import struct
from typing import Dict

import pytest

from keysteward import winproc
from keysteward.errors import BrokerError
from keysteward.trust import check_trusted_path_windows
from keysteward.winapi import (
    SID_SYSTEM,
    SID_TRUSTED_INSTALLER,
    service_sid,
)
from winfakes import EVERYONE_SID, OTHER_SID, USER_SID, USERS_SID, FakeWin32


def test_the_service_sid_matches_a_published_value():
    # The OS installer's service is a documented SID derived the same way.
    assert service_sid("TrustedInstaller") == SID_TRUSTED_INSTALLER
    assert service_sid("keysteward") != SID_TRUSTED_INSTALLER
    assert service_sid("KEYSTEWARD") == service_sid("keysteward")


# ---------------------------- command lines ---------------------------------


@pytest.mark.parametrize(
    "text, expected",
    [
        ('"a b c" d e', ("a b c", "d", "e")),
        ('"ab\\"c" "\\\\" d', ('ab"c', "\\", "d")),
        ('a\\\\\\b d"e f"g h', ("a\\\\\\b", "de fg", "h")),
        ('a\\\\\\"b c d', ('a\\"b', "c", "d")),
        ('a\\\\\\\\"b c" d e', ("a\\\\b c", "d", "e")),
        (r'"C:\Program Files\x\python.exe" -I C:\t\tool.py', None),
        ("", ()),
        ("   ", ()),
    ],
)
def test_split_command_line_follows_the_documented_rules(text, expected):
    got = winproc.split_command_line(text)
    if expected is not None and expected != ():
        # The documented examples are arguments; the first token is the program.
        got = winproc.split_command_line("prog " + text)
        assert got[0] == "prog"
        got = got[1:]
    if expected is None:
        assert got == (r"C:\Program Files\x\python.exe", "-I", r"C:\t\tool.py")
    else:
        assert got == expected


# ----------------------------- the environment ------------------------------


def block(*entries: str) -> bytes:
    return ("".join(entry + "\0" for entry in entries) + "\0").encode("utf-16-le")


def test_environment_names_are_upper_cased_and_values_never_returned():
    names = winproc.parse_environment(
        block("Path=C:\\x", "pythonpath=SECRETISH", "=C:=C:\\")
    )
    assert names == frozenset({"PATH", "PYTHONPATH"})
    assert not any("SECRETISH" in n for n in names)


@pytest.mark.parametrize(
    "raw",
    [
        b"A\0=\0x\0",  # odd length
        "A=1\0".encode("utf-16-le"),  # no terminating empty string
        b"\x00\xd8\x00\x00\x00\x00\x00\x00",  # a lone surrogate
    ],
    ids=["odd", "unterminated", "bad-text"],
)
def test_a_malformed_environment_is_refused(raw):
    with pytest.raises(winproc.BlockError):
        winproc.parse_environment(raw)


def test_too_many_environment_strings_are_refused():
    many = block(*[f"V{i}=1" for i in range(winproc.MAX_ENVIRONMENT_STRINGS + 1)])
    with pytest.raises(winproc.BlockError, match="too many strings"):
        winproc.parse_environment(many)


# ------------------------- the process parameter blocks ---------------------

PEB = 0x1000
PARAMS = 0x20000
CMD = 0x40000
ENV = 0x80000


class Memory:
    """A client's address space: read only inside regions that were written."""

    def __init__(self) -> None:
        self.regions: Dict[int, bytes] = {}

    def put(self, address: int, data: bytes) -> None:
        self.regions[address] = data

    def read(self, address: int, size: int) -> bytes:
        for start, data in self.regions.items():
            if start <= address and address + size <= start + len(data):
                return data[address - start : address - start + size]
        raise OSError(299, "partial read")


def memory(
    command: str = '"C:\\t\\tool.exe" go',
    env: bytes = b"",
    *,
    cmd_len=None,
    cmd_max=None,
    env_size=None,
    cmd_at=CMD,
    env_at=ENV,
    params=PARAMS,
) -> Memory:
    mem = Memory()
    raw_cmd = command.encode("utf-16-le")
    env = env or block("PATH=C:\\x")
    mem.put(PEB + winproc.PEB_PROCESS_PARAMETERS, struct.pack("<Q", params))
    header = struct.pack(
        "<HHxxxxQ",
        len(raw_cmd) if cmd_len is None else cmd_len,
        len(raw_cmd) if cmd_max is None else cmd_max,
        cmd_at,
    )
    mem.put(params + winproc.PARAMS_COMMAND_LINE, header)
    mem.put(params + winproc.PARAMS_ENVIRONMENT, struct.pack("<Q", env_at))
    mem.put(
        params + winproc.PARAMS_ENVIRONMENT_SIZE,
        struct.pack("<Q", len(env) if env_size is None else env_size),
    )
    mem.put(cmd_at, raw_cmd)
    mem.put(env_at, env)
    return mem


def test_a_well_formed_process_reads_back():
    mem = memory(env=block("PYTHONPATH=x", "OTHER=1"))
    command, names = winproc.read_blocks(mem.read, PEB)
    assert command == '"C:\\t\\tool.exe" go'
    assert names == frozenset({"PYTHONPATH", "OTHER"})


def test_a_read_in_many_chunks_still_parses():
    big = block(*[f"V{i}={'x' * 100}" for i in range(200)])
    assert len(big) > winproc.CHUNK_BYTES * 2
    command, names = winproc.read_blocks(memory(env=big).read, PEB)
    assert "V199" in names


HOSTILE = [
    ("length past its maximum", dict(cmd_len=40, cmd_max=20), "out of bounds"),
    ("odd command line length", dict(cmd_len=7, cmd_max=8), "out of bounds"),
    (
        "oversize environment",
        dict(env_size=winproc.MAX_ENVIRONMENT_BYTES + 2),
        "out of bounds",
    ),
    ("tiny environment", dict(env_size=2), "out of bounds"),
    ("odd environment size", dict(env_size=5), "out of bounds"),
    ("a kernel address", dict(env_at=0xFFFF_8000_0000_0000), "not a user address"),
    ("a null parameter block", dict(params=0), "not a user address"),
    ("overlapping blocks", dict(env_at=CMD + 4), "overlap"),
    (
        "truncated environment",
        dict(env=block("A=1"), env_size=len(block("A=1")) + 64),
        "cannot read",
    ),
]


@pytest.mark.parametrize(
    "kwargs, reason", [h[1:] for h in HOSTILE], ids=[h[0] for h in HOSTILE]
)
def test_a_hostile_block_is_refused_with_its_reason(kwargs, reason):
    mem = memory(**kwargs)
    with pytest.raises(winproc.BlockError, match=reason):
        winproc.read_blocks(mem.read, PEB)


def test_an_unterminated_environment_is_refused():
    mem = memory(env="A=1\0".encode("utf-16-le"))
    with pytest.raises(winproc.BlockError, match="not terminated"):
        winproc.read_blocks(mem.read, PEB)


def test_a_short_chunk_is_a_truncation():
    mem = memory()

    def short(address, size):
        return mem.read(address, size)[:-1]

    with pytest.raises(winproc.BlockError, match="truncated"):
        winproc.read_blocks(short, PEB)


# ------------------------------- the trust walk -----------------------------


def test_a_path_writable_only_by_trusted_principals_is_trusted():
    win = FakeWin32()
    assert check_trusted_path_windows(r"C:\Python\python.exe", win, "interpreter") == (
        r"C:\Python\python.exe"
    )


@pytest.mark.parametrize("who", [USER_SID, USERS_SID, EVERYONE_SID, OTHER_SID])
def test_an_ancestor_writable_by_anyone_else_is_refused_naming_it(who):
    win = FakeWin32()
    win.writers[r"C:\Python"] = frozenset({SID_SYSTEM, who})
    with pytest.raises(BrokerError, match=r"C:\\Python can be changed by .*" + who):
        check_trusted_path_windows(r"C:\Python\python.exe", win, "interpreter")


def test_the_allowed_user_is_trusted_only_when_named():
    win = FakeWin32()
    win.writers[r"C:\Users\u\tool.exe"] = frozenset({USER_SID, SID_SYSTEM})
    with pytest.raises(BrokerError, match="can be changed by"):
        check_trusted_path_windows(r"C:\Users\u\tool.exe", win, "tool")
    path = r"C:\Users\u\tool.exe"
    assert (
        check_trusted_path_windows(path, win, "tool", extra_trusted=(USER_SID,)) == path
    )


def test_a_link_is_resolved_before_the_walk():
    win = FakeWin32()
    win.links[r"C:\link\tool.exe"] = r"C:\Real\tool.exe"
    win.writers[r"C:\link"] = frozenset({USER_SID})
    assert (
        check_trusted_path_windows(r"C:\link\tool.exe", win, "tool")
        == r"C:\Real\tool.exe"
    )


def test_the_walk_reaches_the_drive_root():
    win = FakeWin32()
    win.writers["C:\\"] = frozenset({EVERYONE_SID})
    with pytest.raises(BrokerError, match=r"C:\\ can be changed"):
        check_trusted_path_windows(r"C:\a\b\c.exe", win, "tool")


def test_a_folder_above_the_file_that_others_may_only_add_to_is_trusted():
    """Adding an entry to an ancestor cannot swap the file below it."""
    win = FakeWin32()
    win.create_only[r"C:\Program Files"] = frozenset({USERS_SID})
    path = r"C:\Program Files\tool\tool.exe"
    assert check_trusted_path_windows(path, win, "tool") == path


def test_the_same_add_only_right_on_the_object_itself_is_refused():
    win = FakeWin32()
    win.create_only[r"C:\Program Files\tool"] = frozenset({USERS_SID})
    with pytest.raises(BrokerError, match="can be changed by"):
        check_trusted_path_windows(r"C:\Program Files\tool", win, "package folder")


def test_a_walk_that_ends_at_a_missing_entry_checks_its_nearest_folder_as_the_object(
    tmp_path,
):
    from keysteward.service_windows import check_code_paths

    win = FakeWin32()
    # C:\Python\Lib\missing does not exist: anyone who can add to C:\Python\Lib could create it.
    present = {r"C:\Python", r"C:\Python\Lib"}
    win.create_only[r"C:\Python\Lib"] = frozenset({USERS_SID})
    with pytest.raises(BrokerError, match="a search-path entry"):
        check_code_paths(
            win,
            r"C:\Python\python.exe",
            [r"C:\Python\Lib\missing"],
            r"C:\Python\pkg",
            r"C:\ProgramData\keysteward",
            exists=lambda p: p in present or p.endswith(".exe"),
        )
