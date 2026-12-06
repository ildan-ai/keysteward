"""Reading another process's parameter blocks, with every length bounded first.

The command line and the environment of a client live in memory the client
controls. Every length, count and pointer read from them is checked before use,
reads are fixed-size chunks, and anything that does not parse is a refusal. The
reading code is pinned to the layout of a native 64-bit process (x64 and ARM64
share it) on the Windows builds the measurements ran on."""

from __future__ import annotations

import struct
from typing import Callable, FrozenSet, List, Tuple

# Offsets in the 64-bit process environment block and its parameter block.
PEB_PROCESS_PARAMETERS = 0x20
PARAMS_COMMAND_LINE = 0x70
PARAMS_ENVIRONMENT = 0x80
PARAMS_ENVIRONMENT_SIZE = 0x3F0

CHUNK_BYTES = 4096
MAX_ENVIRONMENT_BYTES = 262144
MAX_ENVIRONMENT_STRINGS = 4096
USER_ADDRESS_LIMIT = 0x0000_8000_0000_0000


class BlockError(OSError):
    """A parameter block that cannot be read or does not parse."""


ReadMemory = Callable[[int, int], bytes]


def _pointer(value: int, what: str) -> int:
    if not 0 < value < USER_ADDRESS_LIMIT:
        raise BlockError(f"{what} is not a user address")
    return value


def _read_exact(read: ReadMemory, address: int, size: int, what: str) -> bytes:
    """`size` bytes in fixed chunks, each exactly as long as asked."""
    parts: List[bytes] = []
    done = 0
    while done < size:
        want = min(CHUNK_BYTES, size - done)
        try:
            chunk = read(address + done, want)
        except OSError as exc:
            raise BlockError(f"cannot read {what}") from exc
        if len(chunk) != want:
            raise BlockError(f"{what} was truncated")
        parts.append(chunk)
        done += want
    return b"".join(parts)


def _utf16(raw: bytes, what: str) -> str:
    try:
        return raw.decode("utf-16-le")
    except UnicodeDecodeError:
        raise BlockError(f"{what} is not valid text") from None


def parse_environment(block: bytes) -> FrozenSet[str]:
    """The upper-cased variable names of a UTF-16 environment block; never a value.

    The block is NUL-terminated strings ending with an empty string. An odd
    length, a block that is not terminated, invalid text or too many strings is
    refused.
    """
    if len(block) % 2 or not block.endswith(b"\0\0\0\0"):
        raise BlockError("the environment block is not terminated")
    text = _utf16(block, "the environment block")
    names: List[str] = []
    strings = 0
    for entry in text.split("\0"):
        if entry == "":
            continue
        strings += 1
        if strings > MAX_ENVIRONMENT_STRINGS:
            raise BlockError("the environment block has too many strings")
        name, separator, _ = entry.partition("=")
        # A leading "=" entry (such as the per-drive folders) has no name.
        if name and separator:
            names.append(name.upper())
    return frozenset(names)


def read_blocks(read: ReadMemory, peb: int) -> Tuple[str, FrozenSet[str]]:
    """(command line, environment variable names) of the process with this block address."""
    parameters = _pointer(
        struct.unpack(
            "<Q", _read_exact(read, peb + PEB_PROCESS_PARAMETERS, 8, "the PEB")
        )[0],
        "the parameter block",
    )
    length, maximum, buffer = struct.unpack(
        "<HHxxxxQ",
        _read_exact(read, parameters + PARAMS_COMMAND_LINE, 16, "the command line"),
    )
    (environment,) = struct.unpack(
        "<Q", _read_exact(read, parameters + PARAMS_ENVIRONMENT, 8, "the environment")
    )
    (env_size,) = struct.unpack(
        "<Q",
        _read_exact(
            read, parameters + PARAMS_ENVIRONMENT_SIZE, 8, "the environment size"
        ),
    )
    # A UNICODE_STRING length is 16 bits, so it is bounded by its own width.
    if length % 2 or length > maximum:
        raise BlockError("the command line length is out of bounds")
    if env_size % 2 or not 4 <= env_size <= MAX_ENVIRONMENT_BYTES:
        raise BlockError("the environment size is out of bounds")
    _pointer(buffer, "the command line")
    _pointer(environment, "the environment")
    if buffer < environment + env_size and environment < buffer + length:
        raise BlockError("the command line and the environment overlap")
    command = _utf16(
        _read_exact(read, buffer, length, "the command line"), "the command line"
    )
    names = parse_environment(
        _read_exact(read, environment, env_size, "the environment")
    )
    return command, names


def split_command_line(text: str) -> Tuple[str, ...]:
    """The argument vector of a command line, by the rules of `CommandLineToArgvW`."""
    args: List[str] = []
    i, n = 0, len(text)
    # The program name: quoted up to the next quote, else up to white space.
    while i < n and text[i] in " \t":
        i += 1
    if i < n:
        if text[i] == '"':
            end = text.find('"', i + 1)
            end = n if end < 0 else end
            args.append(text[i + 1 : end])
            i = min(end + 1, n)
        else:
            start = i
            while i < n and text[i] not in " \t":
                i += 1
            args.append(text[start:i])
    while True:
        while i < n and text[i] in " \t":
            i += 1
        if i >= n:
            return tuple(args)
        current: List[str] = []
        quoted = False
        while i < n and (quoted or text[i] not in " \t"):
            slashes = 0
            while i < n and text[i] == "\\":
                slashes += 1
                i += 1
            if i < n and text[i] == '"':
                current.append("\\" * (slashes // 2))
                if slashes % 2:
                    current.append('"')
                else:
                    quoted = not quoted
                i += 1
            else:
                current.append("\\" * slashes)
                if slashes == 0:
                    current.append(text[i])
                    i += 1
        args.append("".join(current))
