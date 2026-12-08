"""The macOS request path: a Mach service framed message by message.

On macOS the daemon serves a Mach service instead of a Unix socket and
judges each request by the audit token the kernel stamps on the message.
Importing this module loads no library; libraries load in Mach.__init__.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any, List, Optional, Sequence, Tuple, Union

from keysteward.errors import BrokerError

SERVICE_PREFIX = "com.ildan.keysteward."

# Message ids, one per shape.
MSG_HELLO, MSG_GET, MSG_REQUEST = 0x4B530001, 0x4B530002, 0x4B530003
MSG_ANSWER, MSG_CHUNK, MSG_END = 0x4B530004, 0x4B530005, 0x4B530006
NOTIFY_SEND_ONCE = 71  # sent by the kernel when a send-once right dies unused
MAX_INLINE_BODY = 64 * 1024  # inline body bytes, after the length prefix
SERVICE_QUEUE_LIMIT, STREAM_QUEUE_LIMIT, REPLY_SEND_MS = 16, 5, 500

# mach_msg return codes.
KR_SEND_INVALID_DEST, KR_SEND_TIMED_OUT = 0x10000003, 0x10000004
KR_RCV_TIMED_OUT, KR_RCV_TOO_LARGE = 0x10004003, 0x10004004
KR_RCV_HEADER_ERROR, KR_RCV_BODY_ERROR = 0x1000400B, 0x1000400C
# The special bits the kernel ORs into a header or body error: no room for a name
# or an address, or a kernel shortage. They say why; the base code says the port lives.
KR_RCV_ERROR_BITS = 0x3E00
# Not a kernel code: Mach.receive returns it for a message whose buffer could not be read.
KR_UNPARSEABLE = 0x4B530000

# Port right dispositions, as in <mach/message.h>.
RIGHT_RECEIVE, RIGHT_SEND, RIGHT_SEND_ONCE = 16, 17, 18  # received report
MOVE_SEND, MOVE_SEND_ONCE, COPY_SEND, MAKE_SEND, MAKE_SEND_ONCE = 17, 18, 19, 20, 21
ROUTE_CHECK_IN, ROUTE_REGISTER = "bootstrap_check_in", "bootstrap_register"

# Wire facts, private to this module.
SEND, RCV, SEND_TIMEOUT, RCV_TIMEOUT = 1, 2, 0x10, 0x100
TRAILER_AUDIT, COMPLEX, HEADER, AUDIT_TRAILER = 3 << 24, 0x80000000, 24, 52
RECEIVE_SIZE = 24 + 4 + 2 * 16 + 4 + MAX_INLINE_BODY + 56

_HEADER = "=IIIIIi"


def service_name(instance: str) -> str:
    """The service name for a socket path: a prefix plus a short hash."""
    digits = hashlib.sha256(instance.encode()).hexdigest()[:16]
    return SERVICE_PREFIX + digits


def message_consumed(kr: int) -> bool:
    """True when a receive result means the kernel took a message off the port and
    the port still works: too large (destroyed by the kernel), a header or body error
    (partly delivered), or a buffer that could not be read."""
    return kr in (KR_RCV_TOO_LARGE, KR_UNPARSEABLE) or (kr & ~KR_RCV_ERROR_BITS) in (
        KR_RCV_HEADER_ERROR,
        KR_RCV_BODY_ERROR,
    )


@dataclass
class Outgoing:
    """A message to send: header dispositions, descriptors and a body."""

    dest: int
    dest_right: int  # COPY_SEND, or MOVE_SEND_ONCE for a reply
    msg_id: int
    body: bytes = b""
    reply: int = 0
    reply_right: int = 0
    ports: Sequence[Tuple[int, int]] = ()
    ool: Sequence[Union[bytes, Tuple[int, int]]] = ()
    prefix: bool = True  # False sends the body with no length prefix


@dataclass
class Received:
    """A received message, with the audit token the kernel stamped on it."""

    msg_id: int
    reply: int
    reply_right: int
    descriptors: List[str]  # "port" / "ool" in order, "other" when unreadable
    ports: List[Tuple[int, int]]
    ool: List[Tuple[int, int]]
    inline: bytes
    token: Optional[Tuple[int, ...]]
    well_formed: bool
    _libc: Any = None
    _task: int = 0
    _buffer: Any = None
    _offsets: List[int] = field(default_factory=list)
    _ool_offsets: List[int] = field(default_factory=list)
    _done: bool = False

    def body(self) -> Optional[bytes]:
        """The length-prefixed inline body, or None when it is malformed."""
        data = self.inline
        if len(data) < 4:
            return None
        (length,) = struct.unpack_from("<I", data, 0)
        if length > len(data) - 4 or len(data) - 4 - length > 3:
            return None
        return data[4 : 4 + length]

    def take_reply(self) -> int:
        """Return the reply right name and forget it, so destroy leaves it."""
        name = self.reply
        if self._buffer is not None:
            struct.pack_into("=I", self._buffer, 8, 0)
            bits = struct.unpack_from("=I", self._buffer, 0)[0]
            struct.pack_into("=I", self._buffer, 0, bits & ~0xFF)
        self.reply = self.reply_right = 0
        return name

    def read_ool(self, index: int, limit: int) -> Optional[bytes]:
        """Copy one out-of-line region within a limit, then give the region back."""
        if self._libc is None or index < 0 or index >= len(self.ool):
            return None
        address, size = self.ool[index]
        if (address, size) == (0, 0):
            return None
        try:
            return self._copy_region(address, size) if size <= limit else None
        finally:
            # The region goes back on every path, an allocation failure included.
            if size > 0:
                self._libc.vm_deallocate(self._task, address, size)
            start = self._ool_offsets[index]
            struct.pack_into("=Q", self._buffer, start, 0)
            struct.pack_into("=I", self._buffer, start + 12, 0)
            self.ool[index] = (0, 0)

    def _copy_region(self, address: int, size: int) -> Optional[bytes]:
        """Copy a region into memory this process owns, or None when a page cannot be read.

        The sender controls what backs the region: a shared file mapping cut to zero
        raises a fatal signal on a plain read. mach_vm_read_overwrite returns an
        error code for the same page instead, so the process lives on.
        """
        if size == 0:
            return b""
        target = ctypes.create_string_buffer(size)
        copied = ctypes.c_uint64(0)
        kr = self._libc.mach_vm_read_overwrite(
            self._task, address, size, ctypes.addressof(target), ctypes.byref(copied)
        )
        if kr != 0 or copied.value != size:
            return None
        return target.raw

    def take_port(self, index: int) -> int:
        """Return one port descriptor's name and forget it, so destroy leaves it."""
        if self._buffer is None or index < 0 or index >= len(self.ports):
            return 0
        name, disposition = self.ports[index]
        seen = -1
        for kind, offset in zip(self.descriptors, self._offsets):
            if kind != "port":
                continue
            seen += 1
            if seen == index:
                # The name must leave the buffer too, or destroy would give
                # the kernel a right this message no longer holds.
                struct.pack_into("=I", self._buffer, offset, 0)
                break
        self.ports[index] = (0, disposition)
        return name

    def destroy(self) -> None:
        """Destroy the rights and memory still held; safe to call twice."""
        if not self._done and self._libc is not None and self._buffer is not None:
            self._libc.mach_msg_destroy(self._buffer)
        self._done = True


def pack(out: Outgoing) -> Tuple[Any, int, List[Any]]:
    """Build a ctypes message buffer; keep-alive holds the ool buffers."""
    payload = struct.pack("<I", len(out.body)) + out.body if out.prefix else out.body
    payload += b"\x00" * (-len(payload) % 4)
    count = len(out.ports) + len(out.ool)
    bits = out.dest_right | (out.reply_right << 8)
    if count:
        bits |= COMPLEX
    size = HEADER + (4 if count else 0) + 12 * len(out.ports)
    size += 16 * len(out.ool) + len(payload)
    chunks = [struct.pack(_HEADER, bits, size, out.dest, out.reply, 0, out.msg_id)]
    if count:
        chunks.append(struct.pack("=I", count))
    alive: List[Any] = []
    for name, disposition in out.ports:
        chunks.append(struct.pack("=IIHBB", name, 0, 0, disposition, 0))
    for item in out.ool:
        if isinstance(item, bytes):
            extent = len(item)
            holder = ctypes.create_string_buffer(item, extent)
            address = ctypes.addressof(holder)
            alive.append(holder)
        else:
            address, extent = item
        chunks.append(struct.pack("=QBBBBI", address, 0, 1, 0, 1, extent))
    chunks.append(payload)
    data = b"".join(chunks)
    return ctypes.create_string_buffer(data, len(data)), size, alive


def parse(buffer: Any, libc: Any, task: int) -> Received:
    """Walk a received buffer into a Received, trailer and all."""
    view, total = memoryview(buffer), len(buffer)
    bits, size, remote_port, _local, _voucher, msg_id = struct.unpack_from(
        _HEADER, buffer, 0
    )
    reply, reply_right = remote_port, bits & 0xFF if remote_port != 0 else 0
    descriptors: List[str] = []
    ports: List[Tuple[int, int]] = []
    ool: List[Tuple[int, int]] = []
    offsets: List[int] = []
    ool_offsets: List[int] = []
    well_formed, offset = True, HEADER
    if bits & COMPLEX:
        (count,) = struct.unpack_from("=I", buffer, HEADER)
        offset = HEADER + 4
        for _ in range(count):
            if offset + 12 > size:  # the type byte sits at offset + 11
                well_formed = False
                break
            (kind,) = struct.unpack_from("=B", buffer, offset + 11)
            span = 16 if kind == 1 else 12
            if kind not in (0, 1) or offset + span > size:
                if kind not in (0, 1):
                    descriptors.append("other")
                well_formed = False
                break
            if kind == 0:
                name, _pad, _pad2, disposition, _type = struct.unpack_from(
                    "=IIHBB", buffer, offset
                )
                descriptors.append("port")
                ports.append((name, disposition))
            else:
                address, _free, _copy, _pad, _type, extent = struct.unpack_from(
                    "=QBBBBI", buffer, offset
                )
                descriptors.append("ool")
                ool.append((address, extent))
                ool_offsets.append(offset)
            offsets.append(offset)
            offset += span
    inline = bytes(view[offset:size]) if well_formed else b""
    token: Optional[Tuple[int, ...]] = None
    trailer = (size + 3) & ~3
    if trailer + 8 <= total:
        kind, extent = struct.unpack_from("=II", buffer, trailer)
        if kind == 0 and extent >= AUDIT_TRAILER and trailer + AUDIT_TRAILER <= total:
            token = struct.unpack_from("=8I", buffer, trailer + 20)
    return Received(
        msg_id=msg_id,
        reply=reply,
        reply_right=reply_right,
        descriptors=descriptors,
        ports=ports,
        ool=ool,
        inline=inline,
        token=token,
        well_formed=well_formed,
        _libc=libc,
        _task=task,
        _buffer=buffer,
        _offsets=offsets,
        _ool_offsets=ool_offsets,
    )


class Mach:
    """The kernel handles a message path needs, bound once per process."""

    _REQUIRED = (
        "mach_msg",
        "mach_msg_destroy",
        "mach_port_allocate",
        "mach_port_insert_right",
        "mach_port_mod_refs",
        "mach_port_deallocate",
        "mach_port_set_attributes",
        "mach_port_names",
        "vm_deallocate",
        "mach_vm_read_overwrite",
        "bootstrap_look_up",
        "bootstrap_check_in",
        "bootstrap_register",
    )

    def __init__(self, libc: Optional[Any] = None) -> None:
        self._libc = libc or ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        # Every symbol the message path needs must exist before any is used.
        for name in self._REQUIRED:
            if not hasattr(self._libc, name):
                raise BrokerError(
                    f"the macOS request path needs {name}, which this system "
                    "does not export; refusing to serve"
                )
        u, i, v = ctypes.c_uint, ctypes.c_int, ctypes.c_void_p
        p = ctypes.POINTER(ctypes.c_uint)
        signatures: Tuple[Tuple[str, Tuple[Any, ...], Any], ...] = (
            ("mach_msg", (v, i, u, u, u, u, u), ctypes.c_int),
            ("mach_msg_destroy", (v,), None),
            ("mach_port_allocate", (u, i, p), ctypes.c_int),
            ("mach_port_insert_right", (u, u, u, u), ctypes.c_int),
            ("mach_port_mod_refs", (u, u, u, i), ctypes.c_int),
            ("mach_port_deallocate", (u, u), ctypes.c_int),
            ("mach_port_set_attributes", (u, u, i, v, u), ctypes.c_int),
            ("mach_port_names", (u, v, v, v, v), ctypes.c_int),
            ("vm_deallocate", (u, ctypes.c_ulong, ctypes.c_ulong), ctypes.c_int),
            (
                "mach_vm_read_overwrite",
                (
                    u,
                    ctypes.c_uint64,
                    ctypes.c_uint64,
                    ctypes.c_uint64,
                    ctypes.POINTER(ctypes.c_uint64),
                ),
                ctypes.c_int,
            ),
            ("bootstrap_look_up", (u, ctypes.c_char_p, p), ctypes.c_int),
            ("bootstrap_check_in", (u, ctypes.c_char_p, p), ctypes.c_int),
            ("bootstrap_register", (u, ctypes.c_char_p, u), ctypes.c_int),
        )
        for name, argv, result in signatures:
            try:
                fn = getattr(self._libc, name)
                fn.argtypes = argv
                fn.restype = result
            except AttributeError:
                pass  # a plain-function stand-in cannot take signatures
        self._task = self._static_int("mach_task_self_")
        self._bootstrap = self._static_int("bootstrap_port")

    def _static_int(self, name: str) -> int:
        value = getattr(self._libc, name)
        if isinstance(value, int):
            return value
        return ctypes.c_uint.in_dll(self._libc, name).value

    def _make_port(self, queue_limit: int, send_right: bool) -> int:
        libc, task = self._libc, self._task
        name = ctypes.c_uint(0)
        kr = libc.mach_port_allocate(task, 1, ctypes.byref(name)) & 0xFFFFFFFF
        if kr:
            raise BrokerError(
                f"the macOS request path could not create a port (kr {kr:#x})"
            )
        kr = (
            libc.mach_port_set_attributes(
                task, name.value, 1, ctypes.byref(ctypes.c_uint(queue_limit)), 1
            )
            & 0xFFFFFFFF
        )
        if kr:
            self.destroy_port(name.value)
            raise BrokerError(
                f"the macOS request path could not create a port (kr {kr:#x})"
            )
        if send_right:
            kr = (
                libc.mach_port_insert_right(task, name.value, name.value, MAKE_SEND)
                & 0xFFFFFFFF
            )
            if kr:
                self.destroy_port(name.value)
                raise BrokerError(
                    f"the macOS request path could not create a port (kr {kr:#x})"
                )
        return name.value

    def set_queue_limit(self, port: int, limit: int) -> None:
        """A queue limit on a receive right, so a flood cannot grow the queue."""
        kr = (
            self._libc.mach_port_set_attributes(
                self._task, port, 1, ctypes.byref(ctypes.c_uint(limit)), 1
            )
            & 0xFFFFFFFF
        )
        if kr:
            raise BrokerError(
                f"the macOS request path could not set a queue limit (kr {kr:#x})"
            )

    def new_port(self, queue_limit: int, send_right: bool = False) -> int:
        """A receive right with that queue limit, optionally with a send right."""
        return self._make_port(queue_limit, send_right)

    def destroy_port(self, port: int) -> None:
        """Drop the receive right of a port this process owns."""
        libc, task = self._libc, self._task
        libc.mach_port_mod_refs(task, port, 1, -1)
        libc.mach_port_deallocate(task, port)

    def drop_send(self, port: int) -> None:
        """Give up a send right or a bare name."""
        self._libc.mach_port_deallocate(self._task, port)

    def port_name_count(self) -> int:
        """How many port names this process holds, freeing what the kernel gave."""
        libc, task = self._libc, self._task
        names, count = ctypes.c_void_p(), ctypes.c_uint(0)
        types, types_count = ctypes.c_void_p(), ctypes.c_uint(0)
        libc.mach_port_names(
            task,
            ctypes.byref(names),
            ctypes.byref(count),
            ctypes.byref(types),
            ctypes.byref(types_count),
        )
        for pointer, extent in ((names, count.value), (types, types_count.value)):
            if pointer.value and extent:
                libc.vm_deallocate(task, pointer.value, extent * 4)
        return count.value

    def look_up(self, name: str) -> Tuple[int, int]:
        """A send right to a registered service, or the kr and no port."""
        port = ctypes.c_uint(0)
        kr = (
            self._libc.bootstrap_look_up(
                self._bootstrap, name.encode(), ctypes.byref(port)
            )
            & 0xFFFFFFFF
        )
        return kr, port.value if kr == 0 else 0

    def check_in(self, name: str) -> Tuple[int, int]:
        """The receive right of a checked in service, or the kr and no port."""
        port = ctypes.c_uint(0)
        kr = (
            self._libc.bootstrap_check_in(
                self._bootstrap, name.encode(), ctypes.byref(port)
            )
            & 0xFFFFFFFF
        )
        return kr, port.value if kr == 0 else 0

    def register(self, name: str, port: int) -> int:
        """Publish a receive right under a service name."""
        kr = (
            int(self._libc.bootstrap_register(self._bootstrap, name.encode(), port))
            & 0xFFFFFFFF
        )
        return kr

    def send(self, out: Outgoing, timeout_ms: int) -> int:
        """Send a message with a timeout; every send has one.

        A timed-out send hands the whole message back, rights and memory with it,
        so nothing is left with the caller: the message destroy gives back the
        destination and the body, and the reply right is released here because
        that destroy does not cover it. Any other failure leaves the destination
        name with the caller: the kernel keeps it as a dead name for the holder
        to release.
        """
        buffer, size, _alive = pack(out)
        kr = (
            int(
                self._libc.mach_msg(
                    buffer, SEND | SEND_TIMEOUT, size, 0, 0, timeout_ms, 0
                )
            )
            & 0xFFFFFFFF
        )
        if kr == KR_SEND_TIMED_OUT:
            self._libc.mach_msg_destroy(buffer)
            bits, _size, _remote, local = struct.unpack_from("=IIII", buffer, 0)
            if local and (bits >> 8) & 0x1F in (MOVE_SEND, MOVE_SEND_ONCE):
                self._libc.mach_port_deallocate(self._task, local)
        return kr

    def receive(self, port: int, timeout_ms: int) -> Union[Received, int]:
        """One message with its audit trailer, or the kr that ended the wait."""
        buffer = ctypes.create_string_buffer(RECEIVE_SIZE)
        kr = (
            int(
                self._libc.mach_msg(
                    buffer,
                    RCV | RCV_TIMEOUT | TRAILER_AUDIT,
                    0,
                    RECEIVE_SIZE,
                    port,
                    timeout_ms,
                    0,
                )
            )
            & 0xFFFFFFFF
        )
        if kr:
            if (kr & ~KR_RCV_ERROR_BITS) in (KR_RCV_HEADER_ERROR, KR_RCV_BODY_ERROR):
                # The kernel took the message and could only partly deliver it; what
                # arrived (rights, memory) is ours to give back, and the port still works.
                self._libc.mach_msg_destroy(buffer)
            return kr
        try:
            message = parse(buffer, self._libc, self._task)
        except Exception:
            # No Received exists to destroy, so the raw buffer is destroyed here.
            self._libc.mach_msg_destroy(buffer)
            return KR_UNPARSEABLE
        # The buffer carries slack for descriptors, so the inline bound is
        # enforced here exactly.
        if len(message.inline) > MAX_INLINE_BODY + 4:
            message.destroy()
            return KR_RCV_TOO_LARGE
        return message
