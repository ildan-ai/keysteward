"""The Mach binding: message framing, the audit trailer, rights, names and bounds."""

from __future__ import annotations

import ctypes
import ctypes.util
import mmap
import os
import struct
import sys
import time
import uuid
from types import SimpleNamespace
from typing import Any, List, Optional, Tuple

import pytest

from keysteward import config, mach
from keysteward.errors import BrokerError

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")

REQUIRED_FUNCTIONS = (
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


def stand_in_libc(missing: str) -> SimpleNamespace:
    """A libc stand-in holding every required name except `missing`."""
    attrs = {
        name: (lambda *args, **kwargs: 0)
        for name in REQUIRED_FUNCTIONS
        if name != missing
    }
    attrs["mach_task_self_"] = 1
    attrs["bootstrap_port"] = 1
    return SimpleNamespace(**attrs)


def hand_received(inline: bytes) -> mach.Received:
    """A Received built by hand, for unit cases that need no kernel."""
    return mach.Received(
        msg_id=mach.MSG_HELLO,
        reply=0,
        reply_right=0,
        descriptors=[],
        ports=[],
        ool=[],
        inline=inline,
        token=None,
        well_formed=True,
    )


def ask(kernel: mach.Mach, port: int, **fields: object) -> object:
    out = mach.Outgoing(dest=port, dest_right=mach.COPY_SEND, **fields)
    assert kernel.send(out, 2000) == 0
    return kernel.receive(port, 2000)


@pytest.fixture
def kernel() -> mach.Mach:
    return mach.Mach()


@pytest.fixture
def served(kernel: mach.Mach):
    port = kernel.new_port(mach.SERVICE_QUEUE_LIMIT, send_right=True)
    try:
        yield kernel, port
    finally:
        kernel.destroy_port(port)


@pytest.fixture
def fresh_name() -> str:
    return mach.service_name(f"/nonexistent/{uuid.uuid4().hex}")


def test_service_name_prefixes_and_hashes_the_instance(tmp_path):
    mine = mach.service_name("/some/socket")
    assert mine.startswith(mach.SERVICE_PREFIX)
    digits = mine[len(mach.SERVICE_PREFIX) :]
    assert len(digits) == 16
    int(digits, 16)
    assert digits == digits.lower()
    assert mach.service_name("/some/socket") == mine
    assert mach.service_name("/some/other") != mine
    stranger = mach.service_name(str(tmp_path / "stranger.sock"))
    assert stranger != mach.service_name(config.default_socket_path())


@pytest.mark.parametrize("missing", REQUIRED_FUNCTIONS)
def test_a_missing_kernel_function_is_refused_by_name(missing: str):
    with pytest.raises(BrokerError) as err:
        mach.Mach(libc=stand_in_libc(missing))
    assert missing in str(err.value)
    assert "refusing to serve" in str(err.value)


@pytest.mark.parametrize(
    "inline, expected",
    [
        (struct.pack("<I", 2) + b"ab", b"ab"),
        (struct.pack("<I", 2) + b"ab" + b"\x00", b"ab"),
        (struct.pack("<I", 2) + b"ab" + b"\x00\x00", b"ab"),
        (struct.pack("<I", 2) + b"ab" + b"\x00\x00\x00", b"ab"),
        (struct.pack("<I", 10) + b"ab", None),
        (struct.pack("<I", 2) + b"ab" + b"\x00\x00\x00\x00", None),
        (b"ab", None),
        (struct.pack("<I", 0), b""),
    ],
)
def test_body_reads_the_length_prefix_and_its_padding(inline: bytes, expected: object):
    assert hand_received(inline).body() == expected


AUDIT_WORDS = tuple(range(1, 9))


def message_with_trailer(kind: int, extent: int, cut: int = 0) -> ctypes.Array:
    """A header-only message followed by a trailer, with `cut` bytes missing."""
    header = struct.pack(mach._HEADER, 0, mach.HEADER, 0, 0, 0, mach.MSG_HELLO)
    # Format, size, sequence number, sender security token, then the audit token.
    trailer = struct.pack("=II", kind, extent) + bytes(12)
    trailer += struct.pack("=8I", *AUDIT_WORDS)
    data = (header + trailer)[: len(header) + len(trailer) - cut]
    return ctypes.create_string_buffer(data, len(data))


def test_a_full_audit_trailer_gives_the_token():
    got = mach.parse(message_with_trailer(0, mach.AUDIT_TRAILER), None, 0)
    assert got.token == AUDIT_WORDS


def test_a_trailer_of_another_format_gives_no_token():
    got = mach.parse(message_with_trailer(1, mach.AUDIT_TRAILER), None, 0)
    assert got.token is None


def test_a_trailer_that_claims_to_be_short_gives_no_token():
    got = mach.parse(message_with_trailer(0, mach.AUDIT_TRAILER - 8), None, 0)
    assert got.token is None


@pytest.mark.parametrize("cut", [4, 32, 44])
def test_a_trailer_cut_short_gives_no_token(cut: int):
    got = mach.parse(message_with_trailer(0, mach.AUDIT_TRAILER, cut), None, 0)
    assert got.token is None


@mac_only
def test_inline_bodies_round_trip(kernel: mach.Mach, served):
    _, port = served
    bodies = [b"", b"a", b"abcde", bytes(range(256)) * (mach.MAX_INLINE_BODY // 256)]
    for body in bodies:
        got = ask(kernel, port, msg_id=mach.MSG_GET, body=body)
        assert isinstance(got, mach.Received)
        assert got.msg_id == mach.MSG_GET
        assert got.body() == body
        assert len(got.inline) % 4 == 0


@mac_only
def test_the_audit_token_names_this_process(kernel: mach.Mach, served):
    _, port = served
    got = ask(kernel, port, msg_id=mach.MSG_HELLO)
    assert isinstance(got, mach.Received)
    assert got.token is not None
    assert len(got.token) == 8
    assert got.token[5] == os.getpid()
    assert got.token[1] == os.getuid()
    assert got.token[3] == os.getuid()


@mac_only
def test_a_body_without_the_length_prefix_is_not_readable(kernel: mach.Mach, served):
    _, port = served
    got = ask(kernel, port, msg_id=mach.MSG_HELLO, body=b"abc", prefix=False)
    assert isinstance(got, mach.Received)
    assert got.body() is None
    assert got.inline[:3] == b"abc"


@mac_only
def test_an_oversized_body_is_destroyed_and_the_port_still_serves(
    kernel: mach.Mach, served
):
    _, port = served
    big = mach.Outgoing(
        dest=port,
        dest_right=mach.COPY_SEND,
        msg_id=mach.MSG_GET,
        body=b"x" * (mach.MAX_INLINE_BODY + 1),
    )
    assert kernel.send(big, 2000) == 0
    assert kernel.receive(port, 2000) == mach.KR_RCV_TOO_LARGE
    got = ask(kernel, port, msg_id=mach.MSG_HELLO, body=b"ok")
    assert isinstance(got, mach.Received)
    assert got.body() == b"ok"


@mac_only
def test_reply_rights_round_trip(kernel: mach.Mach, served):
    _, port = served
    plain = ask(kernel, port, msg_id=mach.MSG_HELLO)
    assert isinstance(plain, mach.Received)
    assert plain.reply == 0
    assert plain.reply_right == 0
    reply_port = kernel.new_port(5)
    try:
        got = ask(
            kernel,
            port,
            msg_id=mach.MSG_HELLO,
            body=b"q",
            reply=reply_port,
            reply_right=mach.MAKE_SEND_ONCE,
        )
        assert isinstance(got, mach.Received)
        assert got.reply_right == mach.RIGHT_SEND_ONCE
        name = got.take_reply()
        assert name != 0
        answer = mach.Outgoing(
            dest=name, dest_right=mach.MOVE_SEND_ONCE, msg_id=mach.MSG_ANSWER, body=b"x"
        )
        assert kernel.send(answer, 2000) == 0
        answered = kernel.receive(reply_port, 2000)
        assert isinstance(answered, mach.Received)
        assert answered.body() == b"x"
    finally:
        kernel.destroy_port(reply_port)


@mac_only
def test_a_plain_send_right_as_reply_arrives_as_a_send_right(kernel: mach.Mach, served):
    _, port = served
    target = kernel.new_port(5, send_right=True)
    try:
        got = ask(
            kernel,
            port,
            msg_id=mach.MSG_HELLO,
            reply=target,
            reply_right=mach.COPY_SEND,
        )
        assert isinstance(got, mach.Received)
        assert got.reply_right == mach.RIGHT_SEND
        assert got.reply_right != mach.RIGHT_SEND_ONCE
        got.destroy()
    finally:
        kernel.destroy_port(target)


@mac_only
def test_destroy_of_an_untaken_reply_notifies_the_reply_port(kernel: mach.Mach, served):
    _, port = served
    reply_port = kernel.new_port(5)
    try:
        got = ask(
            kernel,
            port,
            msg_id=mach.MSG_HELLO,
            reply=reply_port,
            reply_right=mach.MAKE_SEND_ONCE,
        )
        assert isinstance(got, mach.Received)
        got.destroy()
        note = kernel.receive(reply_port, 300)
        assert isinstance(note, mach.Received)
        assert note.msg_id == mach.NOTIFY_SEND_ONCE
        got.destroy()
        assert kernel.receive(reply_port, 300) == mach.KR_RCV_TIMED_OUT
    finally:
        kernel.destroy_port(reply_port)


@mac_only
def test_a_taken_reply_survives_destroy(kernel: mach.Mach, served):
    _, port = served
    reply_port = kernel.new_port(5)
    try:
        got = ask(
            kernel,
            port,
            msg_id=mach.MSG_HELLO,
            reply=reply_port,
            reply_right=mach.MAKE_SEND_ONCE,
        )
        assert isinstance(got, mach.Received)
        assert got.take_reply() != 0
        got.destroy()
        assert kernel.receive(reply_port, 300) == mach.KR_RCV_TIMED_OUT
    finally:
        kernel.destroy_port(reply_port)


@mac_only
def test_an_out_of_line_payload_round_trips_and_is_forgotten(kernel: mach.Mach, served):
    _, port = served
    data = b"payload" * 1000
    got = ask(kernel, port, msg_id=mach.MSG_GET, ool=[data])
    assert isinstance(got, mach.Received)
    assert got.descriptors == ["ool"]
    assert got.ool[0][1] == 7000
    assert got.read_ool(0, 10000) == data
    assert got.read_ool(0, 10000) is None


@mac_only
def test_an_out_of_line_region_over_the_limit_is_deallocated_unread(
    kernel: mach.Mach, served
):
    _, port = served
    got = ask(kernel, port, msg_id=mach.MSG_GET, ool=[b"payload" * 1000])
    assert isinstance(got, mach.Received)
    assert got.ool[0][1] == 7000
    assert got.read_ool(0, 100) is None
    assert got.read_ool(0, 100000) is None


def region_received(libc: Any, address: int, size: int) -> mach.Received:
    """A Received holding one out-of-line region, built by hand for a unit case."""
    return mach.Received(
        msg_id=mach.MSG_REQUEST,
        reply=0,
        reply_right=0,
        descriptors=["ool"],
        ports=[],
        ool=[(address, size)],
        inline=b"",
        token=None,
        well_formed=True,
        _libc=libc,
        _task=7,
        _buffer=ctypes.create_string_buffer(64),
        _ool_offsets=[24],
    )


class CopyLibc:
    """A libc stand-in whose fault-tolerant copy reports what a test dictates."""

    def __init__(self, result: int = 0, copied: int = -1) -> None:
        self.result = result
        self.copied = copied
        self.reads: List[Tuple[int, int, int]] = []
        self.freed: List[Tuple[int, int, int]] = []

    def mach_vm_read_overwrite(self, task, address, size, target, outsize) -> int:
        self.reads.append((task, address, size))
        if self.result == 0:
            ctypes.memmove(target, address, size)
        outsize._obj.value = size if self.copied < 0 else self.copied
        return self.result

    def vm_deallocate(self, task, address, size) -> int:
        self.freed.append((task, address, size))
        return 0


def test_a_region_is_copied_with_the_fault_tolerant_call_and_given_back():
    source = ctypes.create_string_buffer(b"hello region", 12)
    libc = CopyLibc()
    got = region_received(libc, ctypes.addressof(source), 12)
    assert got.read_ool(0, 100) == b"hello region"
    assert libc.reads == [(7, ctypes.addressof(source), 12)]
    assert libc.freed == [(7, ctypes.addressof(source), 12)]
    assert got.read_ool(0, 100) is None


@pytest.mark.parametrize("result, copied", [(10, -1), (0, 5)])
def test_a_region_the_copy_cannot_fully_read_is_none_and_still_given_back(
    result: int, copied: int
):
    source = ctypes.create_string_buffer(b"hello region", 12)
    libc = CopyLibc(result=result, copied=copied)
    got = region_received(libc, ctypes.addressof(source), 12)
    assert got.read_ool(0, 100) is None
    assert len(libc.reads) == 1
    assert libc.freed == [(7, ctypes.addressof(source), 12)]


def test_a_region_over_the_limit_is_never_read_and_given_back():
    source = ctypes.create_string_buffer(b"hello region", 12)
    libc = CopyLibc()
    got = region_received(libc, ctypes.addressof(source), 12)
    assert got.read_ool(0, 11) is None
    assert libc.reads == []
    assert libc.freed == [(7, ctypes.addressof(source), 12)]


def test_a_region_is_given_back_when_the_copy_cannot_allocate():
    source = ctypes.create_string_buffer(b"hello region", 12)

    class Failing(CopyLibc):
        def mach_vm_read_overwrite(self, task, address, size, target, outsize) -> int:
            raise MemoryError

    libc = Failing()
    got = region_received(libc, ctypes.addressof(source), 12)
    with pytest.raises(MemoryError):
        got.read_ool(0, 100)
    assert libc.freed == [(7, ctypes.addressof(source), 12)]
    assert got.ool == [(0, 0)]


class ReceiveLibc:
    """A libc stand-in whose mach_msg returns one code and counts destroys."""

    def __init__(self, code: int) -> None:
        self.code = code
        self.destroyed = 0

    def mach_msg(self, *args) -> int:
        return self.code

    def mach_msg_destroy(self, buffer) -> None:
        self.destroyed += 1


def receive_kernel(code: int) -> Tuple[mach.Mach, ReceiveLibc]:
    libc = ReceiveLibc(code)
    stand_in = stand_in_libc("")
    stand_in.mach_msg = libc.mach_msg
    stand_in.mach_msg_destroy = libc.mach_msg_destroy
    return mach.Mach(libc=stand_in), libc


@pytest.mark.parametrize("code", [0x1000400B, 0x1000600B, 0x1000400C, 0x1000500C])
def test_receive_destroys_a_message_the_kernel_half_delivered(code: int):
    kernel, libc = receive_kernel(code)
    assert kernel.receive(5, 10) == code
    assert libc.destroyed == 1


@pytest.mark.parametrize("code", [0x10004003, 0x10004004, 0x10004002, 0x10004009])
def test_receive_destroys_nothing_for_the_other_codes(code: int):
    kernel, libc = receive_kernel(code)
    assert kernel.receive(5, 10) == code
    assert libc.destroyed == 0


@mac_only
def test_a_port_descriptor_and_an_out_of_line_one_keep_their_order(
    kernel: mach.Mach, served
):
    _, port = served
    extra = kernel.new_port(5)
    try:
        got = ask(
            kernel,
            port,
            msg_id=mach.MSG_GET,
            ports=[(extra, mach.MAKE_SEND)],
            ool=[b"abc"],
        )
        assert isinstance(got, mach.Received)
        assert got.descriptors == ["port", "ool"]
        assert got.ports[0][1] == mach.RIGHT_SEND
        got.destroy()
    finally:
        kernel.destroy_port(extra)


@mac_only
def test_a_thousand_out_of_line_regions_are_received_and_destroyed(
    kernel: mach.Mach, served
):
    _, port = served
    region = mmap.mmap(-1, 1 << 20)
    view: Optional[ctypes.c_char] = None
    try:
        view = ctypes.c_char.from_buffer(region)
        address = ctypes.addressof(view)
        got = ask(kernel, port, msg_id=mach.MSG_GET, ool=[(address, 1 << 20)] * 1000)
        assert isinstance(got, mach.Received)
        assert len(got.ool) == 1000
        got.destroy()
        later = ask(kernel, port, msg_id=mach.MSG_HELLO, body=b"alive")
        assert isinstance(later, mach.Received)
        assert later.body() == b"alive"
    finally:
        view = None
        region.close()


@mac_only
def test_a_send_to_a_full_queue_times_out(kernel: mach.Mach):
    target = kernel.new_port(1, send_right=True)
    try:
        first = mach.Outgoing(
            dest=target, dest_right=mach.COPY_SEND, msg_id=mach.MSG_HELLO, body=b"a"
        )
        assert kernel.send(first, 1000) == 0
        second = mach.Outgoing(
            dest=target, dest_right=mach.COPY_SEND, msg_id=mach.MSG_HELLO, body=b"b"
        )
        began = time.monotonic()
        assert kernel.send(second, 100) == mach.KR_SEND_TIMED_OUT
        assert time.monotonic() - began < 2.0
    finally:
        kernel.destroy_port(target)


def send_references(name: int) -> int:
    """The send-right references this process holds on a port name."""
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    libc.mach_port_get_refs.argtypes = (
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.POINTER(ctypes.c_uint),
    )
    libc.mach_port_get_refs.restype = ctypes.c_int
    task = ctypes.c_uint.in_dll(libc, "mach_task_self_").value
    count = ctypes.c_uint(0)
    assert libc.mach_port_get_refs(task, name, 0, ctypes.byref(count)) == 0
    return count.value


@mac_only
def test_a_send_that_fits_the_queue_leaves_the_send_references_alone(
    kernel: mach.Mach,
):
    target = kernel.new_port(1, send_right=True)
    try:
        before = send_references(target)
        out = mach.Outgoing(
            dest=target, dest_right=mach.COPY_SEND, msg_id=mach.MSG_HELLO, body=b"a"
        )
        assert kernel.send(out, 1000) == 0
        assert send_references(target) == before
    finally:
        kernel.destroy_port(target)


@mac_only
def test_a_timed_out_send_leaves_no_send_reference_with_the_caller(kernel: mach.Mach):
    target = kernel.new_port(1, send_right=True)
    try:
        first = mach.Outgoing(
            dest=target, dest_right=mach.COPY_SEND, msg_id=mach.MSG_HELLO, body=b"a"
        )
        assert kernel.send(first, 1000) == 0
        before = send_references(target)
        for _ in range(3):
            second = mach.Outgoing(
                dest=target,
                dest_right=mach.COPY_SEND,
                msg_id=mach.MSG_HELLO,
                body=b"b",
            )
            assert kernel.send(second, 50) == mach.KR_SEND_TIMED_OUT
        assert send_references(target) == before
    finally:
        kernel.destroy_port(target)


class SendLibc:
    """A libc stand-in whose mach_msg returns one code and counts destroys."""

    def __init__(self, code: int) -> None:
        self.code = code
        self.destroyed = 0

    def mach_msg(self, *args) -> int:
        return self.code

    def mach_msg_destroy(self, buffer) -> None:
        self.destroyed += 1


@pytest.mark.parametrize(
    "code, destroyed",
    [
        (0, 0),
        (mach.KR_SEND_TIMED_OUT, 1),
        # The name survives this failure as a dead name its holder must release,
        # so the buffer must not be destroyed with it.
        (mach.KR_SEND_INVALID_DEST, 0),
    ],
)
def test_send_destroys_the_buffer_only_when_the_kernel_returned_its_rights(
    code: int, destroyed: int
):
    libc = SendLibc(code)
    stand_in = stand_in_libc("")
    stand_in.mach_msg = libc.mach_msg
    stand_in.mach_msg_destroy = libc.mach_msg_destroy
    out = mach.Outgoing(dest=5, dest_right=mach.COPY_SEND, msg_id=1, body=b"x")
    assert mach.Mach(libc=stand_in).send(out, 10) == code
    assert libc.destroyed == destroyed


def full_queue(kernel: mach.Mach) -> int:
    """A port with a send right whose one queue place is taken."""
    target = kernel.new_port(1, send_right=True)
    first = mach.Outgoing(
        dest=target, dest_right=mach.COPY_SEND, msg_id=mach.MSG_HELLO, body=b"a"
    )
    assert kernel.send(first, 1000) == 0
    return target


@mac_only
def test_a_timed_out_send_gives_back_the_reply_right_it_made(kernel: mach.Mach):
    target = full_queue(kernel)
    reply = kernel.new_port(5)
    try:
        before = kernel.port_name_count()
        for _ in range(5):
            out = mach.Outgoing(
                dest=target,
                dest_right=mach.COPY_SEND,
                msg_id=mach.MSG_GET,
                body=b"b",
                reply=reply,
                reply_right=mach.MAKE_SEND_ONCE,
            )
            assert kernel.send(out, 30) == mach.KR_SEND_TIMED_OUT
        assert kernel.port_name_count() == before
    finally:
        kernel.destroy_port(reply)
        kernel.destroy_port(target)


@mac_only
def test_a_timed_out_send_gives_back_a_port_it_made_a_right_to(kernel: mach.Mach):
    target = full_queue(kernel)
    made = kernel.new_port(5)
    try:
        before = send_references(made)
        for _ in range(5):
            out = mach.Outgoing(
                dest=target,
                dest_right=mach.COPY_SEND,
                msg_id=mach.MSG_REQUEST,
                body=b"b",
                ports=[(made, mach.MAKE_SEND)],
            )
            assert kernel.send(out, 30) == mach.KR_SEND_TIMED_OUT
        assert send_references(made) == before
    finally:
        kernel.destroy_port(made)
        kernel.destroy_port(target)


@mac_only
def test_a_timed_out_send_gives_back_an_out_of_line_region(kernel: mach.Mach):
    from mach_support import vm_size

    target = full_queue(kernel)
    region = b"x" * (4 * 1024 * 1024)
    try:
        before = vm_size()
        for _ in range(10):
            out = mach.Outgoing(
                dest=target,
                dest_right=mach.COPY_SEND,
                msg_id=mach.MSG_REQUEST,
                body=b"b",
                ool=[region],
            )
            assert kernel.send(out, 30) == mach.KR_SEND_TIMED_OUT
        assert vm_size() - before < 16 * 1024 * 1024
    finally:
        kernel.destroy_port(target)


class ReturnedReplyLibc(SendLibc):
    """A stand-in kernel that hands a timed-out message back the way the real one
    does: the destination and the reply come back as rights for the sender to give up."""

    def __init__(self) -> None:
        super().__init__(mach.KR_SEND_TIMED_OUT)
        self.released: List[int] = []

    def mach_msg(self, buffer, *args) -> int:
        bits = struct.unpack_from("=I", buffer, 0)[0] & 0xFFFF0000
        struct.pack_into("=I", buffer, 0, bits | 17 | (18 << 8))
        return self.code

    def mach_port_deallocate(self, task: int, port: int) -> int:
        self.released.append(port)
        return 0


def test_a_timed_out_send_releases_the_reply_name_the_kernel_returned():
    libc = ReturnedReplyLibc()
    stand_in = stand_in_libc("")
    for name in ("mach_msg", "mach_msg_destroy", "mach_port_deallocate"):
        setattr(stand_in, name, getattr(libc, name))
    out = mach.Outgoing(
        dest=5,
        dest_right=mach.COPY_SEND,
        msg_id=1,
        body=b"x",
        reply=9,
        reply_right=mach.MAKE_SEND_ONCE,
    )
    assert mach.Mach(libc=stand_in).send(out, 10) == mach.KR_SEND_TIMED_OUT
    # The destroy of a message covers the destination and the body, not the reply.
    assert libc.destroyed == 1
    assert libc.released == [9]


@mac_only
def test_a_queue_limit_set_after_the_port_exists_applies(kernel: mach.Mach):
    port = kernel.new_port(5, send_right=True)
    try:
        kernel.set_queue_limit(port, 1)
        first = mach.Outgoing(
            dest=port, dest_right=mach.COPY_SEND, msg_id=mach.MSG_HELLO, body=b"a"
        )
        assert kernel.send(first, 1000) == 0
        second = mach.Outgoing(
            dest=port, dest_right=mach.COPY_SEND, msg_id=mach.MSG_HELLO, body=b"b"
        )
        assert kernel.send(second, timeout_ms=100) == mach.KR_SEND_TIMED_OUT
    finally:
        kernel.destroy_port(port)


@mac_only
def test_a_receive_on_an_empty_port_times_out(kernel: mach.Mach):
    port = kernel.new_port(5)
    try:
        assert kernel.receive(port, 100) == mach.KR_RCV_TIMED_OUT
    finally:
        kernel.destroy_port(port)


@mac_only
def test_service_names_look_up_register_and_refuse_a_taken_name(
    kernel: mach.Mach, fresh_name: str
):
    kr, port = kernel.look_up(fresh_name)
    assert kr != 0
    assert port == 0
    kr, port = kernel.check_in(fresh_name)
    if kr != 0:
        port = kernel.new_port(5, send_right=True)
        if kernel.register(fresh_name, port) != 0:
            kernel.destroy_port(port)
            pytest.skip("this session cannot register a Mach service name")
    try:
        kr, send = kernel.look_up(fresh_name)
        assert kr == 0
        assert send != 0
        out = mach.Outgoing(
            dest=send, dest_right=mach.COPY_SEND, msg_id=mach.MSG_GET, body=b"hi"
        )
        assert kernel.send(out, 2000) == 0
        got = kernel.receive(port, 2000)
        assert isinstance(got, mach.Received)
        assert got.body() == b"hi"
        kernel.drop_send(send)
        kr, again = kernel.check_in(fresh_name)
        assert kr != 0
        other = kernel.new_port(5, send_right=True)
        try:
            assert kernel.register(fresh_name, other) != 0
        finally:
            kernel.destroy_port(other)
    finally:
        kernel.destroy_port(port)


@mac_only
def test_the_port_name_count_tracks_new_and_destroyed_ports(kernel: mach.Mach):
    before = kernel.port_name_count()
    port = kernel.new_port(5)
    try:
        assert kernel.port_name_count() == before + 1
    finally:
        kernel.destroy_port(port)
    assert kernel.port_name_count() == before


@mac_only
def test_a_failed_send_once_answer_leaves_the_name_to_be_released(
    kernel: mach.Mach, served
):
    _, port = served
    reply_port = kernel.new_port(5)
    before = kernel.port_name_count()
    got = ask(
        kernel,
        port,
        msg_id=mach.MSG_HELLO,
        body=b"q",
        reply=reply_port,
        reply_right=mach.MAKE_SEND_ONCE,
    )
    assert isinstance(got, mach.Received)
    name = got.take_reply()
    held = kernel.port_name_count()
    assert held == before + 1
    kernel.destroy_port(reply_port)
    after_destroy = kernel.port_name_count()
    answer = mach.Outgoing(
        dest=name, dest_right=mach.MOVE_SEND_ONCE, msg_id=mach.MSG_ANSWER, body=b"x"
    )
    kr = kernel.send(answer, 500)
    after_send = kernel.port_name_count()
    detail = (kr, held, after_destroy, after_send)
    if kr != 0:
        assert after_send == after_destroy, detail
        kernel.drop_send(name)
        assert kernel.port_name_count() == after_destroy - 1, detail
    else:
        assert after_send == after_destroy - 1, detail


@mac_only
def test_an_answer_to_a_dead_reply_port_releases_the_reply_name_exactly_once(
    kernel: mach.Mach, served
):
    from keysteward import server_mach

    _, port = served
    reply_port = kernel.new_port(5)
    got = ask(
        kernel,
        port,
        msg_id=mach.MSG_HELLO,
        body=b"q",
        reply=reply_port,
        reply_right=mach.MAKE_SEND_ONCE,
    )
    assert isinstance(got, mach.Received)
    name = got.take_reply()
    kernel.destroy_port(reply_port)
    held = kernel.port_name_count()
    server_mach.Exchange(kernel, b"", name, 0).answer(b"x")
    # The failed send leaves the name as a dead name; the answer releases it once.
    assert kernel.port_name_count() == held - 1
    got.destroy()
    assert kernel.port_name_count() == held - 1
