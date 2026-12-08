"""The socket Source and Sink behind the Unix request path."""

import socket
import sys
import time

import pytest

from keysteward import proxy as px
from keysteward import server as kserver

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the socket endpoint is Unix only"
)


def _pair():
    a, b = socket.socketpair(socket.AF_UNIX)
    a.settimeout(None)
    b.settimeout(None)
    return a, b


def test_write_blocks_to_timeout_when_nobody_reads():
    a, b = _pair()
    try:
        end = kserver.SocketEndpoint(a)
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            end.write(b"x" * (4 * 1024 * 1024), 0.3)
        assert 0.25 <= time.monotonic() - start <= 2.0
    finally:
        a.close()
        b.close()


def test_write_with_a_reader_delivers_the_bytes():
    a, b = _pair()
    try:
        end = kserver.SocketEndpoint(a)
        end.write(b"hello", 1.0)
        assert b.recv(16) == b"hello"
    finally:
        a.close()
        b.close()


def test_read_times_out_then_ends_after_close():
    a, b = _pair()
    try:
        end = kserver.SocketEndpoint(a)
        with pytest.raises(TimeoutError):
            end.read(10, 0.2)
        b.close()
        assert end.read(10, 0.2) == b""
    finally:
        a.close()


def test_stream_reads_line_then_body_in_order():
    a, b = _pair()
    try:
        b.sendall(b'{"v": 2}\nBODYBODY')
        stream = px.Stream(kserver.SocketEndpoint(a))
        assert stream.read_line(1024, 1.0) == b'{"v": 2}'
        assert stream.read_exact(8, 1.0) == b"BODYBODY"
    finally:
        a.close()
        b.close()


def test_read_never_exceeds_the_asked_size():
    a, b = _pair()
    try:
        b.sendall(b"abcdefgh")
        assert kserver.SocketEndpoint(a).read(3, 1.0) == b"abc"
    finally:
        a.close()
        b.close()
