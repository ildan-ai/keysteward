"""The Windows request proxy: the service holds the keys and calls the vendor for the client.

A client names a configured service, a method and a path. The service checks the
request against an allow-list, adds the credential itself, calls the upstream over
TLS and relays the answer in chunks. A reflection scan refuses an answer that carries
the key in one of its listed complete forms; a split, prefix or other encoded form is
not caught. Nothing here returns a key on purpose. The framing, the
bounds and the limits are in `docs/threat-model.md` (Windows).
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import http.client
import ipaddress
import json
import re
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import (
    Callable,
    Dict,
    Iterator,
    List,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
)

from keysteward.config import Config, ProxyLimits, ProxyService
from keysteward.grants import Placement
from keysteward.ratelimit import RateLimiter
from keysteward.table import KeyTable

MAX_HEADER_LINE = 16 * 1024
HEADER_SECONDS = 5.0
MAX_HEADERS = 32
MAX_HEADER_NAME = 64
MAX_HEADER_VALUE = 8192
MAX_PATH = 2048
MAX_NESTING = 2
WRITE_SECONDS = 30.0
RELAY_CHUNK = 64 * 1024
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
BUILT_IN_HEADERS = ("content-type", "accept")
# Answer headers the service never relays: framing the relay replaces, and cookies.
DROPPED_RESPONSE_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "transfer-encoding",
        "content-length",
        "trailer",
        "upgrade",
        "set-cookie",
        "set-cookie2",
    }
)
# Every code an answer on the Windows transport can carry.
WINDOWS_CODES = (
    "unknown-service",
    "not-loaded",
    "peer-refused",
    "rate-limited",
    "expired",
    "malformed",
    "proxy-only",
    "upstream-unreachable",
    "upstream-tls",
    "upstream-encoding",
    "limit",
    "reflected",
    "busy",
)
END_OF_BODY = struct.pack(">I", 0)
# The bounds a `limit` or `busy` refusal names in the audit line, as `limit=<bound>`.
# A closed list of fixed words: never a value, a header or a body.
LIMIT_BOUNDS = (
    "broker-connections",
    "program-connections",
    "service-minute",
    "hour",
    "idle",
    "total-time",
    "response-size",
    "session-hour",
    "pool-hour",
)
# The bounds the answer itself names, as `reason`: the call and connection limits a
# caller can act on. The time and size bounds of one request stay in the audit line.
REPLY_BOUNDS = (
    "broker-connections",
    "program-connections",
    "service-minute",
    "hour",
    "session-hour",
    "pool-hour",
)


class Malformed(Exception):
    """A request or answer that does not meet the framing rules, with the reason."""


class Refusal(Exception):
    """A request refused with one of the closed codes."""

    def __init__(self, code: str, reason: str = "", bound: str = "") -> None:
        super().__init__(reason or code)
        self.code = code
        self.reason = reason
        # For a `limit` or `busy` answer: which bound refused, from LIMIT_BOUNDS.
        self.bound = bound


class Source(Protocol):
    def read(self, size: int, timeout: float) -> bytes: ...


class Sink(Protocol):
    def write(self, data: bytes, timeout: float) -> None: ...


class Stream:
    """A buffered reader over a pipe: the bytes after a header line stay for the body."""

    def __init__(
        self, source: Source, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._source = source
        self._clock = clock
        self._buffer = bytearray()

    def read_line(
        self, limit: int, seconds: float, wait_first: Optional[float] = None
    ) -> bytes:
        """One line without its line feed. Never holds more than `limit` bytes.

        The line must be complete `seconds` after its first byte arrives; the
        first byte may take `wait_first` (default `seconds`), which is how long an
        upstream may take to begin an answer.
        """
        deadline = self._clock() + (seconds if wait_first is None else wait_first)
        counting = False
        while True:
            if self._buffer and not counting:
                counting = True
                deadline = min(deadline, self._clock() + seconds)
            end = self._buffer.find(b"\n", 0, limit + 1)
            if end >= 0:
                line = bytes(self._buffer[:end])
                del self._buffer[: end + 1]
                return line
            if len(self._buffer) >= limit:
                raise Malformed("the header line is too long or has no line feed")
            left = deadline - self._clock()
            if left <= 0:
                raise Malformed("the header line came too slowly")
            try:
                chunk = self._source.read(limit - len(self._buffer), left)
            except TimeoutError:
                raise Malformed("the header line came too slowly") from None
            if not chunk:
                raise Malformed("the header line ended before a line feed")
            self._buffer += chunk

    def read_exact(
        self, size: int, seconds: float, total: Optional[float] = None
    ) -> bytes:
        """Exactly `size` bytes, with `seconds` allowed between any two reads.

        `total` bounds the whole read, so a sender that drips one byte just inside
        the idle limit cannot hold the handler for the length of the body.
        """
        deadline = None if total is None else self._clock() + total
        while len(self._buffer) < size:
            if deadline is not None and self._clock() >= deadline:
                raise Malformed("the body took too long")
            try:
                wait = (
                    seconds
                    if deadline is None
                    else min(seconds, deadline - self._clock())
                )
                chunk = self._source.read(
                    min(size - len(self._buffer), RELAY_CHUNK), wait
                )
            except TimeoutError:
                raise Malformed("the body stopped arriving") from None
            if not chunk:
                raise Malformed("the body ended early")
            self._buffer += chunk
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data


# ------------------------------- the request --------------------------------


@dataclass(frozen=True)
class RequestHeader:
    """A parsed request line. `op` is request, load, stop, status or get."""

    op: str
    service: str = ""
    method: str = ""
    path: str = ""
    headers: Tuple[Tuple[str, str], ...] = ()
    body_len: int = 0


def _nests_deeper(value: object, allowed: int) -> bool:
    """Whether containers nest past `allowed` levels, looking no deeper than that."""
    if not isinstance(value, (dict, list)):
        return False
    if allowed == 0:
        return True
    items = value.values() if isinstance(value, dict) else value
    return any(_nests_deeper(item, allowed - 1) for item in items)


def parse_request_header(
    line: bytes, limits: ProxyLimits, version: int = 1
) -> RequestHeader:
    """The request header, or `Malformed` naming why not. The line is already bounded.

    With `version=1` the 0.1 shapes (the `get` line, the control verbs) parse as
    before; with `version=2` only the `request` shape parses, so the socket server
    can refuse anything else as malformed without mistaking it for an old verb.
    """
    try:
        parsed = json.loads(line)
    except RecursionError:
        raise Malformed("the header line is nested too deeply") from None
    except ValueError:
        raise Malformed("the header line is not JSON") from None
    if not isinstance(parsed, dict):
        raise Malformed("the header line is not an object")
    if _nests_deeper(parsed, MAX_NESTING):
        raise Malformed("the header line is nested too deeply")
    if parsed.get("v") != version or isinstance(parsed.get("v"), bool):
        raise Malformed(f"the header line has no version {version}")
    keys = set(parsed)
    if version == 1:
        if keys == {"v", "service"}:
            return RequestHeader("get", service=_text(parsed["service"], "service"))
        op = parsed.get("op")
        if op in ("load", "stop", "status") and keys == {"v", "op"}:
            return RequestHeader(op)
    op = parsed.get("op")
    if op != "request" or keys != {
        "v",
        "op",
        "service",
        "method",
        "path",
        "headers",
        "body_len",
    }:
        raise Malformed("the header line has the wrong fields")
    headers = parsed["headers"]
    if not isinstance(headers, dict):
        raise Malformed("headers is not a map")
    if len(headers) > MAX_HEADERS:
        raise Malformed("the request has too many headers")
    pairs: List[Tuple[str, str]] = []
    for name, value in headers.items():
        if len(name) > MAX_HEADER_NAME:
            raise Malformed("a header name is too long")
        if not isinstance(value, str):
            raise Malformed("a header value is not text")
        if len(value) > MAX_HEADER_VALUE:
            raise Malformed("a header value is too long")
        pairs.append((name, value))
    body_len = parsed["body_len"]
    if isinstance(body_len, bool) or not isinstance(body_len, int) or body_len < 0:
        raise Malformed("body_len is not a length")
    if body_len > limits.request_bytes:
        raise Malformed("body_len is over the request limit")
    return RequestHeader(
        "request",
        service=_text(parsed["service"], "service"),
        method=_text(parsed["method"], "method"),
        path=_text(parsed["path"], "path"),
        headers=tuple(pairs),
        body_len=body_len,
    )


def _text(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise Malformed(f"{what} is not text")
    return value


def _has_line_break_or_nul(value: str) -> bool:
    return any(char in value for char in "\r\n\0")


def check_request(header: RequestHeader, config: Config) -> ProxyService:
    """The configured upstream for this request, or a `Refusal` with the code and reason.

    Order, each failure a refusal and no upstream connection: the service, the
    method, the path, then every client header.
    """
    if header.service not in config.services:
        raise Refusal("unknown-service")
    proxy = config.proxies[header.service]
    if header.method not in METHODS:
        raise Refusal("malformed", "the method is not allowed")
    path = header.path
    if (
        not path.startswith("/")
        or len(path) > MAX_PATH
        or not all("!" <= char <= "~" for char in path)
        or "#" in path
    ):
        raise Refusal("malformed", "the path is not allowed")
    allowed = {*BUILT_IN_HEADERS, *(name.lower() for name in proxy.pass_headers)}
    seen: Set[str] = set()
    for name, value in header.headers:
        # A case fold maps some non-ASCII letters onto ASCII ones (the Kelvin sign
        # lowers to "k"), so a name is judged only when it is ASCII; the upstream
        # request could not carry it anyway.
        if not name.isascii():
            raise Refusal("malformed", "a header name is not allowed")
        lowered = name.lower()
        if lowered in seen:
            raise Refusal("malformed", "a header is repeated")
        seen.add(lowered)
        if lowered == proxy.header.lower():
            raise Refusal("malformed", "a client may not send the credential header")
        if lowered not in allowed:
            raise Refusal("malformed", "a header is not allowed")
        if _has_line_break_or_nul(value) or not value.isascii():
            raise Refusal("malformed", "a header value is not allowed")
    return proxy


def build_request_headers(
    proxy: ProxyService, header: RequestHeader, key: str
) -> List[Tuple[str, str]]:
    """Every header the service sends upstream: its own, then the client's allowed ones."""
    host = proxy.host if proxy.port == 443 else f"{proxy.host}:{proxy.port}"
    built = [
        ("Host", host),
        (proxy.header, proxy.value_format.replace("{key}", key)),
        ("Accept-Encoding", "identity"),
        ("Connection", "close"),
        ("Content-Length", str(header.body_len)),
    ]
    return built + list(header.headers)


# ----------------------------- the reflection scan --------------------------


def encoded_forms(key: bytes) -> List[bytes]:
    """The key and the forms an echo usually takes, each as the bytes to look for."""
    forms: Set[bytes] = {key}
    for alphabet in (base64.b64encode, base64.urlsafe_b64encode):
        for skew in range(3):
            # With `skew` unknown bytes ahead of the key, the characters that
            # depend only on the key start after the group the skew shares.
            encoded = alphabet(b"\0" * skew + key).rstrip(b"=")
            start = -(-skew * 8 // 6)
            total = len(key) + skew
            end = len(encoded) if total % 3 == 0 else len(encoded) - 1
            if end > start:
                forms.add(encoded[start:end])
    forms.add(binascii.hexlify(key))
    forms.add(binascii.hexlify(key).upper())
    text = key.decode("latin-1")
    # The sets of characters that common encoders leave bare differ, so each is a form.
    for safe in ("", "!*'()", "!*'()~"):
        percent = urllib.parse.quote(text, safe=safe).encode()
        forms.add(percent)
        forms.add(percent.lower())
    plus = urllib.parse.quote_plus(text).encode()
    forms.add(plus)
    forms.add(plus.lower())
    every = b"".join(b"%%%02X" % byte for byte in key)
    forms.add(every)
    forms.add(every.lower())
    escaped = json.dumps(text)[1:-1].encode()
    forms.add(escaped)
    forms.add(escaped.replace(b"/", b"\\/"))
    return sorted((form for form in forms if form), key=len)


class Reflected(Exception):
    """The key, or an encoded form of it, came back from the upstream."""


# An escape is a `%` and two hex digits, either case; an escape cut short at
# the end of the data stays literal until its digits arrive.
_PERCENT_ESCAPE = re.compile(rb"%([0-9A-Fa-f]{2})")
_INCOMPLETE_ESCAPE_END = re.compile(rb"%[0-9A-Fa-f]?\Z")


def _decoded_views(data: bytes) -> Tuple[bytes, bytes]:
    """The percent-decoded view of `data` and the percent-and-plus-decoded one.

    In both, every `%` followed by two hex digits (either case) becomes that
    byte and anything else stays literal. The second view also reads a literal
    `+` — one the decoding did not make — as a space, the way `+` encoders
    write a space.
    """
    plain: List[bytes] = []
    with_plus: List[bytes] = []
    start = 0
    for match in _PERCENT_ESCAPE.finditer(data):
        head = data[start : match.start()]
        byte = bytes.fromhex(match.group(1).decode())
        plain.append(head)
        plain.append(byte)
        with_plus.append(head.replace(b"+", b" "))
        with_plus.append(byte)
        start = match.end()
    tail = data[start:]
    plain.append(tail)
    with_plus.append(tail.replace(b"+", b" "))
    return b"".join(plain), b"".join(with_plus)


class ReflectionScanner:
    """Holds back the tail of a stream that could start a form of the key.

    A form split across two chunks is seen whole before any byte of it is sent:
    the longest suffix that is a proper prefix of a form waits for the next chunk.
    So does a tail that could still read back, through percent escapes or a `+`
    standing for a space, into the start of the key.
    """

    def __init__(self, key: bytes) -> None:
        self._key = key
        self._forms = encoded_forms(key)
        self._pending = b""

    def check(self, data: bytes) -> None:
        """Raises `Reflected` if any form is in `data` raw, or the key is in one
        of the decoded views of `data`; used for the headers."""
        if any(form in data for form in self._forms):
            raise Reflected()
        decoded, decoded_with_plus = _decoded_views(data)
        if self._key in decoded or self._key in decoded_with_plus:
            raise Reflected()

    def scan(self, chunk: bytes) -> bytes:
        """The bytes now safe to send; the rest are held until more arrive."""
        window = self._pending + chunk
        self.check(window)
        hold = max(
            self._longest_partial_suffix(window), self._longest_decoded_suffix(window)
        )
        self._pending = window[len(window) - hold :] if hold else b""
        return window[: len(window) - hold]

    def finish(self) -> bytes:
        """The held bytes, once the stream has ended and no form can complete."""
        pending, self._pending = self._pending, b""
        return pending

    def _longest_partial_suffix(self, window: bytes) -> int:
        best = 0
        for form in self._forms:
            first = form[:1]
            # Every position near the end where this form could start.
            start = max(0, len(window) - (len(form) - 1))
            at = window.find(first, start)
            while at >= 0:
                tail = window[at:]
                if len(tail) < len(form) and form.startswith(tail):
                    best = max(best, len(tail))
                    break
                at = window.find(first, at + 1)
        return best

    def _longest_decoded_suffix(self, window: bytes) -> int:
        """How long a tail may still decode into the start of the key.

        Only the last `3 * len(key) + 2` bytes can matter: a fully escaped key
        is three bytes to the byte, and two more cover an escape cut short.
        """
        best = 0
        for start in range(max(0, len(window) - (3 * len(self._key) + 2)), len(window)):
            suffix = window[start:]
            if len(suffix) <= best:
                break
            # A suffix ending inside an escape may still complete into the key
            # once its missing digits arrive, so its cut-off view counts too.
            cut = _INCOMPLETE_ESCAPE_END.search(suffix)
            for view in _decoded_views(suffix):
                if len(view) < len(self._key) and self._key.startswith(view):
                    best = len(suffix)
                    break
                if cut is not None:
                    whole = view[: len(view) - len(cut.group(0))]
                    if len(whole) < len(self._key) and self._key.startswith(whole):
                        best = len(suffix)
                        break
        return best


# ------------------------------- the upstream -------------------------------


class UpstreamResponse(Protocol):
    status: int
    reason: str

    def headers(self) -> List[Tuple[str, str]]: ...

    def read(self, size: int) -> bytes:
        """Up to `size` bytes as they arrive; b"" at the end."""
        ...

    def wait_at_most(self, seconds: float) -> None:
        """Bounds the next read, so the total time limit is a hard one."""
        ...

    def close(self) -> None: ...


class UpstreamConnection(Protocol):
    def send(
        self,
        method: str,
        path: str,
        headers: Sequence[Tuple[str, str]],
        body: bytes,
    ) -> UpstreamResponse: ...

    def close(self) -> None: ...


Resolver = Callable[[str, int], List[str]]
Connector = Callable[[ProxyService, str, ProxyLimits], UpstreamConnection]


def system_resolver(host: str, port: int) -> List[str]:
    """The addresses of a name from the system resolver; proxy variables play no part."""
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(entry[4][0]) for entry in found]


_NAT64 = ipaddress.ip_network("64:ff9b::/96")

# Special-purpose ranges that are not globally reachable (the IANA special-purpose
# address registries), refused by this table before any standard-library flag is
# read: the library's view of some of these ranges changed between patch releases.
# A few globally reachable exceptions inside 192.0.0.0/24 and 2001::/23 are refused
# too; no upstream service a proxy calls lives there.
_NOT_GLOBAL_V4 = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
_NOT_GLOBAL_V6 = tuple(
    ipaddress.ip_network(net)
    for net in (
        "::/8",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "5f00::/16",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
)


def _usable_ipv4(address: ipaddress.IPv4Address) -> bool:
    if any(address in net for net in _NOT_GLOBAL_V4):
        return False
    return address.is_global and not any(
        (
            address.is_private,
            address.is_reserved,
            address.is_loopback,
            address.is_link_local,
            address.is_multicast,
            address.is_unspecified,
        )
    )


def usable_address(text: str) -> bool:
    """A public unicast address; loopback, private, link-local and the rest are not.

    `is_reserved` covers `::/8`, so the deprecated IPv4-compatible `::a.b.c.d` and
    the translated `::ffff:0:a.b.c.d` forms are refused whatever they embed. A
    well-known NAT64 address is judged by the IPv4 address it reaches.
    """
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv4Address):
        return _usable_ipv4(address)
    if address.ipv4_mapped is not None:
        return _usable_ipv4(address.ipv4_mapped)
    if address in _NAT64:
        return _usable_ipv4(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    if any(address in net for net in _NOT_GLOBAL_V6):
        return False
    if address.sixtofour is not None and not _usable_ipv4(address.sixtofour):
        return False
    if address.teredo is not None and not _usable_ipv4(address.teredo[1]):
        return False
    return address.is_global and not any(
        (
            address.is_private,
            address.is_reserved,
            address.is_loopback,
            address.is_link_local,
            address.is_site_local,
            address.is_multicast,
            address.is_unspecified,
        )
    )


def tls_context() -> ssl.SSLContext:
    """TLS 1.2 or later, chain and host name checked against the system store."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


class _HttpsResponse:
    def __init__(
        self, response: http.client.HTTPResponse, sock: Optional[socket.socket]
    ) -> None:
        self._response = response
        self._sock = sock
        self.status: int = response.status
        self.reason: str = response.reason

    def headers(self) -> List[Tuple[str, str]]:
        return list(self._response.getheaders())

    def read(self, size: int) -> bytes:
        return self._response.read1(size)

    def wait_at_most(self, seconds: float) -> None:
        if self._sock is not None:
            self._sock.settimeout(seconds)

    def close(self) -> None:
        self._response.close()


class HttpsConnection:
    """One upstream call over `http.client`, connected to an address already checked."""

    def __init__(
        self,
        proxy: ProxyService,
        address: str,
        limits: ProxyLimits,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        checked = context or tls_context()
        # The total limit counts from here, so the handshake gets only what is left.
        started = time.monotonic()

        def remaining() -> float:
            return limits.total_seconds - (time.monotonic() - started)

        self._cut = threading.Event()
        cut = self._cut

        class Pinned(http.client.HTTPSConnection):
            def connect(self) -> None:
                if cut.is_set():
                    raise OSError("the connection was closed")
                sock: Optional[socket.socket] = None
                ssl_sock: Optional[ssl.SSLSocket] = None
                try:
                    left = remaining()
                    if left <= 0:
                        raise TimeoutError("the total time passed")
                    sock = socket.create_connection(
                        (address, proxy.port),
                        timeout=min(limits.connect_seconds, left),
                    )
                    # A close from the watchdog interrupts a handshake in progress.
                    self.sock = sock
                    if cut.is_set():
                        raise OSError("the connection was closed")
                    # Wrap without handshaking: wrap_socket with a handshake
                    # detaches the raw socket, so a close would miss it.
                    ssl_sock = checked.wrap_socket(
                        sock, server_hostname=proxy.host, do_handshake_on_connect=False
                    )
                    # Hand the TLS socket over at once, so a cut reaches it.
                    self.sock = ssl_sock
                    if cut.is_set():
                        raise OSError("the connection was closed")
                    left = remaining()
                    if left <= 0:
                        raise TimeoutError("the total time passed")
                    ssl_sock.settimeout(left)
                    # The name checked is the configured one, not the address.
                    ssl_sock.do_handshake()
                    if cut.is_set():
                        raise OSError("the connection was closed")
                    # After the connect, a silent upstream is cut off by the idle limit.
                    ssl_sock.settimeout(
                        max(min(limits.idle_seconds, remaining()), 0.001)
                    )
                except BaseException:
                    # Close whichever socket exists; the TLS layer owns both now.
                    if ssl_sock is not None:
                        ssl_sock.close()
                    elif sock is not None:
                        sock.close()
                    raise

        self._connection = Pinned(
            proxy.host, proxy.port, context=checked, timeout=limits.connect_seconds
        )

    def send(
        self,
        method: str,
        path: str,
        headers: Sequence[Tuple[str, str]],
        body: bytes,
    ) -> UpstreamResponse:
        self._connection.putrequest(
            method, path, skip_host=True, skip_accept_encoding=True
        )
        for name, value in headers:
            self._connection.putheader(name, value)
        self._connection.endheaders(body)
        return _HttpsResponse(self._connection.getresponse(), self._connection.sock)

    def close(self) -> None:
        self._cut.set()
        # Wake a thread blocked on the socket: a detached socket would not see close.
        sock = self._connection.sock
        if sock is not None:
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
            except OSError:
                pass
        self._connection.close()


def https_connector(
    proxy: ProxyService, address: str, limits: ProxyLimits
) -> UpstreamConnection:
    return HttpsConnection(proxy, address, limits)


class _Cutoff:
    """Closes whatever upstream connection exists when the total time is up.

    The watchdog timer runs before the connector, so the connection may not
    exist yet when it fires; the holder closes it as soon as one is set.
    """

    def __init__(self) -> None:
        self.late = threading.Event()
        self.connection: Optional[UpstreamConnection] = None
        self._lock = threading.Lock()

    def set(self, connection: UpstreamConnection) -> None:
        """Store the connection and close it at once if the limit already passed."""
        with self._lock:
            self.connection = connection
            if self.late.is_set():
                connection.close()

    def cut(self) -> None:
        """Mark the total time as spent and close any connection there is."""
        self.late.set()
        with self._lock:
            if self.connection is not None:
                self.connection.close()


# --------------------------------- the handler ------------------------------


class Slots:
    """Upstream connections: a total at once, and no tool holds more than its share.

    The share caps one tool and reserves nothing for any other.
    """

    def __init__(self, total: int, per_tool: int) -> None:
        self._total = total
        self._per_tool = per_tool
        self._held: Dict[str, int] = {}
        self._lock = threading.Lock()

    def try_acquire(self, tool: str) -> Optional[str]:
        """None when a slot is taken, else why not: "busy" at the total, "limit"
        when only this tool's cap is hit. The total is judged first, so a full
        broker is busy even to a tool that is also at its own cap."""
        with self._lock:
            if sum(self._held.values()) >= self._total:
                return "busy"
            if self._held.get(tool, 0) >= self._per_tool:
                return "limit"
            self._held[tool] = self._held.get(tool, 0) + 1
            return None

    def acquire(self, tool: str) -> bool:
        return self.try_acquire(tool) is None

    def release(self, tool: str) -> None:
        with self._lock:
            self._held[tool] -= 1
            if not self._held[tool]:
                del self._held[tool]


@dataclass
class Outcome:
    """What one request did, for the audit line. Never a value."""

    result: str = "ok"
    status: int = 0
    request_bytes: int = 0
    response_bytes: int = 0
    # Which bound refused a `limit` or `busy` request, from LIMIT_BOUNDS; else "".
    bound: str = ""


def audit_line(
    stamp: str,
    *,
    service: str,
    pid: int,
    ppid: int,
    tool: str,
    method: str,
    host: str,
    path: str,
    outcome: Outcome,
    seconds: float,
    session: str = "-",
) -> str:
    """One line per request: no header value, query, body or key.

    The parent pid is recorded for the reader of the log and never used to admit.
    The mode is the fixed word `proxy`, placed before `tool=` as on the get path.
    """
    # A `limit` or `busy` line names the bound from a closed list, as the
    # hand-out path does: a fixed word, never a value, header or body.
    bound = (
        f" limit={outcome.bound}"
        if outcome.result in ("limit", "busy") and outcome.bound in LIMIT_BOUNDS
        else ""
    )
    return (
        f"audit {stamp} service={service} pid={pid} ppid={ppid} mode=proxy "
        f"tool={tool} "
        f"method={method} host={host} path={path} status={outcome.status} "
        f"req={outcome.request_bytes} resp={outcome.response_bytes} "
        f"ms={int(seconds * 1000)} result={outcome.result}{bound} session={session}"
    )


def path_without_query(path: str) -> str:
    return path.split("?", 1)[0]


def frame(chunk: bytes) -> bytes:
    return struct.pack(">I", len(chunk)) + chunk


class ProxyHandler:
    """Serves one `request` after the peer check has named the sanctioned tool."""

    def __init__(
        self,
        config: Config,
        table: KeyTable,
        *,
        connector: Connector = https_connector,
        resolver: Resolver = system_resolver,
        clock: Callable[[], float] = time.monotonic,
        log: Callable[[str], None],
        stamp: Callable[[], str],
    ) -> None:
        self._config = config
        self._table = table
        self._connector = connector
        self._resolver = resolver
        self._clock = clock
        self._log = log
        self._stamp = stamp
        limits = config.limits
        self._slots = Slots(limits.connections, limits.per_tool_connections)
        self._rate = RateLimiter(
            total=limits.per_hour, per_service=limits.per_service_per_minute
        )

    @property
    def limits(self) -> ProxyLimits:
        """The limits this handler enforces; the server reuses them for its reads."""
        return self._config.limits

    def handle(
        self,
        header: RequestHeader,
        stream: Stream,
        out: Sink,
        *,
        tool: str,
        pid: int,
        ppid: int = 0,
        still_open: Optional[Callable[[], bool]] = None,
        session: str = "-",
        grant: Optional[Placement] = None,
    ) -> Outcome:
        """Answers one request on `out` and returns what happened.

        `still_open` is the server's own judgement that it is neither stopping,
        nor past its cap, nor cut; `None` means the caller has no such state.
        `grant` is the caller's session budget, counted beside the shared limit.
        """
        started = self._clock()
        outcome = Outcome()
        service = header.service if header.service in self._config.services else "-"
        method = header.method if header.method in METHODS else "-"
        proxy = self._config.proxies.get(header.service)
        host = proxy.host if proxy else "-"
        path = "-"
        try:
            proxy = check_request(header, self._config)
            path = path_without_query(header.path)
            self._run(header, proxy, stream, out, tool, outcome, still_open, grant)
        except Refusal as refusal:
            outcome.result = refusal.code
            outcome.bound = refusal.bound
            self._answer_code(out, refusal.code, refusal.bound)
        except TimeoutError:
            # The client stopped reading: the request is aborted and the slot goes back.
            outcome.result = "limit"
            outcome.bound = "idle"
        except OSError:
            outcome.result = "client-closed"
        self._log(
            audit_line(
                self._stamp(),
                service=service,
                pid=pid,
                ppid=ppid,
                tool=tool,
                method=method,
                host=host,
                path=path,
                outcome=outcome,
                seconds=self._clock() - started,
                session=session,
            )
        )
        return outcome

    # The steps after the request is checked.

    def _run(
        self,
        header: RequestHeader,
        proxy: ProxyService,
        stream: Stream,
        out: Sink,
        tool: str,
        outcome: Outcome,
        still_open: Optional[Callable[[], bool]],
        grant: Optional[Placement] = None,
    ) -> None:
        limits = self._config.limits
        # The slot is taken before the body is read, so one tool cannot hold every
        # handler thread in the body phase; the key is read only just before the send.
        reason = self._slots.try_acquire(tool)
        if reason is not None:
            raise Refusal(
                reason,
                "upstream slots",
                "broker-connections" if reason == "busy" else "program-connections",
            )
        try:
            # The session's budget counts only a call the shared limit admits, and
            # a call the budget refuses spends none of the shared hour.
            if grant is None:
                why = self._rate.admit_why(header.service)
            else:
                why = grant.admit_through(
                    header.service, lambda: self._rate.admit_why(header.service)
                )
            if why is not None:
                raise Refusal("limit", "request rate", why)
            if self._table.get(header.service) is None:
                raise Refusal("not-loaded")
            try:
                # The calling client's stall, not the vendor's silence: it stays
                # at 120 seconds, or the idle bound if that is lower.
                body = stream.read_exact(
                    header.body_len, limits.client_idle_seconds, limits.total_seconds
                )
            except Malformed:
                raise Refusal("malformed", "the body did not arrive") from None
            outcome.request_bytes = len(body)
            address = self._address(proxy)
            self._relay(header, proxy, body, address, out, outcome, still_open)
        finally:
            self._slots.release(tool)

    def _address(self, proxy: ProxyService) -> str:
        try:
            found = self._resolver(proxy.host, proxy.port)
        except OSError:
            raise Refusal("upstream-unreachable", "the name did not resolve") from None
        if not found or not all(usable_address(item) for item in found):
            raise Refusal(
                "upstream-unreachable", "the name resolves to a local address"
            )
        return found[0]

    def _relay(
        self,
        header: RequestHeader,
        proxy: ProxyService,
        body: bytes,
        address: str,
        out: Sink,
        outcome: Outcome,
        still_open: Optional[Callable[[], bool]],
    ) -> None:
        limits = self._config.limits
        deadline = self._clock() + limits.total_seconds
        connection: Optional[UpstreamConnection] = None
        response: Optional[UpstreamResponse] = None
        holder = _Cutoff()
        late = holder.late
        # The whole call ends at the deadline, so the watchdog is made before
        # the connector and its later waits use the time left, never a new total.
        left = deadline - self._clock()
        if left <= 0:
            raise Refusal("limit", "the total time passed", "total-time")
        watchdog = threading.Timer(left, holder.cut)
        watchdog.daemon = True
        watchdog.start()

        def after_deadline() -> bool:
            return late.is_set() or self._clock() >= deadline

        try:
            try:
                connection = self._connector(
                    proxy,
                    address,
                    dataclasses.replace(
                        limits,
                        connect_seconds=min(limits.connect_seconds, left),
                        total_seconds=left,
                    ),
                )
                holder.set(connection)
                if late.is_set() or self._clock() >= deadline:
                    raise Refusal("limit", "the total time passed", "total-time")
                # A request admitted before a stop or the cap must not send the
                # key after it; this is the last check before the key leaves.
                if still_open is not None and not still_open():
                    raise Refusal("expired")
                key = self._table.get(header.service)
                if key is None:
                    raise Refusal("not-loaded")
                scanner = ReflectionScanner(key.encode())
                request_headers = build_request_headers(proxy, header, key)
                # Once more with the key in hand and the request built: a cut or a
                # stop latched during the read still ends the call, and only the
                # send follows.
                if still_open is not None and not still_open():
                    raise Refusal("expired")
                response = connection.send(
                    header.method,
                    header.path,
                    request_headers,
                    body,
                )
                if late.is_set() or self._clock() >= deadline:
                    raise Refusal("limit", "the total time passed", "total-time")
            except TimeoutError:
                if after_deadline():
                    raise Refusal(
                        "limit", "the total time passed", "total-time"
                    ) from None
                raise Refusal("limit", "the upstream was too slow", "idle") from None
            except ssl.SSLError:
                if after_deadline():
                    raise Refusal(
                        "limit", "the total time passed", "total-time"
                    ) from None
                raise Refusal("upstream-tls") from None
            except (OSError, http.client.HTTPException):
                if after_deadline():
                    raise Refusal(
                        "limit", "the total time passed", "total-time"
                    ) from None
                raise Refusal("upstream-unreachable") from None
            outcome.status = response.status
            headers = self._answer_headers(response, scanner)
            line = self._header_line(response.status, headers)
            if len(line) > MAX_HEADER_LINE:
                raise Refusal(
                    "limit", "the answer header line is over the bound", "response-size"
                )
            self._write(out, line)
            self._stream_body(
                response, scanner, out, outcome, deadline, late, still_open
            )
        finally:
            watchdog.cancel()
            if response is not None:
                response.close()
            if connection is not None:
                connection.close()

    def _answer_headers(
        self, response: UpstreamResponse, scanner: ReflectionScanner
    ) -> Dict[str, str]:
        raw = response.headers()
        try:
            scanner.check(
                "\r\n".join(
                    [str(response.status), str(response.reason)]
                    + [f"{name}: {value}" for name, value in raw]
                ).encode("latin-1", "replace")
            )
        except Reflected:
            raise Refusal("reflected") from None
        relayed: Dict[str, str] = {}
        for name, value in raw:
            lowered = name.lower()
            if lowered == "content-encoding" and value.strip().lower() not in (
                "",
                "identity",
            ):
                raise Refusal("upstream-encoding")
            if lowered in DROPPED_RESPONSE_HEADERS or lowered == "content-encoding":
                continue
            relayed[name] = f"{relayed[name]}, {value}" if name in relayed else value
        if (
            len(relayed) > MAX_HEADERS
            or any(len(n) > MAX_HEADER_NAME for n in relayed)
            or any(len(v) > MAX_HEADER_VALUE for v in relayed.values())
        ):
            raise Refusal(
                "limit", "the answer headers are over the bounds", "response-size"
            )
        return relayed

    @staticmethod
    def _header_line(status: int, headers: Dict[str, str]) -> bytes:
        line = {"ok": True, "status": status, "headers": headers, "stream": True}
        return json.dumps(line).encode() + b"\n"

    @staticmethod
    def _write(out: Sink, data: bytes) -> None:
        out.write(data, WRITE_SECONDS)

    def _answer_code(self, out: Sink, code: str, bound: str = "") -> None:
        reply: Dict[str, object] = {"ok": False, "code": code}
        # Which limit was full, as one word of the closed list: never a count, a
        # session label or anything about another caller.
        if code in ("limit", "busy") and bound in REPLY_BOUNDS:
            reply["reason"] = bound
        try:
            self._write(out, json.dumps(reply).encode() + b"\n")
        except OSError:
            pass

    def _stream_body(
        self,
        response: UpstreamResponse,
        scanner: ReflectionScanner,
        out: Sink,
        outcome: Outcome,
        deadline: float,
        late: threading.Event,
        still_open: Optional[Callable[[], bool]] = None,
    ) -> None:
        """Relays chunk by chunk; the answer ends with a zero-length chunk and a result line.

        A stop, the cap or a cut of the calling session ends the answer at the
        next chunk boundary.
        """
        limits = self._config.limits
        verdict = "ok"
        try:
            while True:
                if still_open is not None and not still_open():
                    raise Refusal("expired")
                left = deadline - self._clock()
                if left <= 0:
                    raise Refusal("limit", "total time", "total-time")
                try:
                    # The vendor's silence between chunks follows the idle bound.
                    response.wait_at_most(min(limits.idle_seconds, left))
                    data = response.read(RELAY_CHUNK)
                except TimeoutError:
                    raise Refusal("limit", "idle", "idle") from None
                except (OSError, http.client.HTTPException):
                    if late.is_set():
                        raise Refusal("limit", "total time", "total-time") from None
                    raise Refusal(
                        "upstream-unreachable", "the answer broke off"
                    ) from None
                if not data:
                    break
                outcome.response_bytes += len(data)
                if outcome.response_bytes > limits.response_bytes:
                    raise Refusal("limit", "response size", "response-size")
                try:
                    safe = scanner.scan(data)
                except Reflected:
                    raise Refusal("reflected") from None
                if safe:
                    self._write(out, frame(safe))
            rest = scanner.finish()
            if rest:
                self._write(out, frame(rest))
        except Refusal as refusal:
            verdict = refusal.code
            outcome.bound = refusal.bound
        outcome.result = verdict
        self._write(out, END_OF_BODY + json.dumps({"result": verdict}).encode() + b"\n")


# ------------------------------- the answer ---------------------------------


def parse_answer_line(line: bytes) -> Dict[str, object]:
    """An answer header the client reads, held to the same bounds as a request line."""
    try:
        parsed = json.loads(line)
    except RecursionError:
        raise Malformed("the answer is nested too deeply") from None
    except ValueError:
        raise Malformed("the answer is not JSON") from None
    if not isinstance(parsed, dict):
        raise Malformed("the answer is not an object")
    if _nests_deeper(parsed, MAX_NESTING):
        raise Malformed("the answer is nested too deeply")
    headers = parsed.get("headers", {})
    if not isinstance(headers, dict):
        raise Malformed("the answer headers are not a map")
    if len(headers) > MAX_HEADERS:
        raise Malformed("the answer has too many headers")
    for name, value in headers.items():
        if len(name) > MAX_HEADER_NAME:
            raise Malformed("an answer header name is too long")
        if not isinstance(value, str) or len(value) > MAX_HEADER_VALUE:
            raise Malformed("an answer header value is not allowed")
    return parsed


def read_answer_body(
    stream: Stream, limit: int, idle_seconds: float
) -> Iterator[bytes]:
    """The body chunks, then the result line; raises `Malformed` or `Refusal` on a bad end.

    A chunk whose length prefix passes the response limit, or a body that adds up
    past it, is refused before that many bytes are read.
    """
    total = 0
    while True:
        (size,) = struct.unpack(">I", stream.read_exact(4, idle_seconds))
        if size == 0:
            break
        total += size
        if size > limit or total > limit:
            raise Malformed("a chunk is longer than the response limit")
        yield stream.read_exact(size, idle_seconds)
    trailer = parse_answer_line(stream.read_line(MAX_HEADER_LINE, HEADER_SECONDS))
    result = trailer.get("result")
    if result != "ok":
        code = result if result in WINDOWS_CODES else "malformed"
        raise Refusal(str(code), "the answer ended with an error")
