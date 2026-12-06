"""The proxy's upstream over real TLS on a local server: chain, name, expiry, redirects, streaming.

A test root stands in for one added to the machine's store: it is loaded into the
context the connector uses, and nothing is installed anywhere. These tests need the
`openssl` command to make certificates and skip without it.
"""

import json
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, List, Optional, Tuple

import pytest

from keysteward import config as cfg
from keysteward import proxy_windows as px
from keysteward.table import KeyTable
from winfakes import SENTINEL, USER_SID, RecordingSink, ScriptedSource

HOST = "api.example.com"
KEY = f"{SENTINEL}-alpha"


def find_openssl() -> Optional[str]:
    found = shutil.which("openssl")
    if found:
        return found
    git = Path("C:/Program Files/Git/usr/bin/openssl.exe")
    return str(git) if git.exists() else None


pytestmark = pytest.mark.skipif(find_openssl() is None, reason="no openssl command")


def openssl(directory: Path, *args: str) -> None:
    result = subprocess.run(
        [find_openssl() or "openssl", *args],
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        pytest.skip(
            f"this openssl cannot make the test certificate: {result.stderr[-120:]}"
        )


class Authority:
    def __init__(self, directory: Path, name: str) -> None:
        self.dir, self.name = directory, name
        openssl(
            directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", f"{name}.key", "-out", f"{name}.pem", "-days", "2",
            "-subj", f"/CN=Test Root {name}",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        )  # fmt: skip
        self.pem = directory / f"{name}.pem"

    def leaf(self, label: str, dns: str, *, expired: bool = False) -> Tuple[Path, Path]:
        d = self.dir
        (d / f"{label}.ext").write_text(
            f"subjectAltName=DNS:{dns}\nauthorityKeyIdentifier=keyid\n"
            "subjectKeyIdentifier=hash\nbasicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        )
        openssl(d, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{label}.key",
                "-out", f"{label}.csr", "-subj", f"/CN={dns}")  # fmt: skip
        window = ["-not_before", "20200101000000Z", "-not_after", "20200102000000Z"]
        window = window if expired else ["-days", "1"]
        openssl(d, "x509", "-req", "-in", f"{label}.csr", "-CA", f"{self.name}.pem",
                "-CAkey", f"{self.name}.key", "-CAcreateserial", "-out", f"{label}.pem",
                "-extfile", f"{label}.ext", *window)  # fmt: skip
        return d / f"{label}.pem", d / f"{label}.key"


def self_signed(directory: Path, label: str, dns: str) -> Tuple[Path, Path]:
    openssl(
        directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", f"{label}.key", "-out", f"{label}.pem", "-days", "1",
        "-subj", f"/CN={dns}", "-addext", f"subjectAltName=DNS:{dns}",
    )  # fmt: skip
    return directory / f"{label}.pem", directory / f"{label}.key"


class TlsServer:
    """A one-thread TLS server that runs `handler` on each connection."""

    def __init__(
        self,
        cert: Path,
        key: Path,
        handler: Callable[[ssl.SSLSocket], None],
        *,
        maximum: Optional[ssl.TLSVersion] = None,
    ) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        if maximum is not None:
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            context.maximum_version = maximum
            context.set_ciphers("ALL:@SECLEVEL=0")
        self._context = context
        self._handler = handler
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self._listener.settimeout(0.2)
        self.port = self._listener.getsockname()[1]
        self.accepted = 0
        self.failed_handshakes = 0
        self._done = False
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._done:
            try:
                raw, _ = self._listener.accept()
            except (socket.timeout, OSError):
                continue
            self.accepted += 1
            try:
                with self._context.wrap_socket(raw, server_side=True) as conn:
                    self._handler(conn)
            except (ssl.SSLError, OSError):
                self.failed_handshakes += 1

    def close(self) -> None:
        self._done = True
        self._thread.join(timeout=2)
        self._listener.close()


def read_request(conn: ssl.SSLSocket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def respond(body: bytes, status: str = "200 OK", extra: str = "") -> Callable:
    def handler(conn: ssl.SSLSocket) -> None:
        read_request(conn)
        head = f"HTTP/1.1 {status}\r\n{extra}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        conn.sendall(head.encode() + body)

    return handler


@pytest.fixture
def pki(tmp_path):
    return Authority(tmp_path, "root")


@pytest.fixture
def servers():
    made: List[TlsServer] = []
    yield made
    for server in made:
        server.close()


def handler_for(server: TlsServer, ca: Optional[Path], lines: List[str], limits=None):
    context = px.tls_context()
    if ca is not None:
        context.load_verify_locations(str(ca))
    limits = limits or cfg.ProxyLimits()
    config = cfg.Config(
        services=("alpha",),
        sanctioned={},
        vault="V",
        account=None,
        op="",
        max_seconds=3600.0,
        socket_override=None,
        user_sid=USER_SID,
        proxies={
            "alpha": cfg.ProxyService(
                host=HOST, port=server.port, header="Authorization",
                value_format="Bearer {key}", pass_headers=(),
            )
        },
        limits=limits,
    )  # fmt: skip
    table = KeyTable()
    table.load("alpha", KEY.encode())
    return px.ProxyHandler(
        config,
        table,
        # The checked address is public; the test server is local, so connect there.
        connector=lambda proxy, address, lim: px.HttpsConnection(
            proxy, "127.0.0.1", lim, context
        ),
        resolver=lambda host, port: ["93.184.216.34"],
        log=lines.append,
        stamp=lambda: "T",
    )


def ask(handler: px.ProxyHandler, path: str = "/v1/x"):
    header = px.parse_request_header(
        json.dumps(
            {"v": 1, "op": "request", "service": "alpha", "method": "GET", "path": path,
             "headers": {}, "body_len": 0}
        ).encode(),
        cfg.DEFAULT_LIMITS,
    )  # fmt: skip
    sink = RecordingSink()
    outcome = handler.handle(
        header, px.Stream(ScriptedSource(b"")), sink, tool="t", pid=1
    )
    return outcome, sink


def start(servers, cert, key, handler, **kwargs) -> TlsServer:
    server = TlsServer(cert, key, handler, **kwargs)
    servers.append(server)
    return server


def test_a_chain_to_a_trusted_root_with_the_right_name_is_served_and_the_key_is_sent(
    pki, servers
):
    seen: List[bytes] = []

    def handler(conn):
        request = read_request(conn)
        seen.append(request)
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        )

    cert, key = pki.leaf("good", HOST)
    server = start(servers, cert, key, handler)
    outcome, sink = ask(handler_for(server, pki.pem, []))
    assert (outcome.result, outcome.status, outcome.response_bytes) == ("ok", 200, 5)
    request = seen[0].decode()
    assert f"Authorization: Bearer {KEY}" in request
    assert f"Host: {HOST}:{server.port}" in request
    assert "Accept-Encoding: identity" in request and "Connection: close" in request


@pytest.mark.parametrize(
    "case", ["wrong-name", "untrusted-root", "self-signed", "expired"]
)
def test_a_bad_upstream_certificate_is_upstream_tls_and_no_request_is_sent(
    pki, servers, tmp_path, case
):
    other = Authority(tmp_path, "other")
    seen: List[bytes] = []
    if case == "wrong-name":
        cert, key = pki.leaf("c", "other.example.net")
    elif case == "untrusted-root":
        cert, key = other.leaf("c", HOST)
    elif case == "self-signed":
        cert, key = self_signed(tmp_path, "c", HOST)
    else:
        cert, key = pki.leaf("c", HOST, expired=True)
    server = start(servers, cert, key, lambda conn: seen.append(read_request(conn)))
    outcome, sink = ask(handler_for(server, pki.pem, []))
    assert json.loads(sink.data.split(b"\n")[0]) == {
        "ok": False,
        "code": "upstream-tls",
    }
    assert outcome.result == "upstream-tls"
    # The handshake failed, so the credential never left.
    assert seen == []


def test_a_root_that_is_not_trusted_is_accepted_once_it_is(pki, servers):
    cert, key = pki.leaf("good", HOST)
    server = start(servers, cert, key, respond(b"ok"))
    assert ask(handler_for(server, None, []))[0].result == "upstream-tls"
    assert ask(handler_for(server, pki.pem, []))[0].result == "ok"


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1])
def test_tls_1_0_and_1_1_are_refused(pki, servers, version):
    cert, key = pki.leaf("good", HOST)
    try:
        server = start(servers, cert, key, respond(b"ok"), maximum=version)
    except (ssl.SSLError, ValueError) as exc:
        pytest.skip(f"this TLS library cannot serve {version.name}: {exc}")
    # A client that allows the old version can talk to it, so the refusal is ours.
    permissive = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    permissive.load_verify_locations(str(pki.pem))
    permissive.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    permissive.set_ciphers("ALL:@SECLEVEL=0")
    try:
        with socket.create_connection(("127.0.0.1", server.port), timeout=3) as raw:
            with permissive.wrap_socket(raw, server_hostname=HOST):
                pass
    except (ssl.SSLError, OSError):
        pytest.skip("this TLS library will not negotiate the old version at all")
    outcome, _ = ask(handler_for(server, pki.pem, []))
    assert outcome.result == "upstream-tls"


def test_the_default_context_asks_for_tls_1_2_or_later_and_checks_the_name():
    context = px.tls_context()
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert context.check_hostname is True and context.verify_mode == ssl.CERT_REQUIRED


# ------------------------------ W15 on real sockets --------------------------


def test_a_redirect_is_returned_and_the_second_host_is_never_reached(pki, servers):
    cert, key = pki.leaf("good", HOST)
    second = start(servers, cert, key, respond(b"second"))
    first = start(
        servers,
        cert,
        key,
        respond(b"", "302 Found", f"Location: https://{HOST}:{second.port}/next\r\n"),
    )
    outcome, sink = ask(handler_for(first, pki.pem, []))
    head = json.loads(sink.data.split(b"\n")[0])
    assert head["status"] == 302
    assert head["headers"]["Location"] == f"https://{HOST}:{second.port}/next"
    time.sleep(0.3)
    assert second.accepted == 0


def test_chunks_reach_the_client_while_the_upstream_is_still_producing(pki, servers):
    sent_last = []

    def handler(conn):
        read_request(conn)
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
        for index in range(3):
            body = f"event-{index}\n\n".encode()
            conn.sendall(f"{len(body):x}\r\n".encode() + body + b"\r\n")
            time.sleep(0.4)
        sent_last.append(time.monotonic())
        conn.sendall(b"0\r\n\r\n")

    cert, key = pki.leaf("good", HOST)
    server = start(servers, cert, key, handler)
    stamps: List[float] = []

    class Timed(RecordingSink):
        def write(self, data: bytes, timeout: float) -> None:
            stamps.append(time.monotonic())
            super().write(data, timeout)

    header = px.parse_request_header(
        json.dumps({"v": 1, "op": "request", "service": "alpha", "method": "GET",
                    "path": "/s", "headers": {}, "body_len": 0}).encode(),
        cfg.DEFAULT_LIMITS,
    )  # fmt: skip
    sink = Timed()
    px_handler = handler_for(server, pki.pem, [])
    outcome = px_handler.handle(
        header, px.Stream(ScriptedSource(b"")), sink, tool="t", pid=1
    )
    assert outcome.result == "ok"
    # The answer header and the first event were written before the last was sent.
    assert stamps[1] < sent_last[0]
    assert sink.data.count(b"event-") == 3


def test_an_upstream_that_sends_no_byte_is_cut_off_by_the_idle_limit(pki, servers):
    def silent(conn):
        read_request(conn)
        time.sleep(2)

    cert, key = pki.leaf("good", HOST)
    server = start(servers, cert, key, silent)
    quick = cfg.ProxyLimits(idle_seconds=0.4)
    outcome, sink = ask(handler_for(server, pki.pem, [], limits=quick))
    assert json.loads(sink.data.split(b"\n")[0]) == {"ok": False, "code": "limit"}


def test_a_gzip_answer_over_real_http_is_upstream_encoding(pki, servers):
    cert, key = pki.leaf("good", HOST)
    server = start(
        servers, cert, key, respond(b"\x1f\x8b", extra="Content-Encoding: gzip\r\n")
    )
    outcome, sink = ask(handler_for(server, pki.pem, []))
    assert json.loads(sink.data.split(b"\n")[0]) == {
        "ok": False,
        "code": "upstream-encoding",
    }


def test_a_key_echoed_over_real_http_is_reflected_and_not_sent(pki, servers):
    cert, key = pki.leaf("good", HOST)
    server = start(servers, cert, key, respond(f"you sent {KEY}".encode()))
    outcome, sink = ask(handler_for(server, pki.pem, []))
    assert outcome.result == "reflected"
    assert KEY.encode() not in sink.data
    assert struct.pack(">I", 0) in sink.data
