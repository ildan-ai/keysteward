#!/usr/bin/env -S python3 -I
"""A loopback-only HTTP adapter in front of the keysteward client.

The adapter binds 127.0.0.1 (or ::1), hands a per-run bearer token and the
base URL to a child command through its environment, and relays the child's
allowed GET/POST requests to `keysteward request` as a subprocess. A tool
that only knows "base URL plus API key" can thus reach the broker while the
long-lived secret stays with the broker: the child sees only the short-lived
per-run token, which never leaves memory or the child's environment.

Usage:
    ks_http_adapter.py [--client PATH] --service SERVICE --allow-path PATH
        [--allow-path PATH ...] [--host HOST] [--port PORT]
        [--token-env NAME ...] [--url-env NAME ...] -- COMMAND [ARG ...]

This is not a general proxy: the service name is fixed on the command line,
only loopback addresses may be bound, every request needs the run token,
and only a small allow-list of paths is forwarded.
"""

import hmac
import http.server
import ipaddress
import json
import os
import re
import resource
import secrets
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading

ALLOWED_METHODS = ("GET", "POST")
FORWARD_HEADERS = ("content-type", "accept", "anthropic-version")
RESPONSE_HEADERS = ("content-type", "cache-control", "retry-after", "x-request-id")
MAX_BODY = 1_048_576
MAX_HEADER_VALUE = 256
MAX_TARGET = 2048

USAGE = (
    "usage: ks_http_adapter.py [--client PATH] --service SERVICE"
    " --allow-path PATH [--allow-path PATH ...] [--host HOST] [--port PORT]"
    " [--token-env NAME ...] [--url-env NAME ...] -- COMMAND [ARG ...]"
)

_SERVICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")


def is_loopback(host: str) -> bool:
    """True only for an IP literal that ipaddress calls loopback."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        # Names (even "localhost") and empty strings must not bind.
        return False
    return bool(addr.is_loopback)


def path_allowed(target: str, allow: list[str]) -> bool:
    """Decide whether a request target may be relayed.

    Only the part before `?` is matched against the allow list; the query is
    forwarded as it came. The path must be a plain hierarchical path (no
    traversal, no empty segments) that equals an allow entry or extends one
    that ends in a slash. No escape (`%`) is accepted anywhere in the target,
    so a request cannot hide a dot segment or a copy of the run token in
    an encoded form.
    """
    if any(ch == "#" or ch == " " or not 32 <= ord(ch) <= 126 for ch in target):
        return False
    path = target.partition("?")[0]
    if not path.startswith("/"):
        return False
    if "%" in target or "\\" in path:
        return False
    bare = path[:-1] if path.endswith("/") and len(path) > 1 else path
    segments = bare.split("/")
    # Segments are checked between the leading and any trailing slash; a
    # single trailing slash is the prefix form, not an empty segment.
    if any(seg in ("", ".", "..") for seg in segments[1:]):
        return False
    return any(
        path == entry or (entry.endswith("/") and path.startswith(entry))
        for entry in allow
    )


def _target_ok(target: str) -> bool:
    """Shape check for the raw request target, before the allow list."""
    if not target or len(target) > MAX_TARGET:
        return False
    if not target.startswith("/"):
        return False
    return all(32 <= ord(ch) <= 126 and ch not in " #" for ch in target)


def _head_value_ok(value) -> bool:
    """Answer headers must be printable ASCII so a raw relay stays sane."""
    return isinstance(value, str) and all(32 <= ord(ch) <= 126 for ch in value)


def _parse_head(line: bytes):
    """Split the client's first stdout line into (status, headers) or None."""
    try:
        head = json.loads(line)
    except ValueError:
        return None
    if not isinstance(head, dict):
        return None
    status = head.get("status")
    # bool is an int subclass; a truthy flag must not pass as a status.
    if type(status) is not int or not 100 <= status <= 599:
        return None
    headers = head.get("headers")
    return status, headers if isinstance(headers, dict) else {}


def make_server(
    host,
    port,
    service,
    allow,
    client,
    token,
) -> http.server.ThreadingHTTPServer:
    """Validate everything, then bind a loopback-only relay server."""
    if not is_loopback(host):
        raise ValueError("host must be a loopback IP literal")
    if not allow:
        raise ValueError("at least one --allow-path is required")
    for entry in allow:
        if not entry.startswith("/"):
            raise ValueError("allowed paths must start with /")
        if "?" in entry or "%" in entry or ".." in entry:
            raise ValueError("allowed paths must not contain ?, % or ..")
        if any(ch.isspace() for ch in entry):
            raise ValueError("allowed paths must not contain whitespace")
    if not _SERVICE_RE.fullmatch(service or ""):
        raise ValueError("bad service name")
    if len(token) < 16:
        raise ValueError("run secret too short")

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30
        sys_version = ""

        def log_message(self, fmt, *args):
            # Base-class text would carry paths, headers and bodies; the
            # fixed line goes out through log_request instead.
            pass

        def log_error(self, fmt, *args):
            pass

        def send_error(self, code, message=None, explain=None):
            # The base class would put the raw request line in the page, and
            # that line may carry the token. Send a fixed body instead.
            self._reject(code, b"bad request")

        def log_request(self, code="-", size="-"):
            name = self.command if self.command in ALLOWED_METHODS else "other"
            sys.stderr.write(f"ks-http-adapter: {name} {code}\n")

        def _reject(self, code, body, allow_header=False):
            self.send_response(code)
            if allow_header:
                self.send_header("Allow", "GET, POST")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            if self.command != "HEAD":
                self.wfile.write(body)

        def _presented(self):
            expected = token.encode()
            candidates = []
            auth = self.headers.get("Authorization")
            if auth is not None:
                scheme, _, value = auth.partition(" ")
                if scheme == "Bearer" and value.strip():
                    candidates.append(value.strip())
            for name in ("x-api-key", "x-goog-api-key"):
                value = self.headers.get(name)
                if value is not None:
                    candidates.append(value)
            return [
                hmac.compare_digest(candidate.encode(), expected)
                for candidate in candidates
            ]

        def _relay(self, proc, body):
            try:
                proc.stdin.write(body)
                proc.stdin.close()
            except OSError:
                proc.kill()
                self._reject(502, b"bad gateway")
                return
            parsed = _parse_head(proc.stdout.readline(65536))
            if parsed is None:
                proc.kill()
                self._reject(502, b"bad gateway")
                return
            status, headers = parsed
            self.send_response(status)
            for name, value in headers.items():
                if isinstance(name, str) and name.lower() in RESPONSE_HEADERS:
                    if _head_value_ok(value):
                        self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            try:
                while True:
                    chunk = proc.stdout.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                # The browser side hung up; the child must not linger.
                proc.kill()
                return
            if proc.wait() != 0:
                # The answer was cut short after the head went out. Reset the
                # connection so the tool sees an error, not a short body that
                # looks complete.
                self.connection.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                )
                # Close every handle now: the server's own orderly shutdown
                # would send a clean end before the reset.
                self.wfile.close()
                self.rfile.close()
                self.connection.close()

        def _handle(self):
            if not any(self._presented()):
                self._reject(401, b"unauthorized")
                return
            method = self.command
            if method not in ALLOWED_METHODS:
                self._reject(405, b"method not allowed", allow_header=True)
                return
            # The raw request-line target: http.server rewrites a leading `//`
            # in self.path, which would hide an empty segment from the check.
            parts = self.requestline.split(" ")
            target = parts[1] if len(parts) == 3 else ""
            if not _target_ok(target):
                self._reject(400, b"bad request")
                return
            if not path_allowed(target, allow):
                self._reject(403, b"forbidden")
                return
            length_text = self.headers.get("Content-Length")
            chunked = self.headers.get("Transfer-Encoding") is not None
            if method == "POST":
                if chunked or length_text is None or not length_text.strip().isdigit():
                    self._reject(411, b"length required")
                    return
                length = int(length_text)
                if length > MAX_BODY:
                    # Oversize bodies are refused unread.
                    self._reject(413, b"payload too large")
                    return
                body = self.rfile.read(length)
                if len(body) != length:
                    # The peer hung up mid-body; never forward half a request.
                    self._reject(400, b"bad request")
                    return
                if body.count(token.encode()):
                    # Same rule as the target and the headers.
                    self._reject(400, b"bad request")
                    return
            else:
                if chunked or (length_text is not None and length_text.strip() != "0"):
                    self._reject(400, b"bad request")
                    return
                body = b""
            forward = []
            for name in FORWARD_HEADERS:
                value = self.headers.get(name)
                if value is None:
                    continue
                if len(value) > MAX_HEADER_VALUE or any(
                    not 32 <= ord(ch) <= 126 for ch in value
                ):
                    self._reject(400, b"bad request")
                    return
                forward.extend(["--header", f"{name}:{value}"])
            # The client's argv is visible to other processes of this user and
            # the values go upstream, so a request may not carry the run token
            # anywhere but the auth header.
            if any(text.count(token) for text in (target, *forward)):
                self._reject(400, b"bad request")
                return
            try:
                proc = subprocess.Popen(
                    [client, "request", service, method, target, *forward],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                self._reject(502, b"bad gateway")
                return
            try:
                self._relay(proc, body)
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()

        def do_GET(self):
            try:
                self._handle()
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                self.close_connection = True

        do_POST = do_GET
        do_PUT = do_GET
        do_DELETE = do_GET
        do_PATCH = do_GET
        do_HEAD = do_GET
        do_OPTIONS = do_GET

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

        def server_bind(self):
            # The base class looks up a name for the address here, and a slow
            # name server would hold up the launched tool for many seconds.
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]

    server = Server((host, port), Handler)
    # A surprising bind target (multicast, any-address tricks) would expose
    # the token to other machines; refuse instead of serving.
    if not is_loopback(server.server_address[0]):
        server.server_close()
        raise ValueError("bound address is not loopback")
    return server


class _UsageError(Exception):
    pass


def _take(argv, index):
    if index + 1 >= len(argv):
        raise _UsageError
    return argv[index + 1]


def _parse(argv):
    client = "keysteward"
    service = None
    allow: list[str] = []
    host = "127.0.0.1"
    port = 0
    secret_names: list[str] = []
    url_names: list[str] = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--":
            index += 1
            break
        match arg:
            case "--client":
                client = _take(argv, index)
            case "--service":
                service = _take(argv, index)
            case "--allow-path":
                allow.append(_take(argv, index))
            case "--host":
                host = _take(argv, index)
            case "--port":
                port = int(_take(argv, index))
            case "--token-env":
                secret_names.append(_take(argv, index))
            case "--url-env":
                url_names.append(_take(argv, index))
            case _:
                raise _UsageError
        index += 2
    if not 0 <= port <= 65535:
        raise _UsageError
    if not is_loopback(host):
        raise _UsageError
    if service is None or not allow:
        raise _UsageError
    command = argv[index:]
    if not command:
        raise _UsageError
    return client, service, allow, host, port, secret_names, url_names, command


def main(argv: list[str]) -> int:
    try:
        parsed = _parse(argv)
    except (_UsageError, ValueError):
        # One fixed line: nothing about the request or the caller is echoed.
        sys.stderr.write(USAGE + "\n")
        return 2
    client, service, allow, host, port, secret_names, url_names, command = parsed
    # The token lives in this process and the child's environment; a core file
    # would write it to disk, so none is allowed (the child inherits the limit).
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # A fresh secret per run: a token leaked from one run must not open the
    # next one, and it never touches disk.
    secret = secrets.token_urlsafe(32)
    try:
        server = make_server(host, port, service, allow, client, secret)
    except ValueError:
        sys.stderr.write(USAGE + "\n")
        return 2
    serve_thread = threading.Thread(target=server.serve_forever, daemon=True)
    serve_thread.start()
    port = server.server_address[1]
    base_url = f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"
    env = dict(os.environ)
    for name in secret_names or ["KS_ADAPTER_TOKEN"]:
        env[name] = secret
    for name in url_names or ["KS_ADAPTER_URL"]:
        env[name] = base_url
    child = None

    def stop_child(signum, frame):
        if child is not None and child.poll() is None:
            child.terminate()

    signal.signal(signal.SIGTERM, stop_child)
    signal.signal(signal.SIGINT, stop_child)
    try:
        child = subprocess.Popen(command, env=env)
    except OSError:
        server.shutdown()
        server.server_close()
        serve_thread.join(timeout=5)
        sys.stderr.write("ks-http-adapter: cannot run command\n")
        return 127
    code = child.wait()
    server.shutdown()
    server.server_close()
    serve_thread.join(timeout=5)
    # A child killed by a signal reports as a negative wait status.
    return 128 - code if code < 0 else code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
