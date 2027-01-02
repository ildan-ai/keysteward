"""Closed-schema TOML config, path defaults and the start-time refusals."""

from __future__ import annotations

import ntpath
import os
import re
import shutil
import sys
import tomllib
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Mapping, Optional, Tuple

from keysteward import family
from keysteward.errors import BrokerError, NoConfigFile
from keysteward.ratelimit import (
    HAND_OUT_CEILING,
    HAND_OUT_KEY,
    HAND_OUT_PER_HOUR,
    HOUR_CEILING,
    HOUR_KEY,
    NO_SESSION_KEY,
    PER_SERVICE_PER_MINUTE,
    SERVICE_MINUTE_CEILING,
    SERVICE_MINUTE_KEY,
    SESSION_CEILING,
    SESSION_KEY,
    TOTAL_PER_HOUR,
    checked_limit,
)
from keysteward.session import is_agent_path
from keysteward.trust import check_trusted_path, check_trusted_path_windows
from keysteward.winapi import (
    PIPE_PREFIX,
    WINDOWS_SERVICE,
    Win32,
    real_win32,
)

SERVICE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
MAX_SERVICES = 16
# The 1Password account as `op --account` takes it: a shorthand, a sign-in
# address, an email or an id. It never starts with a dash, so op cannot read it
# as a flag.
ACCOUNT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,127}")
# The proxy's two rates and their ceilings. A ceiling fixed in the code and read
# from nowhere else still holds when the config file is hostile. It is an
# emergency maximum, far above real use, so that raising a limit takes a settings
# edit and a restart and no release. Each default is the `ProxyLimits` one.
PROXY_HOUR_KEY = "proxy_max_per_hour"
PROXY_CEILING_PER_HOUR = 12000
PROXY_MINUTE_KEY = "proxy_max_per_minute"
PROXY_CEILING_PER_MINUTE = 600
CONFIG_KEYS = frozenset(
    {
        "services",
        "vault",
        "account",
        "sanctioned",
        "socket",
        "max_hours",
        "max_proxy_connections",
        "max_proxy_connections_per_program",
        "proxy_idle_seconds",
        "agent_env_markers",
        "interpreters",
        "user_sid",
        "proxy",
        "limits",
        "get_services",
        "agent_programs",
        HOUR_KEY,
        SERVICE_MINUTE_KEY,
        HAND_OUT_KEY,
        SESSION_KEY,
        NO_SESSION_KEY,
        PROXY_HOUR_KEY,
        PROXY_MINUTE_KEY,
    }
)
# Fields that mean something only to the Windows service; elsewhere they are refused.
WINDOWS_ONLY_KEYS = ("user_sid",)
# Each proxy rate key with the `[limits]` field it replaces, its ceiling and the
# words a refusal calls it by.
PROXY_RATES = (
    (PROXY_HOUR_KEY, "per_hour", PROXY_CEILING_PER_HOUR, "calls an hour"),
    (
        PROXY_MINUTE_KEY,
        "per_service_per_minute",
        PROXY_CEILING_PER_MINUTE,
        "calls a minute",
    ),
)
# Keys the Unix broker reads and the Windows service refuses: no service there
# hands out a key, nothing there reads a program list, and no chain of
# processes is read there to derive a session.
UNIX_ONLY_KEYS = (
    "get_services",
    "agent_programs",
    SESSION_KEY,
    NO_SESSION_KEY,
    PROXY_HOUR_KEY,
    PROXY_MINUTE_KEY,
)
# Why each of those is refused on Windows, in the walk.
WINDOWS_KEY_REFUSALS = {
    "get_services": (
        "get_services is not accepted on Windows; no service there hands out a key"
    ),
    "agent_programs": (
        "agent_programs is not accepted on Windows; nothing there reads it"
    ),
    SESSION_KEY: (
        f"{SESSION_KEY} is not accepted on Windows; no chain of processes is read there"
    ),
    NO_SESSION_KEY: (
        f"{NO_SESSION_KEY} is not accepted on Windows; "
        "no chain of processes is read there"
    ),
    **{
        key: f"{key} is not accepted on Windows; no session budget can hold there"
        for key, *_ in PROXY_RATES
    },
}
# The field a program entry may carry: its own hourly budget for callers with no
# agent ancestor.
PROGRAM_BUDGET_KEY = "max_per_hour"
# The Windows service returns no key, so these limit nothing there; its own
# [limits] table bounds the proxy.
READ_LIMIT_KEYS = (
    HOUR_KEY,
    SERVICE_MINUTE_KEY,
    HAND_OUT_KEY,
    "max_proxy_connections",
    "max_proxy_connections_per_program",
    "proxy_idle_seconds",
)
# The proxy connection ceiling an operator may raise the total concurrent proxy
# connections to. The server's handler cap is above it, so proxy connections
# alone can never fill every handler.
PROXY_CONNECTIONS_CEILING = 16
PROXY_CONNECTIONS_KEY = "max_proxy_connections"
# One program's share of the proxy connections: a whole number from 1 to the
# same ceiling, and never above the effective total.
PER_PROGRAM_KEY = "max_proxy_connections_per_program"
# The silence bound on the way to and from the vendor. The default is the
# constant the proxy has always used; one trusted-config key raises it, never
# past the total time of one request.
IDLE_KEY = "proxy_idle_seconds"
IDLE_FLOOR = 30
IDLE_CEILING = 900
# The stalls a client causes (a body that stops arriving, an answer nobody
# reads) stay at this bound, or at the idle key when that is lower.
CLIENT_IDLE_SECONDS = 120.0
# A sanctioned tool's name reaches the audit line, so it is matched with
# fullmatch: Python's `$` would let a trailing newline through.
SANCTIONED_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
MAX_SANCTIONED = 16
# Exact Python interpreters a sanctioned Python tool may run under, beyond the
# system folders the broker pins by default. A venv or a home-folder build goes here.
MAX_INTERPRETERS = 8
MAX_PATH_LENGTH = 1024
AGENT_MARKER_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
# Environment variables that mark an agent session. The config can add to the
# list and never remove from it.
BUILTIN_AGENT_MARKERS = ("CLAUDECODE", "OPENCODE")
DEFAULT_VAULT = "Private"
VAULT_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}")
MAX_RUN_HOURS = 14
# A config is a few lines; a file past this is not one.
MAX_CONFIG_BYTES = 65536

# The platform this broker runs on. Tests replace it to run a layer on any host.
PLATFORM = sys.platform
# An OS serves keys only after the peer check and the child-process attempt have
# been measured on a real machine of that OS. Linux was added by the change that
# records that measurement, docs/linux-measurement-record.md.
MEASURED_PLATFORMS = frozenset({"darwin", "linux"})


@dataclass(frozen=True)
class ProxyService:
    """One upstream the Windows service may call for a client."""

    host: str
    port: int
    header: str
    value_format: str
    pass_headers: Tuple[str, ...]


@dataclass(frozen=True)
class ProxyLimits:
    """The proxy's bounds. A `[limits]` table may lower each and never raise it.

    `idle_seconds` is how long the vendor may stay silent. Only the top-level
    `proxy_idle_seconds` key raises it, on macOS and Linux. The two stalls a
    client causes use `client_idle_seconds`, so raising the vendor's wait never
    lengthens them.
    """

    request_bytes: int = 16 * 1024 * 1024
    response_bytes: int = 128 * 1024 * 1024
    connect_seconds: float = 10.0
    idle_seconds: float = 120.0
    total_seconds: float = 15 * 60.0
    connections: int = 8
    per_tool_connections: int = 4
    per_service_per_minute: int = 60
    per_hour: int = 1200

    @property
    def client_idle_seconds(self) -> float:
        """The bound on a stall the calling client causes: 120, or the idle bound if lower."""
        return min(self.idle_seconds, CLIENT_IDLE_SECONDS)


DEFAULT_LIMITS = ProxyLimits()
SID_PATTERN = re.compile(r"S-1-[0-9]{1,2}(-[0-9]{1,10}){1,15}")
HOST_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}")
VALUE_FORMAT_REST = re.compile(r"[A-Za-z0-9 _.:-]*")
PIPE_LEAF = re.compile(r"[A-Za-z0-9._-]{1,64}")
# Names the service sets itself or that would change how a request is framed.
FRAMING_HEADERS = frozenset(
    {
        "host",
        "connection",
        "content-length",
        "transfer-encoding",
        "upgrade",
        "te",
        "cookie",
        "keep-alive",
        "trailer",
        "accept-encoding",
    }
)
# The client may send these itself, so the credential cannot ride in them.
CLIENT_HEADERS = ("content-type", "accept")
MAX_PASS_HEADERS = 16
PROXY_KEYS = frozenset({"host", "port", "header", "value_format", "pass_headers"})
LIMIT_KEYS = frozenset(ProxyLimits.__dataclass_fields__)


@dataclass(frozen=True)
class Config:
    services: Tuple[str, ...]
    sanctioned: Dict[str, str]
    vault: str
    account: Optional[str]
    op: str
    max_seconds: float
    socket_override: Optional[str]
    agent_env_markers: Tuple[str, ...] = ()
    # macOS only: exact interpreter paths a Python-run sanctioned tool may use.
    interpreters: Tuple[str, ...] = ()
    user_sid: Optional[str] = None
    proxies: Dict[str, ProxyService] = field(default_factory=dict)
    limits: ProxyLimits = DEFAULT_LIMITS
    # The services the broker hands a key to the listed program for, in
    # `services` order; empty on Windows, where no service hands out a key.
    get_services: Tuple[str, ...] = ()
    # The services each sanctioned tool may ask for, in config order.
    scopes: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    # Programs outside the sanctioned list that a key may be handed to.
    agent_programs: Tuple[str, ...] = ()
    max_reads_per_hour: int = TOTAL_PER_HOUR
    max_reads_per_service_per_minute: int = PER_SERVICE_PER_MINUTE
    # Where each read limit came from: "config" for a key the file sets.
    read_limit_sources: Tuple[str, str] = ("default", "default")
    # Where the proxy connection ceiling came from: "config" when the file sets
    # `max_proxy_connections`.
    proxy_connections_source: str = "default"
    # The same for the per-program number and the idle bound.
    proxy_per_program_source: str = "default"
    proxy_idle_source: str = "default"
    # The reads of one hand-out service in an hour, and where the number came from.
    hand_out_max_per_hour: int = HAND_OUT_PER_HOUR
    hand_out_source: str = "default"
    # Hourly budgets of a session, of callers with no session, and of a listed
    # program's own pool. None means no cap, which is the behaviour before sessions.
    session_max_per_hour: Optional[int] = None
    no_session_max_per_hour: Optional[int] = None
    program_budgets: Dict[str, int] = field(default_factory=dict)


def _program_data() -> str:
    return os.environ.get("ProgramData") or "C:\\ProgramData"


def install_dir() -> str:
    """The folder the Windows install owns: the config, and the state beneath it."""
    return ntpath.join(_program_data(), WINDOWS_SERVICE)


def config_path(argument: Optional[str]) -> str:
    if argument:
        return argument
    return family.resolve(os.environ, PLATFORM).config.value


def state_dir() -> str:
    return family.resolve(os.environ, PLATFORM).state


def status_path() -> str:
    return family.resolve(os.environ, PLATFORM).status.value


def cuts_path() -> str:
    """The file the operator's cut verb appends to, beside the pid and status files."""
    return os.path.join(state_dir(), "cuts")


def log_path() -> str:
    """The daemon log on macOS and Linux: `start` opens it and the daemon rotates it."""
    return family.resolve(os.environ, PLATFORM).log.value


def audit_path() -> str:
    """Where the Windows service writes its audit lines."""
    return ntpath.join(state_dir(), "audit.log")


def default_socket_path() -> str:
    resolution = family.resolve(os.environ, PLATFORM)
    return family.default_socket(resolution, PLATFORM)


def socket_path(config: Config) -> str:
    """The environment first, then the config, then the default: the client's order."""
    chosen = family.variable("socket", os.environ)
    value = (
        chosen.value
        if chosen is not None
        else config.socket_override or default_socket_path()
    )
    if PLATFORM == "win32":
        # The message names the variable that was used, so an operator reading
        # the refusal knows which name to fix.
        pipe_name(value, (chosen.name if chosen is not None else None) or "socket")
    return value


def pipe_name(value: str, what: str) -> str:
    """A pipe name inside the pipe folder and nowhere else."""
    leaf = value[len(PIPE_PREFIX) :]
    if not value.startswith(PIPE_PREFIX) or not PIPE_LEAF.fullmatch(leaf):
        raise BrokerError(f"{what} must be a pipe name inside {PIPE_PREFIX}")
    return value


def read_config_file(real: str) -> Dict[str, Any]:
    """The parsed TOML of an existing file, or a `BrokerError` naming why it cannot be read.

    Shared by the broker and the client so both refuse the same files for the
    same reasons. A missing file is `FileNotFoundError`, left to the caller.
    """
    shown = os.path.abspath(real)
    try:
        with open(real, "rb") as fh:
            raw = fh.read(MAX_CONFIG_BYTES + 1)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise BrokerError(f"cannot read config {shown}: {exc.strerror}") from None
    return parse_config_bytes(raw, shown)


def parse_config_bytes(raw: bytes, shown: str) -> Dict[str, Any]:
    """The parsed TOML of config bytes already read, with the loader's refusals.

    `shown` is the name the refusal lines carry. The size bound is checked here
    too, so a caller that reads the bytes itself gets the same refusal.
    """
    if len(raw) > MAX_CONFIG_BYTES:
        raise BrokerError(f"config {shown} is larger than {MAX_CONFIG_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise BrokerError(f"config {shown} is not UTF-8 text") from None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise BrokerError(f"config {shown} is not valid TOML") from None
    except RecursionError:
        raise BrokerError(f"config {shown} is nested too deeply to read") from None


def _name_list(
    raw: Dict[str, Any], key: str, pattern: "re.Pattern[str]", limit: int
) -> Tuple[str, ...]:
    names = raw.get(key)
    if not isinstance(names, list) or not 1 <= len(names) <= limit:
        raise BrokerError(f"{key} must be a list of 1 to {limit} names")
    for name in names:
        if not isinstance(name, str) or not pattern.fullmatch(name):
            raise BrokerError(f"{key} holds a name outside {pattern.pattern}")
    if len(set(names)) != len(names):
        raise BrokerError(f"{key} holds a duplicate name")
    return tuple(names)


def _has_control_character(path: str) -> bool:
    """NUL, CR, LF and every other C0 or C1 control character, or DEL.

    No program path the kernel reports holds one, and a NUL makes the os.path
    calls raise instead of refuse, so a configured path with one is refused at
    load with its own line.
    """
    return any(ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in path)


def _sanctioned_table(
    raw: Dict[str, Any], services: Tuple[str, ...], win: Optional[Win32] = None
) -> Tuple[Dict[str, str], Dict[str, Tuple[str, ...]]]:
    table = raw.get("sanctioned")
    if not isinstance(table, dict) or not 1 <= len(table) <= MAX_SANCTIONED:
        raise BrokerError(
            f"sanctioned must be a table of 1 to {MAX_SANCTIONED} tool paths"
        )
    seen: Dict[str, str] = {}
    paths: Dict[str, str] = {}
    scopes: Dict[str, Tuple[str, ...]] = {}
    absolute = ntpath.isabs if win else os.path.isabs
    for name, entry in table.items():
        if not SANCTIONED_NAME.fullmatch(name):
            raise BrokerError(
                f"sanctioned tool name {name!r} is outside {SANCTIONED_NAME.pattern}"
            )
        if not isinstance(entry, dict):
            raise BrokerError(
                f"sanctioned.{name} must be a table with path and services; "
                "the string form gave every listed program every key"
            )
        if "path" not in entry:
            raise BrokerError(f"sanctioned.{name} needs path")
        tool = entry["path"]
        if isinstance(tool, str) and _has_control_character(tool):
            raise BrokerError(f"sanctioned.{name}.path holds a control character")
        if not isinstance(tool, str) or not absolute(tool):
            raise BrokerError(f"sanctioned tool {name} needs an absolute path")
        listed = entry.get("services")
        if (
            not isinstance(listed, list)
            or not 1 <= len(listed) <= MAX_SERVICES
            or not all(isinstance(item, str) for item in listed)
        ):
            raise BrokerError(
                f"sanctioned.{name} needs services, a list of 1 to 16 service names"
            )
        for item in listed:
            if item not in services:
                raise BrokerError(
                    f"sanctioned.{name} names {item}, which is not in services"
                )
            if listed.count(item) > 1:
                raise BrokerError(f"sanctioned.{name} lists {item} twice")
        for key in entry:
            if key == PROGRAM_BUDGET_KEY and win:
                raise BrokerError(
                    f"sanctioned.{name}.{PROGRAM_BUDGET_KEY} is not accepted on "
                    "Windows; no chain of processes is read there"
                )
            if key not in ("path", "services", PROGRAM_BUDGET_KEY):
                raise BrokerError(f"unknown field {key} in sanctioned.{name}")
        # Windows paths are case-insensitive, so two spellings are one program.
        real = ntpath.normcase(win.realpath(tool)) if win else os.path.realpath(tool)
        if real in seen:
            raise BrokerError(
                f"sanctioned tools {seen[real]} and {name} name the same program"
            )
        seen[real] = name
        paths[name] = tool
        scopes[name] = tuple(listed)
    return paths, scopes


def _program_budgets(
    raw: Dict[str, Any], paths: Dict[str, str], agent_programs: Tuple[str, ...]
) -> Dict[str, int]:
    """The own hourly budget of each listed program that sets one.

    Refused on an agent program, whose callers are governed by sessions, and
    outside its bounds; never clamped.
    """
    budgets: Dict[str, int] = {}
    for name, entry in raw["sanctioned"].items():
        if PROGRAM_BUDGET_KEY not in entry:
            continue
        if is_agent_path(paths[name], agent_programs):
            raise BrokerError(
                f"sanctioned.{name} is an agent program; "
                f"{PROGRAM_BUDGET_KEY} is for other programs"
            )
        budgets[name] = checked_limit(
            f"sanctioned.{name}.{PROGRAM_BUDGET_KEY}",
            entry[PROGRAM_BUDGET_KEY],
            SESSION_CEILING,
        )
    return budgets


def _get_services(raw: Dict[str, Any], services: Tuple[str, ...]) -> Tuple[str, ...]:
    names = raw.get("get_services")
    if names is None:
        return ()
    if not isinstance(names, list) or not 0 <= len(names) <= MAX_SERVICES:
        raise BrokerError("get_services must be a list of 0 to 16 names")
    for name in names:
        if not isinstance(name, str) or not SERVICE_NAME.fullmatch(name):
            raise BrokerError(
                f"get_services holds a name outside {SERVICE_NAME.pattern}"
            )
    for name in names:
        if names.count(name) > 1:
            raise BrokerError(f"get_services lists {name} twice")
        if name not in services:
            raise BrokerError(f"get_services names {name}, which is not in services")
    return tuple(names)


def _refuse_mixed_listing(
    scopes: Dict[str, Tuple[str, ...]],
    gets: Tuple[str, ...],
    proxies: Dict[str, ProxyService],
) -> None:
    """A program lists hand-out services or proxy services, never both.

    The one check `start` and `check` share, made at load before any approval.
    Nothing reads a key, a variable or a flag to relax it. The message holds the
    program and two service names only.
    """
    for program, listed in scopes.items():
        hand = next((name for name in listed if name in gets), None)
        proxy = next((name for name in listed if name in proxies), None)
        if hand is not None and proxy is not None:
            raise BrokerError(
                f"{program} lists {hand} (hand-out) and {proxy} (proxy); a program "
                "that holds a proxy service cannot also be handed a key"
            )


def _split_modes(
    raw: Dict[str, Any], services: Tuple[str, ...]
) -> Tuple[Dict[str, ProxyService], Tuple[str, ...]]:
    """The proxy tables and the get list, each service in exactly one mode."""
    tables = raw.get("proxy")
    if tables is not None and not isinstance(tables, dict):
        raise BrokerError("proxy must be a table")
    tables = tables or {}
    for name in tables:
        if name not in services:
            raise BrokerError(f"proxy.{name} names a service that is not in services")
    gets = _get_services(raw, services)
    get_set = set(gets)
    for name in services:
        if name in get_set and name in tables:
            raise BrokerError(
                f"{name} is in get_services and has a [proxy.{name}] table; "
                "choose one mode"
            )
        if name not in get_set and name not in tables:
            raise BrokerError(
                f"{name} has no [proxy.{name}] table; add one, or list it in "
                "get_services to hand the key to the listed program"
            )
    proxies = {name: _proxy_service(name, tables[name]) for name in tables}
    return proxies, tuple(name for name in services if name in get_set)


def _agent_programs(raw: Dict[str, Any]) -> Tuple[str, ...]:
    """The listed agent programs as the kernel reports them: resolved, no repeats.

    Each entry is absolute and plain, with no control character, and is
    resolved with realpath here, as a sanctioned path is: the kernel names a
    running program by its resolved path, so an entry kept as a symlink
    (Homebrew and usr-merge layouts) would never match it.
    """
    if "agent_programs" not in raw:
        return ()
    paths = raw["agent_programs"]
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_SERVICES:
        raise BrokerError("agent_programs must be a list of 1 to 16 absolute paths")
    for path in paths:
        if isinstance(path, str) and _has_control_character(path):
            raise BrokerError("agent_programs holds a path with a control character")
        if (
            not isinstance(path, str)
            or len(path) > MAX_PATH_LENGTH
            or not os.path.isabs(path)
            or os.path.normpath(path) != path
            or "//" in path
        ):
            raise BrokerError(
                "agent_programs holds a path that is not absolute and plain "
                "(no .., ., or doubled slash)"
            )
    if len(set(paths)) != len(paths):
        raise BrokerError("agent_programs holds a duplicate path")
    resolved: Dict[str, str] = {}
    for path in paths:
        real = os.path.realpath(path)
        if real in resolved:
            raise BrokerError(
                f"agent_programs entries {resolved[real]} and {path} "
                "name the same program"
            )
        resolved[real] = path
    return tuple(resolved)


def _interpreters(raw: Dict[str, Any]) -> Tuple[str, ...]:
    """The listed interpreter paths: absolute, written plainly, no repeats."""
    if "interpreters" not in raw:
        return ()
    if PLATFORM.startswith("linux"):
        raise BrokerError(
            "interpreters is for macOS only; on Linux the launcher fixes the interpreter"
        )
    if PLATFORM != "darwin":
        raise BrokerError("interpreters is for macOS only")
    paths = raw["interpreters"]
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_INTERPRETERS:
        raise BrokerError(
            f"interpreters must be a list of 1 to {MAX_INTERPRETERS} absolute paths"
        )
    for path in paths:
        if isinstance(path, str) and _has_control_character(path):
            raise BrokerError("interpreters holds a path with a control character")
        if (
            not isinstance(path, str)
            or len(path) > MAX_PATH_LENGTH
            or not os.path.isabs(path)
            or os.path.normpath(path) != path
        ):
            raise BrokerError(
                "interpreters holds a path that is not absolute and plain "
                "(no .., ., or doubled slash)"
            )
    if len(set(paths)) != len(paths):
        raise BrokerError("interpreters holds a duplicate path")
    return tuple(paths)


def _host(value: Any) -> str:
    """An exact upstream name: lowercase labels, at least one dot, never an address."""
    labels = value.split(".") if isinstance(value, str) else []
    if (
        not isinstance(value, str)
        or len(value) > 253
        or len(labels) < 2
        or not all(HOST_LABEL.fullmatch(label) for label in labels)
        # A top-level label that is all digits makes the name an address.
        or labels[-1].isdigit()
    ):
        raise BrokerError(
            "host must be an exact lowercase name with at least one dot, "
            "no wildcard, address or port"
        )
    return value


def _header_name(value: Any, what: str) -> str:
    if (
        not isinstance(value, str)
        or not HEADER_NAME.fullmatch(value)
        or value.lower() in FRAMING_HEADERS
        or value.lower().startswith("proxy-")
    ):
        raise BrokerError(f"{what} must be a header name that does not frame a request")
    return value


def _value_format(value: Any) -> str:
    if (
        not isinstance(value, str)
        or len(value) > 32
        or value.count("{key}") != 1
        or not VALUE_FORMAT_REST.fullmatch(value.replace("{key}", ""))
    ):
        raise BrokerError(
            "value_format must hold exactly one {key} and otherwise only "
            "letters, digits, space and _.:-, in at most 32 characters"
        )
    return value


def _proxy_service(name: str, table: Any) -> ProxyService:
    if not isinstance(table, dict):
        raise BrokerError(f"proxy.{name} must be a table")
    for key in table:
        if key not in PROXY_KEYS:
            raise BrokerError(f"unknown proxy field {key} in proxy.{name}")
    for key in ("host", "header", "value_format"):
        if key not in table:
            raise BrokerError(f"proxy.{name} needs {key}")
    host = _host(table["host"])
    port = table.get("port", 443)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise BrokerError("port must be a whole number from 1 to 65535")
    header = _header_name(table["header"], "header")
    if header.lower() in CLIENT_HEADERS:
        raise BrokerError("header must be a header name that does not frame a request")
    extra = table.get("pass_headers", [])
    if (
        not isinstance(extra, list)
        or len(extra) > MAX_PASS_HEADERS
        or len({str(item).lower() for item in extra}) != len(extra)
    ):
        raise BrokerError(
            f"pass_headers must be a list of up to {MAX_PASS_HEADERS} different names"
        )
    for item in extra:
        try:
            _header_name(item, "pass_headers")
        except BrokerError:
            raise BrokerError(
                "pass_headers must be header names that do not frame a request"
            ) from None
        if item.lower() == header.lower():
            raise BrokerError("pass_headers must not name the credential header")
    return ProxyService(
        host=host,
        port=port,
        header=header,
        value_format=_value_format(table["value_format"]),
        pass_headers=tuple(extra),
    )


def _proxies(raw: Dict[str, Any], services: Tuple[str, ...]) -> Dict[str, ProxyService]:
    tables = raw.get("proxy")
    if not isinstance(tables, dict):
        tables = {}
    for name in tables:
        if name not in services:
            raise BrokerError(f"proxy.{name} names a service that is not in services")
    missing = [name for name in services if name not in tables]
    if missing:
        raise BrokerError(
            f"{missing[0]} has no [proxy.{missing[0]}] table; Windows needs one per service"
        )
    return {name: _proxy_service(name, tables[name]) for name in services}


def _limits(raw: Dict[str, Any]) -> ProxyLimits:
    table = raw.get("limits", {})
    if not isinstance(table, dict):
        raise BrokerError("limits must be a table")
    chosen: Dict[str, Any] = {}
    for key, value in table.items():
        if key not in LIMIT_KEYS:
            raise BrokerError(f"unknown limits field {key}")
        ceiling = getattr(DEFAULT_LIMITS, key)
        # A count or a byte size is whole; only the times may be fractions.
        kinds = int if isinstance(ceiling, int) else (int, float)
        if (
            isinstance(value, bool)
            or not isinstance(value, kinds)
            or not 0 < value <= ceiling
        ):
            raise BrokerError(
                f"limits.{key} can only be lowered: a number above 0 up to {ceiling}"
            )
        chosen[key] = value
    return ProxyLimits(**chosen)


def _budgeted_rate(
    limits: ProxyLimits,
    session_cap: Optional[int],
    no_session_cap: Optional[int],
    program_budgets: Mapping[str, int],
) -> None:
    """A rate above the default needs both budgets, and no pool over half the hour.

    Without them one runaway session or caller could take the whole raised number.
    """
    if (
        limits.per_hour <= DEFAULT_LIMITS.per_hour
        and limits.per_service_per_minute <= DEFAULT_LIMITS.per_service_per_minute
    ):
        return
    if session_cap is None or no_session_cap is None:
        caps = ((SESSION_KEY, session_cap), (NO_SESSION_KEY, no_session_cap))
        missing = [key for key, cap in caps if cap is None]
        raise BrokerError(
            f"a proxy rate above the default ({DEFAULT_LIMITS.per_hour} an hour, "
            f"{DEFAULT_LIMITS.per_service_per_minute} a minute) also needs "
            f"{' and '.join(missing)}"
        )
    half = limits.per_hour // 2
    pools = [(SESSION_KEY, session_cap), (NO_SESSION_KEY, no_session_cap)]
    pools += [
        (f"sanctioned.{name}.{PROGRAM_BUDGET_KEY}", budget)
        for name, budget in program_budgets.items()
    ]
    for key, cap in pools:
        if cap > half:
            raise BrokerError(
                f"{key} must be at most {half}, half of the proxy's calls an "
                "hour, when the proxy rate is above the default"
            )


def _user_sid(raw: Dict[str, Any]) -> str:
    sid = raw.get("user_sid")
    if sid is None:
        raise BrokerError("user_sid is required on Windows: the one allowed account")
    if not is_sid(sid):
        raise BrokerError("user_sid must be an account SID such as S-1-5-21-...")
    assert isinstance(sid, str)
    return sid


def is_sid(value: object) -> bool:
    """A SID in string form; each sub-authority fits the 32 bits Windows gives it."""
    if not isinstance(value, str) or not SID_PATTERN.fullmatch(value):
        return False
    return all(int(part) <= 0xFFFFFFFF for part in value.split("-")[3:])


def read_trusted_config(path: str, win: Optional[Win32] = None) -> Dict[str, Any]:
    """The parsed config, read only if its path and owner are trusted.

    The one rule for the broker and the client: the file and every folder above
    it are owned by this user or root and not writable by group or others, the
    file is owned by this user, and a link is judged by what it points to. A file
    that is not there is `NoConfigFile`; every other problem is a `BrokerError`.
    """
    shown = os.path.abspath(path)
    try:
        if win is not None:
            real = check_trusted_path_windows(path, win, "the config")
        else:
            real = check_trusted_path(path, os.getuid(), "the config")
            if os.lstat(real).st_uid != os.getuid():
                raise BrokerError("the config must be owned by this user")
        return read_config_file(real)
    except FileNotFoundError:
        raise NoConfigFile(f"no config file at {shown}") from None
    except OSError as exc:
        raise BrokerError(f"cannot read config {shown}: {exc.strerror}") from None


def load_config(path: str, win: Optional[Win32] = None) -> Config:
    """The trusted, validated config. On Windows `win` is the seam; it defaults to the real one."""
    on_windows = PLATFORM == "win32"
    if on_windows and win is None:
        win = real_win32()
    if not on_windows:
        win = None
    return config_from_raw(read_trusted_config(path, win), win)


def config_from_raw(raw: Dict[str, Any], win: Optional[Win32] = None) -> Config:
    """The validated config of parsed TOML: every start-time refusal, no file read.

    `load_config` is this after the trusted read. A caller that holds a text it
    has not written yet (the add command) runs the same refusals on it.
    """
    on_windows = PLATFORM == "win32"
    if on_windows and win is None:
        win = real_win32()
    for name in raw:
        if name not in CONFIG_KEYS:
            raise BrokerError(f"unknown config field {name}")
        if on_windows and name in UNIX_ONLY_KEYS:
            raise BrokerError(WINDOWS_KEY_REFUSALS[name])
        if name in WINDOWS_ONLY_KEYS and not on_windows:
            raise BrokerError(f"{name} is for Windows only")
        if name in READ_LIMIT_KEYS and on_windows:
            raise BrokerError(
                f"{name} is for macOS and Linux only; on Windows use [limits]"
            )
    services = _name_list(raw, "services", SERVICE_NAME, MAX_SERVICES)
    connections_source = per_program_source = idle_source = "default"
    if on_windows:
        proxies: Dict[str, ProxyService] = _proxies(raw, services)
        limits = _limits(raw)
        gets: Tuple[str, ...] = ()
    else:
        proxies, gets = _split_modes(raw, services)
        if not proxies and "limits" in raw:
            raise BrokerError("limits needs at least one [proxy.<SERVICE>] table")
        limits = _limits(raw)
        if PROXY_CONNECTIONS_KEY in raw and "connections" in raw.get("limits", {}):
            raise BrokerError(
                f"{PROXY_CONNECTIONS_KEY} and [limits] connections both set the "
                "proxy connection ceiling; set one"
            )
        if PROXY_CONNECTIONS_KEY in raw:
            connections = checked_limit(
                PROXY_CONNECTIONS_KEY,
                raw[PROXY_CONNECTIONS_KEY],
                PROXY_CONNECTIONS_CEILING,
            )
            limits = replace(limits, connections=connections)
            connections_source = "config"
        table = raw.get("limits", {})
        if PER_PROGRAM_KEY in raw and "per_tool_connections" in table:
            raise BrokerError(
                f"{PER_PROGRAM_KEY} and [limits] per_tool_connections both set "
                "the per-program limit; set one"
            )
        if IDLE_KEY in raw and "idle_seconds" in table:
            raise BrokerError(
                f"{IDLE_KEY} and [limits] idle_seconds both set the idle limit; set one"
            )
        for key, field_name, ceiling, unit in PROXY_RATES:
            if key not in raw:
                continue
            if field_name in table:
                raise BrokerError(
                    f"{key} and [limits] {field_name} both set the proxy's {unit}; "
                    "set one"
                )
            chosen: Dict[str, Any] = {field_name: checked_limit(key, raw[key], ceiling)}
            limits = replace(limits, **chosen)
        if PER_PROGRAM_KEY in raw:
            per_program = checked_limit(
                PER_PROGRAM_KEY, raw[PER_PROGRAM_KEY], PROXY_CONNECTIONS_CEILING
            )
            if per_program > limits.connections:
                raise BrokerError(
                    f"{PER_PROGRAM_KEY} ({per_program}) is above "
                    f"{PROXY_CONNECTIONS_KEY} ({limits.connections})"
                )
            limits = replace(limits, per_tool_connections=per_program)
            per_program_source = "config"
        if IDLE_KEY in raw:
            idle = checked_limit(IDLE_KEY, raw[IDLE_KEY], IDLE_CEILING, IDLE_FLOOR)
            limits = replace(limits, idle_seconds=float(idle))
            idle_source = "config"
    sanctioned, scopes = _sanctioned_table(raw, services, win)
    _refuse_mixed_listing(scopes, gets, proxies)
    agent_programs = _agent_programs(raw) if not on_windows else ()
    program_budgets = _program_budgets(raw, sanctioned, agent_programs)
    session_cap = (
        checked_limit(SESSION_KEY, raw[SESSION_KEY], SESSION_CEILING)
        if SESSION_KEY in raw
        else None
    )
    no_session_cap = (
        checked_limit(NO_SESSION_KEY, raw[NO_SESSION_KEY], SESSION_CEILING)
        if NO_SESSION_KEY in raw
        else None
    )
    _budgeted_rate(limits, session_cap, no_session_cap, program_budgets)
    markers: Tuple[str, ...] = ()
    if "agent_env_markers" in raw:
        markers = _name_list(raw, "agent_env_markers", AGENT_MARKER_NAME, 64)
    interpreters = _interpreters(raw)
    vault = raw.get("vault", DEFAULT_VAULT)
    if not isinstance(vault, str) or not VAULT_NAME.fullmatch(vault):
        raise BrokerError("vault must be a plain vault name")
    account = raw.get("account")
    if account is not None and (
        not isinstance(account, str) or not ACCOUNT_NAME.fullmatch(account)
    ):
        raise BrokerError("account must be a plain 1Password account name")
    hours = raw.get("max_hours", MAX_RUN_HOURS)
    if (
        isinstance(hours, bool)
        or not isinstance(hours, (int, float))
        or not 0.0001 <= hours <= MAX_RUN_HOURS
    ):
        raise BrokerError(f"max_hours must be a number up to {MAX_RUN_HOURS}")
    reads_per_hour = checked_limit(
        HOUR_KEY, raw.get(HOUR_KEY, TOTAL_PER_HOUR), HOUR_CEILING
    )
    reads_per_minute = checked_limit(
        SERVICE_MINUTE_KEY,
        raw.get(SERVICE_MINUTE_KEY, PER_SERVICE_PER_MINUTE),
        SERVICE_MINUTE_CEILING,
    )
    hand_out_per_hour = checked_limit(
        HAND_OUT_KEY, raw.get(HAND_OUT_KEY, HAND_OUT_PER_HOUR), HAND_OUT_CEILING
    )
    override = raw.get("socket")
    if on_windows:
        if override is not None:
            pipe_name(override if isinstance(override, str) else "", "socket")
    elif isinstance(override, str) and _has_control_character(override):
        raise BrokerError("socket holds a control character")
    elif override is not None and (
        not isinstance(override, str) or not os.path.isabs(override)
    ):
        raise BrokerError("socket must be an absolute path")
    windows: Dict[str, Any] = {}
    if on_windows:
        windows = {"user_sid": _user_sid(raw)}
    return Config(
        services=services,
        sanctioned=sanctioned,
        vault=vault,
        account=account,
        # Windows finds op on the service's own machine PATH, never here.
        op="" if on_windows else shutil.which("op") or "",
        max_seconds=float(hours) * 3600,
        socket_override=override,
        agent_env_markers=markers,
        interpreters=interpreters,
        proxies=proxies,
        limits=limits,
        get_services=gets,
        scopes=scopes,
        agent_programs=agent_programs,
        max_reads_per_hour=reads_per_hour,
        max_reads_per_service_per_minute=reads_per_minute,
        read_limit_sources=(
            "config" if HOUR_KEY in raw else "default",
            "config" if SERVICE_MINUTE_KEY in raw else "default",
        ),
        proxy_connections_source=connections_source,
        proxy_per_program_source=per_program_source,
        proxy_idle_source=idle_source,
        hand_out_max_per_hour=hand_out_per_hour,
        hand_out_source="config" if HAND_OUT_KEY in raw else "default",
        session_max_per_hour=session_cap,
        no_session_max_per_hour=no_session_cap,
        program_budgets=program_budgets,
        **windows,
    )


def refuse_in_agent_session(
    environ: Dict[str, str], extra_markers: Tuple[str, ...] = ()
) -> None:
    """Starting the broker is the operator's act, in a plain terminal."""
    markers: List[str] = [*BUILTIN_AGENT_MARKERS, *extra_markers]
    if any(environ.get(name) for name in markers):
        raise BrokerError("refusing: starting keysteward is the operator's act")


def refuse_key_in_environment(
    environ: Dict[str, str], services: Tuple[str, ...]
) -> None:
    """The broker's own environment holds no key."""
    present = [name for name in services if name in environ]
    if present:
        raise BrokerError(f"the environment carries {', '.join(present)}; unset it")
