"""The Windows config: the user SID, the per-service proxy tables and their limits."""

import dataclasses
import re
import sys
from pathlib import Path

import pytest

from keysteward import config as cfg
from keysteward.errors import BrokerError
from winfakes import EVERYONE_SID, USER_SID, FakeWin32

BASE = f"""
services = ["alpha", "beta"]
user_sid = "{USER_SID}"

[sanctioned.tool]
path = 'C:\\Tools\\tool.exe'
services = ["alpha", "beta"]

[proxy.alpha]
host = "api.example.com"
header = "Authorization"
value_format = "Bearer {{key}}"

[proxy.beta]
host = "api2.example.org"
port = 8443
header = "x-api-key"
value_format = "{{key}}"
pass_headers = ["anthropic-version"]
"""

# Derived from the schema, not hand-listed: a count or size limit is a field of
# ProxyLimits whose default is an int, and a time limit is one with a float.
COUNT_FIELDS = [
    f.name
    for f in dataclasses.fields(cfg.ProxyLimits)
    if isinstance(getattr(cfg.DEFAULT_LIMITS, f.name), int)
]
FRACTION_FIELDS = [
    f.name
    for f in dataclasses.fields(cfg.ProxyLimits)
    if isinstance(getattr(cfg.DEFAULT_LIMITS, f.name), float)
]


@pytest.fixture
def windows(monkeypatch):
    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    return FakeWin32()


def load(tmp_path: Path, text: str, win) -> cfg.Config:
    path = tmp_path / "config.toml"
    path.write_text(text)
    return cfg.load_config(str(path), win=win)


def refused(tmp_path, text, win, reason):
    with pytest.raises(BrokerError, match=reason):
        load(tmp_path, text, win)


def test_a_complete_windows_config_loads(tmp_path, windows):
    config = load(tmp_path, BASE, windows)
    assert config.user_sid == USER_SID
    assert config.proxies["alpha"] == cfg.ProxyService(
        host="api.example.com",
        port=443,
        header="Authorization",
        value_format="Bearer {key}",
        pass_headers=(),
    )
    assert config.proxies["beta"].port == 8443
    assert config.proxies["beta"].pass_headers == ("anthropic-version",)
    assert config.limits == cfg.DEFAULT_LIMITS


def test_the_config_must_be_writable_only_by_trusted_principals(tmp_path, windows):
    path = tmp_path / "config.toml"
    windows.writers[str(path)] = frozenset({EVERYONE_SID})
    path.write_text(BASE)
    with pytest.raises(BrokerError, match="the config.*can be changed by"):
        cfg.load_config(str(path), win=windows)


@pytest.mark.parametrize(
    "edit, reason",
    [
        (lambda t: t.replace(f'user_sid = "{USER_SID}"\n', ""), "user_sid is required"),
        (
            lambda t: t.replace(USER_SID, "S-1-5-21-1\\n"),
            "user_sid must be an account SID",
        ),
        (lambda t: t.replace(USER_SID, "alice"), "user_sid must be an account SID"),
        (lambda t: t.split("[proxy.beta]")[0], "beta has no .proxy.beta. table"),
        (
            lambda t: t + '\n[proxy.delta]\nhost = "x.example.com"\n',
            "proxy.delta names a service",
        ),
        (
            lambda t: t.replace(
                'host = "api.example.com"', 'host = "api.example.com"\nscheme = "http"'
            ),
            "unknown proxy field scheme",
        ),
        (
            lambda t: t.replace("[proxy.alpha]", "[proxy.alpha]\nport = 0"),
            "port must be",
        ),
    ],
    ids=[
        "no-sid",
        "sid-newline",
        "sid-name",
        "service-no-table",
        "table-no-service",
        "scheme-key",
        "port-zero",
    ],
)
def test_a_bad_windows_config_is_refused_with_its_reason(
    tmp_path, windows, edit, reason
):
    refused(tmp_path, edit(BASE), windows, reason)


def with_alpha(**fields) -> str:
    """BASE with alpha's table replaced by these fields."""
    head, _, rest = BASE.partition("[proxy.alpha]")
    _, _, tail = rest.partition("[proxy.beta]")
    lines = "".join(f"{k} = {v}\n" for k, v in fields.items())
    return head + "[proxy.alpha]\n" + lines + "\n[proxy.beta]" + tail


GOOD = {
    "host": '"api.example.com"',
    "header": '"Authorization"',
    "value_format": '"Bearer {key}"',
}


def alpha(**changes) -> str:
    fields = {**GOOD, **changes}
    return with_alpha(**{k: v for k, v in fields.items() if v is not None})


@pytest.mark.parametrize(
    "host",
    [
        "API.example.com",
        "10.0.0.1",
        "localhost",
        "*.example.com",
        "api.example.com:443",
        "api.example.com.",
        "-a.example.com",
        "a-.example.com",
        "a_b.example.com",
        "a..example.com",
        "x" * 64 + ".example.com",
        ("a." * 130) + "com",
        "api.example.com\\n",
        "",
    ],
    ids=lambda h: h[:20].replace("\\", "NL") or "empty",
)
def test_a_proxy_host_outside_the_exact_rule_is_refused(tmp_path, windows, host):
    text = alpha(host=f'"{host}"')
    refused(tmp_path, text, windows, "host must be")


def test_a_proxy_host_that_is_not_text_is_refused(tmp_path, windows):
    refused(tmp_path, alpha(host="5"), windows, "host must be")


@pytest.mark.parametrize("port", ["0", "65536", '"443"', "true", "-1", "44.5"])
def test_a_proxy_port_outside_1_to_65535_is_refused(tmp_path, windows, port):
    refused(tmp_path, alpha(port=port), windows, "port must be")


@pytest.mark.parametrize(
    "header",
    [
        "Host",
        "content-length",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
        "TE",
        "Cookie",
        "Proxy-Authorization",
        "proxy-x",
        "9x",
        "a b",
        "x" * 65,
        "Authorization\\n",
    ],
    ids=lambda h: h[:20].replace("\\", "NL"),
)
def test_a_credential_header_that_is_framing_or_malformed_is_refused(
    tmp_path, windows, header
):
    refused(tmp_path, alpha(header=f'"{header}"'), windows, "header must be")


@pytest.mark.parametrize(
    "fmt",
    [
        "Bearer",
        "{key}{key}",
        "Bearer {key}\\n",
        "Bearer <{key}>",
        "x" * 30 + "{key}",
        "{KEY}",
        "Bearer {key",
    ],
    ids=["no-key", "two-keys", "newline", "angle", "too-long", "upper", "open"],
)
def test_a_value_format_outside_the_rule_is_refused(tmp_path, windows, fmt):
    refused(
        tmp_path,
        alpha(value_format=f'"{fmt}"'),
        windows,
        "value_format must hold exactly one",
    )


@pytest.mark.parametrize("fmt", ["{key}", "Bearer {key}", "Token: {key}", "k.{key}_1"])
def test_a_value_format_inside_the_rule_loads(tmp_path, windows, fmt):
    assert load(tmp_path, alpha(value_format=f'"{fmt}"'), windows).proxies["alpha"]


@pytest.mark.parametrize(
    "extra",
    [
        '["Host"]',
        '["bad name"]',
        '"anthropic-version"',
        "[1]",
        '["a", "A"]',
        "[" + ", ".join(f'"h{i}"' for i in range(17)) + "]",
    ],
    ids=["framing", "bad", "string", "int", "duplicate", "17"],
)
def test_pass_headers_outside_the_rule_are_refused(tmp_path, windows, extra):
    refused(tmp_path, alpha(pass_headers=extra), windows, "pass_headers must be")


@pytest.mark.parametrize("name", ["authorization", "AUTHORIZATION"])
def test_pass_headers_may_not_name_the_credential_header(tmp_path, windows, name):
    refused(
        tmp_path,
        alpha(pass_headers=f'["{name}"]'),
        windows,
        "must not name the credential header",
    )


def test_limits_can_be_lowered_and_never_raised(tmp_path, windows):
    lowered = BASE + "\n[limits]\nrequest_bytes = 1024\ntotal_seconds = 60\n"
    config = load(tmp_path, lowered, windows)
    assert config.limits.request_bytes == 1024
    assert config.limits.total_seconds == 60
    assert config.limits.response_bytes == cfg.DEFAULT_LIMITS.response_bytes
    refused(
        tmp_path,
        BASE + f"\n[limits]\nrequest_bytes = {cfg.DEFAULT_LIMITS.request_bytes + 1}\n",
        windows,
        "limits.request_bytes",
    )
    refused(
        tmp_path, BASE + "\n[limits]\nconnections = 9\n", windows, "limits.connections"
    )
    refused(
        tmp_path, BASE + "\n[limits]\nconnections = 0\n", windows, "limits.connections"
    )
    refused(
        tmp_path,
        BASE + "\n[limits]\nconnections = true\n",
        windows,
        "limits.connections",
    )
    refused(
        tmp_path,
        BASE + "\n[limits]\nspeed = 1\n",
        windows,
        "unknown limits field speed",
    )


def test_the_documented_limits_are_the_defaults():
    limits = cfg.DEFAULT_LIMITS
    assert limits.request_bytes == 16 * 1024 * 1024
    assert limits.response_bytes == 128 * 1024 * 1024
    assert limits.connect_seconds == 10
    assert limits.idle_seconds == 120
    assert limits.total_seconds == 15 * 60
    assert limits.connections == 8
    assert limits.per_service_per_minute == 60
    assert limits.per_hour == 1200
    assert limits.per_tool_connections == 4


@pytest.mark.parametrize(
    "pipe",
    ["C:\\x", "\\\\.\\pipe\\", "\\\\.\\pipe\\a\\b", "\\\\.\\pipe\\a b", "/tmp/s"],
)
def test_a_pipe_override_must_be_inside_the_pipe_folder(tmp_path, windows, pipe):
    text = BASE.replace("user_sid", f"socket = '{pipe}'\nuser_sid", 1)
    refused(tmp_path, text, windows, "socket must be a pipe name")


def test_a_pipe_override_inside_the_pipe_folder_loads(tmp_path, windows):
    text = BASE.replace("user_sid", "socket = '\\\\.\\pipe\\other-name'\nuser_sid", 1)
    assert load(tmp_path, text, windows).socket_override == "\\\\.\\pipe\\other-name"


def test_a_sanctioned_path_must_be_a_windows_absolute_path(tmp_path, windows):
    refused(
        tmp_path,
        BASE.replace("C:\\Tools\\tool.exe", "tool.exe"),
        windows,
        "absolute path",
    )


def test_two_sanctioned_names_for_one_program_differing_by_case_are_refused(
    tmp_path, windows
):
    text = BASE.replace(
        'path = \'C:\\Tools\\tool.exe\'\nservices = ["alpha", "beta"]',
        'path = \'C:\\Tools\\tool.exe\'\nservices = ["alpha", "beta"]\n\n'
        "[sanctioned.other]\n"
        "path = 'c:\\tools\\TOOL.EXE'\nservices = [\"alpha\"]",
    )
    refused(tmp_path, text, windows, "name the same program")


# --------------------- the 0.2 schema on Windows ---------------------------


def test_a_table_form_sanctioned_entry_loads_with_its_scope(tmp_path, windows):
    config = load(tmp_path, BASE, windows)
    assert config.sanctioned == {"tool": "C:\\Tools\\tool.exe"}
    assert config.scopes == {"tool": ("alpha", "beta")}
    assert config.get_services == ()


def test_a_string_form_sanctioned_entry_is_refused(tmp_path, windows):
    text = BASE.replace(
        '[sanctioned.tool]\npath = \'C:\\Tools\\tool.exe\'\nservices = ["alpha", "beta"]',
        "[sanctioned]\ntool = 'C:\\Tools\\tool.exe'",
    )
    refused(
        tmp_path,
        text,
        windows,
        re.escape(
            "sanctioned.tool must be a table with path and services; "
            "the string form gave every listed program every key"
        ),
    )


def test_get_services_is_refused_on_windows(tmp_path, windows):
    line = "get_services is not accepted on Windows; no service there hands out a key"
    text = BASE.replace(
        'services = ["alpha", "beta"]',
        'services = ["alpha", "beta"]\nget_services = ["alpha"]',
        1,
    )
    refused(tmp_path, text, windows, re.escape(line))


def test_agent_programs_is_refused_on_windows(tmp_path, windows):
    line = "agent_programs is not accepted on Windows; nothing there reads it"
    text = BASE.replace(
        'services = ["alpha", "beta"]',
        'services = ["alpha", "beta"]\nagent_programs = [\'C:\\Tools\\agent.exe\']',
        1,
    )
    refused(tmp_path, text, windows, re.escape(line))


def test_a_service_without_a_proxy_table_keeps_the_windows_refusal(tmp_path, windows):
    line = "beta has no [proxy.beta] table; Windows needs one per service"
    refused(tmp_path, BASE.split("[proxy.beta]")[0], windows, re.escape(line))


def test_an_unknown_field_in_a_sanctioned_entry_is_refused(tmp_path, windows):
    text = BASE.replace(
        'path = \'C:\\Tools\\tool.exe\'\nservices = ["alpha", "beta"]',
        'path = \'C:\\Tools\\tool.exe\'\nservices = ["alpha", "beta"]\nunrelated = 1',
    )
    refused(tmp_path, text, windows, "unknown field unrelated in sanctioned.tool")


def test_a_sanctioned_scope_service_outside_services_is_refused(tmp_path, windows):
    text = BASE.replace(
        'path = \'C:\\Tools\\tool.exe\'\nservices = ["alpha", "beta"]',
        'path = \'C:\\Tools\\tool.exe\'\nservices = ["alpha", "gamma"]',
    )
    refused(
        tmp_path,
        text,
        windows,
        re.escape("sanctioned.tool names gamma, which is not in services"),
    )


# ------------------------- the other operating systems ----------------------


@pytest.mark.skipif(sys.platform == "win32", reason="checks the Unix config walk")
@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_user_sid_is_refused_elsewhere_with_its_reason(tmp_path, monkeypatch, platform):
    monkeypatch.setattr(cfg, "PLATFORM", platform)
    tmp_path.chmod(0o700)
    tool = tmp_path / "tool"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o700)
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        f'services = ["alpha"]\nuser_sid = "{USER_SID}"\n'
        f'[sanctioned.tool]\npath = "{tool}"\nservices = ["alpha"]\n'
        'get_services = ["alpha"]\n'
    )
    config_file.chmod(0o600)
    with pytest.raises(BrokerError, match="user_sid is for Windows only"):
        cfg.load_config(str(config_file))


def test_windows_paths_default_under_program_data(monkeypatch):
    monkeypatch.setattr(cfg, "PLATFORM", "win32")
    monkeypatch.setenv("ProgramData", "C:\\ProgramData")
    monkeypatch.delenv("KEYSTEWARD_CONFIG", raising=False)
    monkeypatch.delenv("KEYSTEWARD_STATUS", raising=False)
    monkeypatch.delenv("KEYSTEWARD_SOCKET", raising=False)
    assert cfg.config_path(None) == "C:\\ProgramData\\keysteward\\config.toml"
    assert cfg.state_dir() == "C:\\ProgramData\\keysteward\\state"
    assert cfg.status_path() == "C:\\ProgramData\\keysteward\\state\\status"
    assert cfg.default_socket_path() == "\\\\.\\pipe\\keysteward"


@pytest.mark.parametrize(
    "sid", ["S-1-5-9999999999", "S-1-5-21-4294967296", "S-1-5-21-1-2-3-4294967295-x"]
)
def test_a_sid_with_a_sub_authority_past_32_bits_is_refused(tmp_path, windows, sid):
    refused(
        tmp_path,
        BASE.replace(USER_SID, sid),
        windows,
        "user_sid must be an account SID",
    )


def test_a_sid_with_the_largest_sub_authority_is_accepted(tmp_path, windows):
    sid = "S-1-5-21-4294967295-1-2-3"
    assert load(tmp_path, BASE.replace(USER_SID, sid), windows).user_sid == sid


@pytest.mark.parametrize("field", COUNT_FIELDS)
def test_a_count_or_size_limit_must_be_a_whole_number(tmp_path, windows, field):
    refused(tmp_path, BASE + f"\n[limits]\n{field} = 1.5\n", windows, f"limits.{field}")


@pytest.mark.parametrize("field", FRACTION_FIELDS)
def test_a_time_limit_may_be_a_fraction(tmp_path, windows, field):
    assert (
        getattr(
            load(tmp_path, BASE + f"\n[limits]\n{field} = 0.5\n", windows).limits,
            field,
        )
        == 0.5
    )


def test_the_derived_limit_lists_cover_the_schema():
    # The derivation must not silently miss a field: the count list holds the
    # classic size and rate bounds, its length matches the schema's int-default
    # fields, and the two lists together account for every field.
    assert "response_bytes" in COUNT_FIELDS
    assert "per_service_per_minute" in COUNT_FIELDS
    assert len(COUNT_FIELDS) == sum(
        isinstance(f.default, int) for f in dataclasses.fields(cfg.ProxyLimits)
    )
    assert sorted(COUNT_FIELDS + FRACTION_FIELDS) == sorted(
        f.name for f in dataclasses.fields(cfg.ProxyLimits)
    )
