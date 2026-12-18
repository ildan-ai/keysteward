"""The 0.2 config schema: per-service mode, per-program scope, agent_programs,
the scope decision at request time, and the new start lines.
"""

import os
import re
from pathlib import Path
from typing import Any, Dict, List

import pytest

from keysteward import cli
from keysteward import config as cfg
from keysteward import ratelimit as kratelimit
from keysteward import server as kserver
from keysteward import table as ktable
from keysteward.errors import BrokerError
from keysteward.peer import base as pbase
from test_broker import (
    FIVE,
    SENTINEL,
    AllowAll,
    FakeInspector,
    Rig,
    proc,
    toml_text,
    write_config,
    write_config_text,
    write_tool,
)
from test_read_limits import start_in_process

NO_MODE = (
    "{name} has no [proxy.{name}] table; add one, or list it in "
    "get_services to hand the key to the listed program"
)
IN_BOTH = "{name} is in get_services and has a [proxy.{name}] table; choose one mode"
STRING_FORM = (
    "sanctioned.my-llm-cli must be a table with path and services; "
    "the string form gave every listed program every key"
)
SCOPE_LIST = "sanctioned.my-llm-cli needs services, a list of 1 to 16 service names"
PLAIN_PATH = (
    "agent_programs holds a path that is not absolute and plain "
    "(no .., ., or doubled slash)"
)
PATH_LIST = "agent_programs must be a list of 1 to 16 absolute paths"

PROXY = {
    "host": "api.example.com",
    "header": "Authorization",
    "value_format": "Bearer {key}",
}


def refused_line(short_dir, line: str, **fields) -> None:
    """The config is refused, its whole message being exactly the one line."""
    with pytest.raises(BrokerError) as caught:
        cfg.load_config(str(write_config(short_dir, **fields)))
    assert str(caught.value) == line


def table_entry(short_dir, **overrides) -> Dict[str, Any]:
    tool = write_tool(short_dir)
    entry: Dict[str, Any] = {"path": str(tool), "services": list(FIVE)}
    entry.update(overrides)
    return {"my-llm-cli": entry}


# -------- positive: the new schema loads --------


def test_a_config_with_all_services_in_get_services_loads(short_dir):
    config = cfg.load_config(str(write_config(short_dir)))
    assert config.services == FIVE
    assert config.get_services == FIVE
    assert config.proxies == {}
    assert config.scopes == {"my-llm-cli": FIVE}
    assert config.sanctioned == {"my-llm-cli": str(short_dir / "my-llm-cli")}
    assert config.agent_programs == ()


def test_an_empty_get_services_with_proxy_tables_loads(short_dir):
    config = cfg.load_config(
        str(
            write_config(
                short_dir,
                services=["ALPHA_API_KEY"],
                get_services=[],
                proxy={"ALPHA_API_KEY": PROXY},
            )
        )
    )
    assert config.get_services == ()
    assert set(config.proxies) == {"ALPHA_API_KEY"}


def test_a_mixed_config_loads_with_its_modes_and_scopes(short_dir):
    config = cfg.load_config(
        str(
            write_config(
                short_dir,
                services=["ALPHA_API_KEY", "BRAVO_API_KEY"],
                get_services=["ALPHA_API_KEY"],
                proxy={"BRAVO_API_KEY": PROXY},
                # A program lists proxy services or hand-out services, never both.
                sanctioned={
                    "my-llm-cli": {
                        "path": str(write_tool(short_dir)),
                        "services": ["BRAVO_API_KEY"],
                    },
                    "my-launcher": {
                        "path": str(write_tool(short_dir, "my-launcher")),
                        "services": ["ALPHA_API_KEY"],
                    },
                },
            )
        )
    )
    assert config.get_services == ("ALPHA_API_KEY",)
    assert set(config.proxies) == {"BRAVO_API_KEY"}
    assert config.proxies["BRAVO_API_KEY"].host == "api.example.com"
    assert config.scopes == {
        "my-llm-cli": ("BRAVO_API_KEY",),
        "my-launcher": ("ALPHA_API_KEY",),
    }


def test_get_services_keeps_the_order_of_services_not_of_get_services(short_dir):
    config = cfg.load_config(
        str(
            write_config(
                short_dir,
                services=["BRAVO_API_KEY", "ALPHA_API_KEY"],
                get_services=["ALPHA_API_KEY", "BRAVO_API_KEY"],
            )
        )
    )
    assert config.get_services == ("BRAVO_API_KEY", "ALPHA_API_KEY")


def test_limits_with_a_proxy_table_loads_and_lowers(short_dir):
    config = cfg.load_config(
        str(
            write_config(
                short_dir,
                services=["ALPHA_API_KEY"],
                get_services=[],
                proxy={"ALPHA_API_KEY": PROXY},
                limits={"per_hour": 600},
            )
        )
    )
    assert config.limits.per_hour == 600


def test_agent_programs_loads(short_dir):
    tool = write_tool(short_dir)
    config = cfg.load_config(str(write_config(short_dir, agent_programs=[str(tool)])))
    assert config.agent_programs == (str(tool),)


# -------- per-service mode refusals --------


def test_a_service_in_neither_place_is_refused(short_dir):
    refused_line(
        short_dir,
        NO_MODE.format(name="ALPHA_API_KEY"),
        get_services=[],
    )


def test_a_service_in_both_places_is_refused(short_dir):
    refused_line(
        short_dir,
        IN_BOTH.format(name="ALPHA_API_KEY"),
        get_services=["ALPHA_API_KEY"],
        proxy={"ALPHA_API_KEY": PROXY},
    )


def test_get_services_naming_a_service_outside_services_is_refused(short_dir):
    refused_line(
        short_dir,
        "get_services names GOLF_API_KEY, which is not in services",
        services=["ALPHA_API_KEY", "BRAVO_API_KEY"],
        get_services=["BRAVO_API_KEY", "GOLF_API_KEY"],
        proxy={"ALPHA_API_KEY": PROXY},
    )


def test_a_duplicate_in_get_services_is_refused(short_dir):
    refused_line(
        short_dir,
        "get_services lists ALPHA_API_KEY twice",
        services=["ALPHA_API_KEY"],
        get_services=["ALPHA_API_KEY", "ALPHA_API_KEY"],
    )


def test_get_services_that_is_not_a_list_is_refused(short_dir):
    with pytest.raises(BrokerError, match="get_services must be a list"):
        cfg.load_config(str(write_config(short_dir, get_services="ALPHA_API_KEY")))


def test_a_get_services_name_outside_the_name_rule_is_refused(short_dir):
    with pytest.raises(BrokerError, match="get_services holds a name"):
        cfg.load_config(str(write_config(short_dir, get_services=["bad name"])))


def test_get_services_past_sixteen_names_is_refused(short_dir):
    with pytest.raises(BrokerError, match="get_services must be a list"):
        cfg.load_config(
            str(write_config(short_dir, get_services=[f"S{n}_KEY" for n in range(17)]))
        )


# -------- the proxy tables off Windows --------


def test_a_proxy_table_off_windows_uses_the_same_field_rules(short_dir):
    with pytest.raises(BrokerError, match="host must be"):
        cfg.load_config(
            str(
                write_config(
                    short_dir,
                    services=["ALPHA_API_KEY"],
                    get_services=[],
                    proxy={"ALPHA_API_KEY": {**PROXY, "host": "API.example.com"}},
                )
            )
        )
    with pytest.raises(BrokerError, match="unknown proxy field scheme"):
        cfg.load_config(
            str(
                write_config(
                    short_dir,
                    services=["ALPHA_API_KEY"],
                    get_services=[],
                    proxy={"ALPHA_API_KEY": {**PROXY, "scheme": "http"}},
                )
            )
        )


def test_limits_without_a_proxy_table_is_refused(short_dir):
    line = "limits needs at least one [proxy.<SERVICE>] table"
    refused_line(short_dir, line, limits={"per_hour": 600})


# -------- per-program scope refusals --------


def test_a_string_form_sanctioned_entry_is_refused(short_dir):
    tool = write_tool(short_dir)
    refused_line(
        short_dir,
        STRING_FORM,
        sanctioned={"my-llm-cli": str(tool)},
    )


def test_an_unknown_field_in_a_sanctioned_entry_is_refused(short_dir):
    refused_line(
        short_dir,
        "unknown field extra in sanctioned.my-llm-cli",
        sanctioned=table_entry(short_dir, extra=1),
    )


def test_a_sanctioned_entry_without_a_path_is_refused(short_dir):
    refused_line(
        short_dir,
        "sanctioned.my-llm-cli needs path",
        sanctioned={"my-llm-cli": {"services": list(FIVE)}},
    )


@pytest.mark.parametrize(
    "services",
    [None, [], "ALPHA_API_KEY", [f"S{n}_KEY" for n in range(17)]],
    ids=["missing", "empty", "not-a-list", "seventeen"],
)
def test_a_sanctioned_scope_outside_the_list_rule_is_refused(short_dir, services):
    entry: Dict[str, Any] = {"path": str(write_tool(short_dir))}
    if services is not None:
        entry["services"] = services
    refused_line(short_dir, SCOPE_LIST, sanctioned={"my-llm-cli": entry})


def test_a_scope_naming_a_service_outside_services_is_refused(short_dir):
    refused_line(
        short_dir,
        "sanctioned.my-llm-cli names GOLF_API_KEY, which is not in services",
        sanctioned=table_entry(short_dir, services=["GOLF_API_KEY"]),
    )


def test_a_scope_listing_a_service_twice_is_refused(short_dir):
    refused_line(
        short_dir,
        "sanctioned.my-llm-cli lists ALPHA_API_KEY twice",
        sanctioned=table_entry(short_dir, services=["ALPHA_API_KEY", "ALPHA_API_KEY"]),
    )


def test_a_relative_sanctioned_path_is_refused(short_dir):
    refused_line(
        short_dir,
        "sanctioned tool my-llm-cli needs an absolute path",
        sanctioned=table_entry(short_dir, path="relative/my-llm-cli"),
    )


# -------- agent_programs refusals --------


@pytest.mark.parametrize(
    "path",
    ["../up", "relative/tool", "", "/a/./b", "/a//b", "//a", "/a/b/"],
    ids=[
        "dotdot",
        "rel",
        "empty",
        "dot",
        "doubled",
        "leading-double",
        "trailing-slash",
    ],
)
def test_an_agent_program_path_that_is_not_plain_is_refused(short_dir, path):
    refused_line(
        short_dir,
        PLAIN_PATH,
        agent_programs=[str(short_dir / "tool"), path],
    )


def test_an_over_long_agent_program_path_is_refused(short_dir):
    refused_line(short_dir, PLAIN_PATH, agent_programs=["/" + "a" * 1024])


def test_an_agent_program_path_of_exactly_1024_characters_loads(short_dir):
    path = "/" + "a" * 1023
    config = cfg.load_config(str(write_config(short_dir, agent_programs=[path])))
    assert config.agent_programs == (path,)


@pytest.mark.parametrize(
    "value",
    ["x", [f"/p{n}" for n in range(17)]],
    ids=["not-a-list", "seventeen"],
)
def test_an_agent_programs_list_outside_the_rule_is_refused(short_dir, value):
    with pytest.raises(BrokerError, match=PATH_LIST):
        cfg.load_config(str(write_config(short_dir, agent_programs=value)))


def test_a_duplicate_agent_program_path_is_refused(short_dir):
    refused_line(
        short_dir,
        "agent_programs holds a duplicate path",
        agent_programs=["/opt/tool", "/opt/tool"],
    )


def test_an_agent_program_that_is_a_symlink_loads_as_the_program_it_names(short_dir):
    # The kernel reports a running program by its resolved path, so an entry
    # kept as the link (Homebrew and usr-merge layouts) would never match.
    tool = write_tool(short_dir)
    link = short_dir / "agent-link"
    link.symlink_to(tool)
    config = cfg.load_config(str(write_config(short_dir, agent_programs=[str(link)])))
    assert config.agent_programs == (str(tool),)


def test_an_agent_program_under_a_symlinked_folder_loads_resolved(short_dir):
    real = short_dir / "real"
    real.mkdir()
    agent = real / "agent"
    agent.write_text("")
    (short_dir / "linked").symlink_to(real)
    listed = str(short_dir / "linked" / "agent")
    config = cfg.load_config(str(write_config(short_dir, agent_programs=[listed])))
    assert config.agent_programs == (str(agent),)


def test_two_agent_programs_that_resolve_to_one_program_are_refused(short_dir):
    tool = write_tool(short_dir)
    link = short_dir / "agent-link"
    link.symlink_to(tool)
    refused_line(
        short_dir,
        f"agent_programs entries {tool} and {link} name the same program",
        agent_programs=[str(tool), str(link)],
    )


# -------- control characters in configured paths --------

# NUL, CR, LF, tab, another C0 character and a C1 character. The TOML writer
# escapes each, so the loader sees the character itself.
CONTROL = ["\x00", "\r", "\n", "\t", "\x1f", "\x85"]
CONTROL_IDS = ["nul", "cr", "lf", "tab", "c0", "c1"]


@pytest.mark.parametrize("char", CONTROL, ids=CONTROL_IDS)
def test_a_control_character_in_a_sanctioned_path_is_refused(short_dir, char):
    # A NUL made the path resolution raise ValueError, which start showed as a
    # traceback instead of one line.
    refused_line(
        short_dir,
        "sanctioned.my-llm-cli.path holds a control character",
        sanctioned=table_entry(short_dir, path=f"/usr/bin/a{char}b"),
    )


@pytest.mark.parametrize("char", CONTROL, ids=CONTROL_IDS)
def test_a_control_character_in_an_agent_program_path_is_refused(short_dir, char):
    refused_line(
        short_dir,
        "agent_programs holds a path with a control character",
        agent_programs=[f"/usr/bin/a{char}b"],
    )


@pytest.mark.parametrize("char", CONTROL, ids=CONTROL_IDS)
def test_a_control_character_in_an_interpreter_path_is_refused(
    short_dir, monkeypatch, char
):
    monkeypatch.setattr(cfg, "PLATFORM", "darwin")
    refused_line(
        short_dir,
        "interpreters holds a path with a control character",
        interpreters=[f"/usr/bin/a{char}b"],
    )


@pytest.mark.parametrize("char", CONTROL, ids=CONTROL_IDS)
def test_a_control_character_in_the_socket_path_is_refused(short_dir, char):
    refused_line(
        short_dir,
        "socket holds a control character",
        socket=f"/tmp/a{char}b.sock",
    )


def test_a_relative_sanctioned_path_with_a_nul_gets_the_control_line(short_dir):
    # The control check comes first for every configured path, so the reason
    # given is the same whatever else is wrong with the path.
    refused_line(
        short_dir,
        "sanctioned.my-llm-cli.path holds a control character",
        sanctioned=table_entry(short_dir, path="tool\x00name"),
    )


def test_a_relative_socket_path_with_a_nul_gets_the_control_line(short_dir):
    refused_line(short_dir, "socket holds a control character", socket="s\x00.sock")


@pytest.mark.parametrize(
    "fields, line",
    [
        (
            {"agent_programs": ["/usr/bin/a\x7fb"]},
            "agent_programs holds a path with a control character",
        ),
        ({"socket": "/tmp/a\x7fb.sock"}, "socket holds a control character"),
    ],
    ids=["agent-program", "socket"],
)
def test_a_del_in_a_configured_path_is_refused(short_dir, fields, line):
    # TOML takes DEL only escaped, and the test writer leaves it raw.
    path = write_config(short_dir, **fields)
    path.write_text(path.read_text().replace("\x7f", "\\u007f"))
    with pytest.raises(BrokerError) as caught:
        cfg.load_config(str(path))
    assert str(caught.value) == line


# -------- a 0.1 config reports the mode line first --------


def test_a_pure_zero_point_one_config_reports_the_mode_line_first(short_dir):
    tool = write_tool(short_dir)
    text = toml_text({"services": list(FIVE), "sanctioned": {"my-llm-cli": str(tool)}})
    with pytest.raises(
        BrokerError, match=re.escape(NO_MODE.format(name="ALPHA_API_KEY"))
    ):
        cfg.load_config(str(write_config_text(short_dir, text)))


# -------- the scope decision at request time --------


@pytest.fixture
def rig(short_dir):
    made: List[Rig] = []

    def build(verifier=None, **kwargs) -> Rig:
        kwargs.setdefault("name", f"schema{len(made)}")
        built = Rig(short_dir, verifier or AllowAll(), **kwargs)
        made.append(built)
        return built

    yield build
    for built in made:
        built.server.stop()


def test_an_unlisted_pairing_is_peer_refused_with_why_scope(rig):
    built = rig(scopes={"my-llm-cli": ("ALPHA_API_KEY",)})
    assert built.get("BRAVO_API_KEY") == {"ok": False, "code": "peer-refused"}
    assert built.lines[-1].endswith(
        "service=BRAVO_API_KEY pid=4242 tool=my-llm-cli result=peer-refused why=scope session=-"
    )


def test_a_listed_pairing_is_served(rig):
    built = rig(scopes={"my-llm-cli": ("BRAVO_API_KEY",)})
    assert built.get("BRAVO_API_KEY")["ok"] is True
    assert built.lines[-1].endswith("tool=my-llm-cli result=ok session=-")


def test_a_tool_without_a_scope_entry_is_refused(rig):
    built = rig(scopes={})
    assert built.get("ALPHA_API_KEY") == {"ok": False, "code": "peer-refused"}
    assert built.lines[-1].endswith("why=scope session=-")


def test_a_proxy_only_service_is_refused_with_its_own_code(rig):
    built = rig(get_services=("ALPHA_API_KEY",))
    assert built.get("BRAVO_API_KEY") == {"ok": False, "code": "proxy-only"}
    assert built.lines[-1].endswith(
        "service=BRAVO_API_KEY pid=4242 tool=my-llm-cli result=proxy-only session=-"
    )
    assert "proxy-only" in kserver.CODES
    assert "proxy-only" in kserver.REFUSAL_CODES


def test_a_peer_refused_for_scope_is_never_told_proxy_only(rig):
    built = rig(scopes={"my-llm-cli": ()}, get_services=())
    assert built.get("ALPHA_API_KEY") == {"ok": False, "code": "peer-refused"}
    assert built.lines[-1].endswith("result=peer-refused why=scope session=-")
    assert not any("proxy-only" in line for line in built.lines)


def test_the_nearest_listed_program_decides_the_scope(short_dir, rig):
    near = write_tool(short_dir, "my-llm-cli")
    far_folder = short_dir / "far"
    far_folder.mkdir()
    far = write_tool(far_folder, "my-other-tool")
    procs = {
        10: proc(10, 11, "/opt/p/python3", ("python3", "/x/client-tool")),
        11: proc(11, 12, "/opt/p/python3", ("/opt/p/python3", "-I", str(near))),
        12: proc(12, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(far))),
    }
    verifier = pbase.PeerVerifier(
        FakeInspector((os.getuid(), 10), procs),
        {"my-llm-cli": str(near), "my-other-tool": str(far)},
        os.getuid(),
    )
    denied = rig(
        verifier,
        scopes={"my-llm-cli": ("ALPHA_API_KEY",), "my-other-tool": FIVE},
    )
    assert denied.get("BRAVO_API_KEY") == {"ok": False, "code": "peer-refused"}
    assert denied.lines[-1].endswith(
        "tool=my-llm-cli result=peer-refused why=scope session=-"
    )
    served = rig(
        verifier,
        scopes={"my-llm-cli": FIVE, "my-other-tool": ("ALPHA_API_KEY",)},
        name="nearest-served",
    )
    assert served.get("BRAVO_API_KEY")["ok"] is True
    assert served.lines[-1].endswith("tool=my-llm-cli result=ok session=-")


class CountingLimiter(kratelimit.RateLimiter):
    """A limiter that remembers being asked, so a refusal is provably free."""

    def __init__(self):
        super().__init__(lambda: 0.0)
        self.asked = 0

    def admit_why(self, service):
        self.asked += 1
        return super().admit_why(service)


class RecordingTable(ktable.KeyTable):
    """A table that records every read, so a refusal is provably read-free."""

    def __init__(self, services=FIVE):
        super().__init__()
        self.reads: List[str] = []
        for name in services:
            self.load(name, f"{SENTINEL}-{name}".encode())

    def get(self, service):
        self.reads.append(service)
        return super().get(service)


def test_a_refused_pairing_makes_no_limiter_count_and_no_table_read(short_dir, rig):
    table = RecordingTable()
    limiter = CountingLimiter()
    built = rig(scopes={"my-llm-cli": ("ALPHA_API_KEY",)}, table=table, clock=limiter)
    for _ in range(13):
        assert built.get("BRAVO_API_KEY") == {"ok": False, "code": "peer-refused"}
    assert built.get("ALPHA_API_KEY")["ok"] is True
    assert limiter.asked == 1
    assert table.reads == ["ALPHA_API_KEY"]


def test_the_audit_lines_carry_no_path_and_no_value(rig):
    built = rig(scopes={"my-llm-cli": ("ALPHA_API_KEY",)})
    built.get("BRAVO_API_KEY")
    built.get("ALPHA_API_KEY")
    for line in built.lines:
        assert SENTINEL not in line
        assert "/" not in line


# -------- the start output before the approval --------


def test_start_prints_the_modes_after_the_tools_and_before_the_launch(
    short_dir, monkeypatch
):
    config = write_config(short_dir)
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 0
    ordered = [
        "sanctioned tools this start will serve:",
        f"  my-llm-cli: {short_dir / 'my-llm-cli'}",
        f"    services: {', '.join(FIVE)}",
        f"these services give the key to the listed program: {', '.join(FIVE)}",
        "these services are served by proxy: none",
    ]
    places = [events.index(("out", line)) for line in ordered]
    assert places == sorted(places)
    assert places[-1] < events.index(("launch",))


def test_start_prints_none_and_the_proxy_services_for_a_proxy_mode_start(
    short_dir, monkeypatch
):
    config = write_config(
        short_dir,
        services=["ALPHA_API_KEY"],
        get_services=[],
        proxy={"ALPHA_API_KEY": PROXY},
    )
    events = start_in_process(monkeypatch, short_dir, config)
    assert cli.start() == 0
    assert ("out", "these services give the key to the listed program: none") in events
    assert ("out", "these services are served by proxy: ALPHA_API_KEY") in events


# -------- the cap is unchanged --------


def legacy_config(short_dir, **fields) -> Path:
    """A valid 0.2 config, for tests about keys the 0.1 schema already had."""
    tool = write_tool(short_dir)
    base = {
        "services": list(FIVE),
        "get_services": list(FIVE),
        "sanctioned": {"my-llm-cli": {"path": str(tool), "services": list(FIVE)}},
    }
    return write_config_text(short_dir, toml_text({**base, **fields}))


def test_max_hours_defaults_to_fourteen_and_only_lowers(short_dir):
    assert cfg.MAX_RUN_HOURS == 14
    assert cfg.load_config(str(legacy_config(short_dir))).max_seconds == 14 * 3600
    lowered = cfg.load_config(str(legacy_config(short_dir, max_hours=2)))
    assert lowered.max_seconds == 2 * 3600
    with pytest.raises(BrokerError, match="max_hours"):
        cfg.load_config(str(legacy_config(short_dir, max_hours=15)))
