"""A sanctioned Python tool counts only when its interpreter runs isolated and is pinned.

macOS and Linux serve; Windows has its own verifier and is not touched here. On macOS
the walk reads the interpreter's argument vector, so it asks for `-I` (or `-E -s -P`
together) and an interpreter from a pinned folder or from an exact path the operator
configured. On Linux the walk never believes an interpreter's argument vector (the
launcher is the only name it trusts), so the requirement lives in the launcher's own
start of the interpreter; the Linux tests below pin that.
"""

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

import pytest

from keysteward import config as cfg
from keysteward.errors import BrokerError
from keysteward.peer import base as pbase
from keysteward.peer import darwin as pdarwin
from mach_support import MachRig
from test_broker import (
    FIVE,
    SANCTIONED_BODY,
    FakeInspector,
    Rig,
    mac_only,
    procargs_buffer,
    run_as,
    write_config,
    write_tool,
)

SENTINEL = "sentinel-value-0xA1B2C3"
POOL = "/opt/p"
PY = f"{POOL}/python3"


def proc(pid, ppid, path, argv, launcher: Optional[str] = None):
    extra = {} if launcher is None else {"launcher": launcher}
    return pbase.ProcInfo(
        **extra,
        pid=pid,
        ppid=ppid,
        uid=os.getuid(),
        started=(1, pid),
        exec_path=path,
        argv=argv,
        env_names=frozenset(),
    )


def verdict(short_dir, exe, head, launcher=None, **options):
    """One Python-run sanctioned tool at pid 10, judged by the macOS rules."""
    tool = write_tool(short_dir)
    procs = {10: proc(10, 1, exe, tuple(head) + (str(tool),), launcher)}
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(
        inspector, {"alpha": str(tool)}, os.getuid(), **options
    )
    return verifier.verify(None)


# ---------------------------------------------------------------- the flag rule


@pytest.mark.parametrize(
    "head",
    [
        [PY],
        [PY, "-u"],
        [PY, "-E"],
        [PY, "-E", "-s"],
        [PY, "-s", "-P"],
        [PY, "-E", "-P"],
        [PY, "-S"],
        [PY, "-B", "-u"],
    ],
)
def test_a_python_tool_without_isolated_mode_is_refused(short_dir, head):
    assert not verdict(short_dir, PY, head).allowed


@pytest.mark.parametrize(
    "head",
    [
        [PY, "-I"],
        [PY, "-I", "-u", "-B"],
        [PY, "-u", "-I"],
        [PY, "-E", "-s", "-P"],
        [PY, "-P", "-s", "-E", "-u"],
    ],
)
def test_a_python_tool_in_isolated_mode_is_accepted(short_dir, head):
    assert verdict(short_dir, PY, head).tool == "alpha"


@pytest.mark.parametrize(
    "head",
    [
        [PY, "-W", "-I"],
        [PY, "-X", "-I"],
        [PY, "-W", "ignore", "-I"],
        [PY, "-Bc", "-I"],
        [PY, "-I", "-c"],
    ],
)
def test_an_option_that_takes_a_value_cannot_smuggle_the_isolated_flag(short_dir, head):
    """Every flag outside the harmless set is refused before the isolation check."""
    assert not verdict(short_dir, PY, head).allowed


# --------------------------------------------------------- the interpreter pin


def test_an_interpreter_outside_the_pinned_folders_is_refused(short_dir):
    where = "/srv/u/bin/python3"
    assert not verdict(short_dir, where, [where, "-I"]).allowed


def test_a_venv_started_from_a_pinned_binary_is_refused_by_its_launcher_record(
    short_dir,
):
    """The kernel reports the base binary; only the launcher record shows the venv."""
    venv = "/srv/u/venv/bin/python3"
    assert not verdict(short_dir, PY, [PY, "-I"], launcher=venv).allowed
    pinned = f"{POOL}/bin/python3"
    assert verdict(short_dir, PY, [PY, "-I"], launcher=pinned).allowed


def test_a_python_started_by_bare_name_with_no_launcher_record_is_refused(short_dir):
    assert not verdict(short_dir, PY, ["python3", "-I"]).allowed


@pytest.mark.parametrize(
    "launcher", [f"{POOL}/../../srv/u/python3", "bin/python3", f"{POOL}//bin/python3"]
)
def test_a_launcher_path_that_is_not_plain_and_absolute_is_refused(short_dir, launcher):
    assert not verdict(short_dir, PY, [PY, "-I"], launcher=launcher).allowed


def test_a_venv_built_inside_a_pinned_folder_is_refused(short_dir):
    """pyvenv.cfg beside the interpreter, or one folder up, makes it a venv."""
    for config_at, name in ((("bin",), "a"), ((), "b")):
        base = short_dir / name
        (base / "bin").mkdir(parents=True)
        interpreter = base / "bin" / "python3"
        interpreter.write_text("")
        (base.joinpath(*config_at) / "pyvenv.cfg").write_text("home = /x\n")
        exe = str(interpreter)
        assert not verdict(
            short_dir, exe, [exe, "-I"], interpreter_roots=(str(short_dir),)
        ).allowed


def test_a_plain_interpreter_inside_a_pinned_folder_is_accepted(short_dir):
    base = short_dir / "plain" / "bin"
    base.mkdir(parents=True)
    interpreter = base / "python3"
    interpreter.write_text("")
    exe = str(interpreter)
    assert (
        verdict(short_dir, exe, [exe, "-I"], interpreter_roots=(str(short_dir),)).tool
        == "alpha"
    )


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777])
def test_an_interpreter_file_others_can_write_in_a_pinned_folder_is_refused(
    short_dir, mode
):
    """A pinned folder is a path pin; the file inside it must still be this user's or root's."""
    base = short_dir / "plain" / "bin"
    base.mkdir(parents=True)
    interpreter = base / "python3"
    interpreter.write_text("")
    interpreter.chmod(mode)
    exe = str(interpreter)
    assert not verdict(
        short_dir, exe, [exe, "-I"], interpreter_roots=(str(short_dir),)
    ).allowed


def test_a_pinned_interpreter_that_is_gone_is_refused(short_dir):
    exe = str(short_dir / "gone" / "python3")
    assert not verdict(
        short_dir, exe, [exe, "-I"], interpreter_roots=(str(short_dir),)
    ).allowed


def test_a_non_python_sanctioned_tool_needs_no_python_flags(short_dir):
    tool = short_dir / "build.sh"
    tool.write_text("#!/bin/bash\n")
    tool.chmod(0o755)
    procs = {10: proc(10, 1, "/bin/bash", ("bash", str(tool)))}
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(inspector, {"build": str(tool)}, os.getuid())
    assert verifier.verify(None).tool == "build"


def shell_verdict(short_dir, exe_name: str, **options):
    """A process whose executable is `short_dir/exe_name` and whose argv names a tool."""
    tool = short_dir / "build.sh"
    tool.write_text(f"#!/usr/bin/env {exe_name}\n")
    tool.chmod(0o755)
    exe = short_dir / exe_name
    exe.write_text("")
    exe.chmod(0o755)
    procs = {10: proc(10, 1, str(exe), (str(exe), str(tool)))}
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(
        inspector, {"build": str(tool)}, os.getuid(), **options
    )
    return verifier.verify(None)


@pytest.mark.parametrize("name", ["bash", "sh", "zsh", "dash", "node", "ruby", "perl"])
def test_a_program_named_like_an_interpreter_outside_the_pinned_folders_is_refused(
    short_dir, name
):
    # The caller's own file never opens the tool; only its argv names it. The
    # executable must therefore be one the operator's machine installed.
    assert not shell_verdict(short_dir, name).allowed


@pytest.mark.parametrize("name", ["bash", "node"])
def test_an_interpreter_in_a_pinned_folder_runs_a_sanctioned_script(short_dir, name):
    assert shell_verdict(short_dir, name, interpreter_roots=(str(short_dir),)).allowed


def zsh_verdict(short_dir, flags):
    tool = short_dir / "build.zsh"
    tool.write_text("#!/bin/zsh\n")
    tool.chmod(0o755)
    exe = short_dir / "zsh"
    exe.write_text("")
    exe.chmod(0o755)
    argv = (str(exe), *flags, str(tool))
    procs = {10: proc(10, 1, str(exe), argv)}
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(
        inspector,
        {"build": str(tool)},
        os.getuid(),
        interpreter_roots=(str(short_dir),),
    )
    return verifier.verify(None)


def test_a_zsh_tool_started_with_startup_files_is_refused(short_dir):
    # zsh reads the user's startup files before the script, so a planted one runs
    # inside the matched process. -f (no startup files) is its isolated mode.
    assert not zsh_verdict(short_dir, []).allowed


def test_a_zsh_tool_that_turns_startup_files_back_on_is_refused(short_dir):
    # `+f` is not a dash flag, so the walk reads it as a relative script path it
    # cannot tie to a file, and nothing matches.
    assert not zsh_verdict(short_dir, ["-f", "+f"]).allowed


def test_a_zsh_tool_started_without_startup_files_is_accepted(short_dir):
    assert zsh_verdict(short_dir, ["-f"]).allowed


def flagged_verdict(short_dir, exe_name, flags):
    """A pinned interpreter started with `flags` before a sanctioned script."""
    tool = short_dir / "build.sh"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    exe = short_dir / exe_name
    exe.write_text("")
    exe.chmod(0o755)
    argv = (str(exe), *flags, str(tool))
    procs = {10: proc(10, 1, str(exe), argv)}
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(
        inspector,
        {"build": str(tool)},
        os.getuid(),
        interpreter_roots=(str(short_dir),),
    )
    return verifier.verify(None)


@pytest.mark.parametrize(
    "name,flag",
    [
        # -s reads the program from stdin and the next word becomes $1.
        ("sh", "-s"),
        ("bash", "-s"),
        ("dash", "-s"),
        ("zsh", "-s"),
        # -I is an include directory for these, and -E takes code in ruby.
        ("perl", "-I"),
        ("perl", "-E"),
        ("ruby", "-I"),
        ("ruby", "-E"),
        ("node", "-I"),
        ("node", "-s"),
    ],
)
def test_a_flag_that_is_harmless_for_python_is_refused_for_other_interpreters(
    short_dir, name, flag
):
    assert not flagged_verdict(short_dir, name, [flag]).allowed


def test_a_zsh_tool_started_with_no_startup_files_and_stdin_is_refused(short_dir):
    assert not flagged_verdict(short_dir, "zsh", ["-f", "-s"]).allowed


def test_each_interpreter_family_has_its_own_harmless_flags():
    assert pbase.harmless_flags("python3") >= {"-I", "-u"}
    assert "-f" not in pbase.harmless_flags("python3")
    assert pbase.harmless_flags("zsh") == {"-f"}
    for name in ("sh", "bash", "dash", "node", "ruby", "perl"):
        assert pbase.harmless_flags(name) == frozenset()


@pytest.mark.parametrize(
    "name", ["BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "ZDOTDIR"]
)
def test_the_variables_that_make_a_shell_read_a_file_are_injection_variables(name):
    assert pbase.is_injection_env(name)


def login_verdict(short_dir, exe_name, argv0):
    """A pinned interpreter run on a listed script with `argv0` as its argv[0]."""
    tool = short_dir / "build.sh"
    tool.write_text(f"#!/usr/bin/env {exe_name}\n")
    tool.chmod(0o755)
    exe = short_dir / exe_name
    exe.write_text("")
    exe.chmod(0o755)
    head = argv0 if argv0 is not None else str(exe)
    flags = ("-f",) if exe_name == "zsh" else ()
    procs = {10: proc(10, 1, str(exe), (head, *flags, str(tool)))}
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(
        inspector,
        {"build": str(tool)},
        os.getuid(),
        interpreter_roots=(str(short_dir),),
    )
    return verifier.verify(None)


@pytest.mark.parametrize("name", ["bash", "sh", "zsh", "dash"])
def test_a_shell_started_as_a_login_shell_is_refused(short_dir, name):
    # A leading dash in argv[0] makes a shell read the user's profile files before
    # the script, and zsh -f does not cover bash or sh.
    assert not login_verdict(short_dir, name, f"-{name}").allowed


@pytest.mark.parametrize("name", ["bash", "sh", "zsh", "dash"])
def test_the_same_shell_with_a_normal_argv0_is_accepted(short_dir, name):
    assert login_verdict(short_dir, name, None).allowed
    (short_dir / "n").mkdir()
    assert login_verdict(short_dir / "n", name, name).allowed


def test_a_login_shell_with_no_script_above_the_peer_does_not_end_the_walk(short_dir):
    # A terminal's own shell is a login shell with no script. It is not a match and
    # not an attack, so the walk passes it and the listed tool below it still counts.
    tool = write_tool(short_dir)
    other = write_tool(short_dir, "other-tool")
    procs = {
        10: proc(10, 20, str(other), (str(other),)),
        20: proc(20, 30, "/bin/zsh", ("-zsh",)),
        30: proc(30, 1, str(tool), (str(tool),)),
    }
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(inspector, {"alpha": str(tool)}, os.getuid())
    assert verifier.verify(None).allowed


def test_an_interpreter_in_a_pinned_folder_that_others_can_write_is_refused(short_dir):
    tool = short_dir / "build.sh"
    tool.write_text("#!/bin/bash\n")
    tool.chmod(0o755)
    exe = short_dir / "bash"
    exe.write_text("")
    exe.chmod(0o757)
    procs = {10: proc(10, 1, str(exe), (str(exe), str(tool)))}
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(
        inspector,
        {"build": str(tool)},
        os.getuid(),
        interpreter_roots=(str(short_dir),),
    )
    assert not verifier.verify(None).allowed


def test_a_python_child_of_a_sanctioned_script_needs_no_isolation(short_dir):
    tool = short_dir / "build.sh"
    tool.write_text("#!/bin/bash\n")
    tool.chmod(0o755)
    procs = {
        10: proc(10, 20, PY, ("python3", "/x/runner.py")),
        20: proc(20, 1, "/bin/bash", ("bash", str(tool))),
    }
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(inspector, {"build": str(tool)}, os.getuid())
    assert verifier.verify(None).tool == "build"


# ---------------------------------------- exact interpreters the operator names


def make_venv_like(short_dir: Path):
    """A base interpreter and a venv-style link to it, built under a temp folder."""
    base = short_dir / "base"
    base.mkdir()
    real = base / "python3"
    real.write_text("")
    real.chmod(0o755)
    venv = short_dir / "venv"
    (venv / "bin").mkdir(parents=True)
    link = venv / "bin" / "python3"
    link.symlink_to(real)
    (venv / "pyvenv.cfg").write_text(f"home = {base}\n")
    return real, link


def test_a_configured_venv_interpreter_is_accepted_by_its_exact_path(short_dir):
    real, link = make_venv_like(short_dir)
    got = verdict(
        short_dir,
        str(real),
        [str(real), "-I"],
        launcher=str(link),
        interpreters=(str(link),),
    )
    assert got.tool == "alpha"


def test_the_same_venv_is_refused_when_it_is_not_configured(short_dir):
    real, link = make_venv_like(short_dir)
    assert not verdict(
        short_dir, str(real), [str(real), "-I"], launcher=str(link)
    ).allowed


def test_a_configured_interpreter_still_needs_isolated_mode(short_dir):
    real, link = make_venv_like(short_dir)
    assert not verdict(
        short_dir,
        str(real),
        [str(real), "-u"],
        launcher=str(link),
        interpreters=(str(link),),
    ).allowed


def test_a_configured_interpreter_is_matched_by_exact_path_not_by_prefix(short_dir):
    real, link = make_venv_like(short_dir)
    other = short_dir / "venv" / "bin" / "python3.99"
    other.symlink_to(real)
    assert not verdict(
        short_dir,
        str(real),
        [str(real), "-I"],
        launcher=str(other),
        interpreters=(str(link),),
    ).allowed


def test_a_configured_interpreter_whose_link_now_leads_elsewhere_is_refused(short_dir):
    """The kernel's binary must be what the configured path resolves to."""
    real, link = make_venv_like(short_dir)
    swapped = short_dir / "base" / "python-other"
    swapped.write_text("")
    swapped.chmod(0o755)
    link.unlink()
    link.symlink_to(swapped)
    assert not verdict(
        short_dir,
        str(real),
        [str(real), "-I"],
        launcher=str(link),
        interpreters=(str(link),),
    ).allowed


def test_a_configured_interpreter_others_can_write_is_refused(short_dir):
    real, link = make_venv_like(short_dir)
    real.chmod(0o775)
    assert not verdict(
        short_dir,
        str(real),
        [str(real), "-I"],
        launcher=str(link),
        interpreters=(str(link),),
    ).allowed


def test_a_listed_link_to_a_writable_file_in_a_pinned_folder_is_refused(short_dir):
    """The pinned-folder shortcut skips the folder walk, never the file's own owner and modes."""
    real, link = make_venv_like(short_dir)
    real.chmod(0o775)
    assert not verdict(
        short_dir,
        str(real),
        [str(real), "-I"],
        launcher=str(link),
        interpreters=(str(link),),
        interpreter_roots=(str(real.parent),),
    ).allowed
    real.chmod(0o755)
    assert verdict(
        short_dir,
        str(real),
        [str(real), "-I"],
        launcher=str(link),
        interpreters=(str(link),),
        interpreter_roots=(str(real.parent),),
    ).allowed


def test_a_listed_path_that_runs_a_writable_file_in_a_pinned_folder_is_refused(
    short_dir,
):
    """A framework stub runs a file the listed path does not resolve to; it gets the same check."""
    real, link = make_venv_like(short_dir)
    stub = short_dir / "pinned" / "Python"
    stub.parent.mkdir()
    stub.write_text("")
    stub.chmod(0o777)
    options = {
        "launcher": str(link),
        "interpreters": (str(link),),
        "interpreter_roots": (str(stub.parent),),
    }
    assert not verdict(short_dir, str(stub), [str(stub), "-I"], **options).allowed
    stub.chmod(0o755)
    assert verdict(short_dir, str(stub), [str(stub), "-I"], **options).tool == "alpha"


def test_a_listed_path_in_a_group_writable_pinned_folder_is_accepted(short_dir):
    """An installer's folders are group-writable; the file inside is what is checked."""
    real, link = make_venv_like(short_dir)
    real.parent.chmod(0o775)
    options = {
        "launcher": str(real),
        "interpreters": (str(real),),
        "interpreter_roots": (str(real.parent),),
    }
    assert verdict(short_dir, str(real), [str(real), "-I"], **options).tool == "alpha"
    assert not verdict(
        short_dir,
        str(real),
        [str(real), "-I"],
        launcher=str(real),
        interpreters=(str(real),),
    ).allowed


def test_a_configured_interpreter_in_a_folder_others_can_write_is_refused(short_dir):
    real, link = make_venv_like(short_dir)
    link.parent.chmod(0o777)
    try:
        assert not verdict(
            short_dir,
            str(real),
            [str(real), "-I"],
            launcher=str(link),
            interpreters=(str(link),),
        ).allowed
    finally:
        link.parent.chmod(0o755)


def test_a_venv_file_that_is_a_link_to_a_file_others_can_write_is_refused(short_dir):
    """A link passes on its own owner and mode, so what it leads to is checked too."""
    real, link = make_venv_like(short_dir)
    outside = short_dir / "outside.cfg"
    outside.write_text(f"home = {real.parent}\n")
    outside.chmod(0o666)
    config = short_dir / "venv" / "pyvenv.cfg"
    config.unlink()
    config.symlink_to(outside)
    assert not verdict(
        short_dir,
        str(real),
        [str(real), "-I"],
        launcher=str(link),
        interpreters=(str(link),),
    ).allowed
    outside.chmod(0o644)
    assert verdict(
        short_dir,
        str(real),
        [str(real), "-I"],
        launcher=str(link),
        interpreters=(str(link),),
    ).allowed


def test_a_configured_interpreter_started_by_bare_name_is_refused(short_dir):
    real, link = make_venv_like(short_dir)
    assert not verdict(
        short_dir,
        str(real),
        ["python3", "-I"],
        interpreters=(str(link),),
    ).allowed


# ------------------------------------------------ what the macOS reader keeps


def test_procargs_keeps_the_python_launcher_value_and_no_other_value():
    raw = procargs_buffer(
        PY,
        ("python3", "-I", "/x/alpha"),
        ("HOME=/h", f"__PYVENV_LAUNCHER__={POOL}/bin/python3", "TOKEN=" + SENTINEL),
    )
    parsed = pdarwin.parse_procargs(raw)
    assert parsed is not None
    argv, names, launcher = parsed
    assert launcher == f"{POOL}/bin/python3"
    assert names == {"HOME", "__PYVENV_LAUNCHER__", "TOKEN"}
    assert SENTINEL not in repr((argv, names, launcher))


def test_procargs_without_a_launcher_record_reports_none():
    parsed = pdarwin.parse_procargs(procargs_buffer(PY, ("python3",), ("HOME=/h",)))
    assert parsed is not None and parsed[2] is None


def test_a_duplicated_launcher_record_is_refused(short_dir):
    """Two records could be read differently by the interpreter, so neither counts."""
    env = (f"__PYVENV_LAUNCHER__={POOL}/bin/python3",) * 2
    parsed = pdarwin.parse_procargs(procargs_buffer(PY, ("python3", "-I"), env))
    assert parsed is not None and parsed[2] is not None
    assert not verdict(short_dir, PY, [PY, "-I"], launcher=parsed[2]).allowed


# --------------------------------------------------------- the config key


def config_with(short_dir, **fields):
    return cfg.load_config(str(write_config(short_dir, **fields)))


ON_MAC = sys.platform == "darwin"
for_macos = pytest.mark.skipif(not ON_MAC, reason="the key is for macOS")


@for_macos
def test_the_config_names_exact_interpreters(short_dir):
    got = config_with(short_dir, interpreters=["/opt/venv/bin/python3"])
    assert got.interpreters == ("/opt/venv/bin/python3",)


@for_macos
def test_the_config_defaults_to_no_extra_interpreters(short_dir):
    assert config_with(short_dir).interpreters == ()


@for_macos
@pytest.mark.parametrize(
    "value",
    [
        "/opt/venv/bin/python3",
        [],
        ["bin/python3"],
        ["/opt/venv/../bin/python3"],
        ["/opt//venv/python3"],
        ["/opt/venv/python3", "/opt/venv/python3"],
        [7],
        ["/x/" + "a" * 5000],
        [f"/x/p{i}" for i in range(40)],
    ],
)
def test_a_malformed_interpreter_list_stops_the_load(short_dir, value):
    with pytest.raises(BrokerError):
        config_with(short_dir, interpreters=value)


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="the Linux launcher fixes it"
)
def test_on_linux_the_interpreter_list_is_refused(short_dir):
    with pytest.raises(BrokerError, match="launcher"):
        config_with(short_dir, interpreters=["/opt/venv/bin/python3"])


# ------------------------------------------------- real macOS kernel


@pytest.fixture
def live(short_dir):
    tool = short_dir / "bin" / "alpha"
    tool.parent.mkdir()
    tool.write_text(
        SANCTIONED_BODY.replace(
            f"#!{sys.executable} -I", "#!/usr/bin/env -S python3 -I", 1
        )
    )
    tool.chmod(0o755)
    verifier = pbase.PeerVerifier(
        pdarwin.DarwinInspector(),
        {"alpha": str(tool)},
        os.getuid(),
    )
    if ON_MAC:
        rig: Any = MachRig(
            short_dir,
            verifier=verifier,
            services=FIVE,
            scopes={"alpha": tuple(FIVE)},
            get_services=FIVE,
        )
        yield rig, tool
        rig.stop()
    else:
        rig = Rig(
            short_dir,
            verifier,
            scopes={"alpha": tuple(FIVE)},
            name="isolated-live",
        )
        yield rig, tool
        rig.server.stop()


def _pinned_env():
    return os.path.realpath(sys.executable).startswith(
        ("/opt/homebrew/", "/usr/local/", "/usr/bin/")
    )


@mac_only
def test_env_python3_with_the_isolated_flag_is_accepted_on_the_real_kernel(live):
    if not _pinned_env():
        pytest.skip("the test interpreter is not in a pinned folder")
    rig, tool = live
    assert run_as(rig, [str(tool)]) == "ok"


@mac_only
def test_a_path_swapped_venv_python_is_refused_on_the_real_kernel(live, short_dir):
    """env finds python3 through PATH; a venv first on PATH runs the same pinned binary."""
    if not _pinned_env():
        pytest.skip("the test interpreter is not in a pinned folder")
    rig, tool = live
    venv = short_dir / "swap"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    path = f"{venv / 'bin'}:{os.environ['PATH']}"
    assert run_as(rig, [str(tool)], {"PATH": path}) == "peer-refused"


@mac_only
def test_the_same_swapped_venv_is_accepted_once_the_operator_names_it(live, short_dir):
    if not _pinned_env():
        pytest.skip("the test interpreter is not in a pinned folder")
    rig, tool = live
    venv = short_dir / "named"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    named = MachRig(
        short_dir,
        verifier=pbase.PeerVerifier(
            pdarwin.DarwinInspector(),
            {"alpha": str(tool)},
            os.getuid(),
            interpreters=(str(venv / "bin" / "python3"),),
        ),
        services=FIVE,
        scopes={"alpha": tuple(FIVE)},
        get_services=FIVE,
    )
    try:
        path = f"{venv / 'bin'}:{os.environ['PATH']}"
        assert run_as(named, [str(tool)], {"PATH": path}) == "ok"
        other = short_dir / "unlisted"
        subprocess.run([sys.executable, "-m", "venv", str(other)], check=True)
        elsewhere = f"{other / 'bin'}:{os.environ['PATH']}"
        assert run_as(named, [str(tool)], {"PATH": elsewhere}) == "peer-refused"
    finally:
        named.stop()


def _owner_and_mode(path: str) -> str:
    info = os.lstat(path)
    return f"uid={info.st_uid} gid={info.st_gid} mode={oct(info.st_mode)}"


@mac_only
def test_the_test_interpreter_is_judged_sound_once_it_is_listed(short_dir):
    """The live rigs list sys.executable; this names which part refuses when one does not."""
    marker = short_dir / "up"
    child = subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-c",
            f"import pathlib, time; pathlib.Path({str(marker)!r}).touch(); time.sleep(30)",
        ]
    )
    try:
        for _ in range(100):
            if marker.exists():
                break
            time.sleep(0.1)
        info = pdarwin.DarwinInspector().info(child.pid)
        assert info is not None
        script = short_dir / "tool"
        script.write_text("")
        info = pbase.ProcInfo(**{**info.__dict__, "argv": (*info.argv, str(script))})
        rules = pbase.PathRules(
            {"t": str(script)}, os.getuid(), (sys.executable,), ("/",)
        )
        executable = os.path.realpath(info.exec_path)
        if not rules._python_run_is_sound(info):
            # pytest.fail keeps the full text; an assert message is cut to one line.
            pytest.fail(
                f"listed interpreter refused: started={info.launcher or info.argv[0]}\n"
                + "\n".join(
                    f"{path}: {_owner_and_mode(path)}"
                    for path in {
                        sys.executable,
                        os.path.realpath(sys.executable),
                        executable,
                    }
                )
            )
    finally:
        child.kill()
        child.wait()


@mac_only
def test_the_inspector_reads_the_launcher_record_of_a_real_process(short_dir):
    if not _pinned_env():
        pytest.skip("the test interpreter is not in a pinned folder")
    venv = short_dir / "reader"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    marker = short_dir / "ready"
    child = subprocess.Popen(
        [
            str(venv / "bin" / "python3"),
            "-I",
            "-c",
            f"import pathlib, time; pathlib.Path({str(marker)!r}).touch(); time.sleep(30)",
        ]
    )
    try:
        for _ in range(100):
            if marker.exists():
                break
            subprocess.run(["sleep", "0.1"], check=True)
        info = pdarwin.DarwinInspector().info(child.pid)
        assert info is not None and info.launcher == str(venv / "bin" / "python3")
    finally:
        child.kill()
        child.wait()


# ------------------------------------------------------------------ Linux


linux_only = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="the launcher runs on Linux only"
)


@linux_only
def test_the_launcher_starts_every_tool_isolated_whatever_its_own_first_line_says(
    native, short_dir
):
    """The Linux walk never trusts an interpreter's argument vector, so isolation is
    the launcher's own: the interpreter always gets -I, and a user-site .pth file in
    the caller's home does not run."""
    from test_launcher_native import run_launcher

    home = short_dir / "home"
    site = (
        home
        / ".local"
        / "lib"
        / f"python{sys.version_info.major}.{sys.version_info.minor}"
        / "site-packages"
    )
    site.mkdir(parents=True)
    marker = short_dir / "pth-ran"
    (site / "x.pth").write_text(
        f"import pathlib; pathlib.Path({str(marker)!r}).touch()\n"
    )
    script = short_dir / "t.py"
    script.write_text("import sys\nprint(sys.flags.isolated, sys.flags.no_user_site)\n")
    done = run_launcher(native, script, env={"HOME": str(home)})
    assert done.stdout.decode().strip() == "1 1"
    assert not marker.exists()


# macOS: the admin group can already become root, and the python.org installer
# sets root:admin 0775 on its interpreter files. Nothing else group-writable passes.
ADMIN_GID = 80
SOUND_FRAMEWORK_MODE = 0o100775
OWN_UID = 501


@pytest.mark.parametrize(
    "uid, gid, mode, admin_gid, sound",
    [
        (0, ADMIN_GID, SOUND_FRAMEWORK_MODE, ADMIN_GID, True),
        (0, 0, 0o100755, ADMIN_GID, True),
        (OWN_UID, 20, 0o100755, ADMIN_GID, True),
        (OWN_UID, ADMIN_GID, SOUND_FRAMEWORK_MODE, ADMIN_GID, False),
        (1234, ADMIN_GID, SOUND_FRAMEWORK_MODE, ADMIN_GID, False),
        (0, 20, SOUND_FRAMEWORK_MODE, ADMIN_GID, False),
        (0, ADMIN_GID, 0o100777, ADMIN_GID, False),
        (0, ADMIN_GID, 0o100757, ADMIN_GID, False),
        (0, ADMIN_GID, 0o100755 | 0o002, ADMIN_GID, False),
        (0, ADMIN_GID, SOUND_FRAMEWORK_MODE, None, False),
    ],
)
def test_the_interpreter_file_rule_over_owner_group_and_mode(
    uid, gid, mode, admin_gid, sound
):
    assert pbase.interpreter_stat_is_sound(uid, gid, mode, OWN_UID, admin_gid) is sound


def _root_admin_file(monkeypatch):
    fake = os.stat_result((SOUND_FRAMEWORK_MODE, 1, 1, 1, 0, ADMIN_GID, 0, 0, 0, 0))
    monkeypatch.setattr(pbase.os, "lstat", lambda path: fake)


def test_a_root_admin_group_writable_file_passes_on_macos_only(monkeypatch):
    grp = pytest.importorskip("grp")
    _root_admin_file(monkeypatch)
    monkeypatch.setattr(
        grp, "getgrnam", lambda name: grp.struct_group((name, "*", ADMIN_GID, []))
    )
    monkeypatch.setattr(pbase.sys, "platform", "darwin")
    assert pbase.interpreter_file_is_sound("/x/python", OWN_UID)
    monkeypatch.setattr(pbase.sys, "platform", "linux")
    assert not pbase.interpreter_file_is_sound("/x/python", OWN_UID)


def test_a_group_writable_file_is_refused_when_the_admin_group_cannot_be_found(
    monkeypatch,
):
    grp = pytest.importorskip("grp")
    _root_admin_file(monkeypatch)

    def missing(name):
        raise KeyError(name)

    monkeypatch.setattr(grp, "getgrnam", missing)
    monkeypatch.setattr(pbase.sys, "platform", "darwin")
    assert pbase.admin_group_id() is None
    assert not pbase.interpreter_file_is_sound("/x/python", OWN_UID)


def test_a_group_with_another_id_than_the_admin_group_is_refused(monkeypatch):
    grp = pytest.importorskip("grp")
    _root_admin_file(monkeypatch)
    monkeypatch.setattr(
        grp, "getgrnam", lambda name: grp.struct_group((name, "*", ADMIN_GID + 1, []))
    )
    monkeypatch.setattr(pbase.sys, "platform", "darwin")
    assert not pbase.interpreter_file_is_sound("/x/python", OWN_UID)
