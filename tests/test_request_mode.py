"""The `--mode` form, the `request` CLI verb, the console script, Windows refusal."""

import io
import itertools
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from keysteward import cli
from keysteward.client import REQUEST_REFUSED
from test_broker import toml_text, write_tool
from test_request_client import Stub

unix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="the socket transport does not exist on Windows"
)
PROXY = {
    "host": "api.example.com",
    "header": "Authorization",
    "value_format": "Bearer {key}",
}


CONFIG_FOLDER = itertools.count()


def config_in(short_dir, text):
    folder = (
        short_dir / f"cfg{next(CONFIG_FOLDER)}"
    )  # a private folder, a private config
    folder.mkdir(mode=0o700)
    path = folder / "config.toml"
    path.write_text(text)
    path.chmod(0o600)
    return path


def good_config(short_dir):
    tool = write_tool(short_dir)
    return config_in(
        short_dir,
        toml_text(
            {
                "services": ["ALPHA_API_KEY", "GAMMA_API_KEY"],
                "get_services": ["GAMMA_API_KEY"],
                "proxy": {"ALPHA_API_KEY": PROXY},
                "sanctioned": {
                    "my-llm-cli": {"path": str(tool), "services": ["ALPHA_API_KEY"]},
                    "my-launcher": {
                        "path": str(write_tool(short_dir, "my-launcher")),
                        "services": ["GAMMA_API_KEY"],
                    },
                },
            }
        ),
    )


def mode_run(argv, monkeypatch, short_dir, config):
    """`client_request.main` with the socket pointed at a Stub nobody may call."""
    path = short_dir / "broker.sock"
    stub = Stub(path, b"")
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(path))
    if config is not None:
        monkeypatch.setenv("KEY_BROKER_CONFIG", str(config))
    out, err = io.BytesIO(), io.BytesIO()
    fake_in = SimpleNamespace(buffer=io.BytesIO(b""), isatty=lambda: False)
    monkeypatch.setattr(sys, "stdin", fake_in, raising=False)
    monkeypatch.setattr(
        sys, "stdout", SimpleNamespace(buffer=out, isatty=lambda: False)
    )
    monkeypatch.setattr(
        sys, "stderr", io.TextIOWrapper(err, encoding="utf-8", write_through=True)
    )
    from keysteward import client_request

    code = client_request.main(argv)
    stub.stop()
    return SimpleNamespace(
        code=code, out=out.getvalue(), err=err.getvalue().decode(), stub=stub
    )


@unix_only
def test_mode_prints_the_service_mode(short_dir, monkeypatch):
    config = good_config(short_dir)
    for argv, want in (
        (["--mode", "ALPHA_API_KEY"], "proxy\n"),
        (["--mode", "GAMMA_API_KEY"], "get\n"),
    ):
        got = mode_run(argv, monkeypatch, short_dir, config)
        assert got.code == 0 and got.out == want.encode() and got.err == ""
        assert got.stub.accepts == 0


@unix_only
def test_the_mode_refusals_are_one_line_and_touch_no_socket(short_dir, monkeypatch):
    tool = write_tool(short_dir)
    legacy = config_in(
        short_dir,
        toml_text(
            {
                "services": ["ALPHA_API_KEY", "GAMMA_API_KEY"],
                "sanctioned": {"my-llm-cli": str(tool)},
            }
        ),
    )
    loose = good_config(short_dir)
    loose.chmod(0o666)
    cases = [
        (str(short_dir / "nope.toml"), "no config file at"),
        (str(loose), "writable by group or others"),
        (str(config_in(short_dir, "not toml [")), "is not valid TOML"),
        (str(good_config(short_dir)), "NOSUCH is in neither proxy nor get_services"),
        (str(legacy), "has no [proxy.ALPHA_API_KEY] table"),
    ]
    for text, fragment in cases:
        got = mode_run(["--mode", "NOSUCH"], monkeypatch, short_dir, text)
        assert got.code == 1 and got.out == b"", fragment
        assert got.err.count("\n") == 1 and fragment in got.err, fragment
        assert got.stub.accepts == 0


@unix_only
@pytest.mark.parametrize(
    "argv", [["--mode"], ["--mode", "A", "B"], ["--mode", "A", "GET", "/x"]]
)
def test_mode_usage_errors_exit_two(argv, short_dir, monkeypatch):
    got = mode_run(argv, monkeypatch, short_dir, None)
    assert got.code == 2
    assert got.err.splitlines()[0].startswith("usage:")


def test_the_request_entries_refuse_on_windows(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("keysteward.config.PLATFORM", "win32")
    monkeypatch.setenv("KEY_BROKER_CONFIG", str(tmp_path / "missing.toml"))
    monkeypatch.setenv("KEY_BROKER_SOCKET", str(tmp_path / "s.sock"))
    from keysteward import client_request

    for argv in (["--mode", "X"], ["alpha", "GET", "/x"]):
        assert client_request.main(argv) == 15
        out, err = capsys.readouterr()
        assert out == "" and err == REQUEST_REFUSED + "\n"


@unix_only
def test_the_cli_verb_delegates_and_the_help_lists_it(short_dir, monkeypatch, capsys):
    from keysteward import client_request

    seen = []
    monkeypatch.setattr(
        client_request, "main", lambda *a, **k: seen.append((a, k)) or 7
    )
    assert cli.main(["request", "alpha", "GET", "/x"]) == 7
    assert seen and seen[0][0] == (["alpha", "GET", "/x"],)
    assert seen[0][1] == {"prog": "keysteward request"}
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    assert any(line.startswith("  request") for line in out.splitlines())


def test_the_console_script_is_declared_and_runs(monkeypatch, capsys):
    root = Path(__file__).resolve().parent.parent
    with open(root / "pyproject.toml", "rb") as fh:
        scripts = tomllib.load(fh)["project"]["scripts"]
    assert scripts["key-broker-request"] == "keysteward.client_request:console_main"
    from keysteward import client_request

    assert callable(client_request.console_main)
    monkeypatch.setattr(sys, "argv", ["key-broker-request", "--help"])
    with pytest.raises(SystemExit) as stop:
        client_request.console_main()
    assert stop.value.code == 0
    assert (
        capsys.readouterr().out.splitlines()[0].startswith("usage: key-broker-request")
    )
