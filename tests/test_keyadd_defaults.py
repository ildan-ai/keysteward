"""The add command's real verbs and paths, where the other tests use stand-ins."""

from __future__ import annotations

import pytest

from keyadd_support import PROXY_ARGS, Calls, config_text, parsed, plant
from test_operator_check import homes  # noqa: F401


@pytest.fixture
def where(homes):  # noqa: F811
    """(root, config home, state home) of clean XDG homes."""
    return homes


def test_the_default_status_is_quiet_and_the_default_stop_check_reads_the_files(
    where, capsys, monkeypatch
):
    from keysteward import cli, keyadd

    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    plant(where[1])
    deps = keyadd.Deps()
    assert deps.status() == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""
    assert deps.stopped(str(where[0] / "none.sock")) is True


def test_a_pid_file_means_the_service_has_not_stopped(where):
    from keysteward import cli, keyadd

    plant(where[1])
    deps = keyadd.Deps()
    pid_file = cli._paths()["pid"]
    import os

    os.makedirs(os.path.dirname(pid_file), exist_ok=True)
    with open(pid_file, "w") as out:
        out.write("12345\n")
    assert deps.stopped(str(where[0] / "none.sock")) is False


def test_a_process_that_still_runs_means_the_service_has_not_stopped(
    where, monkeypatch
):
    from keysteward import cli, keyadd

    plant(where[1])
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: 4242)
    assert keyadd.Deps().stopped(str(where[0] / "none.sock")) is False


def test_the_config_variable_points_the_command_at_a_copy(where, monkeypatch):
    from keysteward import keyadd

    path = plant(where[1])
    copy_folder = where[0] / "copy"
    copy_folder.mkdir()
    copy = copy_folder / "config.toml"
    copy.write_text(config_text(copy_folder))
    copy.chmod(0o600)
    original = path.read_text()
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(copy))
    assert keyadd.run(PROXY_ARGS, Calls().deps()) == 0
    assert "P2" in parsed(copy)["services"]
    assert path.read_text() == original
