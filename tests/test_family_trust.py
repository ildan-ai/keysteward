"""The trust rules hold in both families.

D.1: a config reached through the fallback family passes exactly the trust
checks the new family's config passes, with the same refusal text. D.3: a path
named by a variable (socket, log, status) passes a trust check at `start` and at
`check`, is used exactly as named when trusted, and a refusal happens before any
file is written.
"""

import os
import tempfile
from pathlib import Path

import pytest

from keysteward import cli, family
from keysteward import config as cfg
from keysteward import errors as kerrors
from test_broker import write_config

# (folder name, family the resolver must report) for each family's default spot.
FAMILIES = (("key-broker", "old"), ("keysteward", "new"))

# (label, the variable that names it) for the three writable named paths.
LABELS = (
    ("socket", "KEYSTEWARD_SOCKET"),
    ("log", "KEYSTEWARD_LOG"),
    ("status", "KEYSTEWARD_STATUS"),
)

UNTRUSTED_KINDS = ["open config", "open folder", "other owner", "link to open"]
NAMED_KINDS = ["open folder", "other owner", "symlink"]


class StoppedBeforeApproval(Exception):
    """Raised by the stand-in launch: the approval comes after this point."""


@pytest.fixture
def short_dir():
    # A unix socket path is limited to about 100 bytes, so not tmp_path.
    with tempfile.TemporaryDirectory(dir="/tmp") as raw:
        yield Path(raw).resolve()


@pytest.fixture
def clean(short_dir, monkeypatch):
    """A home with only the XDG roots set and every path variable unset."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(short_dir / "xdg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    monkeypatch.setenv("HOME", str(short_dir / "home"))
    for name in ("CLAUDECODE", "OPENCODE"):
        monkeypatch.delenv(name, raising=False)
    for prefix in ("KEYSTEWARD", "KEY_BROKER"):
        for label in ("CONFIG", "SOCKET", "LOG", "STATUS"):
            monkeypatch.delenv(f"{prefix}_{label}", raising=False)
    return short_dir


def plant_default(short_dir, folder_name):
    folder = short_dir / "xdg" / folder_name
    folder.mkdir(parents=True, exist_ok=True)
    return write_config(folder)


def other_uid(monkeypatch):
    """Every uid check reads one higher, so nothing on disk counts as ours."""
    real = os.getuid
    monkeypatch.setattr(os, "getuid", lambda: real() + 1)


# --------------------------- D.1: the trust matrix ---------------------------


def untrusted_default(short_dir, folder_name, kind, monkeypatch):
    """Plant a config the trust walk must refuse, and return its load error."""
    folder = short_dir / "xdg" / folder_name / "deep"
    folder.mkdir(parents=True)
    path = write_config(folder)
    if kind == "open config":
        path.chmod(0o666)
    elif kind == "open folder":
        folder.chmod(0o777)
    elif kind == "other owner":
        other_uid(monkeypatch)
    else:
        # A link whose target sits in a folder anyone could have written.
        loose = short_dir / "loose"
        loose.mkdir(exist_ok=True)
        loose.chmod(0o777)
        target = loose / f"{folder_name}.toml"
        target.write_text(path.read_text())
        path.unlink()
        os.symlink(target, path)
    return str(path)


@pytest.mark.parametrize("kind", UNTRUSTED_KINDS)
def test_each_family_refuses_an_untrusted_config_with_the_same_text(
    kind, clean, monkeypatch
):
    texts = []
    for folder_name, _ in FAMILIES:
        chosen = untrusted_default(clean, folder_name, kind, monkeypatch)
        with pytest.raises(kerrors.BrokerError) as caught:
            cfg.load_config(chosen)
        texts.append(str(caught.value))
    # The refusal is word for word the same once the folder name is aligned.
    assert texts[0].replace("key-broker", "keysteward") == texts[1]
    assert "must be owned by this user or root" in texts[0]


@pytest.mark.parametrize(("folder_name", "wanted"), FAMILIES)
def test_a_good_config_loads_through_the_resolver(folder_name, wanted, clean):
    plant_default(clean, folder_name)
    found = family.resolve(os.environ)
    assert found.family == wanted
    assert cfg.load_config(found.config.value).services


# ------------------ D.3: named paths at start and at check -------------------


def named_path(short_dir, label, kind, monkeypatch):
    """A variable-named path whose parent folder fails one trust condition."""
    folder = short_dir / "named" / label
    folder.mkdir(parents=True)
    target = folder / f"named-{label}"
    if kind == "open folder":
        folder.chmod(0o777)
    elif kind == "other owner":
        # Only this folder reads as another user's, so the config stays loadable.
        real_lstat = os.lstat
        real_uid = os.getuid()
        watched = str(folder)

        def fake_lstat(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if str(path) == watched:
                values = list(tuple(info)[:10])
                values[4] = real_uid + 1  # st_uid, the field the trust walk reads
                return os.stat_result(values)
            return info

        monkeypatch.setattr(os, "lstat", fake_lstat)
    else:
        # The parent folders are all trusted, so only the final-component rule
        # can refuse this: the named file itself is a link to a plain file.
        plain = short_dir / "plain-file"
        plain.write_text("")
        os.symlink(plain, target)
    return str(target)


def _cfg_dir(base):
    folder = base / "cfg"
    folder.mkdir(exist_ok=True)
    return folder


@pytest.fixture
def start_run(clean, monkeypatch, capsys):
    """Run `start` up to the launch, returning (code, out, err, launches)."""
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(write_config(_cfg_dir(clean))))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    launches = []

    def launch(paths):
        launches.append(paths)
        raise StoppedBeforeApproval

    monkeypatch.setattr(cli, "_launch", launch)

    def run():
        try:
            code = cli.start()
        except StoppedBeforeApproval:
            code = None
        capture = capsys.readouterr()
        return code, capture.out, capture.err, launches

    return run


@pytest.mark.parametrize(("label", "variable"), LABELS)
@pytest.mark.parametrize("kind", NAMED_KINDS)
def test_start_refuses_a_named_path_that_fails_the_trust_check(
    label, variable, kind, start_run, clean, monkeypatch
):
    named = named_path(clean, label, kind, monkeypatch)
    monkeypatch.setenv(variable, named)
    code, out, err, launches = start_run()
    assert code == 1
    assert not launches
    assert label in err


@pytest.mark.parametrize(("label", "variable"), LABELS)
def test_start_uses_a_trusted_named_path_exactly_as_named(
    label, variable, start_run, clean, monkeypatch
):
    folder = clean / "tight" / label
    folder.mkdir(parents=True, mode=0o700)
    named = str(folder / f"named-{label}")
    monkeypatch.setenv(variable, named)
    code, out, err, launches = start_run()
    assert code is None and launches
    assert f"{label}: {named} (set by {variable})" in out


@pytest.mark.parametrize(("label", "variable"), LABELS)
@pytest.mark.parametrize("kind", NAMED_KINDS)
def test_check_refuses_the_same_named_paths(
    label, variable, kind, clean, monkeypatch, capsys
):
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(write_config(_cfg_dir(clean))))
    monkeypatch.setenv(variable, named_path(clean, label, kind, monkeypatch))
    assert cli.main(["check"]) == 1
    err = capsys.readouterr().err
    assert label in err


def test_check_passes_trusted_named_paths_and_never_writes_them(
    clean, monkeypatch, capsys
):
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(write_config(_cfg_dir(clean))))
    named = {}
    for label, variable in LABELS:
        folder = clean / "tight" / label
        folder.mkdir(parents=True, mode=0o700)
        named[label] = str(folder / f"named-{label}")
        monkeypatch.setenv(variable, named[label])
    assert cli.main(["check"]) == 0
    out = capsys.readouterr().out
    assert "check: ok" in out
    for label, value in named.items():
        assert f"{label}: {value}" in out
        # `check` is offline: naming a path must not create it.
        assert not os.path.lexists(value)


@pytest.mark.parametrize(("label", "variable"), LABELS)
def test_a_named_path_under_a_missing_folder_is_judged_by_its_nearest_real_ancestor(
    label, variable, start_run, clean, monkeypatch
):
    # `start` creates the folders of a named path itself, so the first folder
    # that exists must already be one nobody else can write into.
    loose = clean / "loose"
    loose.mkdir()
    loose.chmod(0o777)
    monkeypatch.setenv(variable, str(loose / "new" / "deeper" / f"named-{label}"))
    code, out, err, launches = start_run()
    assert code == 1
    assert not launches
    assert not (loose / "new").exists()
    assert label in err


@pytest.fixture(autouse=True)
def common_umask():
    """The trust walk refuses group-writable folders, so a run under a 002 umask
    must not make the folders these tests plant."""
    previous = os.umask(0o022)
    yield
    os.umask(previous)


@pytest.mark.parametrize(("label", "variable"), LABELS)
def test_a_relative_named_path_is_judged_from_the_working_folder(
    label, variable, start_run, clean, monkeypatch
):
    loose = clean / "loose-cwd"
    loose.mkdir()
    loose.chmod(0o777)
    monkeypatch.chdir(loose)
    monkeypatch.setenv(variable, f"new/deeper/named-{label}")
    code, out, err, launches = start_run()
    assert code == 1
    assert not launches
    assert not (loose / "new").exists()
    assert label in err


@pytest.mark.parametrize(("folder_name", "wanted"), FAMILIES)
@pytest.mark.parametrize("kind", ["open config", "open folder", "other owner"])
def test_the_check_verb_refuses_an_untrusted_default_config_in_either_family(
    folder_name, wanted, kind, clean, monkeypatch, capsys
):
    # No variable is set: the resolver alone finds the config at the family's
    # default place, and the verb refuses it with the family-independent text.
    config = plant_default(clean, folder_name)
    folder = config.parent
    if kind == "open config":
        config.chmod(0o666)
        bad = config
    elif kind == "open folder":
        folder.chmod(0o777)
        bad = folder
    else:
        other_uid(monkeypatch)
        bad = config
    assert family.resolve(os.environ).family == wanted
    assert cli.main(["check"]) == 1
    out, err = capsys.readouterr()
    assert err == (
        f"keysteward: the config: {bad} must be owned by this user or root "
        "and not writable by group or others\n"
    )
    assert "check: ok" not in out
