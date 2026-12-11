"""Shared fixtures: a short temp folder, a served broker, and the built wheel.

On Windows only the Windows-layer tests run: the rest drive Unix sockets, signals
and file modes. The ignored modules are printed in the run header, so the skip list
is never silent.
"""

import sys
from pathlib import Path

import pytest

WINDOWS_MODULES = ("test_win_", "test_windows_")
HERE = Path(__file__).parent
collect_ignore = []

if sys.platform == "win32":
    collect_ignore = sorted(
        path.name
        for path in HERE.glob("test_*.py")
        if not path.name.startswith(WINDOWS_MODULES)
    )
else:
    from daemon_guard import no_daemon_outlives_session, no_leaked_daemon  # noqa: F401
    from mach_support import mach_setup  # noqa: F401
    from test_broker import rig, short_dir  # noqa: F401
    from test_launcher_native import launcher_binary, native  # noqa: F401
    from test_packaging import dist, installed  # noqa: F401
    from test_unix_proxy import make  # noqa: F401
    from test_unix_proxy_tls import rigs  # noqa: F401
    from test_win_tls import pki, servers  # noqa: F401


if sys.platform != "win32":

    @pytest.fixture(autouse=True)
    def fake_session_checks(request):
        """No-op the session checks unless the module asked for the real ones.

        The commands and the daemon run `session.verify_start` and
        `session.verify_daemon` beside the agent markers; a module that sets
        `REAL_SESSION_CHECKS = True` keeps the real kernel walks, every other
        module gets no-ops so its tests never depend on how pytest was started.

        The `monkeypatch` fixture is not requested: that would tie this
        autouse fixture's patches to the test's own monkeypatch instance and
        force it to be created before the later `no_leaked_daemon` fixture,
        leaving the test's patches active when the daemon guard tears down.
        A private context instead undoes the patches at this fixture's own
        teardown.
        """
        module = getattr(request.node, "module", None)
        if getattr(module, "REAL_SESSION_CHECKS", False):
            yield
            return
        from keysteward import session

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(session, "verify_start", lambda *args, **kwargs: None)
            patch.setattr(session, "verify_daemon", lambda *args, **kwargs: None)
            yield

    @pytest.fixture(autouse=True)
    def test_process_stays_dumpable(request):
        """The test process must stay dumpable across every test.

        A test that hardens the test process sets PR_SET_DUMPABLE to 0 on it,
        so its exe link becomes unreadable to its own uid and every later
        ancestry check would refuse it as unreadable. Restore the flag and
        fail if a test changed it.
        """
        if not sys.platform.startswith("linux"):
            yield
            return
        import ctypes

        prctl = ctypes.CDLL(None).prctl
        before = prctl(3, 0, 0, 0, 0)
        yield
        after = prctl(3, 0, 0, 0, 0)
        if after != before:
            prctl(4, before, 0, 0, 0)
            pytest.fail(
                f"{request.node.nodeid} made the test process non-dumpable: "
                "a test must not harden the test process, because every later "
                "ancestry check would then refuse it as unreadable"
            )

    @pytest.fixture(autouse=True)
    def fake_interpreter_root():
        """The fake process trees run their interpreter from /opt/p.

        Set and restored by hand, not through the monkeypatch fixture: that would
        change when the test's own patches are undone relative to the daemon guard.
        """
        from keysteward.peer import base

        had = hasattr(base, "DEFAULT_INTERPRETER_ROOTS")
        roots = getattr(base, "DEFAULT_INTERPRETER_ROOTS", ())
        real_check = getattr(base, "interpreter_file_is_sound", None)
        base.DEFAULT_INTERPRETER_ROOTS = roots + ("/opt/p",)  # type: ignore[attr-defined]
        if real_check is not None:
            # /opt/p does not exist, so its files cannot be examined; any other
            # path gets the real check.
            base.interpreter_file_is_sound = lambda path, uid: (  # type: ignore[attr-defined]
                path.startswith("/opt/p/") or real_check(path, uid)
            )
        yield
        if real_check is not None:
            base.interpreter_file_is_sound = real_check  # type: ignore[attr-defined]
        if had:
            base.DEFAULT_INTERPRETER_ROOTS = roots
        else:
            del base.DEFAULT_INTERPRETER_ROOTS  # type: ignore[attr-defined]


@pytest.fixture(autouse=True)
def no_old_rehearsal_variable():
    """A rehearsal variable of the previous product name is refused by `start`,
    `check` and the daemon, so a host that still has one set must not change a test.

    A private context, as for the session checks above, so the test's own patches
    are not tied to this fixture. A test that sets the variable does so itself.
    """
    from old_names import OLD_REHEARSAL_VARIABLE

    with pytest.MonkeyPatch.context() as patch:
        patch.delenv(OLD_REHEARSAL_VARIABLE, raising=False)
        yield


@pytest.fixture
def xdg(tmp_path, monkeypatch):
    """Isolated config and state folders and no path variable set.

    Returns the config home and the state home. The variables of the previous
    product name are cleared too, so a host that still has one set cannot change a
    test.
    """
    from old_names import OLD_PATH_VARIABLES, OLD_READY_VARIABLE

    for label in ("CONFIG", "SOCKET", "STATUS", "LOG"):
        monkeypatch.delenv(f"KEYSTEWARD_{label}", raising=False)
    for name in (*OLD_PATH_VARIABLES, OLD_READY_VARIABLE):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("KEYSTEWARD_READY_FD", raising=False)
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.delenv("OPENCODE", raising=False)
    config_home = tmp_path / "config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    return config_home, tmp_path / "state"


def pytest_report_header(config):
    if collect_ignore:
        return f"ignored on Windows (Unix-only): {', '.join(collect_ignore)}"
    return None
