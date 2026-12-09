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
    from daemon_guard import no_leaked_daemon  # noqa: F401
    from test_broker import rig, short_dir  # noqa: F401
    from test_launcher_native import launcher_binary, native  # noqa: F401
    from test_packaging import dist, installed  # noqa: F401
    from test_unix_proxy import make  # noqa: F401
    from test_unix_proxy_tls import rigs  # noqa: F401
    from test_win_tls import pki, servers  # noqa: F401


if sys.platform != "win32":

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


def pytest_report_header(config):
    if collect_ignore:
        return f"ignored on Windows (Unix-only): {', '.join(collect_ignore)}"
    return None
