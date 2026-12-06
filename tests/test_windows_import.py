"""The package imports where the POSIX-only modules do not exist."""

import subprocess
import sys

# Hides fcntl and resource the way Windows does, then imports every module.
PROBE = """
import importlib, pkgutil, sys

class Block:
    def find_spec(self, name, path=None, target=None):
        if name in ("fcntl", "resource"):
            raise ImportError("No module named " + name)
        return None

sys.meta_path.insert(0, Block())
import keysteward
for info in pkgutil.walk_packages(keysteward.__path__, "keysteward."):
    if not info.name.endswith("__main__"):
        importlib.import_module(info.name)
print("imported")
"""


def test_every_module_imports_without_fcntl_and_resource():
    result = subprocess.run(
        [sys.executable, "-I", "-c", PROBE],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr[-400:]
    assert result.stdout.strip() == "imported"


def test_the_probe_blocks_the_modules_it_hides():
    """Positive control: with the blocker in place an import of fcntl fails."""
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            PROBE.replace('print("imported")', "import fcntl"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "No module named fcntl" in result.stderr
