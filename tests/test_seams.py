"""The backend seam: nothing on the serving side imports a backend."""

import ast
from pathlib import Path
from typing import List

import pytest

from keysteward.backends.base import PLAIN_TOKEN
from keysteward.config import Config
from keysteward.runners.base import OpRunner
from keysteward.table import KeyTable
from test_broker import FIVE, SENTINEL, SRC

SERVING = ["server.py", "table.py", "ratelimit.py", "peer"]


def imported_modules(path: Path) -> List[str]:
    found: List[str] = []
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            found.append(base)
            found += [f"{base}.{alias.name}" for alias in node.names]
    return found


def serving_files() -> List[Path]:
    files: List[Path] = []
    for entry in SERVING:
        target = SRC / entry
        files += sorted(target.rglob("*.py")) if target.is_dir() else [target]
    return files


@pytest.mark.parametrize("path", serving_files(), ids=lambda p: str(p.relative_to(SRC)))
def test_the_serving_side_imports_no_backend(path):
    offenders = [m for m in imported_modules(path) if "backends" in m.split(".")]
    assert offenders == []


def test_the_import_scan_sees_a_backend_import(tmp_path):
    sample = tmp_path / "sample.py"
    sample.write_text("from keysteward.backends import onepassword\n")
    assert any("backends" in m.split(".") for m in imported_modules(sample))
    sample.write_text("from keysteward import backends\n")
    assert any("backends" in m.split(".") for m in imported_modules(sample))


def fake_backend(config: Config, table: KeyTable, runner: OpRunner) -> None:
    """A backend that satisfies the interface and reads nothing from anywhere."""
    for name in config.services:
        value = f"{SENTINEL}-{name}".encode()
        assert PLAIN_TOKEN.fullmatch(value)
        table.load(name, value)


def test_a_fake_backend_serves_a_request_end_to_end(rig):
    config = Config(
        services=FIVE,
        sanctioned={},
        vault="Example",
        account=None,
        op="",
        max_seconds=3600.0,
        socket_override=None,
    )
    table = KeyTable()
    fake_backend(config, table, runner=None)  # type: ignore[arg-type]
    answer = rig(table=table).get(FIVE[0])
    assert answer == {"ok": True, "value": f"{SENTINEL}-{FIVE[0]}"}
