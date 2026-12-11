#!/usr/bin/env python3
"""Check that a config one release accepts is accepted by the other, both ways.

    check_config_rollback.py --old-wheel FILE --sha256 HEX [--new-src DIR]
    check_config_rollback.py --old-root DIR [--new-src DIR]

Going back to the earlier release must not need a change to the config file. This
writes a fixed set of sample configs, loads each with the config loader of the
earlier release and with this tree's loader, and requires the same verdict for
every sample: a config one accepts the other accepts, and one that one refuses the
other refuses. The loaded fields that matter must match too.

The earlier release comes from a published wheel, named by file and SHA-256 and
checked before anything is read from it, or from an unpacked tree. Only the
`keysteward` package files are unpacked, into a throwaway folder. Each loader runs
in its own isolated interpreter that imports the config module and calls its
loader on a sample file: no command of either release is ever run. Exit status 0
when every sample agrees, 1 when one differs, 2 on bad usage or a wheel that does
not match its hash.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

TIMEOUT_SECONDS = 60
MAX_MEMBER_BYTES = 2_000_000
PACKAGE = "keysteward/"

# The one program every sample lists. A plain file, owned by the user.
PROGRAM = "#!/bin/sh\nexit 0\n"

PROXY = (
    '[proxy.EXAMPLE_API_KEY]\nhost = "api.example.com"\n'
    'header = "Authorization"\nvalue_format = "Bearer {key}"\n'
)
SANCTIONED = (
    '[sanctioned.my-tool]\npath = "{program}"\nservices = ["EXAMPLE_API_KEY"]\n'
)

# (name, text with {program} and {socket}, whether the earlier and this release
# are expected to accept it). The expectation guards the samples themselves.
SAMPLES: List[Tuple[str, str, bool]] = [
    (
        "hand-out",
        'services = ["EXAMPLE_API_KEY"]\nget_services = ["EXAMPLE_API_KEY"]\n'
        "max_hours = 8\n" + SANCTIONED,
        True,
    ),
    (
        "proxy",
        'services = ["EXAMPLE_API_KEY"]\nvault = "Work"\n' + PROXY + SANCTIONED,
        True,
    ),
    (
        "limits-and-socket",
        'services = ["EXAMPLE_API_KEY"]\nsocket = "{socket}"\n'
        "max_reads_per_hour = 100\nmax_proxy_connections = 12\n"
        "proxy_idle_seconds = 300\nhand_out_max_per_hour = 20\n"
        'get_services = ["EXAMPLE_API_KEY"]\n' + SANCTIONED,
        True,
    ),
    (
        "unknown-field",
        'services = ["EXAMPLE_API_KEY"]\nget_services = ["EXAMPLE_API_KEY"]\n'
        "bogus = 1\n" + SANCTIONED,
        False,
    ),
    (
        "cap-too-high",
        'services = ["EXAMPLE_API_KEY"]\nget_services = ["EXAMPLE_API_KEY"]\n'
        "max_hours = 15\n" + SANCTIONED,
        False,
    ),
    (
        "service-in-neither-place",
        'services = ["EXAMPLE_API_KEY"]\n' + SANCTIONED,
        False,
    ),
]

# What each side runs: import the config module, load one file, print one line.
LOADER = """
import json, sys
sys.path.insert(0, sys.argv[1])
from keysteward import config
try:
    loaded = config.load_config(sys.argv[2])
    out = {
        "accepted": True,
        "services": list(loaded.services),
        "max_seconds": loaded.max_seconds,
        "get_services": list(loaded.get_services),
        "proxies": sorted(loaded.proxies),
        "sanctioned": sorted(loaded.sanctioned),
    }
except Exception as exc:
    out = {"accepted": False, "error": str(exc)}
print(json.dumps(out, sort_keys=True))
"""


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def unpack_package(wheel: Path, into: Path) -> None:
    """Only the package's own files, each name checked, into `into`."""
    with zipfile.ZipFile(wheel) as archive:
        for info in archive.infolist():
            name = info.filename
            if not name.startswith(PACKAGE) or name.endswith("/"):
                continue
            parts = Path(name).parts
            if ".." in parts or Path(name).is_absolute():
                raise ValueError(f"unsafe name in the wheel: {name}")
            if info.file_size > MAX_MEMBER_BYTES:
                raise ValueError(f"a member is too large: {name}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError(f"a link in the wheel: {name}")
            target = into / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(info))


def load_with(root: Path, path: Path) -> Dict[str, object]:
    done = subprocess.run(
        [sys.executable, "-I", "-c", LOADER, str(root), str(path)],
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS,
        stdin=subprocess.DEVNULL,
    )
    if done.returncode != 0:
        # A crash is neither an acceptance nor a refusal of the config.
        return {"crashed": True, "error": done.stderr[-200:]}
    result: Dict[str, object] = json.loads(done.stdout.strip().splitlines()[-1])
    return result


def write_samples(base: Path) -> List[Tuple[str, Path, bool]]:
    program = base / "my-tool"
    program.write_text(PROGRAM)
    program.chmod(0o755)
    written = []
    for name, text, expected in SAMPLES:
        folder = base / name
        folder.mkdir(mode=0o700)
        path = folder / "config.toml"
        path.write_text(
            text.replace("{program}", str(program)).replace(
                "{socket}", str(base / "run" / "k.sock")
            )
        )
        path.chmod(0o600)
        written.append((name, path, expected))
    return written


def compare(old_root: Path, new_root: Path) -> List[str]:
    """Every difference between the two loaders, one line each; empty means none."""
    failures: List[str] = []
    with tempfile.TemporaryDirectory() as raw:
        base = Path(raw).resolve()
        base.chmod(0o700)
        for name, path, expected in write_samples(base):
            old, new = load_with(old_root, path), load_with(new_root, path)
            if old.get("crashed") or new.get("crashed"):
                failures.append(f"{name}: a loader crashed: {old} / {new}")
                continue
            if old["accepted"] != expected:
                failures.append(
                    f"{name}: the earlier release gave {old}, wanted {expected}"
                )
            if new["accepted"] != expected:
                failures.append(f"{name}: this tree gave {new}, wanted {expected}")
            if old["accepted"] != new["accepted"]:
                failures.append(f"{name}: accepted by one only: {old} / {new}")
            elif old["accepted"] and old != new:
                failures.append(f"{name}: loaded differently: {old} / {new}")
    return failures


def run(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="check_config_rollback.py", description=__doc__
    )
    parser.add_argument("--old-wheel", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--old-root", type=Path)
    parser.add_argument(
        "--new-src", type=Path, default=Path(__file__).resolve().parent.parent / "src"
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if (args.old_wheel is None) == (args.old_root is None):
        print("give exactly one of --old-wheel and --old-root", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as raw:
        old_root: Optional[Path] = args.old_root
        if args.old_wheel is not None:
            if not args.sha256 or not args.old_wheel.is_file():
                print(
                    "--old-wheel needs an existing file and --sha256", file=sys.stderr
                )
                return 2
            if sha256_of(args.old_wheel) != args.sha256.lower():
                print(
                    "the wheel does not match its SHA-256; nothing was read",
                    file=sys.stderr,
                )
                return 2
            old_root = Path(raw) / "old"
            try:
                unpack_package(args.old_wheel, old_root)
            except (ValueError, zipfile.BadZipFile) as exc:
                print(f"the wheel is refused: {exc}", file=sys.stderr)
                return 2
        assert old_root is not None
        if not (old_root / "keysteward" / "config.py").is_file():
            print("no keysteward/config.py under the earlier tree", file=sys.stderr)
            return 2
        failures = compare(old_root, args.new_src)
    for line in failures:
        print(f"FAIL {line}", file=sys.stderr)
    if failures:
        return 1
    print(f"config rollback holds for {len(SAMPLES)} samples, both ways")
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(run(sys.argv[1:]))
