"""A served MachServer in its own process, for tests whose message can kill it.

Usage: python mach_serve_child.py <folder> <mode>, where mode is `allow` or
`refuse`. It prints the service name, then answers `report` lines on stdin
and writes the server log out when stdin closes.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from keysteward.errors import BrokerError  # noqa: E402
from mach_support import MachSetup, region_vm_size  # noqa: E402
from test_unix_proxy import ToolVerifier  # noqa: E402


def main(argv: list[str]) -> int:
    folder, mode = argv
    try:
        setup = MachSetup(Path(folder), verifier=ToolVerifier(allow=(mode == "allow")))
    except BrokerError as exc:
        if "cannot register" in str(exc):
            print("skip", flush=True)
            return 0
        raise
    print(setup.server.name, flush=True)
    for line in sys.stdin:
        if line.strip() == "report":
            print(
                f"names={setup.server.mach.port_name_count()} vm={region_vm_size()}",
                flush=True,
            )
    setup.stop()
    (Path(folder) / "log.txt").write_text("\n".join(setup.lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
