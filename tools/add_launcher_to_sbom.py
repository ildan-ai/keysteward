"""Adds the native launcher of each Linux wheel to a CycloneDX SBOM as a file component.

    add_launcher_to_sbom.py SBOM.json WHEEL [WHEEL ...]

The SBOM is generated from the pure wheel, which holds no native file, so the launcher
is named here with its SHA-256, read from the wheel that ships it.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List

MEMBER = "keysteward/_native/ks-launch"


def component(wheel: Path) -> Dict[str, Any]:
    found = re.search(r"(x86_64|aarch64)$", wheel.stem)
    if found is None:
        raise SystemExit(f"{wheel.name} does not name an architecture")
    architecture = found.group(1)
    parts = wheel.stem.split("-")
    with zipfile.ZipFile(wheel) as archive:
        digest = hashlib.sha256(archive.read(MEMBER)).hexdigest()
    return {
        "type": "file",
        "bom-ref": f"ks-launch-{architecture}",
        "name": f"ks-launch ({architecture})",
        "version": parts[1],
        "description": f"Native launcher in {wheel.name}",
        "hashes": [{"alg": "SHA-256", "content": digest}],
    }


def run(argv: List[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    sbom = Path(argv[0])
    data = json.loads(sbom.read_text())
    added = [component(Path(w)) for w in argv[1:]]
    data.setdefault("components", []).extend(added)
    sbom.write_text(json.dumps(data, indent=2) + "\n")
    print(f"add_launcher_to_sbom: added {len(added)} component(s)")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
