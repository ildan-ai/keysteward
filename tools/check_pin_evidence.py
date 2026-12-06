#!/usr/bin/env python3
"""Refuse a Windows backend identity pin whose evidence names fewer than two agreeing sources.

    check_pin_evidence.py [--evidence FILE] [--require-pin]

Reads the pinned identity OID and root key set from the package and the
evidence file from the repository. `--require-pin` also fails when no pin is
recorded, which is the release check: a tag does not ship a Windows layer that
cannot run its backend.  Exit status 0 clean, 1 findings.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from keysteward.runners.pins import OP_IDENTITY_PINS, check_evidence

DEFAULT_EVIDENCE = (
    Path(__file__).resolve().parent.parent / "docs" / "op-signer-pin-evidence.json"
)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--require-pin", action="store_true")
    args = parser.parse_args(argv)
    problems = check_evidence(json.loads(args.evidence.read_text()), OP_IDENTITY_PINS)
    if args.require_pin and not OP_IDENTITY_PINS:
        problems.append("no signer pin is recorded")
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"pin evidence: {len(OP_IDENTITY_PINS)} pin(s), {len(problems)} finding(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
