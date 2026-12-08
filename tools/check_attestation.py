"""Checks that the release's attestation bundles cover exactly the files on disk.

    check_attestation.py --bundle FILE --expect N DIR [DIR ...]

FILE holds one or more attestation bundles, one JSON object per line (JSON Lines)
or one JSON object. Each bundle carries a DSSE envelope whose payload is base64 of
an in-toto statement, and each statement names subjects with a SHA-256 digest. Every
regular file at the top level of each DIR must be named by a subject with the same
basename and the same digest, every subject must name one of those files, and the
number of files must equal N. Two files with the same basename in different DIRs are
refused, and a DIR entry that is a symlink or not a regular file is refused, so the
check reads only what the release layout allows. Exit status 0 when everything
matches, 1 on a mismatch or a bundle that cannot be read, 2 on bad arguments.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

CHUNK = 65536


class Refused(Exception):
    """One line naming why a bundle cannot be checked."""


def file_digest(path: Path) -> Optional[str]:
    """The SHA-256 of a regular file, read once in chunks; None if unreadable."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def disk_files(folders: List[Path]) -> Dict[str, str]:
    """SHA-256 of every regular top-level file, by basename, or an empty digest
    string as the marker for an entry that is refused."""
    files: Dict[str, str] = {}
    for folder in folders:
        for entry in sorted(folder.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                raise Refused(f"{entry}: not a regular file on disk")
            if entry.name in files:
                raise Refused(f"{entry.name}: two folders hold that name")
            digest = file_digest(entry)
            if digest is None:
                raise Refused(f"{entry}: it cannot be read")
            files[entry.name] = digest
    return files


def read_statement(line: str, path: Path, number: int) -> List[Tuple[str, str]]:
    """The subjects of one bundle line as basename and sha pairs, or a refusal
    that raises."""
    where = f"{path.name} line {number}"
    try:
        envelope = json.loads(line)["dsseEnvelope"]["payload"]
        statement = json.loads(base64.b64decode(envelope))
        subjects = statement["subject"]
    except (KeyError, TypeError, ValueError, binascii.Error) as error:
        raise Refused(f"{where}: the bundle is not a readable statement: {error!r}")
    names: List[Tuple[str, str]] = []
    for subject in subjects:
        try:
            name = subject["name"]
            sha = subject["digest"]["sha256"]
        except (KeyError, TypeError) as error:
            raise Refused(f"{where}: a subject lacks its name or sha256: {error!r}")
        if not isinstance(name, str) or not isinstance(sha, str):
            raise Refused(f"{where}: a subject name or sha256 is not a string")
        if len(sha) != 64:
            raise Refused(f"{where}: {name} has no sha256 hex of 64 characters")
        names.append((Path(name).name, sha))
    if not names:
        raise Refused(f"{where}: the statement names no subject")
    return names


def read_bundles(path: Path) -> List[List[Tuple[str, str]]]:
    """The subjects of every bundle in the file, one pair list per bundle."""
    try:
        text = path.read_text()
    except OSError as error:
        raise Refused(f"{path.name}: it cannot be read: {error}")
    bundles: List[List[Tuple[str, str]]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        bundles.append(read_statement(line, path, number))
    if not bundles:
        raise Refused(f"{path.name}: it holds no bundle")
    return bundles


def merged_subjects(
    bundles: List[List[Tuple[str, str]]], problems: List[str]
) -> Dict[str, str]:
    """One digest per basename across every bundle; a name repeated with a
    different digest adds a problem, the same digest twice is fine."""
    subjects: Dict[str, str] = {}
    for bundle in bundles:
        for name, sha in bundle:
            seen = subjects.get(name)
            if seen is None:
                subjects[name] = sha
            elif seen != sha:
                problems.append(
                    f"{name}: the attestation names it twice with different digests"
                )
    return subjects


def run(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--expect", type=int, required=True)
    parser.add_argument("folders", nargs="+", type=Path)
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        return int(error.code or 0)
    problems: List[str] = []
    try:
        bundles = read_bundles(args.bundle)
        files = disk_files(args.folders)
    except Refused as error:
        print(f"check_attestation: {error}")
        return 1
    subjects = merged_subjects(bundles, problems)
    matched = 0
    for name, digest in files.items():
        attested = subjects.get(name)
        if attested == digest:
            matched += 1
        else:
            problems.append(f"{name}: attested {attested or 'none'}, on disk {digest}")
    for name in sorted(set(subjects) - set(files)):
        problems.append(f"{name}: the attestation names a file that is not on disk")
    for line in problems:
        print(f"check_attestation: {line}")
    if matched != args.expect:
        print(f"check_attestation: expected {args.expect} files, found {matched}")
    if problems or matched != args.expect:
        return 1
    print(f"check_attestation: {matched} file(s) match the attestation")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
