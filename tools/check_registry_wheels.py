"""Checks that the registry serves the files this run built, byte for byte.

    check_registry_wheels.py --dist DIST --project NAME --version VERSION
                             [--attempts N] [--delay SECONDS] [--before-publish]

The publish step skips a file the registry already holds for the version, so a retried
run can leave an older build in place under the same name. This reads the SHA-256 the
registry reports for each file of VERSION (the JSON API) and compares it, by exact file
name, with the same file in DIST. Every wheel and the sdist in DIST must be served with
the same digest, and the registry must serve no file DIST lacks. The registry lags a
fresh upload, so a failed comparison is repeated up to N times, DELAY seconds apart,
before it counts. Exit status 0 when every file matches, 1 on a mismatch or when the
registry never answers, 2 on bad arguments.

With --before-publish the same comparison runs ahead of the upload, where a file the
registry does not yet serve is fine (and an unknown version passes) but a file it
already holds must match and it may hold no file DIST lacks. That stops the publish
from adding files to a version whose registered files are not this run's.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Dict, List

SUFFIXES = (".whl", ".tar.gz")
PROJECT = re.compile(r"[a-z0-9][a-z0-9._-]*")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+!_-]*")
TIMEOUT_SECONDS = 20


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"Cache-Control": "no-cache"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as reply:  # noqa: S310
        body: bytes = reply.read()
        return body


def local_digests(dist: Path) -> Dict[str, str]:
    """SHA-256 of every distribution file in dist, by file name."""
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(dist.iterdir())
        if path.is_file() and path.name.endswith(SUFFIXES)
    }


def served_digests(body: bytes) -> Dict[str, str]:
    """SHA-256 of every file the registry serves for the version, by file name."""
    files = json.loads(body)["urls"]
    return {entry["filename"]: entry["digests"]["sha256"] for entry in files}


def compare(
    built: Dict[str, str], served: Dict[str, str], allow_missing: bool = False
) -> List[str]:
    problems: List[str] = []
    if not built:
        return ["this run built no distribution file"]
    for name, digest in built.items():
        if name not in served:
            if not allow_missing:
                problems.append(f"{name}: the registry does not serve it")
        elif served[name] != digest:
            problems.append(
                f"{name}: the registry serves {served[name]}, this run built {digest}"
            )
    for name in sorted(set(served) - set(built)):
        problems.append(f"{name}: the registry serves a file this run did not build")
    return problems


def check_once(
    url: str,
    built: Dict[str, str],
    get: Callable[[str], bytes],
    before_publish: bool = False,
) -> List[str]:
    try:
        served = served_digests(get(url))
    except urllib.error.HTTPError as error:
        if before_publish and error.code == 404:
            return compare(built, {}, allow_missing=True)
        return [f"the registry did not answer: {error}"]
    except (OSError, urllib.error.URLError) as error:
        return [f"the registry did not answer: {error}"]
    except (ValueError, KeyError, TypeError) as error:
        return [f"the registry reply is not the expected JSON: {error!r}"]
    return compare(built, served, allow_missing=before_publish)


def run(
    argv: List[str],
    fetch: Callable[[str], bytes] = fetch,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--attempts", type=int, default=12)
    parser.add_argument("--delay", type=float, default=10.0)
    parser.add_argument("--before-publish", action="store_true")
    args = parser.parse_args(argv)
    if not PROJECT.fullmatch(args.project) or not VERSION.fullmatch(args.version):
        print("check_registry_wheels: the project or version is not a plain name")
        return 2
    url = f"https://pypi.org/pypi/{args.project}/{args.version}/json"
    built = local_digests(args.dist)
    # Ahead of the upload a clean answer must be read twice in a row: one stray
    # "not found" must not wave through a version that is registered.
    needed = 2 if args.before_publish else 1
    attempts = max(args.attempts, needed)
    problems: List[str] = []
    clean = 0
    for attempt in range(1, attempts + 1):
        problems = check_once(url, built, fetch, args.before_publish)
        clean = 0 if problems else clean + 1
        if clean >= needed:
            break
        if attempt < attempts:
            sleep(args.delay)
    if clean < needed and not problems:
        problems = ["the registry's answers did not settle between reads"]
    for line in problems:
        print(f"check_registry_wheels: {line}")
    if clean < needed:
        print(
            f"check_registry_wheels: the registry does not serve what this run built for "
            f"{args.version}. A registered version cannot be replaced: bump the version "
            "and tag again."
        )
        return 1
    print(f"check_registry_wheels: {len(built)} file(s) match the registry")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
