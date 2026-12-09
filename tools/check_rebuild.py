"""Checks that a rebuild, the registry and a GitHub release hold the same files.

    check_rebuild.py --rebuilt DIR --project NAME --version X.Y.Z
                     --repo OWNER/REPO [--attempts N] [--delay SECONDS]

A rebuild of the same sources must produce the same distribution files byte for byte.
This hashes every wheel and sdist directly in DIR and compares those digests, by exact
file name, with both the registry (the JSON API, downloading each file and hashing the
bytes, not trusting the digest the registry reports) and the assets of the GitHub
release tagged vVERSION. Every rebuilt file must appear in both with the same digest,
and neither side may hold a distribution file the rebuild lacks. Exit status 0 when all
three sides agree, 1 on any difference or when a side never answers, 2 on bad
arguments.

The registry lags a fresh upload, so a failed comparison is repeated up to N times,
DELAY seconds apart, before it counts. A download larger than 200 MiB is refused.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

# GitHub release downloads redirect to its object host, so a redirect is
# followed only to hosts of the project's own services, and a redirect
# anywhere else fails the run instead of hashing another host's bytes.
ALLOWED_REDIRECT_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "files.pythonhosted.org",
        "pypi.org",
    }
)

MAX_BYTES = 200 * 1024 * 1024
SUFFIXES = (".whl", ".tar.gz")
PROJECT = re.compile(r"[a-z0-9][a-z0-9._-]*")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
REPO = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")
FILE_HOST = "https://files.pythonhosted.org/"
TIMEOUT_SECONDS = 60


class RedirectGuard(urllib.request.HTTPRedirectHandler):
    """Refuses a redirect off the project's own hosts before following it."""

    def redirect_request(
        self, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any
    ) -> Any:
        try:
            # A malformed netloc or port makes the parse or the port read
            # raise ValueError, so that is treated like any other refusal.
            parts = urllib.parse.urlsplit(newurl)
            port = parts.port
        except ValueError:
            raise urllib.error.URLError("redirect refused: not a valid address")
        if (
            parts.scheme != "https"
            or "@" in parts.netloc
            or port is not None
            or parts.hostname not in ALLOWED_REDIRECT_HOSTS
        ):
            raise urllib.error.URLError(
                f"redirect refused: {parts.scheme}://{parts.hostname}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_opener() -> urllib.request.OpenerDirector:
    """The default opener, with the redirect guard in it."""
    return urllib.request.build_opener(RedirectGuard())


def fetch(url: str) -> bytes:
    """The default way to read a URL: https only, capped at the size limit."""
    if not url.startswith("https://"):
        raise ValueError(f"not an https URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "rebuild-check"})
    with build_opener().open(request, timeout=TIMEOUT_SECONDS) as reply:  # noqa: S310
        body: bytes = reply.read(MAX_BYTES + 1)
    return body


def reason(error: BaseException) -> object:
    """A URLError wraps the cause; report that, not the wrapper."""
    return getattr(error, "reason", error)


def local_digests(dist: Path) -> Dict[str, str]:
    """SHA-256 of every distribution file directly in dist, by file name."""
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(dist.iterdir())
        if path.is_file() and path.name.endswith(SUFFIXES)
    }


def read_json(
    url: str, what: str, fetch: Callable[[str], bytes]
) -> Tuple[Optional[Dict[str, object]], List[str]]:
    """Read one JSON reply, or say why it could not be read as the expected JSON."""
    try:
        body = fetch(url)
    except (OSError, urllib.error.URLError) as error:
        return None, [f"could not read {url}: {reason(error)}"]
    if len(body) > MAX_BYTES:
        return None, [f"the {what} reply is larger than the limit"]
    try:
        data = json.loads(body)
    except ValueError as error:
        return None, [f"the {what} reply is not the expected JSON: {error!r}"]
    if not isinstance(data, dict):
        return None, [f"the {what} reply is not the expected JSON: not an object"]
    return data, []


def plain(name: object) -> bool:
    """A file name with no path in it: no slash, no backslash, no dot dot."""
    return isinstance(name, str) and not ("/" in name or "\\" in name or ".." in name)


def registry_files(
    data: Dict[str, object],
) -> Tuple[Dict[str, str], List[str]]:
    """The download URLs the registry lists, refusing anything off its file host."""
    # The values are read with .get so a missing key is a wrong shape, not a
    # KeyError, and mypy can see the entries the loop below works on.
    value = data.get("urls")
    shaped = isinstance(value, list) and all(
        isinstance(entry, dict)
        and isinstance(entry.get("filename"), str)
        and isinstance(entry.get("url"), str)
        for entry in value
    )
    if not shaped:
        return {}, ["the registry reply is not the expected JSON: unexpected shape"]
    pairs = [(entry["filename"], entry["url"]) for entry in value]
    files: Dict[str, str] = {}
    problems: List[str] = []
    for name, url in pairs:
        if not plain(name) or not isinstance(url, str):
            problems.append(
                f"{name}: the registry names a file that is not a plain name"
            )
        elif not url.startswith(FILE_HOST):
            problems.append(
                f"{name}: the registry names a download outside its file host"
            )
        elif name in files:
            # Even a second listing with the same URL is refused: the first
            # URL is kept, and the callers return before any download.
            problems.append(f"{name}: the registry lists it twice")
        else:
            files[name] = url
    return files, problems


def release_files(
    data: Dict[str, object], base: str
) -> Tuple[Dict[str, str], List[str]]:
    """The distribution assets of the release, refusing anything off this release."""
    # The values are read with .get so a missing key is a wrong shape, not a
    # KeyError, and mypy can see the entries the loop below works on.
    value = data.get("assets")
    shaped = isinstance(value, list) and all(
        isinstance(entry, dict)
        and isinstance(entry.get("name"), str)
        and isinstance(entry.get("browser_download_url"), str)
        for entry in value
    )
    if not shaped:
        return {}, ["the release reply is not the expected JSON: unexpected shape"]
    pairs = [(entry["name"], entry["browser_download_url"]) for entry in value]
    files: Dict[str, str] = {}
    problems: List[str] = []
    for name, url in pairs:
        if not isinstance(name, str) or not name.endswith(SUFFIXES):
            continue  # a checksum text file or the like is not a distribution file
        if name in files:
            # Even a second listing with the same URL is refused: the first
            # URL is kept, and the callers return before any download.
            problems.append(f"{name}: the release lists it twice")
        elif not isinstance(url, str) or not url.startswith(base):
            problems.append(f"{name}: the release asset does not point at this release")
        else:
            files[name] = url
    return files, problems


def side_digests(
    files: Dict[str, str], fetch: Callable[[str], bytes]
) -> Tuple[Dict[str, str], List[str]]:
    """Download each file and hash the bytes, refusing an oversize download."""
    digests: Dict[str, str] = {}
    problems: List[str] = []
    for name, url in files.items():
        try:
            body = fetch(url)
        except (OSError, urllib.error.URLError) as error:
            problems.append(f"could not read {url}: {reason(error)}")
            continue
        if len(body) > MAX_BYTES:
            problems.append(f"{name}: the download is larger than the limit")
            continue
        digests[name] = hashlib.sha256(body).hexdigest()
    return digests, problems


def compare(
    rebuilt: Dict[str, str], registry: Dict[str, str], release: Dict[str, str]
) -> List[str]:
    """One line per file the three sides do not hold with one shared digest."""
    problems: List[str] = []
    for name in sorted(set(rebuilt) | set(registry) | set(release)):
        here = rebuilt.get(name, "missing")
        there = registry.get(name, "missing")
        asset = release.get(name, "missing")
        if here == there == asset and here != "missing":
            continue
        problems.append(f"{name}: rebuilt {here}, registry {there}, release {asset}")
    return problems


def attempt_once(
    rebuilt: Dict[str, str],
    registry_url: str,
    release_url: str,
    base: str,
    fetch: Callable[[str], bytes],
) -> List[str]:
    """One full comparison; the registry lags, so this is what gets retried."""
    registry_data, problems = read_json(registry_url, "registry", fetch)
    if registry_data is None:
        return problems
    registry_files_map, refused = registry_files(registry_data)
    if refused:
        return refused
    release_data, more = read_json(release_url, "release", fetch)
    if release_data is None:
        return problems + more
    release_files_map, asset_refusals = release_files(release_data, base)
    if asset_refusals:
        return asset_refusals
    registry_digests, errors = side_digests(registry_files_map, fetch)
    release_digests, more_errors = side_digests(release_files_map, fetch)
    return (
        problems
        + errors
        + more_errors
        + compare(rebuilt, registry_digests, release_digests)
    )


def run(
    argv: List[str],
    fetch: Callable[[str], bytes] = fetch,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuilt", type=Path, required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--attempts", type=int, default=6)
    parser.add_argument("--delay", type=float, default=20.0)
    args = parser.parse_args(argv)
    if (
        not PROJECT.fullmatch(args.project)
        or not VERSION.fullmatch(args.version)
        or not REPO.fullmatch(args.repo)
    ):
        print("check_rebuild: the project, version or repo is not a plain name")
        return 2
    # --attempts 0 would skip the comparison loop and print success without
    # comparing anything, so both bounds are refused before any fetch.
    if not 1 <= args.attempts <= 20:
        print("check_rebuild: --attempts must be a whole number from 1 to 20")
        return 2
    # A NaN delay fails this comparison, as does any value out of range.
    if not 0 <= args.delay <= 300:
        print("check_rebuild: --delay must be a number from 0 to 300")
        return 2
    rebuilt = local_digests(args.rebuilt)
    if not rebuilt:
        print("check_rebuild: this run rebuilt no distribution file")
        return 1
    registry_url = f"https://pypi.org/pypi/{args.project}/{args.version}/json"
    release_url = (
        f"https://api.github.com/repos/{args.repo}/releases/tags/v{args.version}"
    )
    base = f"https://github.com/{args.repo}/releases/download/v{args.version}/"
    problems: List[str] = []
    for attempt in range(1, args.attempts + 1):
        problems = attempt_once(rebuilt, registry_url, release_url, base, fetch)
        if not problems:
            break
        if attempt < args.attempts:
            sleep(args.delay)
    for line in problems:
        print(f"check_rebuild: {line}")
    if problems:
        return 1
    print(
        f"check_rebuild: {len(rebuilt)} file(s) are identical in the rebuild, "
        "the registry and the release"
    )
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
