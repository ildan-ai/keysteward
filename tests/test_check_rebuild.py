"""Tests for the rebuild comparison tool: what it accepts and what it refuses."""

import hashlib
import importlib.util
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

REPO = Path(__file__).resolve().parent.parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# The tool does not exist yet, so this import fails: the tests are the red step
# that the tool has to make pass.
module = load("check_rebuild")

PROJECT = "keysteward"
VERSION = "0.2.0"
REPO_SLUG = "example/keysteward"
NAMES = [f"keysteward-{VERSION}-py3-none-any.whl", f"keysteward-{VERSION}.tar.gz"]
N0, N1 = NAMES
REGISTRY_JSON = f"https://pypi.org/pypi/{PROJECT}/{VERSION}/json"
RELEASE_JSON = f"https://api.github.com/repos/{REPO_SLUG}/releases/tags/v{VERSION}"
MISSING = "missing"
CHANGED = hashlib.sha256(b"changed bytes").hexdigest()
EVIL = "https://evil.example/x.whl"
EXTRA_WHEEL = f"keysteward-{VERSION}-py3-none-win_amd64.whl"
EXTRA_SDIST = "other-1.0.tar.gz"


def digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


class World:
    """A stand-in for the network: a reply per URL, and every URL recorded."""

    def __init__(self) -> None:
        self.replies: Dict[str, List[object]] = {}
        self.urls: List[str] = []
        self.sleeps: List[float] = []

    def serve(self, url: str, reply: object) -> None:
        """A reply of bytes, an exception, or a list of them (the last repeats)."""
        self.replies[url] = reply if isinstance(reply, list) else [reply]

    def __call__(self, url: str) -> bytes:
        self.urls.append(url)
        queue = self.replies.get(url, [urllib.error.URLError(f"no reply for {url}")])
        reply = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(reply, Exception):
            raise reply
        assert isinstance(reply, bytes)
        return reply


def reg_url(name: str) -> str:
    return f"https://files.pythonhosted.org/packages/x/{name}"


def rel_url(name: str) -> str:
    return f"https://github.com/{REPO_SLUG}/releases/download/v{VERSION}/{name}"


def payload(kind: str, files: Dict[str, str]) -> bytes:
    # The digests the reply reports are wrong on purpose: the tool must hash the
    # bytes it downloads, not trust the registry's own report.
    if kind == "registry":
        urls = [
            {"filename": name, "url": url, "digests": {"sha256": "f" * 64}}
            for name, url in files.items()
        ]
        return json.dumps({"urls": urls}).encode()
    assets = [
        {"name": name, "browser_download_url": url} for name, url in files.items()
    ]
    return json.dumps({"assets": assets}).encode()


def happy(tmp_path: Path):
    """A dist, and a world where the registry and the release hold exactly it."""
    dist = tmp_path / "dist"
    dist.mkdir()
    bodies = {name: f"bytes of {name}".encode() for name in NAMES}
    world = World()
    world.serve(REGISTRY_JSON, payload("registry", {n: reg_url(n) for n in NAMES}))
    world.serve(RELEASE_JSON, payload("release", {n: rel_url(n) for n in NAMES}))
    for name, body in bodies.items():
        world.serve(reg_url(name), body)
        world.serve(rel_url(name), body)
        (dist / name).write_bytes(body)
    return dist, world, {name: digest(body) for name, body in bodies.items()}


def run(
    world: World,
    dist: Path,
    *,
    attempts: object = 1,
    delay: str = "0",
    project: str = PROJECT,
    version: str = VERSION,
    repo: str = REPO_SLUG,
) -> int:
    flags = ["--rebuilt", "--project", "--version", "--repo", "--attempts", "--delay"]
    values = [str(dist), project, version, repo, str(attempts), delay]
    argv = [part for pair in zip(flags, values) for part in pair]
    return module.run(argv, fetch=world, sleep=world.sleeps.append)


def apply(
    world: World, dist: Path, sums: Dict[str, str], side: str, action: str, name: str
) -> Tuple[str, Tuple[str, str, str]]:
    """Change one side of the comparison; return the file name and the digests."""
    if action == "extra":
        body = b"extra bytes" if side == "registry" else b"old bytes"
        world.serve(reg_url(name) if side == "registry" else rel_url(name), body)
        world.serve(
            REGISTRY_JSON if side == "registry" else RELEASE_JSON,
            payload(
                side,
                {
                    n: (reg_url if side == "registry" else rel_url)(n)
                    for n in [*NAMES, name]
                },
            ),
        )
        parts = [MISSING, MISSING, MISSING]
        parts[1 if side == "registry" else 2] = digest(body)
        return name, tuple(parts)
    body = b"changed bytes"
    maker = reg_url if side == "registry" else rel_url
    if side == "rebuilt":
        (dist / name).write_bytes(body)
    elif action == "missing":
        rest = {n: maker(n) for n in NAMES if n != name}
        world.serve(
            REGISTRY_JSON if side == "registry" else RELEASE_JSON,
            payload(side, rest),
        )
    else:
        world.serve(maker(name), body)
    parts = [sums[name], sums[name], sums[name]]
    if side == "rebuilt":
        parts[0] = CHANGED
    elif action == "missing":
        parts[["rebuilt", "registry", "release"].index(side)] = MISSING
    else:
        parts[["registry", "release"].index(side) + 1] = CHANGED
    return name, tuple(parts)


def test_identical_files_pass_and_name_the_count(tmp_path, capsys):
    dist, world, _ = happy(tmp_path)
    assert run(world, dist) == 0
    assert sorted(world.urls) == sorted(
        [REGISTRY_JSON, RELEASE_JSON]
        + [reg_url(name) for name in NAMES]
        + [rel_url(name) for name in NAMES]
    )
    assert capsys.readouterr().out == (
        "check_rebuild: 2 file(s) are identical in the rebuild, the registry "
        "and the release\n"
    )


@pytest.mark.parametrize(
    "case",
    [
        ("rebuilt", "differs", N0),
        ("registry", "differs", N0),
        ("release", "differs", N0),
        ("registry", "missing", N0),
        ("release", "missing", N0),
        ("registry", "extra", EXTRA_WHEEL),
        ("release", "extra", EXTRA_SDIST),
    ],
    ids=lambda case: f"{case[0]}-{case[1]}",
)
def test_a_difference_prints_one_line_with_all_three_digests(tmp_path, case, capsys):
    dist, world, sums = happy(tmp_path)
    name, (rebuilt, registry, release) = apply(world, dist, sums, *case)
    assert run(world, dist) == 1
    expected = (
        f"check_rebuild: {name}: rebuilt {rebuilt}, "
        f"registry {registry}, release {release}"
    )
    assert capsys.readouterr().out.strip().splitlines() == [expected]


def test_an_empty_rebuild_is_refused(tmp_path, capsys):
    dist = tmp_path / "dist"
    dist.mkdir()
    assert run(World(), dist) == 1
    assert "this run rebuilt no distribution file" in capsys.readouterr().out


@pytest.mark.parametrize("kind", ["registry", "release"])
def test_a_download_pointing_outside_is_refused_and_not_fetched(tmp_path, kind, capsys):
    dist, world, _ = happy(tmp_path)
    if kind == "registry":
        files, bad = {N1: reg_url(N1), N0: EVIL}, EVIL
        why = "the registry names a download outside its file host"
    else:
        other = f"https://github.com/other/repo/releases/download/v{VERSION}/{N0}"
        files, bad = {N1: rel_url(N1), N0: other}, other
        why = "the release asset does not point at this release"
    world.serve(
        REGISTRY_JSON if kind == "registry" else RELEASE_JSON, payload(kind, files)
    )
    assert run(world, dist) == 1
    assert f"check_rebuild: {N0}: {why}" in capsys.readouterr().out
    assert bad not in world.urls


@pytest.mark.parametrize("kind", ["registry", "release"])
def test_a_listing_that_names_a_file_twice_is_refused(tmp_path, kind, capsys):
    dist, world, _ = happy(tmp_path)
    first = reg_url(N0) if kind == "registry" else rel_url(N0)
    second = (
        f"https://files.pythonhosted.org/packages/y/{N0}"
        if kind == "registry"
        else f"https://github.com/{REPO_SLUG}/releases/download/v{VERSION}/old/{N0}"
    )
    if kind == "registry":
        # Hand-built because payload takes a dict, which cannot hold N0 twice.
        listing = json.dumps(
            {
                "urls": [
                    {"filename": N0, "url": first, "digests": {"sha256": "f" * 64}},
                    {"filename": N0, "url": second, "digests": {"sha256": "f" * 64}},
                    {
                        "filename": N1,
                        "url": reg_url(N1),
                        "digests": {"sha256": "f" * 64},
                    },
                ]
            }
        ).encode()
        world.serve(REGISTRY_JSON, listing)
    else:
        listing = json.dumps(
            {
                "assets": [
                    {"name": N0, "browser_download_url": first},
                    {"name": N0, "browser_download_url": second},
                    {"name": N1, "browser_download_url": rel_url(N1)},
                ]
            }
        ).encode()
        world.serve(RELEASE_JSON, listing)
    assert run(world, dist) == 1
    what = "the registry" if kind == "registry" else "the release"
    assert capsys.readouterr().out == f"check_rebuild: {N0}: {what} lists it twice\n"
    assert first not in world.urls and second not in world.urls


@pytest.mark.parametrize("bad", ["pkg/evil.whl", "../evil.whl", "pkg\\evil.whl"])
def test_a_registry_file_name_that_is_not_plain_is_refused(tmp_path, bad, capsys):
    dist, world, _ = happy(tmp_path)
    files = {N1: reg_url(N1), bad: reg_url("evil.whl")}
    world.serve(REGISTRY_JSON, payload("registry", files))
    assert run(world, dist) == 1
    out = capsys.readouterr().out
    assert f"check_rebuild: {bad}: the registry names a file that is not a" in out
    assert "a plain name" in out
    assert reg_url("evil.whl") not in world.urls


@pytest.mark.parametrize(
    "field,value",
    [
        ("project", "Keysteward"),
        ("project", "key/steward"),
        ("version", "0.2"),
        ("version", "v0.2.0"),
        ("repo", "example"),
        ("repo", "example//keysteward"),
        ("repo", "/keysteward"),
    ],
)
def test_a_bad_argument_exits_two_before_any_fetch(tmp_path, field, value, capsys):
    dist, world, _ = happy(tmp_path)
    assert run(world, dist, **{field: value}) == 2
    assert capsys.readouterr().out == (
        "check_rebuild: the project, version or repo is not a plain name\n"
    )
    assert world.urls == []


BOUNDS = [
    ("attempts", "0", "--attempts must be a whole number from 1 to 20"),
    ("attempts", "-1", "--attempts must be a whole number from 1 to 20"),
    ("delay", "-1", "--delay must be a number from 0 to 300"),
]


@pytest.mark.parametrize(
    "field,value,why",
    BOUNDS,
    ids=[f"{field}-{value}" for field, value, _ in BOUNDS],
)
def test_an_out_of_bounds_attempt_or_delay_exits_two_before_any_fetch(
    tmp_path, field, value, why, capsys
):
    dist, world, _ = happy(tmp_path)
    assert run(world, dist, **{field: value}) == 2
    assert capsys.readouterr().out == f"check_rebuild: {why}\n"
    assert world.urls == []


ALLOWED_REDIRECTS = [
    "https://objects.githubusercontent.com/a",
    "https://release-assets.githubusercontent.com/a",
    "https://github.com/b",
    "https://api.github.com/c",
    "https://files.pythonhosted.org/d",
    "https://pypi.org/e",
]
REFUSED_REDIRECTS = [
    "http://github.com/x",
    "https://evil.example/x",
    "https://github.com.evil.example/x",
    "https://user@evil.example/x",
    "file:///etc/passwd",
    "https://github.com:8443/x",
    # A port that is not a number: urlsplit(...).port raises ValueError.
    "https://github.com:abc/x",
    # A malformed host: urlsplit itself raises ValueError.
    "https://[::1/x",
]


@pytest.mark.parametrize(
    "newurl", ALLOWED_REDIRECTS, ids=lambda url: url.split("//", 1)[1]
)
def test_a_redirect_to_a_known_host_is_followed(newurl):
    request = urllib.request.Request("https://github.com/x")
    followed = module.RedirectGuard().redirect_request(
        request, None, 302, "Found", {}, newurl
    )
    assert followed is not None


@pytest.mark.parametrize(
    "newurl", REFUSED_REDIRECTS, ids=lambda url: url.split("//", 1)[1]
)
def test_a_redirect_to_anywhere_else_is_refused(newurl):
    request = urllib.request.Request("https://github.com/x")
    with pytest.raises(urllib.error.URLError) as raised:
        module.RedirectGuard().redirect_request(request, None, 302, "Found", {}, newurl)
    assert "redirect refused" in str(raised.value)


def test_the_default_opener_carries_the_guard():
    handlers = module.build_opener().handlers
    assert any(isinstance(handler, module.RedirectGuard) for handler in handlers)


def test_a_registry_that_lags_a_file_is_retried_until_it_has_it(tmp_path):
    dist, world, _ = happy(tmp_path)
    lagging = payload("registry", {N1: reg_url(N1)})
    complete = payload("registry", {n: reg_url(n) for n in NAMES})
    world.serve(REGISTRY_JSON, [lagging, complete])
    assert run(world, dist, attempts=2, delay="7.5") == 0
    assert world.urls.count(REGISTRY_JSON) == 2
    assert world.sleeps == [7.5]


def test_a_fetch_error_uses_all_attempts_then_fails(tmp_path, capsys):
    dist, world, _ = happy(tmp_path)
    world.serve(REGISTRY_JSON, urllib.error.URLError("down"))
    assert run(world, dist, attempts=3, delay="2.5") == 1
    assert world.urls.count(REGISTRY_JSON) == 3
    assert world.sleeps == [2.5, 2.5]
    out = capsys.readouterr().out
    assert f"check_rebuild: could not read {REGISTRY_JSON}: down" in out


@pytest.mark.parametrize(
    "reply",
    [b"<html>not json</html>", b'{"urls": [{"filename": 1}]}', b'{"urls": "no"}'],
)
def test_a_reply_that_is_not_the_expected_json_is_a_problem_line(
    tmp_path, reply, capsys
):
    dist, world, _ = happy(tmp_path)
    world.serve(REGISTRY_JSON, reply)
    assert run(world, dist) == 1
    out = capsys.readouterr().out
    assert "check_rebuild:" in out and "JSON" in out


def test_an_oversize_download_is_refused(tmp_path, monkeypatch, capsys):
    dist, world, _ = happy(tmp_path)
    monkeypatch.setattr(module, "MAX_BYTES", 2000)
    big = b"x" * 2001
    (dist / N0).write_bytes(big)
    world.serve(reg_url(N0), big)
    assert run(world, dist) == 1
    assert (
        f"check_rebuild: {N0}: the download is larger than the limit"
        in capsys.readouterr().out
    )


def test_a_release_asset_that_is_no_distribution_is_ignored(tmp_path):
    dist, world, _ = happy(tmp_path)
    files = {n: rel_url(n) for n in NAMES}
    files[f"keysteward-{VERSION}.tar.gz.sha256"] = EVIL
    world.serve(RELEASE_JSON, payload("release", files))
    assert run(world, dist) == 0
    assert EVIL not in world.urls
