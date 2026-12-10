"""The rename sweep: the old names stay only where the plan keeps them.

The project and the distribution are `keysteward`. The old names remain as the
five stable command names, the fallback reader for the old files and variables,
the leftover-distribution warning, and the frozen text of the lines the tool
side and the daemon print. Every other hit of an old name in the source, the
tools, the workflows and the project file fails here, so a rename cannot be
half done.
"""

import collections
import re
from pathlib import Path
from typing import Dict, Iterable, List

from test_broker import REPO

OLD_NAME = re.compile(r"KEY_BROKER|key-broker|ildan[-_]keysteward")
OLD_DISTRIBUTION = re.compile(r"ildan[-_]keysteward")
ROOTS = ("src", "tools", ".github")
SKIPPED_PARTS = ("egg-info", "__pycache__", "_native")

# The reason for each whole file; the allow list below names each line.
WHY = {
    "pyproject.toml": "the five stable command names, kept as aliases through v2",
    "src/keysteward/family.py": "the fallback reader for the old files and variables",
    "src/keysteward/cli.py": (
        "frozen start hint and usage lines, the fallback source labels, the stale"
        " handshake variable the daemon drops, and the leftover-distribution warning"
    ),
    "src/keysteward/client.py": "the frozen client lines and the alias's own name",
    "src/keysteward/client_request.py": "the frozen client lines and the alias's own name",
    "src/keysteward/client_windows.py": "a comment that says the alias names are refused",
    "src/keysteward/cli_windows.py": "the frozen line prefix",
    "src/keysteward/daemon.py": "the frozen log and stderr line prefix",
    "src/keysteward/server.py": "the frozen log line prefix",
    "src/keysteward/server_mach.py": "the frozen log line prefix",
    "src/keysteward/rotating_log.py": "the frozen log line prefix",
    "src/keysteward/service_windows.py": "the frozen audit line prefix",
    "src/keysteward/backends/standin.py": (
        "the fallback reader for the old rehearsal selector variable"
    ),
    "tools/check_fresh_wheel.py": "the smoke test of the five stable names",
}

# Each entry is the stripped text of a line and how many times it appears.
ALLOWED: Dict[str, Dict[str, int]] = {
    "pyproject.toml": {
        'key-broker-get = "keysteward.client:console_main"': 1,
        'key-broker-start = "keysteward.cli:start_main"': 1,
        'key-broker-stop = "keysteward.cli:stop_main"': 1,
        'key-broker-status = "keysteward.cli:status_main"': 1,
        'key-broker-request = "keysteward.client_request:console_main"': 1,
    },
    "src/keysteward/cli.py": {
        "The stable names `key-broker-start`, `key-broker-stop`, `key-broker-status` and": 1,
        "`key-broker-get` run the same code as the subcommands and behave as the scripts": 1,
        'HINT = "key broker is not running; start it in a terminal with key-broker-start"': 1,
        '"warning: the old ildan-keysteward distribution is installed in this "': 1,
        'if source.startswith(("KEYSTEWARD_", "KEY_BROKER_"))': 1,
        'f"  note: KEYSTEWARD_{name} and KEY_BROKER_{name} differ; "': 1,
        'return "keysteward" in seen and "ildan-keysteward" in seen': 1,
        '_say(f"key-broker needs Python 3.11 or later; python3 is {found}", err=True)': 1,
        '_say(f"key-broker: {exc}", err=True)': 1,
        '_say("another key-broker-start is running", err=True)': 1,
        '"stop it with key-broker-stop",': 1,
        'and k != "KEY_BROKER_READY_FD"': 1,
        '_say(f"usage: key-broker-{verb}")': 1,
    },
    "src/keysteward/cli_windows.py": {
        'cli._say(f"key-broker: {exc}", err=True)': 2,
    },
    "src/keysteward/client.py": {
        "key-broker-get <SERVICE>        (also: keysteward get <SERVICE>)": 1,
        "The socket is $KEYSTEWARD_SOCKET (fallback name $KEY_BROKER_SOCKET), else the": 1,
        'START_HINT = "key broker is not running; start it in a terminal with key-broker-start"': 1,
        'def main(argv: List[str], prog: str = "key-broker-get") -> int:': 1,
        'print("usage: key-broker-get <SERVICE>")': 1,
    },
    "src/keysteward/client_request.py": {
        'USAGE = _usage("key-broker-request")': 1,
        'raise RuntimeError(f"key-broker: {exc}") from None': 1,
        'f"key-broker: {service} is in neither proxy nor get_services of the config"': 1,
        'def main(argv: List[str], prog: str = "key-broker-request") -> int:': 1,
        'print(_usage("key-broker-request"))': 1,
    },
    "src/keysteward/client_windows.py": {
        "# hints name it and not the key-broker-* names, which it refuses.": 1,
    },
    "src/keysteward/daemon.py": {
        '_sink(f"key-broker: {line}")': 1,
        'print(f"key-broker: {line}", file=sys.stderr, flush=True)': 1,
    },
    "src/keysteward/family.py": {
        "The new family names its files `keysteward`; the old family used `key-broker`": 1,
        '"KEY_BROKER_SOCKET",': 1,
        '"KEY_BROKER_CONFIG",': 1,
        '"KEY_BROKER_STATUS",': 1,
        '"KEY_BROKER_LOG",': 1,
        'OLD_FOLDER = "key-broker"': 1,
        'LOG_LEAVES = {"new": "keysteward.log", "old": "key-broker.log"}': 1,
        'PREFIXES = {"new": "KEYSTEWARD_", "fallback": "KEY_BROKER_"}': 1,
        'origin: str  # "new" (a KEYSTEWARD_ variable), "fallback" (KEY_BROKER_), "default"': 1,
        'old = environ.get(f"KEY_BROKER_{label.upper()}", "")': 1,
    },
    "src/keysteward/rotating_log.py": {
        'f"key-broker: log rotation failed ({problem}); "': 1,
        'self._note(f"key-broker: log rotated; earlier lines are in {name}")': 1,
        '"key-broker: log rotated but standard output and error could not "': 1,
    },
    "src/keysteward/server.py": {
        'self._log(f"key-broker: internal error in a request ({type(exc).__name__})")': 1,
    },
    "src/keysteward/server_mach.py": {
        '"key-broker: internal error in a request "': 1,
    },
    "src/keysteward/service_windows.py": {
        '"key-broker: serving STAND-IN values; nothing was read from 1Password"': 1,
        'audit(f"key-broker: serving nobody: {NOT_MEASURED}")': 1,
        'audit(f"key-broker: {exc}")': 1,
        'audit(f"key-broker: listening on {cfg.socket_path(config)}")': 1,
        'audit("key-broker: stopped")': 1,
    },
    "src/keysteward/backends/standin.py": {
        'STAND_IN_OLD = "KEY_BROKER_STAND_IN_VALUE"': 1,
    },
    "tools/check_fresh_wheel.py": {
        '"key-broker-get",': 1,
        '"key-broker-start",': 1,
        '"key-broker-stop",': 1,
        '"key-broker-status",': 1,
        '("key-broker-get", ((), 2, "usage: key-broker-get <SERVICE>", True)),': 1,
        '("key-broker-get", (("ALPHA_API_KEY",), 15, PROXY_ONLY, True)),': 1,
        '"key-broker: service install refused: Windows serves nobody",': 1,
    },
}


def scan_text(label: str, body: str) -> List[str]:
    """The stripped lines of one file that carry an old name."""
    return [
        f"{label}\t{line.strip()}"
        for line in body.splitlines()
        if OLD_NAME.search(line)
    ]


def scanned_files() -> Iterable[Path]:
    yield REPO / "pyproject.toml"
    for root in ROOTS:
        for path in sorted((REPO / root).rglob("*")):
            if path.is_file() and not any(p in str(path) for p in SKIPPED_PARTS):
                yield path


def read_hits() -> "collections.Counter[str]":
    hits: "collections.Counter[str]" = collections.Counter()
    for path in scanned_files():
        try:
            body = path.read_text()
        except UnicodeDecodeError:
            continue
        hits.update(scan_text(str(path.relative_to(REPO)), body))
    return hits


def allowed_hits() -> "collections.Counter[str]":
    allowed: "collections.Counter[str]" = collections.Counter()
    for label, lines in ALLOWED.items():
        for line, count in lines.items():
            allowed[f"{label}\t{line}"] += count
    return allowed


def test_every_file_in_the_allow_list_has_a_reason():
    assert set(ALLOWED) == set(WHY)


def test_the_old_names_stay_only_where_the_allow_list_names_them():
    extra = read_hits() - allowed_hits()
    assert not extra, "an old name outside the allow list:\n" + "\n".join(sorted(extra))


def test_the_allow_list_names_no_hit_that_is_gone():
    gone = allowed_hits() - read_hits()
    assert not gone, "an allow-list entry with no hit:\n" + "\n".join(sorted(gone))


def test_the_old_distribution_name_is_only_in_the_leftover_check():
    for path in scanned_files():
        label = str(path.relative_to(REPO))
        if label == "src/keysteward/cli.py":
            continue
        try:
            body = path.read_text()
        except UnicodeDecodeError:
            continue
        assert not OLD_DISTRIBUTION.search(body), label


def test_the_project_file_names_the_new_distribution():
    import tomllib

    with (REPO / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)["project"]
    assert project["name"] == "keysteward"


def test_the_scan_sees_each_old_name_it_is_given():
    body = 'ok line\nname = "ildan-keysteward"\nKEY_BROKER_SOCKET=x\nkey-broker-get\n'
    assert len(scan_text("x.py", body)) == 3


def test_the_comparison_fails_on_a_hit_the_list_does_not_name():
    hits = collections.Counter(scan_text("src/keysteward/new.py", "key-broker-get\n"))
    assert hits - allowed_hits(), "an unlisted hit passed the allow list"
