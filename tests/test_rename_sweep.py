"""The rename sweep: the previous product name stays only where it is kept on purpose.

The product has one name, `keysteward`. The names of the releases before 3.0.0 stay
only as history (the CHANGELOG and the migration section of the README), as the
data the tests use to prove those names do nothing, and in the few source lines
that must name them to refuse or to look for them. Every other hit of an old name
in the source, the tools, the tests, the documents, the workflows or the project
file fails here, so a rename cannot be half done.

The old names are written in pieces below, so this file is not a hit itself.
"""

import ast
import collections
import re
from typing import Dict, Iterable, List

from test_broker import REPO

KEY = "key"
BROKER = "broker"
OLD_PRODUCT = re.compile(
    KEY + "[-_ ]" + BROKER + "|" + BROKER + r"\.sock", re.IGNORECASE
)
OLD_DISTRIBUTION = re.compile(r"ildan[-_]keysteward")
ROOTS = (
    "src",
    "tools",
    "tests",
    "docs",
    "examples",
    "native",
    "bin",
    "governance",
    "pointer",
    ".github",
)
ROOT_FILES = (
    "pyproject.toml",
    "README.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "MANIFEST.in",
)
DISTRIBUTION_ROOTS = ("src", "tools", ".github")
SKIPPED_PARTS = ("egg-info", "__pycache__", "_native")
# This file holds the allow list, which spells the old names out. It is skipped by
# the scan, and a test below holds it to naming them only inside that list.
SELF = "tests/test_rename_sweep.py"

# The reason for each whole file; the allow list below names each line.
WHY = {
    "CHANGELOG.md": (
        "the entries of the releases before 3.0.0 are history and keep the names they"
        " were written with, and the 3.0.0 entry names what it removed"
    ),
    "README.md": "the one migration section that maps the old names to the new ones",
    "pointer/README.md": (
        "the long description of the published pointer release 0.2.1; its bytes are"
        " rebuilt and compared, so the text is history and does not change"
    ),
    "docs/windows-measurement-record.md": (
        "a dated record of a measurement that quotes the hint the client printed then"
    ),
    "src/keysteward/family.py": (
        "the one default path of an earlier release that is looked at with one lstat,"
        " never opened, so the operator is told where to copy the config"
    ),
    "src/keysteward/backends/standin.py": (
        "the rehearsal selector of an earlier release, refused when set because"
        " ignoring it would read the real backend in a stand-in run"
    ),
    "tests/old_names.py": "the old names as data for the tests that prove they do nothing",
    "tests/daemon_guard.py": (
        "the guard recognises the log file of an earlier release as the operator's"
        " real daemon, which must never be claimed or killed by a test session"
    ),
    "tests/test_daemon_guard.py": (
        "the same guard, tested against the log path of an earlier release"
    ),
}

# Each entry is the stripped text of a line and how many times it appears.
ALLOWED: Dict[str, Dict[str, int]] = {
    "CHANGELOG.md": {
        # The 3.0.0 entry: what was removed and changed, by its old name.
        '- Every line the tool prints that said "key broker" or began `key-broker:` now says `keysteward`. The text of the client lines: `keysteward is not running; start it in a terminal with keysteward start`, `keysteward holds no usable key (<code>); ...`, `keysteward refused the request (<code>)`, `keysteward sent an unreadable answer`, `keysteward ended the answer (<code>)`, `keysteward config unusable: <reason>`, `usage: keysteward get <SERVICE>` and `usage: keysteward request <SERVICE> <METHOD> <PATH> [--header NAME:VALUE]...` with the second line `       keysteward request --mode <SERVICE>`. The daemon, the log and the audit lines begin `keysteward:`. The start, stop and status lines say `keysteward is serving`, `keysteward is not running`, `keysteward is already running (pid N); stop it with keysteward stop`, `another keysteward start is running` and the like. The exit codes did not change. `docs/contract.md` has the table.': 1,
        "- The code that dropped a stale `KEY_BROKER_READY_FD` from the daemon's environment. Nothing read that name; `KEYSTEWARD_READY_FD` is the handshake variable, as in 2.0.0.": 1,
        "- The five old command names `key-broker-get`, `key-broker-request`, `key-broker-start`, `key-broker-stop` and `key-broker-status` are no longer installed. `keysteward` is the only console script; call `keysteward get`, `keysteward request`, `keysteward start`, `keysteward stop` and `keysteward status`. A word that is not a verb is a usage error with exit 2.": 1,
        "- The old default files are no longer read, written, connected to or removed: the config `~/.config/key-broker/config.toml`, the folder `~/.local/state/key-broker/`, the socket `broker.sock` and the log `key-broker.log`. There is one set of default paths, `~/.config/keysteward/config.toml` and the folder `~/.local/state/keysteward/`, and a 2.x daemon that still runs under the old paths is not found, signalled or stopped; stop it first with its own command.": 1,
        "- The rehearsal variable `KEY_BROKER_STAND_IN_VALUE` is no longer read, and setting it is refused rather than ignored, because ignoring it would read the real password manager in a run that meant a stand-in. `start` and `check` print `keysteward: a rehearsal variable under the previous product name is set; unset it, or use KEYSTEWARD_STAND_IN_VALUE` and exit 1; the daemon and the Windows service refuse the same way before any key is read. Use `KEYSTEWARD_STAND_IN_VALUE`.": 1,
        "- The variables `KEY_BROKER_SOCKET`, `KEY_BROKER_CONFIG`, `KEY_BROKER_STATUS` and `KEY_BROKER_LOG` are no longer read, and no line mentions them when one is set. Only `KEYSTEWARD_SOCKET`, `KEYSTEWARD_CONFIG`, `KEYSTEWARD_STATUS` and `KEYSTEWARD_LOG` are. When both names are set, the `KEYSTEWARD_` value is used and no note is printed.": 1,
        # The entries of the earlier releases, as they were written.
        "- On macOS and Linux the client takes the `socket` field of a config file only from a file the broker would also accept: owned by the user, not writable by group or others, in folders that are not writable by group or others, and judged by where a link points. Before, the broker refused such a file and the client still obeyed it, so a config another account on the machine could write could send the client to a socket of that account's choosing. A file that is present but fails the check is now a refusal with the existing `key broker config unusable: ...` line and the reason, never a fallback to the default; a missing file still falls back to the default; a socket named by a variable still reads no config. Windows is unchanged. `keysteward status` shows a config's socket only when the client would take it. A config that was shared with a group must be made private again.": 1,
        "- The `keysteward` command with `start`, `stop`, `status` and `get`, and the four stable names `key-broker-start`, `key-broker-stop`, `key-broker-status` and `key-broker-get` with the same output and exit codes as before.": 1,
        "- The five old command names (`key-broker-get`, `key-broker-start`, `key-broker-stop`, `key-broker-status`, `key-broker-request`) stay as aliases through every 2.x release and end with the next major version. The text of every error line the client prints is unchanged.": 1,
        "- The log rotates by size, and no line is dropped. On macOS and Linux the daemon renames the active log to `key-broker.log.NNNNNN` when the next line would pass 10 MiB and opens a new file with the same mode; on Windows the service does the same to `audit.log`. The broker never deletes a rotated file. `status` prints the rotated file count and total bytes once the log has rotated, and warns past 1 GiB; removing old files is the operator's act. A daemon whose stderr is not the log file (run by hand) is not rotated.": 1,
        "- The new `request` command and the stable name `key-broker-request`, both with a `--mode` option.": 1,
        "- The rehearsal variable is now `KEYSTEWARD_STAND_IN_VALUE`. The old name `KEY_BROKER_STAND_IN_VALUE` is read when the new one is unset, as the other old variables are, and ends with the next major version. A name that is set but empty fails the start under either name; it never falls through to the other name or to the password manager.": 1,
        "- The verb is always the first argument: a command line with an option before the verb is a usage error with exit 2 and runs nothing. `keysteward service install`, `keysteward service uninstall` and every other `keysteward service` form on macOS and Linux print `keysteward: service is available on Windows only` and exit 2. The five stable names now run the verb's code with their own arguments, so on macOS and Linux, on every path except `--help` and `-h`, each prints the same output and exits with the same code as its verb, except that the program name in a usage line is the one the caller typed. This changes one path: `key-broker-start`, `key-broker-stop` and `key-broker-status` no longer ignore extra arguments (they are a usage error, exit 2, as for the verb).": 1,
    },
    "README.md": {
        "4. Rename any `KEY_BROKER_*` variable in your shell or scripts to its `KEYSTEWARD_*` name, and change any script that called a `key-broker-*` command to `keysteward <verb>`.": 1,
        '| Lines that begin `key-broker:` or say "key broker" | The same lines with `keysteward`, for example `keysteward is not running; start it in a terminal with keysteward start`. |': 1,
        "| The commands `key-broker-get`, `key-broker-request`, `key-broker-start`, `key-broker-stop` and `key-broker-status` | `keysteward get`, `keysteward request`, `keysteward start`, `keysteward stop` and `keysteward status`. `keysteward` is the only command installed. |": 1,
        "| The config `~/.config/key-broker/config.toml`, the folder `~/.local/state/key-broker/`, the socket `broker.sock` and the log `key-broker.log` | `~/.config/keysteward/config.toml`, `~/.local/state/keysteward/`, `keysteward.sock` and `keysteward.log`. The old paths are never read. |": 1,
        "| The rehearsal variable `KEY_BROKER_STAND_IN_VALUE` | `KEYSTEWARD_STAND_IN_VALUE`. The old name is refused, not ignored: `start`, `check` and the daemon stop before any key is read while it is set. |": 1,
        "| The variables `KEY_BROKER_SOCKET`, `KEY_BROKER_CONFIG`, `KEY_BROKER_STATUS` and `KEY_BROKER_LOG` | `KEYSTEWARD_SOCKET`, `KEYSTEWARD_CONFIG`, `KEYSTEWARD_STATUS` and `KEYSTEWARD_LOG`. The old names are ignored. |": 1,
    },
    "pointer/README.md": {
        "The command (`keysteward`), the import package, the repository and the service names are unchanged. The five old command names (`key-broker-get`, `key-broker-start`, `key-broker-stop`, `key-broker-status`, `key-broker-request`) still work as aliases through the 2.x line.": 1,
    },
    "docs/windows-measurement-record.md": {
        "- The client's hint named `key-broker-start`, which the service refuses by design (only the installed `keysteward` entry may load or stop).": 1,
    },
    "src/keysteward/backends/standin.py": {
        'STAND_IN_PREVIOUS = "KEY_BROKER_STAND_IN_VALUE"': 1,
    },
    "src/keysteward/family.py": {'PREVIOUS_FOLDER = "key-broker"': 1},
    "tests/daemon_guard.py": {'"/Library/Logs/key-broker.log",': 1},
    "tests/old_names.py": {
        '"KEY_BROKER_CONFIG",': 1,
        '"KEY_BROKER_LOG",': 1,
        '"KEY_BROKER_SOCKET",': 1,
        '"KEY_BROKER_STATUS",': 1,
        '"key-broker-get",': 1,
        '"key-broker-request",': 1,
        '"key-broker-start",': 1,
        '"key-broker-status",': 1,
        '"key-broker-stop",': 1,
        'OLD_FOLDER = "key-broker"': 1,
        'OLD_LOG_LEAF = "key-broker.log"': 1,
        'OLD_READY_VARIABLE = "KEY_BROKER_READY_FD"': 1,
        'OLD_REHEARSAL_VARIABLE = "KEY_BROKER_STAND_IN_VALUE"': 1,
        'OLD_SOCKET_LEAF = "broker.sock"': 1,
        'OLD_VARIABLE_PREFIX = "KEY_BROKER"': 1,
    },
    "tests/test_daemon_guard.py": {
        'lambda pid: ["/srv/op/Library/Logs/key-broker.log", "/private/tmp/ss.x/sock"],': 1,
        'lambda pid: ["/srv/op/Library/Logs/key-broker.log"],': 1,
        'lambda pid: ["/srv/op/Library/Logs/key-broker/broker.log"],': 1,
    },
}


def scan_text(
    label: str, body: str, pattern: "re.Pattern[str]" = OLD_PRODUCT
) -> List[str]:
    """The stripped lines of one file that carry an old name."""
    return [
        f"{label}\t{line.strip()}" for line in body.splitlines() if pattern.search(line)
    ]


def scanned_files(roots: Iterable[str] = ROOTS, files: Iterable[str] = ROOT_FILES):
    for name in files:
        if (REPO / name).is_file():
            yield REPO / name
    for root in roots:
        base = REPO / root
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.relative_to(REPO).as_posix() == SELF:
                continue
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
    for path in scanned_files(DISTRIBUTION_ROOTS, ()):
        label = str(path.relative_to(REPO))
        if label == "src/keysteward/cli.py":
            continue
        try:
            body = path.read_text()
        except UnicodeDecodeError:
            continue
        assert not OLD_DISTRIBUTION.search(body), label


def test_the_project_file_names_the_new_distribution_and_version():
    import tomllib

    with (REPO / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)["project"]
    assert project["name"] == "keysteward"
    assert project["version"] == "3.0.0"


def test_this_file_names_an_old_name_only_inside_its_allow_list():
    source = (REPO / SELF).read_text()
    tree = ast.parse(source)
    block = next(
        node
        for node in tree.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "ALLOWED"
    )
    assert block.end_lineno is not None
    outside = [
        f"{number}: {line.strip()}"
        for number, line in enumerate(source.splitlines(), 1)
        if OLD_PRODUCT.search(line) and not block.lineno <= number <= block.end_lineno
    ]
    assert outside == []


def test_the_sweep_reaches_every_place_that_could_carry_an_old_name():
    seen = {str(p.relative_to(REPO)).split("/")[0] for p in scanned_files()}
    for expected in ("src", "tests", "docs", "tools", "README.md", "CHANGELOG.md"):
        assert expected in seen, expected


# ---- positive controls: the scan and the comparison can each fail ----


def test_the_scan_sees_each_old_name_it_is_given():
    parts = (
        KEY.upper() + "_" + BROKER.upper() + "_SOCKET",
        KEY + "-" + BROKER + "-get",
        KEY + " " + BROKER + " is not running",
        "Key " + BROKER.capitalize(),
        BROKER + ".sock",
    )
    assert len(scan_text("x.py", "ok line\n" + "\n".join(parts) + "\n")) == len(parts)
    assert len(scan_text("x.py", 'name = "ildan-keysteward"\n', OLD_DISTRIBUTION)) == 1
    assert scan_text("x.py", "keysteward is not running\nKEYSTEWARD_SOCKET\n") == []


def test_the_comparison_fails_on_a_hit_the_list_does_not_name():
    line = KEY + "-" + BROKER + "-get\n"
    for label in (
        "src/keysteward/new.py",
        "tests/test_new.py",
        "docs/new.md",
        "README.md",
        "tools/new.py",
    ):
        hits = collections.Counter(scan_text(label, line))
        assert hits - allowed_hits(), f"an unlisted hit in {label} passed"


def test_the_comparison_fails_when_an_allowed_line_is_gone():
    stale = collections.Counter({"README.md\t" + KEY + "-" + BROKER + "-nowhere": 1})
    assert (allowed_hits() + stale) - read_hits(), "a stale entry passed"
