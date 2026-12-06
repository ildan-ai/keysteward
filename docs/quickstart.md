# Quickstart

This walks through install, a config with generic names, a rehearsal run that reads nothing from your password manager, and a real run. The commands are the same on macOS and Linux. Windows does not serve in 0.1.0; see the README. On Linux the start needs Yama `ptrace_scope` 2 (`sysctl kernel.yama.ptrace_scope`) and refuses with its reason when it is lower.

## 1. Install

```sh
python3 -m venv ~/.local/share/keysteward/venv
~/.local/share/keysteward/venv/bin/pip install ildan-keysteward
```

Python 3.11 or later. The package has no runtime dependencies.

Put the command names where your tools expect them. The four stable names and the new one are console scripts in the environment's `bin` folder. Link the ones you need into a folder on your `PATH`, for example `~/.local/bin`. The folder and the links must not be writable by group or others, because a consumer that runs the client checks every ancestor.

### On Linux: the launcher

On Linux every listed program is matched only when it was started through a small native launcher. A Python tool names the launcher on its first line. A native executable has no first line, so you start it through the launcher: `ks-launch /path/to/program arguments`. A native program run directly is refused with `why=native-direct`, because the kernel shows its environment from its own writable memory, and a program that wipes that memory could hide a preload that the launcher would have refused. Install the platform wheel (pip picks it on a matching Linux machine), then run, under `umask 022`:

```sh
keysteward launcher install
```

It links the launcher to `~/.local/bin/ks-launch`, links the Python interpreter that runs your tools (`--python PATH` names another) and runs `keysteward launcher check`, which tries the whole chain on this machine and names the first step that fails. A tool's first line is then:

```
#!/home/user/.local/bin/ks-launch
```

The launcher runs the tool under `python -I`, so a tool that relied on its own folder being on the import path, or on a `PYTHON*` variable, needs a change. Running a listed tool as `python /path/tool` is refused. A native program the launcher starts runs as itself with the arguments you gave, and the launcher refuses to start it when the environment holds a loader or interpreter variable, as it does for a Python tool; list the program's resolved path in the config and run it as `~/.local/bin/ks-launch /path/to/program`. The launcher runs the file from its held descriptor, so the program's own path is `/dev/fd/9`; a multicall binary that picks its behavior from that path (some `coreutils` and `busybox` builds) refuses to run, so list a program that does not. Tools written in bash or node are not served on Linux. `start` prints the launcher's path and SHA-256 and whether each listed tool's first line names it; compare the digest with the one on the release page.

### Python tools on macOS

A listed Python tool counts only when its interpreter runs isolated: `-I`, or `-E -s -P` together (`-E` alone is refused). Give the tool the first line `#!/usr/bin/env -S python3 -I`, or the full path of an interpreter followed by `-I`. Isolated mode keeps the user's site folder (a `.pth` file there runs code) and the tool's own folder (a file there can shadow a standard module) off the import path. Any other flag before the script, `-W -I` included, is refused before this check.

The interpreter must also be one the broker trusts: either a path you list in `interpreters` in the config (below), or an install under the system folders `/opt/homebrew`, `/usr/local`, `/usr/bin`, `/bin`, the python.org framework and the Command Line Tools. Both the file the kernel ran and the path it was started as (`env python3` finds it through your `PATH`) are held to that rule, so a venv put first on `PATH` is refused. A venv is accepted only when its exact path is in `interpreters`; an unlisted venv is refused even inside a system folder. A Python process that is not the listed script, such as a child the listed script starts, is not held to this. On macOS, a listed tool run by another interpreter (bash, sh, zsh, dash, node, ruby, perl) counts only when that interpreter's file is in the same folders, owned by you or root and writable by no one else: a program of the caller's own, given an interpreter's name, is refused. A zsh tool must also be started with `-f`, so its startup files are not read (first line `#!/bin/zsh -f`).

## 2. Write a config

The default path is `~/.config/key-broker/config.toml`. Override it with `KEY_BROKER_CONFIG`. The file must be owned by you, and the file and every parent folder must be owned by you or root and not writable by group or others.

```toml
# The secrets to serve. Each is one item in your vault, named exactly like the
# service, with a field called credential.
services = ["EXAMPLE_API_KEY"]

# Optional. The vault name; the default is Private.
vault = "Example"

# Optional. The 1Password account, as `op --account` takes it.
account = "example.1password.com"

# Optional. At most 14. The daemon stops itself at this cap.
max_hours = 8

# Optional. Key reads allowed in the last hour, across all services. Whole number
# from 1 to 1200; the default is 600. A value outside that range stops the start.
max_reads_per_hour = 600

# Optional. Key reads allowed in the last minute for one service. Whole number
# from 1 to 30; the default is 12.
max_reads_per_service_per_minute = 12

# Optional. Extra environment variable names that mark an agent session.
# start refuses when one is set. This list can add to the built-in names and
# never remove from them.
agent_env_markers = ["MY_AGENT_MARKER"]

# Optional, macOS only. Exact Python interpreter paths a listed Python tool may run
# under, beyond the system folders (see "Python tools on macOS" below). One to
# eight absolute paths, written plainly (no `..` and no doubled slash). Default:
# none. The file and each folder above it must be owned by you or root and not
# writable by group or others. Refused on Linux, where the launcher fixes the
# interpreter, and on Windows.
interpreters = ["/home/example/venvs/tools/bin/python3"]

# The programs allowed to ask. A name is 1 to 32 characters of a-z, 0-9, _ and -,
# starting with a letter or digit. A path is absolute; it is resolved to the
# program's real path before it is compared, and two names may not resolve to
# the same program. One to sixteen entries.
[sanctioned]
my-llm-cli = "/home/example/bin/my-llm-cli"
```

The two read limits are not clamped: a value past its ceiling, below 1 or not a whole number refuses the start with one line that names the key and the bound, and no part of the config takes effect. The ceilings are in the code and no file or variable raises them. They apply on macOS and Linux; on Windows both keys are refused and the `[limits]` table, which can only lower, bounds the proxy. A change reaches the running broker only after you stop it and start it again. `start` prints the numbers in force, after the listed programs and before the approval, and the daemon logs them once.

Unknown fields are refused, so a key cannot ride in the config and the config cannot name the program that reads the keys. The password manager program is the `op` found on `PATH`, and it is checked as the running process on macOS and required to be root-owned under root-owned folders on Linux.

## 3. Rehearse with throwaway values

Rehearsal mode reads nothing from the password manager. The value of the environment variable is combined with each service name to make a throwaway token.

```sh
KEY_BROKER_STAND_IN_VALUE=rehearsal keysteward start
keysteward status
keysteward stop
```

`start` prints the listed programs and their paths, the limits in force, and the socket, log and status paths it will use. Each path carries its source: `default`, `config`, or `set by KEY_BROKER_SOCKET` (or `KEY_BROKER_LOG`, `KEY_BROKER_STATUS`) when a variable in your shell moved it. If a path is not where you expect, stop before you approve. It then starts the daemon in its own session so closing the terminal does not stop it. It prints `serving STAND-IN values` in the log. `status` prints a `fresh:` line and a `budget:` line (reads used in the last hour and, per service, in the last minute, as of the last beat) and exits 0 when fresh, 1 when stale, 2 when nothing is running; on 1 and 2 it prints the start hint. Once the log has rotated, `status` also prints a `log:` line with the number of rotated files and the bytes they and the active file hold, and a `warning:` line when that total passes 1 GiB.

The log rotates by size. When the next line would take the active file past 10 MiB, the daemon renames it to a numbered sibling (`key-broker.log.000001`, then `.000002`, and so on) and opens a new file with the same mode, and the first line of the new file names the file that holds the lines before it. Every line is kept: the broker never deletes or compresses a rotated file. Removing old ones once you have read them is your act. On Windows the service does the same to `audit.log` in the state folder.

## 4. A real run

```sh
keysteward start
```

Approve the password manager prompt once. The daemon reads every configured item with a single `op inject` call, so there is one approval for all of them.

A listed program fetches a value. The client writes the value to stdout with no newline and refuses to write to a terminal:

```sh
key-broker-get EXAMPLE_API_KEY | my-llm-cli --key-from-stdin
```

`keysteward get EXAMPLE_API_KEY` does the same. A process that is not on the list gets `peer-refused`. A name that is not configured gets `unknown-service`. After the cap, every request gets `expired`. A request past a read limit gets `rate-limited`; the audit line for it ends with `limit=hour` or `limit=service-minute`, and the client prints `key broker refused the request (rate-limited)` with no start hint.

## 5. Stop

```sh
keysteward stop
```

Stop signals only the process the pid file names, and only after checking that its command line and start time match what `start` recorded.

## Files and variables

| Name | Default | Purpose |
| --- | --- | --- |
| `KEY_BROKER_CONFIG` | `~/.config/key-broker/config.toml` | The config file. |
| `KEY_BROKER_SOCKET` | `~/.local/state/key-broker/run/broker.sock` | The socket. The client reads this first, then the config's `socket` field. |
| `KEY_BROKER_STATUS` | `~/.local/state/key-broker/status` | The status file the daemon rewrites every 30 seconds. |
| `KEY_BROKER_LOG` | `~/Library/Logs/key-broker.log` on macOS, else under the state folder | The daemon log, rotated by size into numbered siblings. It never holds a value. |
| `KEY_BROKER_STAND_IN_VALUE` | unset | Rehearsal mode. Set but empty is an error. |

The `XDG_CONFIG_HOME` and `XDG_STATE_HOME` variables move the defaults.

## If a request is refused

On Linux the broker's log line for a refused request ends with `why=` and one word. Each word and its fix:

| `why=` | Meaning and fix |
|---|---|
| `interpreter-direct` | An interpreter was run on a listed script by hand. Run the tool itself, with the launcher on its first line. |
| `native-direct` | A listed native program was run directly. Run it through the launcher: `ks-launch /path/to/program`. |
| `launcher-script-unsanctioned` | The launcher ran a file that is not in the config, or one that is listed but is not owned by you or is writable by someone else. List it, or run the right tool, and fix the file's owner and mode. |
| `launcher-disagreement` | The path the launcher was given no longer names the file it holds, the held file's path is not the listed one, the process the launcher started is not the native file it holds, or the launcher process changed while the broker checked it. Start the tool again and list the path it resolves to. |
| `namespace` | The caller is in another user or mount namespace than the broker, such as a rootless container. Run the tool outside it. |
| `interpreter` | The interpreter under the launcher is not the one pinned at start, for example after an operating system update. Restart the broker. |
| `no-launcher` | No launcher was found above the caller, or the first line does not name the launcher. Run `keysteward launcher check`. |
| `unreadable` | The kernel hides a process fact from the broker, for example a launcher built non-dumpable, or the caller changed while the broker read it. |
| `env` | A process in the chain carries an injection variable. Unset it. |
| `depth` | The chain from the caller to the launcher is longer than the broker looks. |

The client prints one line to stderr and exits 1. A config file that exists but cannot be opened, read or parsed is also a refusal: the client does not guess another socket. The line names the reason.
