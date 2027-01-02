# Quickstart

A local credential broker holds your keys in memory and answers the programs you list. On macOS that list guards against accidental use and is not a barrier against software running under your account; see [the threat model](threat-model.md). This walks through install, a config with generic names, a rehearsal run that reads nothing from your password manager, and a real run. The commands are the same on macOS and Linux. Windows does not serve in this release; see the README. On Linux the start needs kernel 6.5 or later (for `SO_PEERPIDFD`) and Yama `ptrace_scope` 2 (`sysctl kernel.yama.ptrace_scope`); an older kernel is refused with its reason, which names the version it found.

## 1. Install

```sh
python3 -m venv ~/.local/share/keysteward/venv
~/.local/share/keysteward/venv/bin/pip install keysteward
```

Python 3.11 or later. The package has no runtime dependencies. If you have the old `ildan-keysteward` project, do not install this over it: create a new environment (see "Moving from ildan-keysteward" in the README).

Put the command where your tools expect it. `keysteward` is the only console script, and it is in the environment's `bin` folder. Link it into a folder on your `PATH`, for example `~/.local/bin`. The folder and the links must not be writable by group or others, because a consumer that runs the client checks every ancestor.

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

Start the tool as a script, by its absolute path, and nothing else:

- `python -m tool` is refused: `-m` is a flag that runs other code, and no script path is named. Run the script file, `python3 -I /path/to/tool`, or run it by its first line, `/path/to/tool`.
- `python -c "..."` is refused for the same reason. Put the code in the listed script.
- Any `PYTHON*` variable except `PYTHONUNBUFFERED` and `PYTHONDONTWRITEBYTECODE` is refused, `PYTHONPATH` above all, on any process in the chain from the caller to the listed program. Unset it before the start, in the shell that runs the tool and in any launcher script above it. Isolated mode ignores such a variable inside the tool, but the check refuses it before the tool runs.
- A relative script path is not matched; give the absolute path.

If the tool still counts as unlisted, the log line for the refused request says why (see "If a request is refused").

The interpreter must also be one the broker trusts: either a path you list in `interpreters` in the config (below), or an install under the system folders `/opt/homebrew`, `/usr/local`, `/usr/bin`, `/bin`, the python.org framework and the Command Line Tools. Both the file the kernel ran and the path it was started as (`env python3` finds it through your `PATH`) are held to that rule, so a venv put first on `PATH` is refused. A venv is accepted only when its exact path is in `interpreters`; an unlisted venv is refused even inside a system folder. A Python process that is not the listed script, such as a child the listed script starts, is not held to this. On macOS, a listed tool run by another interpreter (bash, sh, zsh, dash, node, ruby, perl) counts only when that interpreter's file is in the same folders, owned by you or root and writable by no one else: a program of the caller's own, given an interpreter's name, is refused. On macOS, a listed file run by any interpreter, Python included, counts only when its first line names that interpreter (`#!/path/to/name` or `#!/usr/bin/env [-S] name`; a `sh` line also allows bash and dash), and a listed file with no `#!` line is refused. A zsh tool must also be started with `-f`, so its startup files are not read (first line `#!/bin/zsh -f`).

## 2. Write a config

The default path is `~/.config/keysteward/config.toml`. Override it with `KEYSTEWARD_CONFIG`. If you ran 2.x and your config is still under its old folder, copy it to the new path; `start` and `check` stop and say so while the new path is missing (see "Files and variables"). The file must be owned by you, and the file and every parent folder must be owned by you or root and not writable by group or others.

```toml
# The secrets to serve. Each is one item in your vault, named exactly like the
# service, with a field called credential.
services = ["EXAMPLE_API_KEY", "EXAMPLE_TOOL_KEY"]

# Keep these services in one dedicated vault used for nothing else; see below.
vault = "Example"

# Optional. The 1Password account, as `op --account` takes it.
account = "example.1password.com"

# Optional. The default and the ceiling are 14 hours; any lower number
# shortens the window.
max_hours = 8

# Optional. Key reads allowed in the last hour, across all services. Whole number
# from 1 to 1200; the default is 600. A value outside that range stops the start.
max_reads_per_hour = 600

# Optional. Key reads allowed in the last minute for one service. Whole number
# from 1 to 30; the default is 12.
max_reads_per_service_per_minute = 12

# Optional. Reads of each hand-out service in the last hour. Whole number from 1
# to 1200; the default is 30. It does not touch proxy services. The total above
# and the minute limit also apply, and the smallest of the three wins.
hand_out_max_per_hour = 30

# Optional. Calls one agent session may have admitted in the last hour, proxied
# calls and key reads together. Whole number from 1 to 6000; absent means no cap.
# Each session is its own count; callers with no agent ancestor are counted
# apart, under the next key. `keysteward cut-session s1` cuts one session off.
# session_max_per_hour = 400

# Optional. The same count for every caller with no agent ancestor, as one pool.
# Whole number from 1 to 6000; absent means no cap. A listed program may carry
# its own `max_per_hour` (same bounds) in its [sanctioned.<name>] entry, which
# gives it a pool of its own; an agent program's entry may not.
# no_session_max_per_hour = 200

# Optional, and only for a config with proxy services. How many proxy
# connections one program may hold (1 to 16, default 4, never above the total),
# the total (1 to 16, default 8) and how long a vendor may stay silent in seconds
# (30 to 900, default 120). Each is read from this file only.
# max_proxy_connections_per_program = 4
# max_proxy_connections = 8
# proxy_idle_seconds = 120

# Optional, and only for a config with proxy services. Proxied calls allowed in
# the last hour across all services (1 to 12000, default 1200) and in the last
# minute for one service (1 to 600, default 60). Above either default, both
# session_max_per_hour and no_session_max_per_hour are required, and no budget
# may be more than half of the hour.
# proxy_max_per_hour = 1200
# proxy_max_per_minute = 60

# The services whose key a listed program may hold, because the program has to
# hold the value (it puts it in a child's environment, say) or because the
# target is loopback, which the proxy refuses.
get_services = ["EXAMPLE_TOOL_KEY"]

# Optional. Extra environment variable names that mark an agent session.
# start refuses when one is set. This list can add to the built-in names and
# never remove from them.
agent_env_markers = ["MY_AGENT_MARKER"]

# Optional. 1 to 16 absolute paths added to the built-in agent programs
# (claude and opencode). A start, a stop or the daemon inside one is refused.
agent_programs = ["/home/example/bin/my-llm-agent"]

# Optional, macOS only. Exact Python interpreter paths a listed Python tool may run
# under, beyond the system folders (see "Python tools on macOS" below). One to
# eight absolute paths, written plainly (no `..` and no doubled slash). Default:
# none. The file and each folder above it must be owned by you or root and not
# writable by group or others. Refused on Linux, where the launcher fixes the
# interpreter, and on Windows.
interpreters = ["/home/example/venvs/tools/bin/python3"]

# For every other service the daemon makes the HTTPS call itself: it adds the
# credential header, so the program never receives the key.
[proxy.EXAMPLE_API_KEY]
host = "api.example.com"
header = "Authorization"
value_format = "Bearer {key}"

# The programs allowed to ask. Each program is a table with an absolute path
# and the 1 to 16 services it may ask for; it can ask for no other service.
[sanctioned.my-llm-cli]
path = "/home/example/bin/my-llm-cli"
services = ["EXAMPLE_API_KEY"]

# A program that is handed a key lists hand-out services only.
[sanctioned.my-batcher]
path = "/home/example/bin/my-batcher"
services = ["EXAMPLE_TOOL_KEY"]
```

Every service goes in exactly one place: a `[proxy.<SERVICE>]` table, or a name in `get_services`. A service in both is refused; a service in neither is refused with one line, `EXAMPLE_API_KEY has no [proxy.EXAMPLE_API_KEY] table; add one, or list it in get_services to hand the key to the listed program` for that service. To fix it, add the `[proxy.<SERVICE>]` table if the program only needs to call the service, or add the name to `get_services` if the program has to hold the key. A config from 0.1 has no mode lines, so every start with one is refused this way.

A listed program lists hand-out services or proxy services, never both. A program that lists a name in `get_services` and a name with a `[proxy.<SERVICE>]` table is refused by `start` and by `check`, before any approval, with `<program> lists <S1> (hand-out) and <S2> (proxy); a program that holds a proxy service cannot also be handed a key`. No config key, variable or flag turns the rule off. Give the program that must hold a key its own `[sanctioned.<name>]` entry with hand-out services only.

The string form of `[sanctioned]` is refused: each listed program is its own `[sanctioned.<name>]` table with `path` (absolute) and `services` (1 to 16 names from `services`). A program can ask only for the services it lists; asking for another service is refused as `peer-refused`, and the broker's log line ends with `why=scope`, for `get` and for `request` alike.

The two read limits are not clamped: a value past its ceiling, below 1 or not a whole number refuses the start with one line that names the key and the bound, and no part of the config takes effect. The ceilings are in the code and no file or variable raises them. They apply on macOS and Linux; on Windows both keys are refused. A `[limits]` table can only lower the proxy bounds (each entry up to its built-in ceiling) and needs at least one `[proxy.<SERVICE>]` table; the two proxy rates are raised only by the top-level keys `proxy_max_per_hour` and `proxy_max_per_minute`. A change reaches the running broker only after you stop it and start it again. `start` prints the numbers in force, after the listed programs and before the approval, and the daemon logs them once.

Unknown fields are refused, so a key cannot ride in the config and the config cannot name the program that reads the keys. The password manager program is the `op` found on `PATH`, and it is checked as the running process on macOS and required to be root-owned under root-owned folders on Linux.

### Consent at kickoff, and the cap

Consent at kickoff means one approval at start opens every loaded service, within each listed program's scope, to the listed programs for up to 14 hours by default, with no person present; set a lower `max_hours` (for example `max_hours = 8`) to shorten it.

It is not a prompt per use, not a per-program approval and not a check on each request. Proxy mode bounds that window to use and not theft: the program never holds the key. The scope bounds it to the services the program is listed for. The cap bounds its time.

### A dedicated vault

Keep the services keysteward reads in one dedicated vault used for nothing else (the `vault` config key), because that scopes what keysteward asks the password manager for. This is not vault isolation: the password manager's command line authorization covers the whole account for that terminal session, so a process that runs under that authorization can read any vault the account can read, whatever vault keysteward is configured with.

## 3. Rehearse with throwaway values

Rehearsal mode reads nothing from the password manager. The value of the environment variable is combined with each service name to make a throwaway token.

```sh
KEYSTEWARD_STAND_IN_VALUE=rehearsal keysteward start
keysteward status
keysteward stop
```

`start` prints the listed programs and their paths, the limits in force, and the socket, log and status paths it will use (and, on macOS, the Mach service name). Each path carries its source: `default`, `config`, or `set by KEYSTEWARD_SOCKET` (or `KEYSTEWARD_LOG`, `KEYSTEWARD_STATUS`) when a variable in your shell moved it. If a path is not where you expect, stop before you approve. It then starts the daemon in its own session so closing the terminal does not stop it. It prints `serving STAND-IN values` in the log. `status` prints a `fresh:` line and a `budget:` line (reads used in the last hour and, per service, in the last minute, as of the last beat) and exits 0 when fresh, 1 when stale, 2 when nothing is running; on 1 and 2 it prints the start hint. Once the log has rotated, `status` also prints a `log:` line with the number of rotated files and the bytes they and the active file hold, and a `warning:` line when that total passes 1 GiB.

The log rotates by size. When the next line would take the active file past 10 MiB, the daemon renames it to a numbered sibling (`keysteward.log.000001`, then `.000002`, and so on) and opens a new file with the same mode, and the first line of the new file names the file that holds the lines before it. Every line is kept: the broker never deletes or compresses a rotated file. Removing old ones once you have read them is your act. On Windows the service does the same to `audit.log` in the state folder.

## 4. A real run

```sh
keysteward start
```

Approve the password manager prompt once. The daemon reads every configured item with a single `op inject` call, so there is one approval for all of them.

A listed program asks a proxy service through the request client. The body goes on standard input; the client prints the answer header line, then the body:

```sh
echo -n '{"text":"hi"}' | keysteward request EXAMPLE_API_KEY POST /v1/messages \
  --header Content-Type:application/json
```

The request client exits 0 when the daemon answered, whatever the upstream status, and with a code from 10 to 15 on a failure (see [the contract](contract.md)). `keysteward request --mode EXAMPLE_API_KEY` prints `proxy` or `get` for the service, read from the config, and talks to no daemon.

A get service hands the key to the listed program. The get client writes the value to stdout with no newline and refuses to write to a terminal:

```sh
keysteward get EXAMPLE_TOOL_KEY | my-batcher --key-from-stdin
```

`get` on a proxy service is refused as `proxy-only`: the daemon makes that call. `request` on a get service is refused with its reason, which names the service as a get service and says to ask with `get`.

A process that is not on the list gets `peer-refused`. This catches mistakes; on macOS it does not stop software running under your account that sets out to pass as a listed program. A service the program is not listed for gets `peer-refused` too, and the broker's log line ends with `why=scope`. A name that is not configured gets `unknown-service`. After the cap, every request gets `expired`. A request past a read limit gets `rate-limited`; the log line for it ends with `limit=hour` or `limit=service-minute`, and the client prints `keysteward refused the request (rate-limited)` with no start hint.

## Adding a key later

To add one key to a config that already runs, put the key in your vault first (an item named like the service, with a field called `credential`), then run one command in a plain terminal. For a service the daemon calls for the program:

```sh
keysteward add NEW_API_KEY --for my-llm-cli --host api.example.com --header X-Api-Key --restart
```

For a service that hands the key to the program, give `--hand-out` in place of `--host` and `--header`. A proxy service takes `--host` and `--header`, and may take `--port`, `--value-format` (it defaults to `{key}`) and `--pass-header NAME` (repeat it for more). Name each program with `--for`; every program must already be in `[sanctioned]`. The mode is never guessed: give `--hand-out` or the proxy flags, not neither.

The command adds one new service and nothing else. It refuses a service that already exists, a program that is not listed, a name outside the patterns, a 17th service and a mix of hand-out and proxy services on one program. To change an existing service or add a program, edit the config and restart as before. It edits the text of the file, so your comments and spacing stay; a file with a shape it will not edit (a multi-line string, an inline `proxy` or `sanctioned` table, a dotted key) is refused, with the exact lines to add by hand, and nothing is written.

Before it writes, the command parses the result with the same code `start` uses and checks that the only change is the one service. It prints the lines it adds, who will be able to call what, and the item reference the password manager will read (the vault, the item and the field name, never a value). It then writes the file atomically and keeps the three previous copies as `config.toml.previous.1` to `.previous.3`. Without `--restart` it stops there and the key takes effect at your next start. With `--restart` it runs the same stop and start you would, with their session checks, so you approve the one password manager prompt as at any start.

A restart cuts off every program for the time it takes you to approve, cuts any request in flight, and restarts the hourly budgets and the time cap. If the start fails (a refused prompt, an item that is not in the vault), the service stays down; the command exits 18 and prints the one command that puts the old config back and starts again: `keysteward add --undo --restart`. `keysteward add --undo` alone restores the newest previous copy that differs from the config and does not touch the service; each repeat goes back one more copy. Neither a copy nor `config.toml.lock` is a security control: a process of yours can rewrite them as it can rewrite the config.

If the config file carries the immutable flag, or its folder cannot be written, the command says so and changes nothing. The command is not available on Windows yet; it says so and exits 15.

Exit codes: 0 done, 1 refused or failed, 2 usage, 15 not available on this platform, 16 a shape it will not edit, 17 the result did not match what was asked (nothing written), 18 the change is saved and not applied. These are not part of the frozen client contract.

## 5. Stop

```sh
keysteward stop
```

Stop signals only the process the pid file names, and only after checking that its command line and start time match what `start` recorded.

## Files and variables

| Name | Default | Purpose |
| --- | --- | --- |
| `KEYSTEWARD_CONFIG` | `~/.config/keysteward/config.toml` | The config file. |
| `KEYSTEWARD_SOCKET` | `~/.local/state/keysteward/run/keysteward.sock` | The socket on Linux; the instance on macOS, where it names the service, the lock and the log folder and no socket file is made. The client reads this first, then the config's `socket` field. |
| `KEYSTEWARD_STATUS` | `~/.local/state/keysteward/status` | The status file the daemon rewrites every 30 seconds. |
| `KEYSTEWARD_LOG` | `~/Library/Logs/keysteward.log` on macOS, else `keysteward.log` under the state folder | The daemon log, rotated by size into numbered siblings. It never holds a value. |
| `KEYSTEWARD_STAND_IN_VALUE` | unset | Rehearsal mode. Set but empty is an error: `start` fails, and it never falls back to the password manager. A rehearsal variable under the previous product name is refused while it is set, so a rehearsal never reads a real key by accident; the README section "Moving from 2.x" names it. |

The `XDG_CONFIG_HOME` and `XDG_STATE_HOME` variables move the defaults.

**One set of files.** Every default path carries the project name, and nothing else is read. A variable that names one path moves that path only, and a variable of the previous product name is ignored. A path you name with a variable is used exactly as named, and `start` refuses it when its folder or any folder above it is writable by others or owned by someone else, or when the path is a link. If you ran 2.x, copy its config to the new path while the 2.x daemon is stopped; the README section "Moving from 2.x" has the steps. Nothing here reads, writes, moves or deletes the old config: `start` and `check` look at the old default path only to tell you where to copy it, and `status` and `stop` print a one-line note in the same case.

`keysteward status` and `keysteward check` print a `paths:` header and each path with where it came from. `keysteward check` reads and validates the config, prints what `start` would print before the approval and the paths in force, and warns when the old `ildan-keysteward` package sits in the same environment. It never contacts the daemon, reads a key or writes a file. Run it in a plain terminal.

## If a request is refused

The caller always gets only `peer-refused`. The broker's log line for a refused request ends with `why=` and one word, on macOS and on Linux. The word never names an argument, a variable, a path or a value. On macOS the words are:

| `why=` | Meaning and fix |
|---|---|
| `interpreter-flag` | An interpreter was started with a flag that runs other code, such as `-m` or `-c`. Run the listed script file by its absolute path. |
| `not-isolated` | A listed Python tool was started without `-I` (or `-E -s -P`), or a listed zsh tool without `-f`. Put the flag on the tool's first line. |
| `interpreter-untrusted` | The interpreter is not one the broker trusts: outside the system folders and not in `interpreters`, in a venv that is not listed, or writable by someone else. List its exact path in `interpreters`. |
| `interpreter-mismatch` | The interpreter running a listed file is not the one its first line names, or that line does not settle it: no `#!` line, one that cannot be read or is longer than 512 bytes, or an `env` option other than `-S`. Run the tool by its own path, or give it a first line that names its interpreter. |
| `script-path` | The tool was named by a relative path. Run it by its absolute path. |
| `login-shell` | The tool was run by a login shell (a first argument that starts with a dash). Run it from a plain shell. |
| `env` | A process in the chain carries an injection variable, such as `PYTHONPATH`, `DYLD_*` or `LD_*`. Unset it. |
| `not-listed` | No process in the chain from the caller up is a listed program. Check the path in the config, and that the program is run by that path. |
| `unreadable` | The kernel hid a process fact from the broker, or the caller changed while the broker read it. |
| `depth` | The chain from the caller to the listed program is longer than the broker looks. |
| `pid-race` | The caller or an ancestor changed identity while the broker read it. Run the tool again. |

Every line the service writes to its log starts with `keysteward: ` and then a UTC time such as `1970-01-01T00:00:00Z`. An audit line already carries its own time after `audit ` and is unchanged. When the password manager fails at start, the log line says `op inject failed with status N` and then `op said:` with the words of its error that are on a fixed list (the names in your config are shown as they are); any other word shows as `?`, so no value that op returned reaches the log. For the full text, run `op` yourself in a terminal.

On Linux the words are:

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
| `pid-race` | The peer or an ancestor process changed identity while the broker read it. Run the tool again. |

The words `agent-ancestor` and `no-terminal` are not log rows: they are the refusal lines that `start`, `stop` or the daemon itself prints, as `(why=...)`, before anything is served. The ancestor walk refuses with `unreadable` too, the same word the request path prints in its log; here it is what it means for that walk:

| `why=` | Meaning and fix |
|---|---|
| `agent-ancestor` | An ancestor process, read from the kernel, is an agent program: a path component named `claude` or `opencode`, or a path you listed in `agent_programs`. Start the command outside the agent session. |
| `unreadable` | The ancestor chain cannot be read to its end: a process is missing, hides its path, or its parent pid leads out of what the kernel shows. Run it from a plain terminal. |
| `no-terminal` | Standard input is not a terminal, or `/dev/tty` cannot be opened. Run the command in a terminal. |

On a Linux kernel older than 6.5, `start` fails before anything is read from the password manager with one line naming the kernel version it found: `Linux kernel <release> has no SO_PEERPIDFD; keysteward needs Linux 6.5 or later`. The daemon does not serve. Upgrade the kernel.

The client prints one line to stderr and exits with a code from 10 to 15 (see [the contract](contract.md)). A config file that exists but cannot be opened, read or parsed, or that the broker would refuse as untrusted (the file or any folder above it writable by group or others, or the file not owned by you), is also a refusal: the client does not guess another socket. The line names the reason.
