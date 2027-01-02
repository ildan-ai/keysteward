# Changelog

All notable changes are recorded here. The format follows Keep a Changelog and the project follows Semantic Versioning.

## [3.2.0]

Raising a call limit now takes a settings edit and a restart, never a new release. No default changes.

### Changed

- The code maximums are now emergency bounds far above real use: `proxy_max_per_hour` up to 12,000 (was 4,800), `proxy_max_per_minute` up to 600 (was 240), and `session_max_per_hour`, `no_session_max_per_hour` and a program's `max_per_hour` up to 6,000 (was 1,200).
- With a proxy rate above the default, no budget may be more than half of the hour. Before, that held for `session_max_per_hour` only. A config with a larger `no_session_max_per_hour` or program `max_per_hour` and a raised rate is now refused at `start`: lower it before you upgrade.
- A refused proxied request says which limit was full: the answer carries `reason` and `request` prints it after the code. `get` answers do not change.
- `start` and `check` mark each line that holds a limit above the shipped default with `[above default]`.

### Fixed

- `status` read the per-session counts with its own copy of the old maximum.

Before going back to 3.1.x, lower any limit above that release's maximum, or it refuses the config.

## [3.1.1]

### Changed

- On macOS a listed script run by an interpreter counts only when the script's first line names that interpreter. A listed script with no `#!` line is now refused, with `why=interpreter-mismatch`. Give each listed script a `#!` line before you upgrade.

### Documentation

- Corrected: on macOS the list of programs helps prevent accidental use and is not a barrier against software running under your account. Earlier releases described it as stronger than that. The README, the security policy and the threat model state the limit. This release does not remove it.

## [3.1.0]

This release adds an hourly budget and a label for each agent session, a verb that cuts one session off, a verb that adds a key to the config, and two settings for the proxy's call rate. With the new config keys absent, the service admits and refuses exactly as 3.0.0 does, and the client contract stays at version 2.

### Added

- Session grants. Every audit line ends with `session=<label>`, and a line `grant <time> session=<label> event=... kind=... root=...` records the life of each session. Two optional top-level config keys, `session_max_per_hour` and `no_session_max_per_hour`, and an optional `max_per_hour` field on a program's `[sanctioned.<name>]` entry give each agent session, the callers with no session and a listed program its own hourly budget. A refusal by a budget is `limit` or `rate-limited` with the new bounds `session-hour` and `pool-hour`. With the keys absent the broker admits and refuses as before.
- `keysteward cut-session LABEL` cuts one agent session off. A cut refuses the session's next request as `peer-refused` with `why=session-cut`, ends a streamed answer at its next chunk, survives a restart for as long as the session's process lives, and cannot be lifted by any verb.
- The status file gains `sessions` and `platform_log`, and `status` prints one line per session and pool.
- Every audit and grant line is also written to unified logging on macOS and to the system journal on Linux where it is present.
- `keysteward add SERVICE --for PROGRAM ... (--hand-out | --host HOST --header NAME)` adds one new key to the config in one command: the name in `services`, its `[proxy.<SERVICE>]` table or `get_services` entry, and its name in each named program's list. It edits the text in place, so comments and spacing stay, and it refuses to write unless the config parsed from the new text differs from the old one by exactly that service. It prints the lines it adds, who will be able to call what, and the item reference the password manager will read, never a value. It refuses an agent session, an existing service, an unlisted program, a 17th service and the mix of hand-out and proxy services on one program. A shape it will not edit is refused with the lines to add by hand and exit code 16.
- `--restart` runs `stop` and `start` after the write, with their own session checks, so one password manager prompt approves the new key. A stop that does not finish ends the command with no start. A failed start exits 18 and prints `keysteward add --undo --restart`.
- `keysteward add --undo` puts the newest previous copy back. The command keeps three previous copies as `config.toml.previous.1` to `.previous.3`, written before the config is replaced, and a `config.toml.lock` file serialises two adds.
- A config the operator has locked with the immutable flag (macOS or Linux), a config that is a symbolic link and a folder that cannot be written are refused with one line before anything changes.
- On Windows `add` prints that it is not available and exits 15.
- Two optional top-level config keys set the proxy's call rate: `proxy_max_per_hour` (1 to 4,800, default 1,200) and `proxy_max_per_minute` for one service (1 to 240, default 60). A rate above the default is refused unless `session_max_per_hour` and `no_session_max_per_hour` are both set and the session budget is at most half of the hour. `start`, `check` and `status` print both numbers. Windows refuses both keys. A release without these keys refuses a config that sets them, so remove them before going back.

### Changed

- A streamed answer now ends at its next chunk when the service stops or passes its cap, as well as on a cut.
- A config that sets either new key or the program field is refused by a release without session grants as an unknown field, so remove them before going back. The client contract stays at version 2.
- The config loader is split into reading and validating, with no change in what it accepts or refuses, so `add` can run the start-time validation on text it has not written yet.
- A request the macOS peer check refuses now carries a reason word from a closed list in its audit line, as it already did on Linux. The caller still gets only `peer-refused`.
- Every line the service writes to its log that is not an audit line now begins with a UTC time. Audit lines are unchanged.
- When the password manager fails a read, the log shows its error as words from a fixed list of its own words and the names in the config, never its text, so a value it should not print cannot reach the log. Any other word shows as `?`.
- `docs/quickstart.md` names the Python start forms that the peer check refuses.

## [3.0.0]

This release has one name. It removes, on purpose, every command name, variable, file location and line of text that carried the previous product name, and it raises the client contract to version 2. The key protections, the request protocol, the config keys and the exit codes are unchanged. Read "Removed" and "Changed" before you upgrade. The README section "Moving from 2.x" has the steps and the table of old and new names; stay on 2.0.0 (`pip install "keysteward<3"`) until you have done them. The product is still a local credential broker.

### Removed

- The five old command names `key-broker-get`, `key-broker-request`, `key-broker-start`, `key-broker-stop` and `key-broker-status` are no longer installed. `keysteward` is the only console script; call `keysteward get`, `keysteward request`, `keysteward start`, `keysteward stop` and `keysteward status`. A word that is not a verb is a usage error with exit 2.
- The variables `KEY_BROKER_SOCKET`, `KEY_BROKER_CONFIG`, `KEY_BROKER_STATUS` and `KEY_BROKER_LOG` are no longer read, and no line mentions them when one is set. Only `KEYSTEWARD_SOCKET`, `KEYSTEWARD_CONFIG`, `KEYSTEWARD_STATUS` and `KEYSTEWARD_LOG` are. When both names are set, the `KEYSTEWARD_` value is used and no note is printed.
- The old default files are no longer read, written, connected to or removed: the config `~/.config/key-broker/config.toml`, the folder `~/.local/state/key-broker/`, the socket `broker.sock` and the log `key-broker.log`. There is one set of default paths, `~/.config/keysteward/config.toml` and the folder `~/.local/state/keysteward/`, and a 2.x daemon that still runs under the old paths is not found, signalled or stopped; stop it first with its own command.
- The code that dropped a stale `KEY_BROKER_READY_FD` from the daemon's environment. Nothing read that name; `KEYSTEWARD_READY_FD` is the handshake variable, as in 2.0.0.

### Changed

- The rehearsal variable `KEY_BROKER_STAND_IN_VALUE` is no longer read, and setting it is refused rather than ignored, because ignoring it would read the real password manager in a run that meant a stand-in. `start` and `check` print `keysteward: a rehearsal variable under the previous product name is set; unset it, or use KEYSTEWARD_STAND_IN_VALUE` and exit 1; the daemon and the Windows service refuse the same way before any key is read. Use `KEYSTEWARD_STAND_IN_VALUE`.
- When the config is missing at the new path and a config exists at the old default path, `start` and `check` stop before any approval and print `keysteward: no config at <path>; a config left under the previous product name is not read. Copy it to that path; see the CHANGELOG entry for 3.0.0` and exit 1. Copy the file; the old one stays, so going back to 2.0.0 still works. `status` and `stop` print one note line in the same case and otherwise behave as before. The old file is only looked for with one `lstat` of the default path; it is never opened, read or trust-checked. With no config at either place the line is the plain `keysteward: no config file at <path>`.
- Every line the tool prints that said "key broker" or began `key-broker:` now says `keysteward`. The text of the client lines: `keysteward is not running; start it in a terminal with keysteward start`, `keysteward holds no usable key (<code>); ...`, `keysteward refused the request (<code>)`, `keysteward sent an unreadable answer`, `keysteward ended the answer (<code>)`, `keysteward config unusable: <reason>`, `usage: keysteward get <SERVICE>` and `usage: keysteward request <SERVICE> <METHOD> <PATH> [--header NAME:VALUE]...` with the second line `       keysteward request --mode <SERVICE>`. The daemon, the log and the audit lines begin `keysteward:`. The start, stop and status lines say `keysteward is serving`, `keysteward is not running`, `keysteward is already running (pid N); stop it with keysteward stop`, `another keysteward start is running` and the like. The exit codes did not change. `docs/contract.md` has the table.
- `keysteward status` and `keysteward check` print a `paths:` header instead of the `family:` line, each path under it with where it came from, and `set by KEYSTEWARD_<NAME>` for a path a variable set. The note about two differing names is gone.
- The client contract is version 2 (`keysteward --contract-version` prints 2), because the text of the lines and the command names changed and a change that is not additive raises the version. The request line, the answers and the Mach framing did not change by a byte, nor did the exit codes, the refusal codes, the Python API or the shape of the JSON error. A caller that classifies by exit code or refusal code needs no change; a caller that reads the text of a line must read the new text.
- A config that 3.0.0 accepts is also accepted by 2.0.0, because no key was added or changed, so the way back needs no change to the file.

## [2.0.0]

This is the first release under the project name `keysteward`, and it breaks several things on purpose. Read the first three entries below before you upgrade. The product is a local credential broker; it is named that in the README, the PyPI description and the help text. The client contract starts at version 1 (`docs/contract.md`).

### Changed

- The PyPI project is now `keysteward`; install it with `pip install keysteward`. New versions of the tool are published only under that name, not under `ildan-keysteward`. The import package, the command `keysteward`, the repository and the service names do not change. The two projects share files and console scripts, so one environment holds one of them: create a new environment instead of installing over the old one, and `keysteward check` warns when it finds a leftover `ildan-keysteward` in its own environment. The security advisory GHSA-5fw4-9ww2-p9rg stays with `ildan-keysteward`, where 0.1.0 existed.
- The five old command names (`key-broker-get`, `key-broker-start`, `key-broker-stop`, `key-broker-status`, `key-broker-request`) stay as aliases through every 2.x release and end with the next major version. The text of every error line the client prints is unchanged.
- The rehearsal variable is now `KEYSTEWARD_STAND_IN_VALUE`. The old name `KEY_BROKER_STAND_IN_VALUE` is read when the new one is unset, as the other old variables are, and ends with the next major version. A name that is set but empty fails the start under either name; it never falls through to the other name or to the password manager.
- A listed program may list hand-out services or proxy services, never both. `start` and `check` now refuse a config in which one program lists a hand-out and a proxy service, before any approval, with `<program> lists <S1> (hand-out) and <S2> (proxy); a program that holds a proxy service cannot also be handed a key`. This breaks a config that lists both kinds for one program: give the program that must hold a key its own `[sanctioned.<name>]` entry. No config key, variable or flag turns the rule off.
- The broker serves at most 24 connections at once, up from 16. The number is fixed in the code. It is the highest proxy total plus eight, so proxy connections alone cannot use every handler; it sets none aside for hand-out reads. A connection past it is dropped unread and audited as before.
- Every audit line for a read that reached the key table carries `mode=hand-out`, and every proxied request carries `mode=proxy`, placed before `tool=`; the end of each line is as it was, and no line gains a value, header, query or body. A line for a refusal made before the read (peer, scope, unknown service) names no mode.
- A read refused by the new hourly bound is `rate-limited` with `limit=hand-out-hour` on its audit line. A refused read is counted by no limit.
- `start` and `check` print the hand-out hourly bound before the approval, and `keysteward status` lists the hand-out services first, then the proxy services, each with its own budget line. The daemon's status file gains two fields, `modes` and `hand_out`, and an older `status` ignores them.
- On macOS and Linux, `get` and `request` now exit with 10 (broker not running), 11 (refused), 12 (no usable key), 13 (unreadable answer), 14 (answer ended early) or 15 (not available on this platform) instead of 1. A caller that tests for exactly 1 must change; a caller that tests for non-zero does not. The stderr text is unchanged.
- The default files, folders and variables carry the project name: `~/.config/keysteward/config.toml`, `~/.local/state/keysteward/`, the socket `keysteward.sock`, the log `keysteward.log`, and `KEYSTEWARD_SOCKET`, `KEYSTEWARD_CONFIG`, `KEYSTEWARD_STATUS`, `KEYSTEWARD_LOG`. The daemon start handshake variable is now `KEYSTEWARD_READY_FD` with no fallback. The old names keep working as a fallback: each old variable is read when its new name is unset, and the old files are used, as one family and never mixed with the new defaults, only when the old config exists and the new one does not. Every file read through the old names passes the same trust checks. The fallback ends with the next major version.
- A path named by a variable (socket, log, status) must now sit in a folder, and under folders, owned by the operator or root and closed to group and others, and must not be a link; `start` refuses it before writing anything.
- On macOS and Linux the client takes the `socket` field of a config file only from a file the broker would also accept: owned by the user, not writable by group or others, in folders that are not writable by group or others, and judged by where a link points. Before, the broker refused such a file and the client still obeyed it, so a config another account on the machine could write could send the client to a socket of that account's choosing. A file that is present but fails the check is now a refusal with the existing `key broker config unusable: ...` line and the reason, never a fallback to the default; a missing file still falls back to the default; a socket named by a variable still reads no config. Windows is unchanged. `keysteward status` shows a config's socket only when the client would take it. A config that was shared with a group must be made private again.
- `keysteward status` prints the family and each path with its source.
- The verb is always the first argument: a command line with an option before the verb is a usage error with exit 2 and runs nothing. `keysteward service install`, `keysteward service uninstall` and every other `keysteward service` form on macOS and Linux print `keysteward: service is available on Windows only` and exit 2. The five stable names now run the verb's code with their own arguments, so on macOS and Linux, on every path except `--help` and `-h`, each prints the same output and exits with the same code as its verb, except that the program name in a usage line is the one the caller typed. This changes one path: `key-broker-start`, `key-broker-stop` and `key-broker-status` no longer ignore extra arguments (they are a usage error, exit 2, as for the verb).

### Added

- The optional top-level config key `hand_out_max_per_hour` (macOS and Linux) bounds the reads of each hand-out service in an hour: a whole number from 1 to 1,200, default 30. A value of 0 or below, above 1,200, a string or a float refuses the start and is never clamped. It is read from the config file alone, sits under the total of key reads an hour and the per-service minute limit (the smallest of the three wins), and does not count a proxied request. `start` and `check` print one warning line when the key is above a bound that binds first. It is a tripwire and not a limit on what a reader can take: one read returns the whole key.
- The README section "What a hand-out gives up" and a threat model residual that says the same.
- The command `keysteward check`, which validates the config offline, prints the paths in force and where each came from, prints what `start` prints before the approval, and warns when the old `ildan-keysteward` package is installed in the same environment. It never contacts the daemon, reads a key or writes a file.
- The optional top-level config key `max_proxy_connections` (macOS and Linux) raises the total concurrent proxy connections from the default 8 to at most 16. It is read from the config file alone, is refused on Windows and together with `[limits] connections`, and a connection past the total is refused with `busy` before its body is read and audited as `busy`. The `request` command exits 11 when the broker refuses a request with any code except `not-loaded` and `expired`, which now exit 12. `keysteward status` prints the effective proxy connection total and whether it came from the config or the default, and the daemon log line `limits` names the total.
- The optional top-level config key `max_proxy_connections_per_program` (macOS and Linux) sets how many proxy connections one program may hold, from 1 to 16, default 4. It is read from the config file alone, is refused on Windows, above the total in force and together with `[limits] per_tool_connections`, and is never clamped. A program past its number is refused with `limit` before its body is read; `start` and `check` print `one program can hold every proxy connection` when the number equals the total. `keysteward status` prints it.
- The optional top-level config key `proxy_idle_seconds` (macOS and Linux) sets how long a vendor may stay silent, from 30 to 900 seconds, default 120. It is read from the config file alone, is refused on Windows and together with `[limits] idle_seconds`, and is never clamped. The wait for the answer and the wait between chunks of a streamed answer follow it, and the client's wait between chunks is now 930 seconds. The body read from the calling program and the send of the answer to it stay at 120 seconds or the key if lower. `keysteward status` prints it.
- The audit line of every proxied request refused with `limit` or `busy` ends with `limit=<bound>`, one of `broker-connections`, `program-connections`, `service-minute`, `hour`, `idle`, `total-time` or `response-size`. The field holds a fixed word and never a value, header or body, and a line for any other result is as it was.
- The typed `ClientError` family in `keysteward.errors`, each error carrying its refusal code or `None`, its message, its exit code and its kind.
- The flag `--error-format json` and the variable `KEYSTEWARD_ERROR_FORMAT`, which make the client print one JSON error line on stderr instead of the frozen text. The flag goes right after the verb, before every other argument.
- The command `keysteward --contract-version`, which prints the client contract version.
- The document `docs/contract.md`, which describes the client contract: its version, the pinned request protocol, the public Python surface, the exit codes, the frozen error lines and the JSON error format.
- Two example adapters in `examples/`, `ks-http-adapter` (a loopback HTTP endpoint that forwards through `keysteward request`) and `ks-exec` (an `op run` style wrapper that hands a value to a command's environment), with their own tests as a separate CI job and the note `docs/adapters.md`. Neither is in the wheel or the sdist, neither is a console script, and neither claims protection. A packaging test asserts that no example ships.

## [0.2.0]

This release breaks a 0.1 config on purpose, and a 0.1 config is refused at start with a one-line message that names what to change. Windows is unchanged and does not serve. The release date is the date of the GitHub release for this version.

### Changed

- `proxy` is now the default mode on macOS and Linux, so a config that relied on the old default and named no mode must name it now.
- Every `[sanctioned.<name>]` entry is now a table with `path` and `services`; the old string form is refused with a one-line message.
- `get_services` lists the services whose key is handed to a program, so the operator sees before the approval exactly what a run would receive.
- `max_hours` still defaults to 14 hours: a lower value is accepted, and the ceiling stays 14.
- The proxy tables and the `[limits]` table are accepted on macOS and Linux, and `start` prints each program's services and the get and proxy lists before the approval.
- On macOS the request path is a Mach service. The client looks the service up, checks the broker's identity, and each request is judged by the process that sent it. No socket file is made on macOS. Linux and Windows are unchanged.

### Added

- A program can ask only for the services listed for it, and a request outside that list is refused with `why=scope`.
- The new `request` command and the stable name `key-broker-request`, both with a `--mode` option.
- The `agent_programs` config key, with the refusals it drives: start, stop and the daemon refuse when the process sits under an agent ancestor (`why=agent-ancestor`), when an ancestor in the chain cannot be read (`why=unreadable`), or when there is no terminal (`why=no-terminal`).
- GitHub build provenance for every release file, a documented "Verify a release" section in the README, and the `rebuild-check.yml` workflow, which rebuilds the release files and compares their digests.
- In the README: the sections on consent at kickoff, the dedicated vault, which services give the key to a program, and five more comparison rows.
- In the threat model: R262.Am9.1 to R262.Am9.6.

### Removed

- The Linux creation-time fallback for peer identity.

### Security

- On macOS each request is judged by the sender named in the audit token the kernel attaches to that message, and every path read of the sender is bound to that token; a missing symbol makes the layer refuse to serve. Ancestors are still read by pid, and whether the macOS ancestor bracket narrows the window is untested until it is measured on a real machine.
- On Linux the peer check requires `SO_PEERPIDFD` and refuses to start on a kernel older than 6.5, naming the kernel version, instead of checking by a weaker path.
- The Windows proxy core module is renamed from the Windows-only name; there is no shim, so an import of the old module name fails instead of silently binding to a module that no longer matches the design.

## [0.1.0]

The first release. macOS and Linux serve. Windows ships and does not serve: `service install` refuses and says why, so no service is created. A later release will serve once the Windows measurements in `docs/windows-measurements.md` have been recorded on a real machine. The release date is the date of the GitHub release for this version.

### Changed

- The peer check and the Linux launcher now refuse `GCONV_PATH`, `LOCPATH` and `NLSPATH` in a sanctioned tool's environment. The C library loads a converter or locale object from the folder they name when a program converts a character set, so a listed native tool that did so would have run a file the caller chose. The daemon already dropped these three names from its own environment; both now read one list. The launcher binary changes, so its digest changes.
- On macOS an interpreter that names a listed script is refused when its first argument starts with a dash. A shell started that way is a login shell and reads `~/.bash_profile` or `~/.profile` before the script, which `zsh -f` does not cover for bash or sh. A login shell that names no script is not refused.
- The interpreter flags accepted before a listed script are now set per interpreter family (Python, zsh `-f`, and none for bash, sh, dash, node, ruby and perl) instead of one shared set. A shared set let `sh -s /listed/script < code` and `perl -I /listed/dir -e code` run other code while the named script never ran. The macOS and Windows peer checks both use the table.
- On Windows `keysteward.client.request` and the `start`, `stop`, `status` and `request` commands refuse before they open the pipe, because nothing serves the pipe in this release. The threat model no longer says a driven program "cannot read the key": the reflection scan refuses a response that carries the key in a listed complete form, and a split, prefix or an encoded form the scan does not list is not caught.

### Added

- The `keysteward` command with `start`, `stop`, `status` and `get`, and the four stable names `key-broker-start`, `key-broker-stop`, `key-broker-status` and `key-broker-get` with the same output and exit codes as before.
- Sanctioned program names read from the config, one to sixteen entries, each matched with `fullmatch` against `[a-z0-9][a-z0-9_-]{0,31}`.
- An optional `agent_env_markers` config field that adds environment variable names to the start-time refusal list. It can add and never remove.
- `start` prints the listed programs and their paths before it asks for the approval.
- On macOS a listed Python tool counts only when its interpreter runs isolated (`-I`, or `-E -s -P` together) and is trusted: an exact path in the new optional `interpreters` config key (default none; owner and modes checked like other trusted files), or an install under the system folders. Both the kernel's file and the path the interpreter was started as (`__PYVENV_LAUNCHER__`) are held to that rule, and a venv is accepted only when listed. On macOS, a listed tool run by another interpreter (bash, sh, zsh, dash, node, ruby, perl) counts only when that interpreter's file is in the same folders, owned by you or root and writable by no one else, and a zsh tool must be started with `-f`. This closes the user-site `.pth` and script-folder shadowing residuals and a PATH-swapped interpreter. `-P` joins the harmless flags. The Linux launcher already starts every tool under `-I`; its behavior is unchanged and now covered by a test.
- `start` prints the socket, log and status paths it will use before the approval, each with its source: the config, the default, or the name of the environment variable that set it.
- A backend interface; the 1Password backend is the first implementation. The serving modules import no backend.
- A scrub tool, `tools/scrub.py`, for the tree, the wheel, the sdist and the full git history.
- Linux serves. Test 16 and the `op` child attempt were measured on a real Ubuntu 24.04 machine at Yama `ptrace_scope` 2; `docs/linux-measurement-record.md` records it. Linux needs Yama `ptrace_scope` 2 and an `op` that is root-owned under root-owned folders; a machine that does not match is refused with its reason.
- Two optional config keys raise the key-read limits: `max_reads_per_hour` (default 600, up to 1200) and `max_reads_per_service_per_minute` (default 12, up to 30). The ceilings are constants in the code. A value above a ceiling, below 1 or not a whole number refuses the start and names the key and the bound; nothing is clamped. Both keys are refused on Windows, where `[limits]` only lowers. A change takes effect at the next start.
- `start` prints the limits in force before the approval, the daemon logs them once, and `status` adds a `budget:` line with the reads used in the last hour and per service in the last minute.
- The audit line of a `rate-limited` read ends with `limit=hour` or `limit=service-minute`. Every other line and the answer on the wire are unchanged.
- The log rotates by size, and no line is dropped. On macOS and Linux the daemon renames the active log to `key-broker.log.NNNNNN` when the next line would pass 10 MiB and opens a new file with the same mode; on Windows the service does the same to `audit.log`. The broker never deletes a rotated file. `status` prints the rotated file count and total bytes once the log has rotated, and warns past 1 GiB; removing old files is the operator's act. A daemon whose stderr is not the log file (run by hand) is not rotated.
- The Windows layer, which does not serve in this release. A service under its own account takes a named pipe, checks each client by impersonation and holds the keys. No operation returns a key on Windows: a client sends a request through `keysteward.client.request` and the service calls the configured upstream with the credential added. In this release `service install` refuses, so the service is never created.
- A `windows-latest` job in CI, and the Win32 seam tests that run only there.

### Changed

- The release files are byte-reproducible. A `SOURCE_DATE_EPOCH` file holds the one fixed time; `tools/build_dist.py` builds the pure wheel and the source distribution with it and rewrites each with sorted members, no owner and fixed modes, and `tools/build_linux_wheel.py` does the same to the Linux wheels. The release and CI wheel builds use it. A test builds twice in fresh directories and compares the SHA-256 of every file.
- Start, stop and status are Python and run on every supported operating system. A stop signals only a process whose command line and start time match what `start` recorded.
- A config file that exists but cannot be opened, read or parsed is a refusal for the client as well as the daemon. The client no longer falls back to the default socket in that case. A nested, oversized, non-UTF-8 or non-TOML file each gets one line naming the reason and never a traceback.
- A config file larger than 65536 bytes is refused.
- Every console script answers `--help` and `-h` with a usage line and exit status 0. The scripts they replace ignored their arguments, so `--help` is the one new meaning of an argument.
- The package imports on Windows. `fcntl` and `resource` are loaded where they are used, with no change on macOS or Linux.
- `keysteward get` on Windows exits 1 with one line that names the proxy.

### Fixed

- macOS: a process started with an empty first argument no longer shifts the arguments the peer check reads. The parser dropped the empty argument, so a hostile script that put a listed program's path in the second slot was judged to be that program. The parser now cuts the kernel's path padding at its known length and keeps every argument in place, and a buffer with fewer arguments than its count says is refused. The macOS inspector also checks, once at start, that its own process parses back to the arguments it was started with, and refuses every peer if it does not.
- The peer check refuses a Python cache redirection in a sanctioned tool's environment. `PYTHONPYCACHEPREFIX` let a same-user process run forged bytecode for any module the genuine script imports, with the real argv and path. Python is now checked by allow-list: a variable whose name starts with `PYTHON` is refused unless it is `PYTHONUNBUFFERED` or `PYTHONDONTWRITEBYTECODE`. The refused list also gains `PERLLIB`, `PERL5DB`, `PERL5DB_THREADED`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `ENV`, `FPATH`, `ZDOTDIR`, `GEM_PATH`, `GEM_HOME`, `GEM_SPEC_CACHE`, `RUBYGEMS_GEMDEPS`, `BUNDLE_GEMFILE`, `BUNDLE_PATH`, `NODE_COMPILE_CACHE` and the `BASH_FUNC_` prefix. A `PATH` that points at attacker commands is not closed by a name list and stays a known limit.
- `keysteward service install` refuses on Windows while Windows is not a measured platform, with a message that says so, before it reads the config, creates the service or starts it. Before, it installed a service that then refused every request.

- The backend program no longer inherits the daemon's environment. On macOS, Linux and Windows it is started with a short list of variables it needs (the home and config folders, the user name, the temporary folder, the locale, and on Windows the system folders) and a fixed search path. Before, a loader variable such as `LD_PRELOAD`, an `OP_*` setting, a proxy or a certificate path in the shell that ran `start` was passed on to it.
- The status file's temporary file is created exclusively and never through a link. Before, a link planted at that name made each beat overwrite the file it pointed to.
- On macOS and Linux the log files are created owner-only (mode 0600) whatever the umask, including the file `start` opens for the daemon's output and each file a rotation opens. Before, a common umask left them readable by every account. A log that already exists loses any access for others when it is opened and keeps the rest of its mode. A rotation still never widens a mode.
- `start` no longer hands the daemon any `LD_*` or `DYLD_*` variable, nor `GCONV_PATH`, `LOCPATH` or `NLSPATH`, from the shell, so a loader variable cannot load code into the process that holds the keys.

### Linux caller identity

- Linux matches a Python tool only through a native launcher, `ks-launch`, that the tool's first line names. The launcher holds the resolved script open, runs it under `python -I` and waits. The broker reads the launcher's executable, held file, working directory and namespaces from the kernel and never believes an interpreter's argument vector, so a process that rewrites its own command line no longer passes as a listed script.
- Linux never matches a process in another user or mount namespace than the broker, and counts a listed native executable only when the launcher started it (`ks-launch /path/to/program`): the launcher holds the file and runs it as itself, the broker requires the process below the launcher to be that file, and a native program matched directly is refused with `why=native-direct`.
- `keysteward launcher install` and `keysteward launcher check` set up and test the launcher. `start` prints the launcher's path and SHA-256 and whether each listed tool's first line names it. A refused request on Linux carries `why=` with a reason from a closed list in its log line.
- Linux platform wheels carry the launcher; the pure wheel does not, and serves nobody on Linux.
- A Python tool run as `python /path/tool` is refused on Linux. Tools in bash, node and other interpreters are not served on Linux.

### Known issues

- Linux: the launcher's memory rests on Yama `ptrace_scope` 2. See the threat model, R-L1 to R-L4.
