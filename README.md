# keysteward

[![CI](https://github.com/ildan-ai/keysteward/actions/workflows/ci.yml/badge.svg)](https://github.com/ildan-ai/keysteward/actions/workflows/ci.yml) [![PyPI version](https://img.shields.io/pypi/v/keysteward)](https://pypi.org/project/keysteward/) [![Python versions](https://img.shields.io/pypi/pyversions/keysteward)](https://pypi.org/project/keysteward/) [![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](./LICENSE)

Docs: [PyPI](https://pypi.org/project/keysteward/) | [Quickstart](./docs/quickstart.md) | [Threat model](./docs/threat-model.md) | [CHANGELOG](./CHANGELOG.md) | [Security](./SECURITY.md) | [Contributing](./CONTRIBUTING.md)

**A local credential broker.** keysteward is a small local daemon that holds named secrets in memory and serves them to the programs you listed (on macOS this list guards against accidents; see Known limit on macOS below). By default it makes the call for the program (proxy mode), so the program never holds the key, and for a service you put in `get_services` it hands the key to the program. It reads the secrets from your password manager once, after one approval, keeps them in process memory only, and stops itself at an hour cap. The first backend is 1Password.

Status: 3.2.0. macOS and Linux serve; Windows does not serve in this release. Linux needs kernel 6.5 or later; an older kernel is refused with `why=kernel` and the version it runs. Version 3.0.0 gave the product one name, and the section "Moving from 2.x" below and [the CHANGELOG](CHANGELOG.md) list what changed there and since. The Linux layer was measured on a real Ubuntu 24.04 machine (`docs/linux-measurement-record.md`). It needs Yama `ptrace_scope` 2 and an `op` that is root-owned under root-owned folders, as 1Password's Ubuntu package installs it; a machine that does not match is refused with its reason. On Linux every listed program, a native executable included, is matched only when it was started through a small native launcher (a Python tool names it on its first line, a native program is run as `ks-launch /path/to/program`; see the quickstart); a pure wheel has no launcher and serves nobody on Linux.

## Known limit on macOS

On macOS the list of programs helps prevent accidental use. It is not a barrier against software running under your account: such software can get itself counted as a listed program. For a proxy service the reply does not carry the raw key, but that software can still make any call a listed program is allowed to make, within the service's limits. For a service in `get_services` it can obtain the key itself. Once a key has been handed out, the service cannot control how it is used. Releases before 3.1.1 described the macOS check as stronger than it is. See [the threat model](docs/threat-model.md).

## Why it exists

Command line tools that call model APIs, cloud APIs or other services want an API key. The usual answers all leave the key somewhere a stray process can read it: a dotfile, a shell export, a project `.env`, a config the tool wrote for itself.

keysteward keeps the key in one process and answers a one-line request on a private Unix socket on Linux and over a Mach service on macOS, either by making the call for the program (proxy mode) or by returning the key (get mode). The key is never on disk. It asks the operating system which process sent each request, and it refuses a process that does not pass as a program on your list. When the cap passes, or the daemon is stopped, the keys are overwritten and nothing can read them until you start it again.

## What it is, and what it is not

It is:

- A local daemon, started by you, in a plain terminal, with one approval prompt from your password manager.
- A peer check on every request: the kernel names the sending process of each request, and the caller or an ancestor within a fixed depth must run a program on your list, by its real path, owned by you and writable by no one else, and a program may ask only for the services it is listed for. On macOS this catches mistakes and is not a security boundary against software running under your account.
- Fail closed: no listed tool, a changed file, an interpreter flag that runs other code, or an injection variable in the environment means no key.
- Zero runtime dependencies. It uses only the Python standard library.

It is not:

- A password manager, a secrets store, a general network proxy or a replacement for your operating system's keychain. In proxy mode it calls one configured host for a listed program, over TLS, and routes nothing else.
- Isolation from a hostile process running as your own user. On macOS such a process can get itself counted as a listed program. On Linux a process that can rewrite a listed tool, or that you let run as you with enough rights, can ask for what that tool can ask for. See [the threat model](docs/threat-model.md).
- A way to give a key to a person at a terminal. The client refuses to print a key to a terminal.

## Consent at kickoff

Consent at kickoff: one approval at start opens every loaded service, within each listed program's scope, to the listed programs for up to 14 hours by default, with no person present; set a lower `max_hours` (for example `max_hours = 8`) to shorten it.

```toml
# Any lower number works; 14 is the ceiling.
max_hours = 8
```

It is not a prompt per use, not a per-program approval and not a person watching each request. Three bounds hold the run in: proxy mode bounds it to use and not theft, the scope bounds it to the services the program is listed for, and the cap bounds the time. The default and the ceiling of `max_hours` are both 14 hours, unchanged from 0.1.0.

## Which services give the key to a program

Every service sits in exactly one of two modes. A service with a `[proxy.<SERVICE>]` table is a proxy service: the daemon makes the HTTPS call for the listed program, adds the credential header itself, and the program never receives the key. A service you list in `get_services` is a get service: the daemon returns the key to the listed program. That is the weaker mode, and it is chosen by a visible config line, never by a default.

In get mode the program holds the key until it exits (R3 in the threat model), and a run can outlive the daemon (R4). In proxy mode the program never holds the key, and what remains is use without theft (R262.Am9.1 in the threat model). A program can ask only for the services it lists: another service is refused as `peer-refused` with `why=scope` in the audit line, for `get` and for `request`.

A config puts every service in exactly one place, a `[proxy.<SERVICE>]` table or `get_services`. A 0.1 config, which leaves a service in neither place, is refused with this line: `<SERVICE> has no [proxy.<SERVICE>] table; add one, or list it in get_services to hand the key to the listed program`. The string form of `[sanctioned]` is refused too: each listed program is a `[sanctioned.<name>]` table with a `path` (absolute) and `services` (1 to 16 names from `services`). To migrate, add a `[proxy.<SERVICE>]` table for each service the program should never hold, list the rest in `get_services`, and turn each `[sanctioned]` entry into a `[sanctioned.<name>]` table.

```toml
services = ["api", "files"]
vault = "AgentKeys"

get_services = ["files"]

[proxy.api]
host = "api.example.com"
header = "Authorization"
value_format = "Bearer {key}"

[sanctioned.my-agent]
path = "/usr/local/bin/my-agent"
services = ["api"]

[sanctioned.my-launcher]
path = "/usr/local/bin/my-launcher"
services = ["files"]
```

A get service is for a program that must hold the value, for example one that puts it in a child's environment, or for a target on loopback, which the proxy refuses. `get` for a proxy service is refused with `proxy-only`; `request` for a get service is refused with the reason that it is a get service.

A listed program lists hand-out services or proxy services, never both: a program that holds a proxy service cannot also be handed a key. `start` and `check` refuse a program that lists one of each, before any approval, with `<program> lists <S1> (hand-out) and <S2> (proxy); a program that holds a proxy service cannot also be handed a key`. No config key, variable or flag turns the rule off. A hand-out service that no program lists is not an error.

Reads of each hand-out service are also bounded by the optional top-level key `hand_out_max_per_hour`, a whole number from 1 to 1,200 with a default of 30. A value above 1,200, below 1, a string or a float refuses the start and is never clamped. The 31st read of one service in an hour at the default is refused as `rate-limited`, with `limit=hand-out-hour` on its audit line. The bound sits under the total of key reads an hour (`max_reads_per_hour`, default 600, at most 1,200, one total for every hand-out service) and the per-service minute limit (`max_reads_per_service_per_minute`, default 12, at most 30), which also apply, and the smallest of the three wins. To let one service reach 1,200 reads an hour, set all three: `hand_out_max_per_hour = 1200`, `max_reads_per_hour = 1200` and `max_reads_per_service_per_minute = 30`. When the key is above the total, or above 60 times the minute limit, `start` and `check` print one line saying which bound binds first; that is a warning, not a refusal. The hand-out bound is a tripwire, not a limit on what a reader can take: one read returns the whole key, so a program that reads once holds the key for good, and the bound only makes a loop of reads or a runaway caller visible and stops it. A higher value makes that signal come later and louder, and does not widen who may read. A proxied request does not count against it. Every served read carries `mode=hand-out` and every proxied request carries `mode=proxy` in the audit line, which still holds no value, header, query or body. `keysteward status` lists the hand-out services first, then the proxy services, each with its own budget line.

By default the broker makes at most 8 proxy connections at once, and no program holds more than 4 of them. Three optional top-level keys change the proxy limits. All three are read from the config file alone: no environment variable, request field or command flag sets or raises any of them, a wrong value refuses `start` and `check` and is never clamped, and Windows refuses all three (its `[limits]` table is unchanged and only lowers).

```toml
max_proxy_connections = 16
max_proxy_connections_per_program = 12
proxy_idle_seconds = 600
```

- `max_proxy_connections` is the total, from 1 to 16. Do not set it together with `[limits] connections`, which lowers the same total.
- `max_proxy_connections_per_program` is how many of those one program may hold, from 1 to 16, default 4. It may not be above the total in force (that is refused, not cut down), and it may not be set together with `[limits] per_tool_connections`. It caps one program and reserves nothing for any other: a program whose number equals the total can take every connection, and `start` and `check` then print `one program can hold every proxy connection`.
- `proxy_idle_seconds` is how long a vendor may stay silent before the call is cut, from 30 to 900, default 120. It covers the wait for the answer and the wait between chunks of a streamed answer, and it may not be set together with `[limits] idle_seconds`. It never outlasts the 15-minute total of one request. The body read from the calling program and the send of the answer to it stay at 120 seconds, or at the key if that is lower, so a client that stalls is cut as before. A stuck call holds one proxy connection and one handler for up to the set time.

The proxy also counts calls: at most 1,200 an hour over all proxy services and 60 a minute for one service. Two optional top-level keys set those two numbers. Raising one takes an edit of the config and a restart, never a new release. The code holds an emergency maximum for each, far above real use, so that a config file someone else wrote is still bounded. They follow the same rules as the three above: read from the config file alone, refused and never clamped when wrong, and refused on Windows.

```toml
proxy_max_per_hour = 3000          # 1 to 12,000, default 1,200
proxy_max_per_minute = 180         # for one service, 1 to 600, default 60
session_max_per_hour = 1000        # needed once either rate is above its default
no_session_max_per_hour = 200      # needed once either rate is above its default
```

A rate above the default needs a budget, so that one runaway session cannot take the whole number. With `proxy_max_per_hour` above 1,200 or `proxy_max_per_minute` above 60, both `session_max_per_hour` and `no_session_max_per_hour` must be set, and no budget (either of them, or a program's `max_per_hour`) may be more than half of the proxy's calls an hour; `start` and `check` refuse anything else with one line that names what is missing or too high. Neither key may be set together with its `[limits]` field (`per_hour`, `per_service_per_minute`). `start`, `check` and `keysteward status` print the two numbers in force. Before the approval, `start` and `check` end each line that holds a limit above the shipped default with `[above default]`. The count is of calls, not money.

A connection past the total is refused with `busy`, and one past a program's number with `limit`, both before the body is read; the `request` command then exits 11 and nothing is queued. The audit line of every refusal that is `limit` or `busy` ends with `limit=<bound>`, one of `broker-connections`, `program-connections`, `service-minute`, `hour`, `idle`, `total-time` or `response-size`; the field holds a fixed word and never a value, header or body. For a connection or rate limit the answer names it too, and `request` prints it after the code, as in `keysteward refused the request (limit): session-hour`. The broker serves at most 24 connections at once, a fixed number: it is the highest proxy total plus eight, so proxy connections alone cannot use every handler, but it does not set any aside for hand-out reads. `keysteward status` prints the effective total, the per-program number and the idle bound, each with whether it came from the config or the default.

## What a hand-out gives up

keysteward's guarantees end when it hands out a value. After a hand-out the receiving program holds the key and can copy it, log it or pass it on; the peer check, the scope and the limits applied to the request, not to what the program does next.

## A dedicated vault

Keep the services keysteward reads in one dedicated vault used for nothing else, named with the `vault` config key, because that scopes what keysteward asks the password manager for. This is not vault isolation: the password manager's command line authorization covers the whole account for that terminal session, so a process that runs under that authorization can read any vault the account can read, whatever vault keysteward is configured with.

## How it differs from nearby tools

A password manager's own command line asks you to approve each use and hands the value to whoever invoked it. An SSH agent holds one kind of key and checks who connects only loosely. A credential-injecting gateway sits on the network path and rewrites requests. keysteward is none of these: it holds many named values, checks which local program is calling (on macOS this guards against accidents), by default makes the call itself for a proxy service, and hands a key out only for a service you list in `get_services`. The allow-list is judged by real path, interpreter flags and injection variables are refused, the calling process is named by the kernel, the backend program is verified as the running process on macOS or as a root-owned file on Linux, and starting inside an agent session is refused. No claim is made that this is the first or the only such tool.

These are the closest public projects found, described as a snapshot from reading their public pages; no claim of first or only is made.

| Project | What it does | How this tool differs |
| --- | --- | --- |
| [sefko](https://github.com/nklmilojevic/sefko) | Keeps tokens in locked memory and serves aliases to same-user callers, checking the user ID only. | keysteward checks the calling program by real path against an allow-list (on macOS this guards against accidents) and verifies the backend program. |
| [secretd](https://github.com/cslauritsen/secretd) | Linux broker that checks peer credentials and an executable-path ACL, asks for approval on every use, and keeps its own encrypted store. | keysteward also runs on macOS, reads from your existing password manager, and does not ask for approval on each use. |
| [secret-broker](https://github.com/hadilq/secret-broker) | Linux-first broker that runs allowlisted commands under per-profile users and never returns values. | keysteward makes the call for a listed program by default (proxy mode), authorizes by executable path, and uses a password manager as the backend. |
| [agpass](https://github.com/AndrianBdn/agpass) | macOS tool that scopes secrets per repo and agent session and checks the agent's signature. | keysteward allow-lists the tool that asks, and keeps no store of its own. |
| [keychain-auth](https://github.com/The-17/keychain-auth) | Checks the calling binary against a policy in front of the OS keychain. | keysteward uses a password manager backend and also refuses interpreter flags, injection variables and starting inside an agent session. |
| [secret-gate](https://github.com/johnuopini/secret-gate) | Daemon that asks a human to approve each use over chat and needs a 1Password Connect server. | keysteward needs no server and no per-use approval, and checks the caller. |
| [op-cache](https://github.com/PatrickTulskie/op-cache) | Caches 1Password reads to cut repeated prompts, socket protected by file permissions. | keysteward checks which program is calling. On macOS this stops accidental use, not software running under your account that sets out to pass. |
| [1Password op run and shell plugins](https://developer.1password.com/docs/cli/shell-plugins) | Inject secrets into a child process environment. | Environment variables can be read by other same-user processes, and there is no caller allow-list; keysteward's proxy mode keeps the key out of the program by default. |
| [agent-secret](https://github.com/kovyrin/agent-secret) | Injects secrets into a child process on macOS, asks for approval per command by default, and publishes signed and notarized releases. | keysteward asks once per start and also runs on Linux. |
| [agentcordon](https://github.com/agentcordon/agentcordon) | A proxy with its own server and its own vault, AGPL licensed. | keysteward has no server, reads from your existing password manager and has zero runtime dependencies. |
| [aquaman](https://github.com/tech4242/aquaman) | A proxy, or exec injection, drawing from several vaults. | keysteward adds a per-program allow-list judged by real path. |
| [keyferryx](https://github.com/Indosaram/keyferryx) | Hash-pinned child programs and its own store; it was not released at the time of reading. | keysteward is released and keeps no store. |
| [secretless](https://opena2a.org/secretless) | A policy broker with hooks. | keysteward checks which program is calling (on macOS this guards against accidents). |

## Install

```sh
pip install keysteward
```

Python 3.11 or later. The distribution and the command are both `keysteward`. See [the quickstart](docs/quickstart.md) for a config and a first run.

## Moving from ildan-keysteward

The project on the Python package index is now `keysteward`. New versions of the tool are published only under that name. Install `keysteward` instead of `ildan-keysteward`:

```sh
pip install keysteward
```

The command (`keysteward`), the import package, the repository and the service names are unchanged.

One environment holds one of the two projects, never both. They share files and console scripts. Installing `keysteward` over `ildan-keysteward` in the same environment is not supported. Create a new environment. `keysteward check` warns when it finds a leftover `ildan-keysteward` in its own environment.

The files and variables carry the project name, and the old command names, variables and file locations are gone; see "Moving from 2.x" below for the full list.

Breaking changes of the 2.0 release that needed action:

- On macOS and Linux, `get` and `request` exit with a code from 10 to 15 on a failure, instead of 1. A caller that tests for exactly 1 must change. Windows serves nobody in this release and keeps its own codes.
- A listed program may list hand-out services or proxy services, never both. `keysteward check` reports this before `start` does.
- The verb must be the first argument.

The security advisory for 0.1.0 stays with the old project: [GHSA-5fw4-9ww2-p9rg](https://github.com/ildan-ai/keysteward/security/advisories/GHSA-5fw4-9ww2-p9rg). It affected 0.1.0 only. Version 0.2.0 fixed it.

Every change appears in [the CHANGELOG](CHANGELOG.md).

## Moving from 2.x

Version 3.0.0 has one name. Everything that carried the previous product name is gone and nothing falls back to it. The request protocol, the config keys and the exit codes are unchanged, so a config that 3.0.0 accepts is also accepted by 2.0.0, and going back needs no change to it. The contract version is now 2, because the text of the lines the tool prints changed; see [the contract](docs/contract.md).

| In 2.x | In 3.0.0 |
| --- | --- |
| The commands `key-broker-get`, `key-broker-request`, `key-broker-start`, `key-broker-stop` and `key-broker-status` | `keysteward get`, `keysteward request`, `keysteward start`, `keysteward stop` and `keysteward status`. `keysteward` is the only command installed. |
| The variables `KEY_BROKER_SOCKET`, `KEY_BROKER_CONFIG`, `KEY_BROKER_STATUS` and `KEY_BROKER_LOG` | `KEYSTEWARD_SOCKET`, `KEYSTEWARD_CONFIG`, `KEYSTEWARD_STATUS` and `KEYSTEWARD_LOG`. The old names are ignored. |
| The rehearsal variable `KEY_BROKER_STAND_IN_VALUE` | `KEYSTEWARD_STAND_IN_VALUE`. The old name is refused, not ignored: `start`, `check` and the daemon stop before any key is read while it is set. |
| The config `~/.config/key-broker/config.toml`, the folder `~/.local/state/key-broker/`, the socket `broker.sock` and the log `key-broker.log` | `~/.config/keysteward/config.toml`, `~/.local/state/keysteward/`, `keysteward.sock` and `keysteward.log`. The old paths are never read. |
| Lines that begin `key-broker:` or say "key broker" | The same lines with `keysteward`, for example `keysteward is not running; start it in a terminal with keysteward start`. |
| `family: new` in the output of `status` and `check` | A `paths:` header, with each path under it and `set by KEYSTEWARD_<NAME>` for a path a variable set. |

To move from 2.x:

1. Stop the 2.x daemon with its own command. 3.0.0 does not find a daemon that runs under the old paths.
2. Install 3.0.0 in a new environment: `pip install keysteward`.
3. Copy the config to `~/.config/keysteward/config.toml`. Copy it, do not move it: the old file stays where it is, so going back to 2.0.0 still works. If the new config is missing and the old one is there, `start` and `check` stop and tell you the path to copy to.
4. Rename any `KEY_BROKER_*` variable in your shell or scripts to its `KEYSTEWARD_*` name, and change any script that called a `key-broker-*` command to `keysteward <verb>`.
5. Run `keysteward check`, then `keysteward start`.

## Sessions: a label, a budget and a cut-off

Each agent session gets its own label in the audit line (`session=s1`), its own hourly budget and a cut-off. A session is the outermost agent program above the listed program that made the request, known by its process id and start time; nothing is issued to the agent, so there is nothing for it to steal or replay. Two optional top-level keys set the budgets, each a whole number from 1 to 6,000 that is refused outside its bounds and never clamped. With both absent the broker admits and refuses exactly as before and only adds the label.

```toml
session_max_per_hour = 400        # each agent session, proxied calls and reads together
no_session_max_per_hour = 200     # callers with no agent ancestor (your own terminal, other jobs)

[sanctioned.my-batcher]
path = "/usr/local/bin/my-batcher"
services = ["alpha"]
max_per_hour = 100                # this program's own pool, for callers with no agent ancestor
```

A budget counts the calls a session had admitted in the trailing hour, and only a call every other limit also admitted. A cap is a ceiling for one session and reserves nothing for any other. `max_per_hour` is refused on an agent program's entry. A session keeps access until its root process ends or you cut it off; there is no term. `keysteward status` prints one line per session and pool, and `keysteward cut-session s1` cuts one off. This is containment and attribution for a runaway or confused agent, not a wall against a hostile program running as you: such a program can leave its session and land in the pool for callers with no session, with a smaller budget. These keys are read on macOS and Linux and are refused on Windows. A config that sets them is refused by a release without session grants, so remove them before going back to one. Every audit and grant line is also written to unified logging on macOS and to the system journal on Linux where it is present, so a session that edits the log file still leaves a copy; `platform log: none` is printed where there is no such log.

## Commands

| Command | What it does |
| --- | --- |
| `keysteward start` | Start the daemon in the background and wait for the first status beat. Run it yourself, in a plain terminal. |
| `keysteward stop` | Stop the daemon the pid file names, after checking it is the same process. |
| `keysteward status` | Report whether the daemon is alive and inside its cap. Safe to run anywhere; it never prints a key. |
| `keysteward add SERVICE` | Add one key to the config: `--for PROGRAM` (repeat for more), then `--hand-out` or `--host HOST --header NAME` for a proxy service. It edits the file in place, checks the result with the start-time loader before writing, keeps three previous copies and prints the lines it adds. With `--restart` it then runs `stop` and `start`, so you approve one password manager prompt. `keysteward add --undo` puts the previous config back. Run it yourself, in a plain terminal; see [the quickstart](docs/quickstart.md). |
| `keysteward cut-session LABEL` | Cut one agent session off, by the label `status` shows (`s1`, `detached` or `overflow`). Run it yourself, in a plain terminal. It only adds a cut; nothing lifts one, and a restart keeps a cut for as long as the session's process lives. |
| `keysteward get NAME` | Print one secret to a pipe, for a listed program. |
| `keysteward request` | Ask the daemon to make the call for a proxy service: `keysteward request SERVICE METHOD PATH [--header NAME:VALUE]...`, with the body on standard input; it prints the answer header line, then the body, and exits 0 when the daemon answered, whatever the upstream status, and exits with a code from 10 to 15 on a failure; see [the contract](docs/contract.md). |

`keysteward` is the only command installed, and the verb is always its first argument. `keysteward request --mode SERVICE` prints `proxy` or `get` for that service, read from the config alone, and talks to no daemon. The files and variables carry the project name (`keysteward.sock`, the `keysteward` folders, the `KEYSTEWARD_*` variables). `keysteward check` validates the config offline and prints the paths in force and where each came from.

## Exit codes and the contract

The `get` and `request` commands exit with a code from 10 to 15 on a failure, and every error line they print is frozen within one contract version. A caller can ask for one JSON line on stderr with `--error-format json`, and `keysteward --contract-version` prints the contract version. See [the contract](docs/contract.md) for the full table of codes and lines.

Two small example adapters, an HTTP endpoint and an exec wrapper, live in `examples/` in the repository. They are not part of the package and claim no protection; see [the adapters note](docs/adapters.md).

## Linux launcher: what ships and how to check it

The Linux wheels (x86_64 and aarch64) carry one small native file, `keysteward/_native/ks-launch`, built from `native/ks-launch.c` (under 220 lines, static, no library). The pure wheel and the source distribution carry none. `start` prints the launcher's path and SHA-256 before the approval; compare it with the `ks-launch-<arch>.sha256` file attached to the release.

The release builds the launcher twice per architecture on separate runners, from one container image pinned by digest, and fails unless the two files are identical. That shows the build is deterministic for that toolchain. It does not show that a different compiler gives the same bytes. To rebuild it yourself on the same toolchain:

```sh
docker run --rm --platform linux/amd64 -v "$PWD/native:/n:ro" -v "$PWD:/out" \
  gcc@sha256:1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818 \
  sh /n/build.sh /out/ks-launch
sha256sum ks-launch
```

Use `--platform linux/arm64` for the aarch64 file. The broker checks the launcher's place, owner and digest at start; it does not verify a signature. The launcher's protection against a same-user process rests on Yama `ptrace_scope` 2 (threat model, R-L1).

## Reproducing a release file

Every release file (the pure wheel, the source distribution and both Linux wheels) is byte for byte reproducible, so the SHA-256 of a released file is one anyone can rebuild and compare. The release files are also rebuilt by `rebuild-check.yml` from the tag, on a fresh runner, with the launcher built in the same pinned image. All of them carry the one fixed time in the `SOURCE_DATE_EPOCH` file at the repository root, sorted members, no owner and the modes 0644 and 0755; the time is a constant, not a commit time, because the release is built from a history whose commit times differ from yours. To rebuild the pure wheel and the source distribution at a release tag:

```sh
python -m pip install 'build==1.2.2'
PIP_CONSTRAINT="$PWD/constraints-dev.txt" python tools/build_dist.py --outdir dist
sha256sum dist/*
```

The bytes also depend on the setuptools release (`constraints-dev.txt` pins it, and `PIP_CONSTRAINT` hands that pin to the isolated build) and on the zlib the Python interpreter uses. A different zlib can compress the same content to different bytes; the release uses CPython 3.12 from the hosted runners. A Linux wheel also needs the launcher built on the pinned toolchain above, then `tools/build_linux_wheel.py`.

## Verify a release

GitHub build provenance is attested for every file of this release (the four distribution files, the SBOM and the two launcher digest files) by a job in the release workflow, and the release workflow asks PyPI for a PEP 740 publish attestation for each distribution file it publishes. Three checks, each with what it proves and what it does not:

```sh
gh attestation verify <file> --repo ildan-ai/keysteward
```

This proves the file was produced by a workflow run in the repository `ildan-ai/keysteward`. It does not prove that the workflow was free of a malicious change.

The registry's integrity endpoint serves the publish attestation of a file: `https://pypi.org/integrity/keysteward/<version>/<file>/provenance`. The publisher it names should be the repository `ildan-ai/keysteward`, the workflow `release.yml` and the environment `pypi`.

`rebuild-check.yml` rebuilds the pure wheel, the source distribution and the Linux wheels from the tag on a fresh runner, downloads the files the registry serves and the files the GitHub release serves, and fails on any SHA-256 that differs, naming the file and the three digests. Independent here means independent of the release run: another workflow file, another run, another runner, nothing shared with the release job, compared against what the registry and the release serve. It is not independent of GitHub, of the repository's source, of the pinned build image or of the toolchain, so a compromise of any of those reproduces the same bytes. No third-party rebuild has been done. A rebuild by someone else, with the commands in the section above, is the stronger check, and this page will say when one exists. To compare a rebuilt file with a released file:

```sh
sha256sum dist/<file>
```

and read the digest next to the digest of the released file.

## Windows

Windows serves nobody in this release. On Windows a process can read the memory of any other process running as the same user, so the daemon never hands a key to a client. A service under its own account holds the keys, checks each client by impersonating it, and makes the upstream call for the client: once it serves, a listed program will call `keysteward.client.request(service, method, path, headers, body)` and get the status, the headers and the body. `keysteward get` exits 15 and says so. In this release every client verb that talks to the service refuses on Windows (`keysteward.client.request` and the `start`, `stop`, `status` and `request` commands), before any pipe is opened, and `keysteward service install` refuses and says why, so no service is created and nothing on Windows serves a client. A later release will serve once the layer has been measured on a real machine; see [the measurements](docs/windows-measurements.md) and [the threat model](docs/threat-model.md).

## Safe by default

- `start` and `stop` refuse to run inside a recognised agent session by the environment markers (`CLAUDECODE` and `OPENCODE`; `start` also refuses on any names you add with `agent_env_markers`, and `stop` reads only the two built-in names) and by two checks read from the kernel: an ancestor whose program path has a component named `claude` or `opencode`, or equals an `agent_programs` entry, is refused with `why=agent-ancestor`; a chain the kernel will not read is refused with `why=unreadable`; a run whose standard input is not a terminal, or whose `/dev/tty` cannot be opened, is refused with `why=no-terminal`. These stop the honest agent and the careless launch. They do not stop a program that allocates its own pseudo-terminal, is re-parented to the init process, is started by an already running terminal application, or runs a copied agent binary.
- `start` prints the listed programs and their paths before it asks for the approval, so you read what you are about to trust.
- A listed Python tool counts only when it runs isolated (`-I`, or `-E -s -P` together) under a trusted interpreter. On macOS that is an exact path you list in the optional `interpreters` config key (default: none), or an install under the system folders; an unlisted venv is refused. The python.org installer sets its interpreter files to root:admin and group-writable, and on macOS a file with exactly that owner and group is accepted. On a Mac shared by several admin accounts that do not trust each other, any admin can swap that interpreter without a password prompt and draw your keys when a sanctioned tool next runs; admins can already do this through `sudo`, so the loss is the prompt and its audit trail. The strict alternatives are `sudo chmod -R g-w /Library/Frameworks/Python.framework`, Homebrew's Python, or a listed user-owned interpreter. On Linux the native launcher always starts the interpreter with `-I`. See the [quickstart](docs/quickstart.md).
- The config is closed-schema TOML, owned by you, with every parent folder checked. A field that is not listed is refused.
- A rehearsal mode serves throwaway values and reads nothing from the password manager. It is for tests and says so at start.

## Documents

- [Quickstart](docs/quickstart.md)
- [Client contract](docs/contract.md)
- [Example adapters](docs/adapters.md)
- [Threat model](docs/threat-model.md)
- [Windows measurements](docs/windows-measurements.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](LICENSE). Contributions are accepted under the Developer Certificate of Origin; see [CONTRIBUTING.md](CONTRIBUTING.md).
