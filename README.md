# keysteward

[![CI](https://github.com/ildan-ai/keysteward/actions/workflows/ci.yml/badge.svg)](https://github.com/ildan-ai/keysteward/actions/workflows/ci.yml) [![PyPI version](https://img.shields.io/pypi/v/ildan-keysteward)](https://pypi.org/project/ildan-keysteward/) [![Python versions](https://img.shields.io/pypi/pyversions/ildan-keysteward)](https://pypi.org/project/ildan-keysteward/) [![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](./LICENSE)

Docs: [PyPI](https://pypi.org/project/ildan-keysteward/) | [Quickstart](./docs/quickstart.md) | [Threat model](./docs/threat-model.md) | [CHANGELOG](./CHANGELOG.md) | [Security](./SECURITY.md) | [Contributing](./CONTRIBUTING.md)

keysteward is a small local daemon that holds named secrets in memory and hands each one only to a program you listed. It reads the secrets from your password manager once, after one human approval, keeps them in process memory only, and stops itself at an hour cap. The first backend is 1Password.

Status: 0.1.0, the first release. macOS and Linux serve. Windows does not serve in this release. The Linux layer was measured on a real Ubuntu 24.04 machine (`docs/linux-measurement-record.md`). It needs Yama `ptrace_scope` 2 and an `op` that is root-owned under root-owned folders, as 1Password's Ubuntu package installs it; a machine that does not match is refused with its reason. On Linux every listed program, a native executable included, is matched only when it was started through a small native launcher (a Python tool names it on its first line, a native program is run as `ks-launch /path/to/program`; see the quickstart); a pure wheel has no launcher and serves nobody on Linux.

## Why it exists

Command line tools that call model APIs, cloud APIs or other services want an API key. The usual answers all leave the key somewhere a stray process can read it: a dotfile, a shell export, a project `.env`, a config the tool wrote for itself.

keysteward keeps the key in one process and answers a one-line request on a private Unix socket. The key is never on disk. It asks the operating system who is calling, and it answers only a process whose program is on your list. When the cap passes, or the daemon is stopped, the keys are overwritten and nothing can read them until you start it again.

## What it is, and what it is not

It is:

- A local daemon, started by you, in a plain terminal, with one approval prompt from your password manager.
- A peer check on every request: the kernel names the calling process, and the caller or an ancestor within a fixed depth must run a program on your list, by its real path, owned by you and writable by no one else.
- Fail closed: no listed tool, a changed file, an interpreter flag that runs other code, or an injection variable in the environment means no key.
- Zero runtime dependencies. It uses only the Python standard library.

It is not:

- A password manager, a secrets store, a network proxy or a replacement for your operating system's keychain.
- Isolation from a hostile process running as your own user. A process that can rewrite a listed tool, or that you let run as you with enough rights, can ask for what that tool can ask for. See [the threat model](docs/threat-model.md).
- A way to give a key to a person at a terminal. The client refuses to print a key to a terminal.

## How it differs from nearby tools

A password manager's own command line asks you to approve each use and hands the value to whoever invoked it. An SSH agent holds one kind of key and checks who connects only loosely. A credential-injecting gateway sits on the network path and rewrites requests. keysteward is none of these: it holds many named values, identifies the local caller by the operating system, and returns the value to a listed program. The combination is what is new here: a program allow-list judged by real path, refusal of interpreter flags and injection variables, peer identity from the kernel, verification of the backend program as the running process on macOS or as a root-owned file on Linux, and refusal to start inside an agent session. No claim is made that this is the first or the only such tool.

These are the closest public projects found, described as a snapshot from reading their public pages; no claim of first or only is made, since the combination in the paragraph above is the point.

| Project | What it does | How this tool differs |
| --- | --- | --- |
| [sefko](https://github.com/nklmilojevic/sefko) | Keeps tokens in locked memory and serves aliases to same-user callers, checking the user ID only. | keysteward checks the calling program by real path against an allow-list and verifies the backend program. |
| [secretd](https://github.com/cslauritsen/secretd) | Linux broker that checks peer credentials and an executable-path ACL, asks for approval on every use, and keeps its own encrypted store. | keysteward also runs on macOS, reads from your existing password manager, and does not ask for approval on each use. |
| [secret-broker](https://github.com/hadilq/secret-broker) | Linux-first broker that runs allowlisted commands under per-profile users and never returns values. | keysteward returns the value to a listed program, authorizes by executable path, and uses a password manager as the backend. |
| [agpass](https://github.com/AndrianBdn/agpass) | macOS tool that scopes secrets per repo and agent session and checks the agent's signature. | keysteward allow-lists the tool that asks, and keeps no store of its own. |
| [keychain-auth](https://github.com/The-17/keychain-auth) | Checks the calling binary against a policy in front of the OS keychain. | keysteward uses a password manager backend and also refuses interpreter flags, injection variables and starting inside an agent session. |
| [secret-gate](https://github.com/johnuopini/secret-gate) | Daemon that asks a human to approve each use over chat and needs a 1Password Connect server. | keysteward needs no server and no per-use approval, and checks the caller. |
| [op-cache](https://github.com/PatrickTulskie/op-cache) | Caches 1Password reads to cut repeated prompts, socket protected by file permissions. | keysteward identifies the caller, so a same-user process that is not listed cannot read. |
| [1Password op run and shell plugins](https://developer.1password.com/docs/cli/shell-plugins) | Inject secrets into a child process environment. | Environment variables can be read by other same-user processes, and there is no caller allow-list. |

## Install

```sh
pip install ildan-keysteward
```

Python 3.11 or later. The distribution is `ildan-keysteward`; the command is `keysteward`. See [the quickstart](docs/quickstart.md) for a config and a first run.

## Commands

| Command | What it does |
| --- | --- |
| `keysteward start` | Start the daemon in the background and wait for the first status beat. Run it yourself, in a plain terminal. |
| `keysteward stop` | Stop the daemon the pid file names, after checking it is the same process. |
| `keysteward status` | Report whether the daemon is alive and inside its cap. Safe to run anywhere; it never prints a key. |
| `keysteward get NAME` | Print one secret to a pipe, for a listed program. |

Four older names run the same code with the same output and exit codes (only `--help` differs: it prints one usage line), so existing installs keep working: `key-broker-start`, `key-broker-stop`, `key-broker-status` and `key-broker-get`. The interface names (`broker.sock`, the `key-broker` folders, the `KEY_BROKER_*` variables) predate the project name and stay as they are for the 0.1 line.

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

Every release file (the pure wheel, the source distribution and both Linux wheels) is byte for byte reproducible, so the SHA-256 of a released file is one anyone can rebuild and compare. All of them carry the one fixed time in the `SOURCE_DATE_EPOCH` file at the repository root, sorted members, no owner and the modes 0644 and 0755; the time is a constant, not a commit time, because the release is built from a history whose commit times differ from yours. To rebuild the pure wheel and the source distribution at a release tag:

```sh
python -m pip install 'build==1.2.2'
PIP_CONSTRAINT="$PWD/constraints-dev.txt" python tools/build_dist.py --outdir dist
sha256sum dist/*
```

The bytes also depend on the setuptools release (`constraints-dev.txt` pins it, and `PIP_CONSTRAINT` hands that pin to the isolated build) and on the zlib the Python interpreter uses. A different zlib can compress the same content to different bytes; the release uses CPython 3.12 from the hosted runners. A Linux wheel also needs the launcher built on the pinned toolchain above, then `tools/build_linux_wheel.py`.

## Windows

On Windows a process can read the memory of any other process running as the same user, so the daemon never hands a key to a client. A service under its own account holds the keys, checks each client by impersonating it, and makes the upstream call for the client: once it serves, a listed program will call `keysteward.client.request(service, method, path, headers, body)` and get the status, the headers and the body. `keysteward get` exits 1 and says so. In this release every client verb that talks to the service refuses on Windows (`keysteward.client.request` and the `start`, `stop`, `status` and `request` commands), before any pipe is opened, and `keysteward service install` refuses and says why, so no service is created and nothing on Windows serves a client. A later release will serve once the layer has been measured on a real machine; see [the measurements](docs/windows-measurements.md) and [the threat model](docs/threat-model.md).

## Safe by default

- `start` and `stop` refuse to run inside a recognised agent session (`CLAUDECODE` and `OPENCODE`). `start` also refuses on any names you add with `agent_env_markers`; `stop` reads only the two built-in names.
- `start` prints the listed programs and their paths before it asks for the approval, so you read what you are about to trust.
- A listed Python tool counts only when it runs isolated (`-I`, or `-E -s -P` together) under a trusted interpreter. On macOS that is an exact path you list in the optional `interpreters` config key (default: none), or an install under the system folders; an unlisted venv is refused. The python.org installer sets its interpreter files to root:admin and group-writable, and on macOS a file with exactly that owner and group is accepted. On a Mac shared by several admin accounts that do not trust each other, any admin can swap that interpreter without a password prompt and draw your keys when a sanctioned tool next runs; admins can already do this through `sudo`, so the loss is the prompt and its audit trail. The strict alternatives are `sudo chmod -R g-w /Library/Frameworks/Python.framework`, Homebrew's Python, or a listed user-owned interpreter. On Linux the native launcher always starts the interpreter with `-I`. See the [quickstart](docs/quickstart.md).
- The config is closed-schema TOML, owned by you, with every parent folder checked. A field that is not listed is refused.
- A rehearsal mode serves throwaway values and reads nothing from the password manager. It is for tests and says so at start.

## Documents

- [Quickstart](docs/quickstart.md)
- [Threat model](docs/threat-model.md)
- [Windows measurements](docs/windows-measurements.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](LICENSE). Contributions are accepted under the Developer Certificate of Origin; see [CONTRIBUTING.md](CONTRIBUTING.md).
