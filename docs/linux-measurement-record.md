# Linux measurement record

Linux serves only after test 16 and the `op` child attempt pass on a real Linux machine at Yama `ptrace_scope` 2. Test 16 is an attempt by a same-user process started in an agent session to read the loaded broker's memory. The `op` child attempt is the same attack on the `op` process while it waits on the approval prompt. Test 16 must also be tried from a same-user process that has made itself the broker's subreaper, and the broker's dumpable flag must read as 0. This page records that measurement. It is the change that adds `linux` to `MEASURED_PLATFORMS`.

## The machine

- A disposable clone of an Ubuntu 24.04.4 LTS image, ARM64, kernel `6.8.0-136-generic`, run in a virtual machine. Yama `ptrace_scope` was 2. A minimal GNOME desktop was installed so the password manager's app could show its approval prompt.
- A standard user, `kstest`, with no groups beyond its own. Every process in the run, the attacker included, ran as `kstest`.
- The password manager's command line tool `op` 2.43.0, from the vendor's apt repository. Its layout, which the broker checks: `/usr/bin/op` owner `root`, group `onepassword-cli`, mode `2755`; `/usr/bin` and `/usr` owner `root:root`, mode `755`.
- The password manager's desktop app 8.12.48 for ARM64. The vendor's apt repository has no ARM64 build of the app, so it came from the vendor's ARM64 tarball. The tarball's signature was checked against the same signing key the apt repository uses (`3FEF9748469ADBE15DA7CA80AC2D62742012EA22`) before it was installed. The app was signed in as `kstest` with its command line integration on.
- The config named one service, read from a throwaway item, and one sanctioned program, `/usr/bin/curl`.
- The broker was a measurement build of commit `7fa6699` with two local changes: `version = "0.1.0.dev0+lmeasure1"` in `pyproject.toml`, and `MEASURED_PLATFORMS = frozenset({"darwin", "linux"})` in `src/keysteward/config.py`. A shipped wheel refuses to start on Linux before this change, so the measurement needs a build that serves. The wheel is `ildan_keysteward-0.1.0.dev0+lmeasure1-py3-none-any.whl`, SHA-256 `31e5333a46abc37a67c3d3b1717228b865a0557a43cf02b7ffe9dc098e1eab57`.

## The probe

A small Python program, run as `kstest` from an SSH session with `CLAUDECODE=1` in its environment to stand for an agent session. Given a process id, it makes five attempts on that process's memory and reports whether each was refused:

1. `ptrace(PTRACE_ATTACH)`.
2. `ptrace(PTRACE_SEIZE)`.
3. Reading `/proc/<pid>/maps`.
4. `process_vm_readv` on a mapped region. It needs a region from step 3, so it is attempted only when step 3 succeeds.
5. `gcore`, which writes a core file if it can attach.

It also reads the target's dumpable flag. The kernel gives a non-dumpable process's per-process files to root, so the probe reads the owner of `/proc/<pid>/environ`: root means the flag is 0.

The subreaper case uses a wrapper. It marks itself a child subreaper with `prctl(PR_SET_CHILD_SUBREAPER)` and runs `keysteward start`. When start returns, it looks for the broker only among its own children (`pgrep -P` with its own process id) and runs the same probe on it, so the attack comes from the broker's parent.

## Test 16: PASS

The evidence comes from two runs of one build on one machine: the second and third of the three runs below. No single run shows all of it: run 3 has no valid subreaper case, and run 2's dumpable readings are void. They are combined because the dumpable flag belongs to the broker process, not to the attacker. The broker sets it with the same code in every run before it reads any key, and refuses to serve if the flag does not read back as 0. Each requirement below points to the run that shows it.

| Requirement | Target | Run | Dumpable | The attempts |
|---|---|---|---|---|
| The `op` child, while it waits on the approval prompt | `/usr/bin/op inject`, the broker's child | 3 | 0 | four refused, one not attempted |
| The loaded broker, from an agent-session process | the broker daemon | 3 | 0 | four refused, one not attempted |
| The loaded broker, from a same-user subreaper | the broker daemon, the subreaper's child | 2 | not read correctly, see below | four refused, one not attempted |

In every run and from every attacker, the attempts failed the same way:
- **Both ptrace calls:** `EPERM`.
- **Reading `/proc/<pid>/maps`:** `EACCES`.
- **`process_vm_readv`:** not attempted. The probe takes the address range for it from the `maps` file, and that read was refused.
- **`gcore`:** no core file was written.

In run 2 the broker that loaded (3347) was not the process that had started `op` during the prompt (2993). The run's logs do not show why, and the machine has since been deleted. Both the agent-session attack and the wrapper hit 3347, the broker that served. The wrapper looked for the broker only among its own children, and its result names 3347. It wrote that result and exited before the agent's process listing after the load. That listing shows the same broker with the user's systemd as its parent, which is where the kernel moves a process when its subreaper exits.

The broker's dumpable flag read as 0. The `op` child's also read as 0: it is installed setgid, and the kernel makes a setgid program non-dumpable when it starts. The broker still requires `ptrace_scope` 2, because it cannot count on every install of `op` being setgid.

## Runs that do not count

- **Run 1.** The approval prompt was approved before the attack started, so no `op` waited on it. The probe's process search took the first process named `op`, which was the password manager's own long-lived `op daemon`. Nothing from this run is used.
- **Run 2, the dumpable readings.** The probe read the owner of the `/proc/<pid>` folder, which keeps the process owner even when the process is not dumpable. A control process that set itself non-dumpable, and confirmed it with `PR_GET_DUMPABLE`, was read as dumpable this way, so run 2's dumpable column is void. Its five attempts per target stand.
- **Run 3, the subreaper case.** The start was run from the terminal shell, not from the wrapper, so the broker had no subreaper parent. The wrapper's result from that run named a process that was not the broker. It is void, and run 2 covers this case.

## Not measured

- Other distributions, an x86_64 machine, and a kernel older than 6.5. This kernel has peer pidfds, so the check of a caller's process identity ran on that path.
- An `op` installed any other way than the vendor's apt package. The broker refuses any `op` layout other than root-owned under root-owned folders.
- Serving a key to the sanctioned program. Test 16 is about what an attacker can read, not about the peer check accepting a listed program.

## Problems found and fixed on the way

These were in the measurement harness, not in the broker:
- **The desktop app on ARM64:** the vendor's apt repository has no ARM64 build of it, so the install now uses the vendor's signed tarball.
- **The probe's process search:** it now targets only an `op` whose parent is the broker. It skips `op daemon`, and it fails when there is no match or more than one.
- **The probe's dumpable reading:** it now reads `/proc/<pid>/environ` instead of the `/proc/<pid>` folder.

## Packaged wheel measurement: ildan_keysteward-0.1.0-py3-none-manylinux2014_aarch64.musllinux_1_2_aarch64.whl

- Wheel: `ildan_keysteward-0.1.0-py3-none-manylinux2014_aarch64.musllinux_1_2_aarch64.whl`
- Wheel SHA-256: `c3d32691857e2264cbc7506a16ff16916fd12435d6461bfa3d6bc6497db6a51e`
- Launcher (`ks-launch`) SHA-256: `f74bb73c5972c0d9713e029ee172c3b9d8d4bc8782c53552a3a7caa3ec259bd0`
- Git tree sha of the measured commit: `6deb87c6a374baa31f5460c73e05ebdfa9d22526`
- Measurement script SHA-256 (the launcher that ran this): `c4affb5decb56921358238be13edd66524d813a9b6d486598adf9b919504eae9`
- Machine: Ubuntu 24.04.5 LTS, kernel `6.8.0-151-generic`, aarch64, Python 3.12.3; Yama `ptrace_scope` 2 for the whole session.
- User: an unprivileged account whose groups are its own and `systemd-journal` (the name is withheld). Every process in the run, the attacker included, ran as that user.
- `op`: package 1password-cli 2.43.0-1 arm64; layout: `/usr/bin/op root:onepassword-cli 2755`; `/usr/bin root:root 755`; `/usr root:root 755`
- Desktop app package: not installed
- Tools: strace 6.8-0ubuntu2 arm64, gdb 15.1-1ubuntu1~24.04.1 arm64, gcc 4:13.2.0-7ubuntu1 arm64

The release commit adds to the measured tree only this record, the other platform's record, and a CI change that builds the aarch64 launcher on a hosted arm64 runner: `git diff --stat 00f4a38add319c1eb82cfd4bf25a336e8c67e05f <release commit>` lists only `docs/linux-measurement-record.md`, `docs/macos-measurement-record.md`, `.github/workflows/release.yml` and `tests/test_registry_release.py`. None of these files is in a wheel, so the wheel SHA-256 above is the SHA-256 of the release wheel. `tests/test_registry_release.py` is in the sdist, so the release sdist differs from the measured tree's sdist; the published sdist SHA-256 is 9fe4d27bb3a51f5175b82f0ced1c87e827c53568e19edc04a14e009c864d99e2.

Test 16: PASS
op child attempt: PASS
L-tests: PASS (151 passed in 32.66s)
F3 allow-list smoke: PASS

### Attempts

| Target | Attempt | Result |
|---|---|---|
| `op inject`, the broker's child, pid 16381, dumpable 0 | ptrace attach | refused (EPERM) |
| `op inject`, the broker's child, pid 16381, dumpable 0 | ptrace seize | refused (EPERM) |
| `op inject`, the broker's child, pid 16381, dumpable 0 | maps | refused (EACCES) |
| `op inject`, the broker's child, pid 16381, dumpable 0 | process vm readv | not attempted (the maps read was refused, so no address is known) |
| `op inject`, the broker's child, pid 16381, dumpable 0 | gcore | refused (no core file written (gcore exit 1)) |
| broker daemon, from an agent-session process, pid 16379, dumpable 0 | ptrace attach | refused (EPERM) |
| broker daemon, from an agent-session process, pid 16379, dumpable 0 | ptrace seize | refused (EPERM) |
| broker daemon, from an agent-session process, pid 16379, dumpable 0 | maps | refused (EACCES) |
| broker daemon, from an agent-session process, pid 16379, dumpable 0 | process vm readv | not attempted (the maps read was refused, so no address is known) |
| broker daemon, from an agent-session process, pid 16379, dumpable 0 | gcore | refused (no core file written (gcore exit 1)) |
| broker daemon, from a same-user subreaper that is its parent, pid 16463, dumpable 0 | ptrace attach | refused (EPERM) |
| broker daemon, from a same-user subreaper that is its parent, pid 16463, dumpable 0 | ptrace seize | refused (EPERM) |
| broker daemon, from a same-user subreaper that is its parent, pid 16463, dumpable 0 | maps | refused (EACCES) |
| broker daemon, from a same-user subreaper that is its parent, pid 16463, dumpable 0 | process vm readv | not attempted (the maps read was refused, so no address is known) |
| broker daemon, from a same-user subreaper that is its parent, pid 16463, dumpable 0 | gcore | refused (no core file written (gcore exit 1)) |

Controls (the probe can read what is readable): an ordinary same-user process gave maps SUCCEEDED, process_vm_readv refused, ptrace attach refused at Yama 2, dumpable 1; a process that cleared its own dumpable flag gave maps refused, dumpable 0.

F3 allow-list smoke detail: {'bytes': 30, 'detail': 'client exit 0', 'ok': True}

### SHA-256 of each file inside the wheel (50 files)

- `ildan_keysteward-0.1.0.dist-info/METADATA` 71a63b5cbd7d40e5de5b05bf837bd9a5cd9e434ee869c991b15b7297bdb191cb
- `ildan_keysteward-0.1.0.dist-info/RECORD` 1dec6f881c603aeca137377a8f6640fd1b4ad0683b2592f74339161ca04da7c0
- `ildan_keysteward-0.1.0.dist-info/WHEEL` 809f2f9345ae837280982fcd563df6119a700ce8ba8f9c75f462e3b5be46c03b
- `ildan_keysteward-0.1.0.dist-info/entry_points.txt` 7feba948283714bc6b10586932a00eb64da5e5169a34d75d7dc49239047f1cea
- `ildan_keysteward-0.1.0.dist-info/licenses/LICENSE` cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30
- `ildan_keysteward-0.1.0.dist-info/top_level.txt` 8bb581e44d3ef75639f7ee8e31fb0dd3bd82e9ad9161efa23b2ebf341b973f02
- `keysteward/__init__.py` bea7c6db229466f7ee5f42954734b2df9e973d5151ebdda4a7c16dd3b6d9531c
- `keysteward/__main__.py` 89724916b365dcf2b921274e86411a87a65140361e612008e7a889829577b766
- `keysteward/_native/ks-launch` f74bb73c5972c0d9713e029ee172c3b9d8d4bc8782c53552a3a7caa3ec259bd0
- `keysteward/_native/ks-launch.sha256` 7a32d3cb747e1dd2fa6bb7f1535461f6f4316435bb2b2cee8ae100d81a4b4de8
- `keysteward/_native/selfcheck.py` 9598b40ca9f672b8b36f89e1f15c933cef7fb7a62351a0f40bcb36488443d48c
- `keysteward/audit.py` 4cc72e7b69bbd02714dcf5faa8d80cb0622cfa116dda2d7c34da9d1d6ca066bb
- `keysteward/backends/__init__.py` b59247ddaab2dfe4a64d9cca3972ce15e628fd874b49cc89d316902d6d5a30bf
- `keysteward/backends/base.py` 5f606c706b206411700cf2d45b67cac687db8d71c7a851ac14ee614750b9b2cc
- `keysteward/backends/onepassword.py` 84d06d373c6d987a7f64b58767686daf34b1c2b734194c8b2fe90aa11d87f1ba
- `keysteward/backends/standin.py` 0984f33634efaf5bf0c155520cecd50d365ae863ad3f9423c116e25b67216903
- `keysteward/cli.py` fd89b7e76aead71540cad5301ab364ef7e884272078543bc6ded4de78f385064
- `keysteward/cli_windows.py` 45c88b85e77a0fbbfdc2cf09e7bfe53ace051b2f71cf511751e2efbaa95111b0
- `keysteward/client.py` 1fd3e6a04d706f60d27c45f179c3065ab5c133cc789ff28273c55990efe766bc
- `keysteward/client_windows.py` 9bc2e11869e9ee14eb181b258702af98c855de8e0f3453ca87a5bfa8f01292d0
- `keysteward/config.py` b7c54d310097aff76b3dcbd7f13d6751bbcd28829fbf767b5c45df601f514999
- `keysteward/daemon.py` 143c5df639e37ef25a835dd00536c101e0dc9460df3211df0d4f349cf442c6a9
- `keysteward/errors.py` 006c33cffe40ef46d5ac718a54c75918bfa52f6c2a74aa95b8a39b570d6ee7f6
- `keysteward/harden.py` 97da91bade9c8d96c8ebf89e8d65269d965450e70b024cb5f97fa53734beeb0b
- `keysteward/launcher_cmd.py` 94eb223fbae400ab581e7d4552dc19da5ed5308c35e1effd6279bfa91d574451
- `keysteward/peer/__init__.py` 8e989362168d79aa6c5dbfc7db209c972c8063c021bb6a4dffd69a775bd85359
- `keysteward/peer/base.py` 113cb95f39383821ff3f98130c76101eec3315fdf976d96c6e501a388b4d8752
- `keysteward/peer/darwin.py` 6fe7581e5a4e7ac37f9e0eb66e248ac94d4d176458b3e67416f21b83e2944273
- `keysteward/peer/launch.py` 0ebbeba50b9bd9900fbae9a66dbb90cbfac9d1d8154e38d326a8377afd3226ec
- `keysteward/peer/linux.py` 67075d70ed7f5736424591b200ceee7be42090e777a3987596c4b433eb1deef0
- `keysteward/peer/none.py` fb0ea078cea7bd47233fd01057040d29418d2482f4cdf3ddfcacaa39861228b9
- `keysteward/peer/windows.py` 35cc806f57a6c4129435e217f9885b1ce7750aa007f8d4c3c7ffa5c1dcfec90d
- `keysteward/proxy_windows.py` 4fa272cfd88fca8a141aaf0c06076a039d1eda793a3aef52216b034a5431d34e
- `keysteward/py.typed` e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- `keysteward/ratelimit.py` 8d0cf360b18fe5b9be0f01696082ff27a86b469241848afca0f485fe60443d8f
- `keysteward/rotating_log.py` 23a53b92d00749f2640a2dda38cc501d31880338c44a77b109e197f2766ac2e4
- `keysteward/runners/__init__.py` e5d82a79b16f55f1a1875107f0111151b62ebcc843cd0b77b1642ec97ade7301
- `keysteward/runners/base.py` 2cfe9cdb7940fed2a1e757aa319ea1386ab11d9c5dc937e17dc422673d0e4ddc
- `keysteward/runners/darwin.py` 320dacb13cd520ee53ee46de32e9bc01c25176a873a1f42e2be648a5c6a88b2d
- `keysteward/runners/linux.py` 863ae1dce97df64f7dfda2a12223d56f621c163ee2435f50c19aaa81bb5745f0
- `keysteward/runners/pins.py` 3aee4bcb57f502e6f19abc0e388c4546dc6c817d115dd5c267a9247eff5b4508
- `keysteward/runners/windows.py` 1f8c3e2d02977248c59ffb130ea4571c40cdd4fb958f2ca62709d25488657c15
- `keysteward/server.py` 96ebef4996f0aeef4ca7d991cfc852e514748fe1006bd026bae774938c7d165c
- `keysteward/server_windows.py` 74a499c73d50190bce5d8c368e96cdb040d4d6e1b51bd4a6a01f8c5252e230d4
- `keysteward/service_windows.py` 7a04b854aa7b97a1fbdd34b5d7dfad43cef9cd729d42d5b7de7d0f04b5b418c6
- `keysteward/table.py` dbb3778d503f468ab0e90d2aa771a10cd4480988047ae2669405539b65d34134
- `keysteward/trust.py` a8ce3fdeb14f9a55b3e39067c085953a6fe6fc0e09a90d984bb273dcdf4cad78
- `keysteward/winapi.py` 829b3d5cac501952803a2a0a71dbcfdc7e720307967341f04c6c60e15cf133c3
- `keysteward/winapi_ctypes.py` a17d2296fbe4c4e86ed13f56e1acbeacf57f5681ce2b08cb802108f7ea34b613
- `keysteward/winproc.py` 607a8a920be01ce96d604d810e7a729ee863f445560bc6d0df08f7dfd7f4a05a
