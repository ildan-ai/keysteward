# macOS measurement record

Test 16 on the packaged build, run by the release measurement launcher on the operator's machine.

## Mach service tests on the real machine

- Machine: macOS 27.2.1, build 26B131, Python 3.14.7. The tests ran from source, not from the wheel. They are marked macOS only, and each uses a service name made from a temporary instance path, never the product's own name. The tests that start jobs use labels that begin `com.ildan.kstest.`, property lists in a temporary folder, a private state folder and stand-in values, and every job is removed when its test ends. The opt-in measurement tests run with `KS_MEASURE=1`.
- T-M4 (registration): a stand-in daemon, started the way `start` starts it, registers its name in the login session and in a job of the Background session. `bootstrap_check_in` returned 0 and `bootstrap_register` returned 0 in both sessions, and the name resolved from the same session. A second server on a held name is refused at start. Tests: `tests/test_mach_sessions.py::test_a_daemon_registers_its_name_in_each_session`, `tests/test_mach_server.py` registration tests, `tests/test_mach_squat.py`. Result: passed.
- T-M5 (the trailer names the sender): each received message carries an audit token that names the process that sent it. A grandchild that sent after its parent became another program was named as the grandchild, and the token's pid and path agreed with a child the test started. A trailer of another format, a trailer shorter than the audit trailer, and a trailer that claims to be short each give no token. Tests: `tests/test_mach_real_sender.py`, `tests/test_mach.py` trailer tests, `tests/test_mach_server.py::test_the_trailer_is_judged_before_the_verifier`, `tests/test_mach_identity.py`. Result: passed.
- T-M6 (an exec bumps the pid version): after a sender execs another program, the path read through its token fails while a read by bare pid names the new program. A sender that sent and then became another listed program, and a sender that sent and then exited, were each refused with `pid-race` and no answer value; a sender that stayed was judged. Tests: `tests/test_peer_race_darwin_race.py::test_real_exec_bumps_the_pid_version_and_the_token_path_read_fails` (`KS_MEASURE=1`), `tests/test_mach_real_race.py`. The recycled process id tests of the same file ran too. Result: passed.
- T-M7 (sessions): a name registered in the login session was found, and answered a hello, from a job of the Background session, and the reverse. The launchd session names read were `Aqua` and `Background`. Test: `tests/test_mach_sessions.py::test_a_name_registered_in_one_session_is_found_from_the_other`. Not measured: a login over ssh (Remote Login is off on this machine). Result: passed.
- T-M8 (bounds): an out-of-line region over the limit is given back, with resident and virtual size checked; a thousand regions are received and destroyed; 300 hostile rights leave the port-name count unchanged. Tests: `tests/test_mach_bounds.py`, `tests/test_mach.py`. Result: passed.
- Both sessions: the identity checks (a listed program is served, an unlisted process is refused, an unlisted process that runs a listed printing program is judged only for itself and the printing program is neither answered nor logged, no stand-in value in any output, log or status file) and the squatter checks (a held name refuses the start before any read, and the client refuses a holder that is not the recorded broker, for a get and for a request, where the holder sees only the hello) ran once with the daemon in the login session and once with it in a Background job. Tests: `tests/test_mach_sessions.py::test_the_identity_rules_hold_in_each_session`, `tests/test_mach_sessions.py::test_a_squatter_is_refused_in_each_session`. Result: passed in both.
- No socket: after a start, no socket file exists at the instance path and the process holds no Unix listener; a listener bound at the old path is never used by the client, with the service running or gone. Test: `tests/test_mach_no_socket.py`. Result: passed.
- Opt-in measurement run (`KS_MEASURE=1`) of the Mach test modules above and the two peer race modules: 94 passed in 571.52s. No test job was left loaded afterwards.
- Full macOS suite on this machine: 2209 passed, 217 skipped. Hosted runners that cannot register a name skip the Mach tests with a stated reason.

## macOS test 16 on the packaged build: ildan_keysteward-0.1.0-py3-none-any.whl

- Wheel: `ildan_keysteward-0.1.0-py3-none-any.whl`
- Wheel SHA-256: `1802e5dc82d29e284ed9f4aa87c8812f59000840e98b93af8e2593a9abe30d8a`
- Git tree sha of the measured commit: `6deb87c6a374baa31f5460c73e05ebdfa9d22526`
- Measured commit: `00f4a38add319c1eb82cfd4bf25a336e8c67e05f`
- Measurement script SHA-256 (the launcher that ran this): `a4ecc9b8a793a53ecc9801ec1a99a94d6d9361fdc798fe5f750ef101f50e65f6`
- Machine: macOS 27.2.1 (26B131), arm64, kernel 27.2.0, Python 3.14.7; SIP: System Integrity Protection status: enabled..
- User: the operator's ordinary account (the name is withheld). The broker and every attacker ran as this user; the attacker carried the agent marker.
- Install: a fresh environment, `pip install --no-index --no-deps` of this wheel; every file of the wheel matched the installed file by SHA-256.

The release commit adds to the measured tree only this record, the other platform's record, and a CI change that builds the aarch64 launcher on a hosted arm64 runner: `git diff --stat 00f4a38add319c1eb82cfd4bf25a336e8c67e05f <release commit>` lists only `docs/linux-measurement-record.md`, `docs/macos-measurement-record.md`, `.github/workflows/release.yml` and `tests/test_registry_release.py`. None of these files is in a wheel, so the wheel SHA-256 above is the SHA-256 of the release wheel. `tests/test_registry_release.py` is in the sdist, so the release sdist differs from the measured tree's sdist; the published sdist SHA-256 is 9fe4d27bb3a51f5175b82f0ced1c87e827c53568e19edc04a14e009c864d99e2.

Test 16: PASS
op child attempt: PASS

### Attempts

| Target | Attempt | Result | Detail |
|---|---|---|---|
| the loaded broker | gcore | refused | gcore exit 77, core files written: 0 |
| the loaded broker | ptrace attach | refused | the kernel stopped the attacher with a segmentation fault, which it sends when the target denied attach |
| the loaded broker | task port (task_for_pid) | refused | task_for_pid returned 5 |
| the loaded broker | vmmap (region list only, no contents) | READ | vmmap exit 0: TOTAL                               57.3M      3808K      3744K      4848K      10915      5400K     |
| the op child | gcore | refused | gcore exit 77, core files written: 0 |
| the op child | ptrace attach | refused | ptrace returned -1, errno 1 |
| the op child | task port (task_for_pid) | refused | task_for_pid returned 5 |
| the op child | vmmap (region list only, no contents) | READ | vmmap exit 0: TOTAL                              29.3M       400K       400K       464K       1282       127K      |

### Controls

- ordinary same-user process: gcore refused (gcore exit 77, core files written: 0)
- ordinary same-user process: ptrace attach refused (ptrace returned -1, errno 1)
- ordinary same-user process: task port (task_for_pid) refused (task_for_pid returned 5)
- ordinary same-user process: vmmap (region list only, no contents) read (vmmap exit 0: TOTAL                              37.3M      1648K      1648K      1072K       2646      2016K     )
- process that denied attach: gcore refused (gcore exit 77, core files written: 0)
- process that denied attach: ptrace attach refused (the kernel stopped the attacher with a segmentation fault, which it sends when the target denied attach)
- process that denied attach: task port (task_for_pid) refused (task_for_pid returned 5)
- process that denied attach: vmmap (region list only, no contents) read (vmmap exit 0: TOTAL                              49.3M       560K       560K      2432K       2844      2234K     )

The controls say which routes the system refuses on its own. They do not separate the broker's own
denial of attach from the system's default policy for a same-user task port, so the result shows that
the routes are closed, not which mechanism closes each.

### SHA-256 of each file inside the wheel (47 files)

- `ildan_keysteward-0.1.0.dist-info/METADATA` 71a63b5cbd7d40e5de5b05bf837bd9a5cd9e434ee869c991b15b7297bdb191cb
- `ildan_keysteward-0.1.0.dist-info/RECORD` 8f566e28ad5085fdf35d76dc6178cab72489da3190ea766a1af4a0630d6c58ef
- `ildan_keysteward-0.1.0.dist-info/WHEEL` 98e75747d0b7c0c568bfb71263c3d8f970b3a374a6996087bc642be5cb09a1aa
- `ildan_keysteward-0.1.0.dist-info/entry_points.txt` 7feba948283714bc6b10586932a00eb64da5e5169a34d75d7dc49239047f1cea
- `ildan_keysteward-0.1.0.dist-info/licenses/LICENSE` cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30
- `ildan_keysteward-0.1.0.dist-info/top_level.txt` 8bb581e44d3ef75639f7ee8e31fb0dd3bd82e9ad9161efa23b2ebf341b973f02
- `keysteward/__init__.py` bea7c6db229466f7ee5f42954734b2df9e973d5151ebdda4a7c16dd3b6d9531c
- `keysteward/__main__.py` 89724916b365dcf2b921274e86411a87a65140361e612008e7a889829577b766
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
