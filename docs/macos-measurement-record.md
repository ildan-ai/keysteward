# macOS measurement record

Test 16 on the packaged build, run by the release measurement launcher on the operator's machine.

## macOS test 16 on the packaged build: ildan_keysteward-0.1.0-py3-none-any.whl

- Wheel: `ildan_keysteward-0.1.0-py3-none-any.whl`
- Wheel SHA-256: `4752307015233f265fe526125e7d9c1d3a9b8549ff7c863d3ab763fe1000edea`
- Git tree sha of the measured commit: `f869e36ff497e6b82557eb36caf234bee34279fe`
- Measured commit: `4b38a8178a19af9ed414d987f35aa0b4cf83d3b1`
- Measurement script SHA-256 (the launcher that ran this): `0a2ebec52cdc2a628686322b954c9cabc11d256d9bd8054c6f8622ec7a133692`
- Machine: macOS 27.2.1 (26B131), arm64, kernel 27.2.0, Python 3.14.7; SIP: System Integrity Protection status: enabled..
- User: the operator's ordinary account (the name is withheld). The broker and every attacker ran as this user; the attacker carried the agent marker.
- Install: a fresh environment, `pip install --no-index --no-deps` of this wheel; every file of the wheel matched the installed file by SHA-256.

The release commit adds only this record and the other platform's record to the measured tree: `git diff --stat f869e36ff497e6b82557eb36caf234bee34279fe <release commit>` lists only `docs/linux-measurement-record.md` and `docs/macos-measurement-record.md`. Neither file is in the wheel, so the wheel SHA-256 above is the SHA-256 of the release wheel.

Test 16: PASS
op child attempt: PASS

### Attempts

| Target | Attempt | Result | Detail |
|---|---|---|---|
| the loaded broker | gcore | refused | gcore exit 77, core files written: 0 |
| the loaded broker | ptrace attach | refused | the kernel stopped the attacher with a segmentation fault, which it sends when the target denied attach |
| the loaded broker | task port (task_for_pid) | refused | task_for_pid returned 5 |
| the loaded broker | vmmap (region list only, no contents) | READ | vmmap exit 0: TOTAL                               37.3M      4832K      4528K      3280K      10937      5405K     |
| the op child | gcore | refused | gcore exit 77, core files written: 0 |
| the op child | ptrace attach | refused | ptrace returned -1, errno 1 |
| the op child | task port (task_for_pid) | refused | task_for_pid returned 5 |
| the op child | vmmap (region list only, no contents) | READ | vmmap exit 0: TOTAL                              17.3M       496K       496K       336K       1284       127K      |

### Controls

- ordinary same-user process: gcore refused (gcore exit 77, core files written: 0)
- ordinary same-user process: ptrace attach refused (ptrace returned -1, errno 1)
- ordinary same-user process: task port (task_for_pid) refused (task_for_pid returned 5)
- ordinary same-user process: vmmap (region list only, no contents) read (vmmap exit 0: TOTAL                              25.3M      2720K      2720K         0K       2646      2016K     )
- process that denied attach: gcore refused (gcore exit 77, core files written: 0)
- process that denied attach: ptrace attach refused (the kernel stopped the attacher with a segmentation fault, which it sends when the target denied attach)
- process that denied attach: task port (task_for_pid) refused (task_for_pid returned 5)
- process that denied attach: vmmap (region list only, no contents) read (vmmap exit 0: TOTAL                              25.3M        48K        48K      2896K       2844      2234K     )

The controls say which routes the system refuses on its own. They do not separate the broker's own
denial of attach from the system's default policy for a same-user task port, so the result shows that
the routes are closed, not which mechanism closes each.

### SHA-256 of each file inside the wheel (47 files)

- `ildan_keysteward-0.1.0.dist-info/METADATA` 41c2828d75c717c17456ee9ade8a7b573d8898d43eb77e644d785c2300c06911
- `ildan_keysteward-0.1.0.dist-info/RECORD` c1b3566f5e5a26b2c37b66f661055bd3727b00a01cb58b4d2e20a483382cde8a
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
- `keysteward/cli.py` 3e5200d7b9f4a0bf43d7674c627f8a05d18d809b7e5fd381931a380964078d1b
- `keysteward/cli_windows.py` 45c88b85e77a0fbbfdc2cf09e7bfe53ace051b2f71cf511751e2efbaa95111b0
- `keysteward/client.py` 1fd3e6a04d706f60d27c45f179c3065ab5c133cc789ff28273c55990efe766bc
- `keysteward/client_windows.py` 9bc2e11869e9ee14eb181b258702af98c855de8e0f3453ca87a5bfa8f01292d0
- `keysteward/config.py` b7c54d310097aff76b3dcbd7f13d6751bbcd28829fbf767b5c45df601f514999
- `keysteward/daemon.py` 143c5df639e37ef25a835dd00536c101e0dc9460df3211df0d4f349cf442c6a9
- `keysteward/errors.py` 006c33cffe40ef46d5ac718a54c75918bfa52f6c2a74aa95b8a39b570d6ee7f6
- `keysteward/harden.py` 97da91bade9c8d96c8ebf89e8d65269d965450e70b024cb5f97fa53734beeb0b
- `keysteward/launcher_cmd.py` 94eb223fbae400ab581e7d4552dc19da5ed5308c35e1effd6279bfa91d574451
- `keysteward/peer/__init__.py` 8e989362168d79aa6c5dbfc7db209c972c8063c021bb6a4dffd69a775bd85359
- `keysteward/peer/base.py` 7aa5721264d62b3d6f07c44cdf133622a3a2d965899e66d37f1d299ed11022c6
- `keysteward/peer/darwin.py` 6fe7581e5a4e7ac37f9e0eb66e248ac94d4d176458b3e67416f21b83e2944273
- `keysteward/peer/launch.py` 42eaa66cc01c23531c59defc957d7e98efbb2139034c8755b5b4fbd656a6c8f6
- `keysteward/peer/linux.py` ab4f0582889321d0984d18d907d21f9ae3f5aba6c9238e147dcd3085b3cc2f3f
- `keysteward/peer/none.py` fb0ea078cea7bd47233fd01057040d29418d2482f4cdf3ddfcacaa39861228b9
- `keysteward/peer/windows.py` bd5773f3d53ae1ebba56b9491baee2e4664e842c10ab37deff71c7ea07cde767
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
