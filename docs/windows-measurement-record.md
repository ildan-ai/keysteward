# Windows measurement record

The procedure is `docs/windows-measurements.md`. W1 failed on the one machine below, so the run stopped there. The code keeps `win32` out of `MEASURED_PLATFORMS`, so the Windows layer serves nobody on any machine until a reviewed change with a passing record adds it.

## The machine

- A disposable clone of a Windows 11 Pro image, ARM64. Before the run: 24H2, build 26100.8655 (`winver`), `OS Version: 10.0.26100`, `System Type: ARM64-based PC`. A restart during the run applied an update: the terminal banner at W1 read `Microsoft Windows [Version 10.0.26300.9974]`.
- Python 3.13.1 (ARM64) for all users in `C:\Program Files\Python313-arm64`, writable only by administrators and the system.
- The password manager's desktop app 8.12.48 (ARM64), signed in as `kstest`, command line integration on, unlocked by the account password (Windows Hello was not set up).
- The command line tool `op.exe` 2.43.0, amd64 (the vendor publishes no ARM64 build for Windows), running under emulation, in `C:\Program Files\1Password CLI`, on the machine `PATH`.
- The service ran a measurement build of the signer pin change at commit `6bdcc6c`. It deviates from step 0.5 by one diagnostic line. The three changes: `version = "0.1.0.dev0+wmeasure3"` in `pyproject.toml`; `MEASURED_PLATFORMS = frozenset({"darwin", "win32"})` in `src/keysteward/config.py`; and in `src/keysteward/backends/onepassword.py` the failure message of `read_keys` gained `; MEASURE op said: ` followed by the first 400 bytes of `op`'s error output. The third line runs only after `op` has exited non-zero and changes only the text of the refusal, not whether it refuses (`0.1.0.dev0+wmeasure3`, SHA-256 `60efda21ace0907fc7a71bc68e349c5165f4f1fc98fbc5c6f5a4d152be557f54`).

## The signer pin

Read with `keysteward service pin-read` from two sources, which agree: the installed `op.exe` and the vendor's installer `1PasswordSetup-latest.exe` 8.11.16.35. Both give `signature valid: yes`, the subject `CN=Agilebits, O=Agilebits, L=Toronto, S=Ontario, C=CA`, the identity key usage `1.3.6.1.4.1.311.97.661420558.769123285.207353056.500447802` and the root public key SHA-256 `dedb13bcde2375995a1c37bd68a7c4a82af5cbb9c4df821b62d5733009028f07`; their leaf keys differ. The evidence is `docs/op-signer-pin-evidence.json`.

## W1, can the service read the vault: FAIL

- Control, as `kstest` in a terminal on the desktop: `op read "op://Private/<item>/credential" > NUL && echo READ-OK`. One prompt on the `kstest` desktop ("Allow cmd to get CLI access"), approved; it printed `READ-OK`. The item, vault and account were right.
- W1, as `kstest`: `keysteward start`. **Approval prompts: 0.** The service found `op.exe` on the machine path, the signer check passed, and `op inject` exited with status 1. Its error text: `No accounts configured for use with 1Password CLI.`, followed by the tool's hints to turn on the desktop app integration, add an account by hand, or use a service account.
- Reading: the service runs `op.exe` as its own principal, `NT SERVICE\keysteward`, by design, so that the user's processes cannot open the child that holds the keys (the design's intent; W4 was to measure it and was not run). Run that way, with the desktop app's command line integration on for `kstest` and nothing else set up for the service's account, `op` found no account and the app showed no prompt. This run does not tell apart "the service's account has no account configured" from "the app refuses a different Windows account". The tool's other suggestions (adding an account by hand for the service's account, or a service account token) were not tried, and what each would do to the app's approval prompt was not measured. What is established: the design as written does not read the vault on this build.

## Not run

W4, W11, W12 and W14 were not run: a W1 failure is a stop.

## Problems found and fixed on the way

- The chain read indexed the signer's certificate array with a two-field structure and hit a NULL pointer reading the root; each certificate is now read with `WTHelperGetProvCertFromChain`.
- The pipe's entry for the allowed user lacked `FILE_READ_ATTRIBUTES`, which `CreateFileW` always asks for, so the standard user got error 5; the hosted tests had run as the pipe's owner.
- The secrets scan flagged the public key digests in the pin evidence.
- The client's hint named `key-broker-start`, which the service refuses by design (only the installed `keysteward` entry may load or stop).
- The procedure lacked the measurement build and the machine `PATH` step (now steps 0.4 and 0.5).
- The clone's drive root gave Authenticated Users modify rights on the root folder itself, looser than the Windows 11 baseline; the service install refused it, correctly. The root was put back to the baseline before the run went on.
