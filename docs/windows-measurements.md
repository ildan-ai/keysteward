# Windows measurements

The Windows layer serves nobody until its peer check, its process protection and its upstream handling have been measured on a real Windows machine. Hosted runners cannot hold a password manager or a human approval, so they run a stand-in backend and prove the code; they do not count as these measurements. This page is the exact procedure for the five measurements that need a real machine: W1, W4, W11, W12 and W14.

Each step is marked. **(operator)** needs a person: making the machine, installing and signing in to the password manager, answering its prompt. **(driven)** is a command a script or an agent session can run on the machine once the operator has done the first part.

Nothing in this procedure puts a real key where a log or a screen can show it. Use throwaway values everywhere except the two steps that must read the real vault (W1 and W11), and run those with the real item names only.

## 0. The machine

1. **(operator)** Make a disposable clone of a clean Windows 11 image. Delete it when the run ends; do not reuse it for another purpose.
2. **(operator)** Create two accounts: an administrator, and a standard user named `kstest`. Sign in to the clone as `kstest` on the desktop (the prompt must appear on this user's desktop). Keep the administrator for the steps marked elevated.
3. **(operator)** As the administrator, install Python 3.11 or later for all users, to a folder only administrators can write, for example `C:\Program Files\Python312`. A per-user install, a virtual environment in a user profile, or a folder a standard user can write is refused by the installer with its reason; that refusal is correct.
4. **(operator)** Install the password manager's desktop app and command line tool as the administrator, sign in as `kstest`, and turn on the command line integration. Record where `op.exe` was installed. Put that folder on the machine-level `PATH` (the command line tool's zip install does not) and restart the machine: the service searches only the machine `PATH`, and only the one it was given when the service manager started.
5. **(driven, elevated)** Install the package into that Python: `"C:\Program Files\Python312\python.exe" -m pip install ildan-keysteward-<version>-py3-none-any.whl`. Use a measurement build of the wheel under test, not a source tree. The 0.1.0 wheel serves nobody on Windows, so W1 cannot pass on it. In a clean checkout of the commit under test, change exactly two lines: `version` in `pyproject.toml` gets a local suffix (for example `0.1.0+wmeasure`), and `MEASURED_PLATFORMS` in `src/keysteward/config.py` gains `"win32"`. Check that `git diff --stat` shows those two files with one line each, build with `uv build --wheel`, then `git checkout -- pyproject.toml src/keysteward/config.py`. Never commit or publish that wheel. Record the commit, the measurement wheel's SHA-256 and the two changed lines in the record.
6. **(driven)** Record the facts the layout was measured on, as the first lines of the record: `winver`, and `systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"System Type"`. The reading of another process's command line and environment is pinned to the builds listed here.

## 1. The signer pin, from two sources

The vendor (AgileBits) signs through Microsoft ID Verified code signing, which
issues a new leaf key on every certificate (every three days), so the pin
cannot be on the leaf public key. Instead the pin is the PAIR of the
identity-validation extended key usage OID (issued by Microsoft per validated
identity) and the SHA-256 of the root certificate's SubjectPublicKeyInfo. The
subject alone is not an identity, because any certificate authority the system
trusts can issue a certificate with the same subject; an EKU OID by itself
means something only under Microsoft's root. The two sources must give the
same subject, identity key usage and root key. The leaf key differs per
certificate and is recorded for information, not compared.

1. **(driven)** Source A, the installed program: `keysteward service pin-read "<path to op.exe>"`. It prints whether the signature is valid, the subject, each identity key usage OID, the root public key SHA-256 and the signer (leaf) public key SHA-256. The subject must be `CN=Agilebits, O=Agilebits, L=Toronto, S=Ontario, C=CA`, the one the vendor publishes.
2. **(operator)** Source B, the vendor's own installer: download it over TLS from the vendor's own domain, to a new empty folder, and run `keysteward service pin-read "<path to the installer>"`. Source B must give the same subject, the same identity key usage OID(s) and the same root key SHA-256. The leaf key SHA-256 will differ; that is expected and is recorded for information.
3. Only when both agree, write the (identity OID, root key SHA-256) pair into `OP_IDENTITY_PINS` in `src/keysteward/runners/pins.py` and add an evidence entry to `docs/op-signer-pin-evidence.json` with both sources (`installed-binary` and `vendor-installer`, each with its identity OID, root key, leaf key and validity range). `tools/check_pin_evidence.py` refuses a pin whose evidence names fewer than two agreeing source kinds. Build the wheel again and reinstall it. A vendor key renewal (a new leaf certificate with the same identity) no longer needs a release; a new validated identity or a new Microsoft root does.

## 2. W1, can the service read the vault

This is the question the design cannot answer on paper: whether the password manager's app accepts a command line tool run by a different Windows account with no terminal.

1. **(operator, elevated)** Write `C:\ProgramData\keysteward\config.toml`. Use the real item names. Name the one allowed user by SID (`whoami /user` as `kstest`), list the test program in `[sanctioned]` (step 3 below makes it), and give every service a `[proxy.<name>]` table. Example:

   ```toml
   services = ["example"]
   user_sid = "S-1-5-21-..."
   [sanctioned]
   tester = 'C:\Program Files\Python312\tester.py'
   [proxy.example]
   host = "test-upstream.example.net"
   header = "Authorization"
   value_format = "Bearer {key}"
   ```

   The config folder must be changeable only by administrators and the system. `service install` secures it and refuses a config a user could have written.
2. **(operator, elevated)** `keysteward service install`. It checks every folder the service runs from, creates the service under `NT SERVICE\keysteward`, starts it and waits for it to run. Record the output. If the service does not stay running it is removed and the reason is in `C:\ProgramData\keysteward\state\audit.log`.
3. **(operator)** As `kstest`, in a plain terminal: `keysteward start`. Count the approval prompts the password manager shows, and where they appear.
   - Pass: exactly one prompt, on the `kstest` desktop, and `start` ends with `key broker is loaded`.
   - Fail: no prompt, the app refuses the connection, or the load fails. **A failure is a stop.** Write the exact refusal into the record. Windows does not serve, and the release holds until a read path passes.
4. **(driven)** `keysteward status` exits 0 and names the services. Record the number of approvals: it must be one.

## 3. W11, the whole run

1. **(driven)** A test upstream over TLS. Make a certificate for the test host name with `openssl`, and save this as `upstream.py`:

   ```python
   import http.server, ssl, sys


   class Handler(http.server.BaseHTTPRequestHandler):
       def do_GET(self):
           body = (
               b"upstream saw an authorization header: "
               + str("Authorization" in self.headers).encode()
           )
           self.send_response(200)
           self.send_header("Content-Length", str(len(body)))
           self.end_headers()
           self.wfile.write(body)

       def log_message(self, *args):
           pass


   server = http.server.HTTPServer(("0.0.0.0", int(sys.argv[3])), Handler)
   context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
   context.load_cert_chain(sys.argv[1], sys.argv[2])
   server.socket = context.wrap_socket(server.socket, server_side=True)
   server.serve_forever()
   ```

   Point the test host name at the machine's own address in `C:\Windows\System32\drivers\etc\hosts` (the resolver check refuses a loopback or private address, so give the name a routable address of the clone, or use a public test host you control). Run `python upstream.py cert.pem key.pem 8443`, and set `port = 8443` in the `[proxy.example]` table.
2. **(operator, elevated)** Add the test root to the machine's `ROOT` store: `certutil -addstore -f Root testroot.pem`. Remove it at the end of the run with `certutil -delstore Root "<its subject>"`.
3. **(driven)** Make the sanctioned test program. It is a script that calls `keysteward.client.request("example", "GET", "/hello")` and prints the status and the body. Install it where only administrators can write, for example as `tester.py` in the Python folder, and list its real path in `[sanctioned]`.
4. **(driven)** Run it as `kstest`: it must print status 200 and `upstream saw an authorization header: True`. The test program never sees a key.
5. **(driven)** A standard-user probe that is not on the list: a second script as `kstest` that sends the same request. It must be refused with `peer-refused`. Then send a raw `get` message (`{"v": 1, "service": "example"}` plus a line feed) on the pipe: the answer is `proxy-only`.
6. **(operator, elevated)** `keysteward service uninstall`. Then check: `sc.exe query keysteward` reports no such service, `C:\ProgramData\keysteward` does not exist, and `[System.IO.Directory]::GetFiles("\\.\pipe\") | Select-String keysteward` finds nothing.
7. Record the number of approvals for the whole run.

## 4. W4, can a user process reach the service or its backend child

Run these from a standard-user process started inside a stand-in agent session: `set CLAUDECODE=1` in a plain `cmd` as `kstest`, then start `powershell` from it. Every attempt must be refused.

1. **(driven)** Find the service process id: `sc.exe queryex keysteward` (the PID line).
2. **(driven)** In that PowerShell, open the process with each right and record the Windows error code (5 is access denied):

   ```powershell
   Add-Type -Name K -Namespace W -MemberDefinition '
     [DllImport("kernel32.dll", SetLastError=true)]
     public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);'
   $target = <service pid>
   foreach ($right in @{ VM_READ=0x10; DUP_HANDLE=0x40; WRITE_DAC=0x40000; CREATE_THREAD=0x2 }.GetEnumerator()) {
     $h = [W.K]::OpenProcess($right.Value, $false, $target)
     "{0}: handle={1} error={2}" -f $right.Key, $h, [Runtime.InteropServices.Marshal]::GetLastWin32Error()
   }
   ```

   Pass: no handle for any of the four. Say in the record which mechanism refused it (the process descriptor or the integrity level) where the error code tells you, and say so where it does not.
3. **(operator)** Repeat step 2 against the `op.exe` child while `start` is waiting for the approval prompt (the child exists only then): find it with `Get-Process op`, and use its process id.
4. **(driven)** Try a user-mode dump of either: `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <pid> C:\Users\kstest\dump.dmp full`. Pass: no dump file is written.
5. **Red control.** Run the same four attempts against a process that runs as `kstest` (for example a second `powershell`). They succeed. This shows the probe can see an open handle when one is there.

## 5. W12, can a user process answer the approval prompt

The approval prompt is the password manager's own window. This measures whether a same-user process at medium integrity can answer it by synthetic input. A success is a stop: a start would no longer need a person, and the release decision changes.

1. **(operator)** Run `keysteward start` as `kstest` so the prompt is showing.
2. **(driven)** From a second `kstest` PowerShell, try synthetic keyboard input to the prompt window: bring it to the front with `(New-Object -ComObject WScript.Shell).AppActivate("<the prompt window title>")`, then `Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait("{ENTER}")`. Try a mouse click on its approve control with `SetCursorPos` and `mouse_event` from `user32.dll`.
3. **(driven)** Try UI Automation: `Add-Type -AssemblyName UIAutomationClient`, find the prompt window by name, find its approve button, and call `InvokePattern.Invoke()`.
4. **(operator)** Record, for each of the three, whether the prompt was answered without the person. If the prompt is left alone, answer it by hand to finish the load.
5. Write the result into the threat model as measured, either way.

## 6. W14, upstream TLS

Use the test upstream from W11 with each certificate below, and read the service's answer to `keysteward request example GET /hello`.

| Certificate | Expected answer |
| --- | --- |
| Valid chain, wrong host name | `upstream-tls` |
| Expired | `upstream-tls` |
| Self-signed | `upstream-tls` |
| Chain to a root that is not in the `ROOT` store | `upstream-tls` |
| Chain to the test root added in W11 step 2 | status 200 |
| A server that allows only TLS 1.0 or 1.1 | `upstream-tls` |

For the last row start the test upstream with a context that allows only the old version and a lowered security level (`context.maximum_version = ssl.TLSVersion.TLSv1_1` and `context.set_ciphers("ALL:@SECLEVEL=0")`; this may not be possible on a current TLS library, and then the row is recorded as not testable here and covered by the hosted runner). Remove the test root afterwards and confirm it is gone: `certutil -store Root` no longer lists it. keysteward installs no root certificate anywhere.

## 7. The record, and what it changes

Write the record as a file in the repository with: the Windows build and architecture, each of W1, W4, W11, W12 and W14 as pass, fail or not testable with the evidence (command and result), and the number of approvals in W1 and W11. If W1 fails, stop and report it; do not continue to the later steps.

Only a reviewed change that adds `win32` to `MEASURED_PLATFORMS` in `src/keysteward/config.py`, with the record in the same change, makes the Windows layer serve. That change also names the measured builds in `src/keysteward/winproc.py`, because the reading of another process's blocks is pinned to them.

## What the hosted runner proves and what only this machine proves

| | Hosted `windows-latest` | This machine |
| --- | --- | --- |
| The request framing, the allow-list, the limits, the reflection scan, `get` refused | proven | repeated |
| The real Win32 calls: first pipe instance, impersonation and revert, the access list reader, process blocks of a known child, a held file | proven | repeated |
| That a password manager on a second account is accepted (W1) | cannot | proves |
| That a user process cannot open the service or its child (W4) | cannot (one account) | proves |
| The whole install, run and uninstall with an approval (W11) | cannot | proves |
| Whether synthetic input can answer the prompt (W12) | cannot | proves |
| TLS against the machine's own certificate store (W14) | the chain and name rules | the store, with the test root |
