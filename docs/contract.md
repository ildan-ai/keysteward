# The client contract

This document describes the contract that the keysteward client offers to programs that call it. A program that depends on this contract can expect the surfaces named here to keep their meaning.

## Contract version

Contract version: 2

Within one contract version the surface is additive only. A field, a code or an exit code may be added, and none may be changed or removed. The command `keysteward --contract-version` prints the version.

Version 2 changed on purpose, with the 3.0.0 release, what version 1 held: the text of the lines the tool prints, the usage lines, and the command names (only `keysteward` is installed). It is not additive, so the version went from 1 to 2. The request protocol, the exit codes, the refusal codes, the Python API and the shape of the JSON error did not change; the golden files of the request line, the answers and the Mach framing are byte for byte the ones of version 1, and `tests/golden/contract.json` was regenerated for this version only in the lines of the client and in the removal of the fallback names. A caller that classifies a failure by its exit code or its refusal code needs no change. A caller that reads the text of a line reads the new text; the README section "Moving from 2.x" and the CHANGELOG say what each line was.

## The request protocol

The request line, the answer line and the Mach framing are pinned by byte for byte golden files in `tests/golden/contract.json` and by the tests that read that file. A change to any of those bytes is a change of the contract version, not a change within it.

## The Python API

The public Python surface is small.

- `keysteward.client.fetch(service) -> str` returns the key for the service, or raises one of the errors below.
- `keysteward.client_request.request(service, method, path, headers=None, body=b"")` returns an `Answer` with the fields `head` and `chunks`. The head is the answer header as a mapping, and the chunks are an iterator of body bytes. Reading the chunks to the end can raise `AnswerEnded`.
- `keysteward.errors` holds `ClientError`, `NotRunning`, `Refused`, `NoUsableKey`, `Unreadable`, `AnswerEnded` and `Unavailable`. Every one of them carries `.code`, which is the refusal code or `None`, and `.message`, which is the stderr line. Every one also carries `exit_code` and `kind`.

Everything else under `keysteward` is private. The names `client_request.send` and `client_request.RequestError` stay importable only for older callers; new code uses `client_request.request` and the errors from `keysteward.errors`.

## Exit codes

The `get` and `request` commands exit with these codes.

| Code | Meaning |
| --- | --- |
| 0 | The request was served. |
| 2 | A usage error, or the refusal to print a key to a terminal. |
| 10 | The broker is not running. |
| 11 | Refused, for any refusal code, including busy. |
| 12 | No usable key, that is not-loaded or expired. |
| 13 | The answer could not be read. |
| 14 | The answer ended early. |
| 15 | Not available on this platform, that is Windows. |
| 1 | Any other failure. |

The Windows service verbs, that is start, stop, status and the Windows request verb, keep their own codes in this release.

## The error lines

The error lines are frozen: the text of every stderr line does not change within a contract version. The lines below are taken from `tests/golden/contract.json`.

| Situation | Line |
| --- | --- |
| The broker is not running | `keysteward is not running; start it in a terminal with keysteward start` |
| No usable key, not-loaded | `keysteward holds no usable key (not-loaded); keysteward is not running; start it in a terminal with keysteward start` |
| No usable key, expired | `keysteward holds no usable key (expired); keysteward is not running; start it in a terminal with keysteward start` |
| Refused, unknown-service | `keysteward refused the request (unknown-service)` |
| Refused, peer-refused | `keysteward refused the request (peer-refused)` |
| Refused, rate-limited | `keysteward refused the request (rate-limited)` |
| Refused, malformed | `keysteward refused the request (malformed)` |
| Refused, busy | `keysteward refused the request (busy)` |
| An unreadable answer | `keysteward sent an unreadable answer` |
| The answer ended early | `keysteward ended the answer (<code>)` |
| A usage error of request | `usage: keysteward request <SERVICE> <METHOD> <PATH> [--header NAME:VALUE]...` |
| A terminal on stdout | `refusing to print a key to a terminal` |
| A usage error of `get` | `usage: keysteward get <SERVICE>` |

The usage text of `request` has a second line, `       keysteward request --mode <SERVICE>`.

## The refusal codes `limit` and `busy`

A request past a proxy bound is answered `limit` (a bound of the request, of the rate or of one program) or `busy` (the broker's total of proxy connections is in use), and the client exits with code 11 and prints `keysteward refused the request (limit)` or `keysteward refused the request (busy)`. A refusal for the total of connections (`busy`) or for one program's number (`limit`) is made before the request body is read. The other `limit` refusals can come later, after the body was read or while the answer streams, and then the answer ends with the code as its result.

The broker's audit line for such a request ends with `limit=<bound>`, which says which bound refused it: `broker-connections` (the total), `program-connections` (one program's number), `service-minute`, `hour`, `idle` (a vendor or a client stayed silent past the idle bound), `total-time` (the 15-minute total of one request) or `response-size`. The field holds one of these fixed words and never a value, header or body. A reader of the audit line ignores a field it does not know.

For a connection, rate or budget bound (`broker-connections`, `program-connections`, `service-minute`, `hour`, `session-hour` or `pool-hour`) the answer to a proxied request also carries that word as `reason`, and the `request` command prints it after the code: `keysteward refused the request (limit): session-hour`. The word comes from that closed list and carries no count, session label or caller name; `pool-hour` does say that the one pool shared by callers with no session is full. A release before 3.2.0 sends no `reason`, so a reader matches the code and accepts a line with or without the word. A `get` answer and its line do not change, and a time or size bound is not named in the answer.

The numbers behind `hour` and `service-minute` are 1,200 calls an hour and 60 a minute for one service unless the config sets `proxy_max_per_hour` (at most 12,000) or `proxy_max_per_minute` (at most 600), or lowers either in its `[limits]` table. A client does not assume either number. `start`, `check` and `status` print both; the setting adds nothing to the request or the refusal codes, and the contract version does not change.

## The session field and the session lines

Every audit line, proxied or hand-out, served or refused, ends with one more field, `session=<label>`, after any `limit=` or `why=`. The label is one of `s<n>` (an agent session, counted from 1 in each run of the daemon), `p<n>` (the own pool of a listed program that sets `max_per_hour`, `n` being the program's place in the config), `detached` (a caller with no agent ancestor whose chain still carries an agent marker), `none` (any other caller with no session), `overflow` (the pool every session past the 32nd shares), or `-` (no session was derived because the request was refused before the walk). The grammar is `s[0-9]{1,6}|p[0-9]{1,2}|detached|none|overflow|-`, and the label is printed from the daemon's own table, never from text a process supplied. Because the field comes last, a reader that matches `tool=<T> result=<R>` as a substring still matches; a reader must accept an unknown trailing `key=value`.

Two words join the closed lists. `limit=session-hour` (a session, `detached` or `overflow` at its hourly cap) and `limit=pool-hour` (`none` or a `p<n>` pool at its cap) refuse a call the shared limits would have admitted; a client sees the code it already knows (`limit` for a proxied call, `rate-limited` for a hand-out read) and retries them as it retries those. `why=session-cut` on a `peer-refused` answer means the operator cut that session; it is a hard refusal and is not retried.

A line of another kind records the life of a row: `grant <time> session=<label> event=<open|end|cut|full> kind=<claude|opencode|agent|-> root=<pid|->`. A reader that looks for lines beginning `audit ` does not see it. The status file gains `sessions`, a list with one object per row and pool (label, kind, the root's pid and start identity, when it was made, the calls used and the cap in the trailing hour, the services used, `cut`) and `platform_log`; a reader that does not know them ignores them. The client contract stays at version 2.

## The verb and its position

The verb is the first argument. A command line that puts an option before the verb is a usage error with exit code 2 and runs nothing. The only words allowed in that place are `--help`, `-h` and `--contract-version`, each by itself.

`keysteward` is the only command installed, and each verb is an argument of it: `keysteward get`, `keysteward request`, `keysteward start`, `keysteward stop`, `keysteward status` and `keysteward check`. A word that is not a verb is a usage error with exit code 2. Extra arguments to `start`, `stop` and `status` are a usage error.

`keysteward add` is an operator verb, like `start` and `stop`, and is not part of the tool side this contract freezes. Its exit codes (0 done, 1 refused or failed, 2 usage, 15 not available on this platform, 16 a shape it will not edit, 17 the result did not match the request, 18 the change is saved and not applied) and its lines may change in a later release without a new contract version.

On macOS and Linux `keysteward service` is not available. It prints `keysteward: service is available on Windows only` and exits with code 2, whatever follows it.

## The JSON error format

A caller can ask for one JSON line on stderr instead of the frozen text. Pass `--error-format json` immediately after the verb, before every other argument, as in `keysteward get --error-format json SERVICE` or `keysteward request --error-format json SERVICE METHOD PATH`. The option is leading only: a flag anywhere else is not read as the option, so for `get` it is a usage error, and for `request` an argument that starts with a dash is a usage error as before. Or set the variable `KEYSTEWARD_ERROR_FORMAT=json`. The output is one line of the form:

```json
{"v": 1, "error": <kind>, "code": <code or null>, "exit": <number>, "message": <the frozen line>}
```

The flag `--error-format text` beats the variable. Any other flag value is a usage error.

The kinds and their exit codes:

| Kind | Exit code |
| --- | --- |
| failed | 1 |
| not-running | 10 |
| refused | 11 |
| no-usable-key | 12 |
| unreadable | 13 |
| answer-ended | 14 |
| unavailable | 15 |
| usage | 2 |
| terminal | 2 |

The line never holds a key, a header, a query or a body.
