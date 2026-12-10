# The client contract

This document describes the contract that the keysteward client offers to programs that call it. A program that depends on this contract can expect the surfaces named here to keep their meaning.

## Contract version

Contract version: 1

Within one contract version the surface is additive only. A field, a code or an exit code may be added, and none may be changed or removed. The command `keysteward --contract-version` prints the version.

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
| The broker is not running | `key broker is not running; start it in a terminal with key-broker-start` |
| No usable key, not-loaded | `key broker holds no usable key (not-loaded); key broker is not running; start it in a terminal with key-broker-start` |
| No usable key, expired | `key broker holds no usable key (expired); key broker is not running; start it in a terminal with key-broker-start` |
| Refused, unknown-service | `key broker refused the request (unknown-service)` |
| Refused, peer-refused | `key broker refused the request (peer-refused)` |
| Refused, rate-limited | `key broker refused the request (rate-limited)` |
| Refused, malformed | `key broker refused the request (malformed)` |
| Refused, busy | `key broker refused the request (busy)` |
| An unreadable answer | `key broker sent an unreadable answer` |
| The answer ended early | `key broker ended the answer (<code>)` |
| A usage error of request | `usage: key-broker-request <SERVICE> <METHOD> <PATH> [--header NAME:VALUE]...` |
| A terminal on stdout | `refusing to print a key to a terminal` |
| A usage error of `get` | `usage: key-broker-get <SERVICE>` |

The usage text has a second line, `       key-broker-request --mode <SERVICE>`, and the usage text names `keysteward get` or `keysteward request` when it is called by the verb.

## The refusal codes `limit` and `busy`

A request past a proxy bound is answered `limit` (a bound of the request, of the rate or of one program) or `busy` (the broker's total of proxy connections is in use), and the client exits with code 11 and prints `key broker refused the request (limit)` or `key broker refused the request (busy)`. A refusal for the total of connections (`busy`) or for one program's number (`limit`) is made before the request body is read. The other `limit` refusals can come later, after the body was read or while the answer streams, and then the answer ends with the code as its result.

The broker's audit line for such a request ends with `limit=<bound>`, which says which bound refused it: `broker-connections` (the total), `program-connections` (one program's number), `service-minute`, `hour`, `idle` (a vendor or a client stayed silent past the idle bound), `total-time` (the 15-minute total of one request) or `response-size`. The field holds one of these fixed words and never a value, header or body. It is in the audit line only; the client lines above do not change, and a reader of the audit line ignores a field it does not know.

## The verb and its position

The verb is the first argument. A command line that puts an option before the verb is a usage error with exit code 2 and runs nothing. The only words allowed in that place are `--help`, `-h` and `--contract-version`, each by itself.

The five stable names (`key-broker-get`, `key-broker-request`, `key-broker-start`, `key-broker-stop` and `key-broker-status`) run the same code as the verbs they name. On macOS and Linux, on every path except `--help` and `-h`, an alias and its verb print the same standard output and standard error and exit with the same code, except that the program name in a usage line is the one the caller typed. Extra arguments to `start`, `stop` and `status` are a usage error in both forms.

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
