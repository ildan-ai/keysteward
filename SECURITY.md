# Security policy

keysteward is a security control: it holds secrets in memory and decides who may read them. Please report problems privately.

## Known limit on macOS

On macOS the list of programs helps prevent accidental use. It is not a barrier against software running under your account: such software can get itself counted as a listed program. For a proxy service the reply does not carry the raw key, but that software can still make any call a listed program is allowed to make, within the service's limits. For a service in `get_services` it can obtain the key itself. Once a key has been handed out, the service cannot control how it is used. This is a stated limit, not an undisclosed defect. See [the threat model](docs/threat-model.md).

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Two channels are accepted:

1. A GitHub private security advisory (preferred): https://github.com/ildan-ai/keysteward/security/advisories/new
2. Email `security@ildan.ai` with `[keysteward-security]` in the subject line.

Include the affected module and file, steps to reproduce or a proof of concept, your view of the impact, and whether you have told anyone else.

## Response timeline

- Acknowledgment: 7 calendar days.
- Triage and first assessment: 14 calendar days.
- Fix or compensating control for a high-severity report: 90 calendar days. Lower severity may take longer; the acknowledgment states a target date.

These are the commitments of a small team and not legal guarantees.

## Disclosure

Coordinated disclosure. When a fix lands, the reporter and the maintainers agree a disclosure date, by default the day the patched release ships. The reporter is credited unless they ask otherwise. A CVE is requested through the GitHub advisory flow for a confirmed high-severity report.

## Supported versions

| Version | Status |
| --- | --- |
| 0.1.x | Supported (current) |

This is a pre-1.0 project. Only the current minor line receives security fixes.

## In scope

- Any path by which a process that is not on the allow-list obtains a value, or by which a value reaches a log, a status file, an audit line, an error message or an output.
- A defect in the peer check: a caller judged as a listed program when it is not (on Linux, or from another user account), or an injection variable or interpreter flag that is not refused.
- A defect in the trusted-path walk, the config reader, the socket handling or the start, stop and status commands that lets another process interfere with the daemon or send a signal to a process that is not the daemon.
- A way to make the daemon start inside an agent session, or to read the backend without the approval.
- Supply-chain defects in the release process or the package metadata, including any runtime dependency.

## Out of scope

- A hostile process running as the same user that can already rewrite a listed program. See [the threat model](docs/threat-model.md), R1.
- On macOS, software running under your account getting itself counted as a listed program. See the known limit above.
- Reading the daemon's memory as an administrator or from the kernel.
- A listed program that leaks a value it was given.
- Denial of service by a process that is already allowed to connect, beyond the documented limits.
