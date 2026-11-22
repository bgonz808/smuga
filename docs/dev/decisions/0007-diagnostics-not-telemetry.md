# 0007: Dev-only diagnostics behind a compile-time feature; no telemetry

Status: Proposed
Date: 2026-11-22

## Context

Developing a tunnel client needs visibility: handshake timing, reconnect
causes, memory counters. The official app's answer is an analytics library
compiled into every build. The owner asked whether debug telemetry could
exist for development without being compiled into regular releases.

`libtelio` already works this way. Its analytics sits behind a Cargo feature
(`moose`) and only starts if the host application calls `enable_lana`;
`nordvpnlite` does not. Its workspace also compiles trace-level logging out
of release builds (`release_max_level_debug`).

## Decision

Three separate things, with three different rules:

| Thing | In release builds | Leaves the machine |
|---|---|---|
| Logs: what the service did, at capped levels, with user data redacted | Yes | Never |
| Dev diagnostics: timings, counters, protocol traces | No. Behind a Cargo feature, `dev-diagnostics`, off by default | Never |
| Telemetry: anything sent to a server automatically | Not in any build | Not applicable |

Enforcement:

- Enabling `dev-diagnostics` in a build without debug assertions is a compile
  error, so a release cannot carry it by accident.
- The release script checks the resolved feature set and scans the finished
  binary for the diagnostics module's marker strings.
- We never call `enable_lana` and never build `libtelio` with `moose`.

For problems on a user's machine, a `smuga diagnose` command writes a local
bundle the user can read and choose to send. That is the only path by which
diagnostic data leaves, and it is manual.

## Consequences

- Diagnostics code is absent from release binaries, not merely switched off,
  so it adds no attack surface and its absence can be verified.
- A problem seen only in a release build cannot be investigated with dev
  diagnostics; logs and the manual bundle have to be enough.
- Two build configurations must both be kept compiling.
