# Decisions

One short record per decision. Numbers are never reused. An accepted record
is not edited; a later record supersedes it.

Status values:

- `Accepted`: we stated this.
- `Proposed`: a recommendation not yet confirmed by us.
- `Superseded by NNNN`.

| # | Decision | Status |
|---|---|---|
| [0001](0001-rust.md) | Product code is written in Rust | Accepted |
| [0002](0002-libtelio-from-source.md) | Use Nord's libtelio as the tunnel core, built from source | Accepted |
| [0003](0003-windows-first-platform-interfaces.md) | Windows first, with platform code behind interfaces | Accepted |
| [0004](0004-front-ends.md) | Cross-platform command line plus a native menu per OS; no map | Accepted in part |
| [0005](0005-secrets-in-os-store.md) | Secrets live in the OS store; the access token is not kept | Accepted in part |
| [0006](0006-experiments-separate.md) | Experiments are isolated from product code | Accepted |
| [0007](0007-diagnostics-not-telemetry.md) | Dev-only diagnostics behind a compile-time feature; no telemetry | Proposed |
| [0008](0008-fail-closed-defaults.md) | Fail-closed defaults for protection settings | Accepted |
| [0009](0009-dns-choices.md) | DNS is the user's choice, kept inside the tunnel, with no resolver of our own | Superseded by 0013 |
| [0010](0010-before-login.md) | What the machine does before login is the user's choice among three named modes | Proposed |
| [0011](0011-dependency-updates.md) | New crate versions wait 14 days, unless they fix something, and then the difference is read | Proposed |
| [0012](0012-name-broadcasts.md) | What Windows calls out to the local network (LLMNR, mDNS, NetBIOS) never enters the tunnel | Accepted, not implemented |
| [0013](0013-resolver-of-our-own.md) | A resolver of our own, in a program of its own: HTTP/3 promoted off the hot path, strict, with statistics | Accepted, not implemented |
| [0014](0014-crypto-per-build.md) | One cryptography library per build: Windows' CNG in the default, aws-lc in the opt-in | Accepted, not implemented |
| [0015](0015-local-names.md) | Local names are answered on the local network, and never enter the tunnel | Accepted, not implemented |
| [0016](0016-single-file-setup.md) | Setup is one file: it carries the other programs, packed by Windows' own LZMS in one block | Accepted, not implemented |
| [0017](0017-kill-switch-is-asked-for.md) | The kill switch is off until it is turned on | Accepted |

## Template

```
# NNNN: Title

Status: Proposed | Accepted | Superseded by NNNN
Date: YYYY-MM-DD

## Context
## Decision
## Consequences
```
