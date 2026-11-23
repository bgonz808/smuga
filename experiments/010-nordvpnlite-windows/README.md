# 010: what stops nordvpnlite's own source compiling on Windows?

Status: run on 2026-11-23. **Very little: 63 lines changed in 7 files, and
it builds and starts.** What it cannot do yet is set up the network.

## Question

`experiments/005` stopped at a Unix-only dependency before the compiler
reached `nordvpnlite`'s own code. Once those dependencies are gated out,
what does the compiler report, and how much must change?

## Inputs

- `third_party/libtelio` at commit `daa0e4963006b749f17b90abefcce10fe00ddbc6`,
  in a scratch git worktree (`third_party/libtelio-exp010`, branch
  `smuga-exp-010`). The main clone is untouched.
- Toolchain and environment as in `experiments/005-windows-build`.

## Method

```bash
cd third_party/libtelio && git worktree add ../libtelio-exp010 -b smuga-exp-010
cd ../libtelio-exp010
# pass 1: move nix, daemonize and signal-hook-tokio under cfg(unix)
cargo check --locked --offline -p nordvpnlite --target x86_64-pc-windows-msvc
# pass 2: add do-nothing Windows stand-ins, then
cargo build --locked --offline --release -p nordvpnlite --target x86_64-pc-windows-msvc
```

The patch is Nord's GPL-3.0 code with our edits, so it is kept untracked at
`out/raw/windows-stubs.patch`, like the rest of `third_party`.

## Result

**Pass 1: 15 errors, all in four small areas.** None in `interface.rs` or
`core_api.rs`.

| Area | Files | Errors | Windows stand-in used |
|---|---|---|---|
| File permission bits (`mode`, `set_mode`) | `auth.rs`, `config.rs` | 4 | Do nothing |
| Unix socket for the command channel | `comms.rs` | 3 | A named pipe, through the same `interprocess` crate |
| Signals (`SIGHUP`, `SIGTERM`, ...) | `daemon.rs` | 6 | A source that never fires |
| Forking into the background | `main.rs`, `daemon.rs` | 2 | Skipped |

**Pass 2: it compiles, links and runs.**

- `nordvpnlite.exe`: 7,156,736 bytes, release build in 4 min 29 s.
  It is a throwaway and is not kept.
- `nordvpnlite.exe --help` lists all commands.
- `nordvpnlite.exe countries` fetched and printed Nord's country list.
- Diff: 7 files, 63 insertions, 10 deletions.

## What still does not work, by design of the stand-ins

| Gap | Why it matters | Where the real work is |
|---|---|---|
| Network setup | `interface.rs` shells out to `ip`, `uci`, `nft`, `networksetup`. It compiles, but none exist on Windows. A `Manual` provider exists that leaves setup to the caller | Address, routes, DNS and IPv6 through Windows APIs, as `experiments/007` already does for address and route |
| File protection | The token and config files get no access control at all | ACLs or DPAPI, per decision 0005 |
| Command channel security | The named pipe has default security | A pipe ACL, so only permitted users can give commands |
| Background service | No fork, no signals: `start` runs in the foreground and can only be killed | A Windows service with stop and reload control |
| Kill switch | Whatever `nordvpnlite` does on Linux is in its `nft` and `uci` calls, which do not exist on Windows. Not examined further | `experiments/008` |

Not tried: `start`, `login`, or any command that talks to the daemon. Tests
were not compiled or run.

## What follows

Porting `nordvpnlite` is a realistic base for the Windows service: its API
client, config, auth flow and command channel work on Windows almost as
they are. The port is the five rows above, not a rewrite.

## Caveats

- The stand-ins make it compile; they make nothing safe. This binary must
  not be used with a real token.
- Building on a fork means carrying a patch against Nord's tree. Whether to
  fork, vendor the files, or upstream the `cfg` gates is undecided.
