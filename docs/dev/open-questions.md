# Open questions

Undecided items, roughly in the order they block work. When one is settled
it moves to a decision record and is deleted from here.

## Blocking the first build

| Question | How to settle it |
|---|---|
| Does a tunnel actually come up from a source-built `libtelio` on Windows? | Experiment: minimal harness that starts the Windows native adapter against one Nord server. Needs the owner's token and administrator rights |
| What is the idle memory? | Same harness, measured. Target to beat: 336 MB. Disk is answered: the core is 9.2 MB against 799 MB (`experiments/005`) |
| What does `nordvpnlite`'s own source fail on once Unix-only dependencies are gated out? | Experiment: patch a scratch copy and compile. The source inventory in `experiments/005` points at `interface.rs` and `daemon.rs` |
| Does the analytics mock write `events-moose.log` in normal use, and where? | Read `telio-lana` and its callers; observe in the harness |
| Is the 404-crate tree acceptable, or is a lighter engine worth losing ready-made post-quantum? | Owner's call after the measurements above |

## Owner decisions

| Question | Notes |
|---|---|
| If the kill switch and Tailscale conflict in testing, which wins? | Expected not to conflict once the permits are in place |
| Is loading Nord's closed `quench.dll` acceptable for travel mode? | See [travel mode](design/travel-mode.md) |
| Which networks must travel mode handle: port filtering only, or national filtering? | "TBD, could be China" as of 2026-11-22 |
| Should the stale dependencies in `quench.dll` be reported to Nord, and under whose name? | Channels: HackerOne, `security@nordsec.com` |
| Rename the local working folder from `nord-lite`? | Cosmetic |

## Design

| Question | How to settle it |
|---|---|
| Travel engine: OpenVPN TCP, `quench.dll`, sing-box, or a VPS relay? | Experiments against Nord for each candidate |
| Can sing-box provide per-application routing on Windows well enough to skip a kernel driver? | Experiment |
| Write zstd (C library binding) or only read it (pure Rust)? | Depends on whether the client or a build step produces snapshots |
| How fast do server keys and addresses change? | A second catalogue snapshot some days after 2026-11-22 |
| Which of the remaining capa matches in `quench.dll` are real? | Inspect about five sites in Ghidra |
| Are the AWS-LC advisories reachable in `quench.dll`? | Match a reference build's function signatures in Ghidra |
| Signing and updates for our own binaries | Not yet explored |

## Not yet looked at

- kivuko's `docs/architecture.md`, for its reconnect rules and crate split.
- Rouler, the successor to TunnlTo, and how its driver is licensed.
- Whether a Tailscale subnet route in the owner's tailnet overlaps
  `10.5.0.0/16`.
