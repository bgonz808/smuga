# 0002: Use Nord's libtelio as the tunnel core, built from source

Status: Accepted (2026-11-22, after `experiments/007`)
Date: 2026-11-22

## Context

The owner wants post-quantum parity with the official app and wants to reuse
Nord's code where possible. Three ways to get a tunnel were considered:

| Option | Post-quantum | Notes |
|---|---|---|
| `libtelio`, built from source | Yes, as a config flag in `nordvpnlite` | 404 crates on Windows; clean audit; analytics is a mock |
| Load Nord's shipped `telio.dll` | Yes | Closed build with analytics compiled in; tied to Nord's install |
| A minimal WireGuard engine | Not without porting Nord's exchange | Far fewer dependencies |

## Decision

Start from `nordvpnlite`, link `libtelio` statically from source at a pinned
commit, and do not ship or load Nord's `telio.dll`.

## Consequences

- No analytics code in the build, and nothing on disk to replace or hijack.
- Meshnet, relay and NAT-traversal code compile in even though unused; they
  are not behind feature flags. Removing them would mean carrying patches.
- The resulting binary is GPL-3.0. That matters only if it is distributed.
- The binary is unsigned unless the owner signs it.
- **Evidence since this was written:** `telio` builds on Windows
  (`experiments/005`), and a harness linking `telio-core` from source
  brought up classic and post-quantum tunnels at about 22 MB idle
  (`experiments/007`). `nordvpnlite` itself still does not build for
  Windows; its network setup and daemon code must be replaced.
