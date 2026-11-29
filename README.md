# smuga

A slim VPN client: the tunnel, a server selector, and the network guard
rails, without the 800 MB official app. NordVPN is the first backend and
Windows the first platform.

*Smuga* is Icelandic for a narrow cleft to slip through.

An independent project: not made, endorsed or supported by Nord Security
or WireGuard LLC. Free software, GPL-3.0-or-later: see
[LICENSING.md](LICENSING.md).

Status: research and feasibility. No product code yet. The working folder
may still be named `nord-lite`.

## Layout

| Path | Holds | Tracked in git |
|---|---|---|
| `docs/` | User documentation ([index](docs/README.md)) | Yes |
| `docs/dev/` | Architecture, design, decision records, open questions ([index](docs/dev/README.md)) | Yes |
| `experiments/` | Numbered, self-contained feasibility experiments | Yes, except `out/raw/` |
| `crates/` | Product code (not created yet) | Yes |
| `third_party/` | Nord's source and binaries, for reference only | No |
| `.tools/` | Local toolchains: Go, capa, Ghidra | No |

## Rules

- Product code never depends on anything under `experiments/`.
- An experiment answers one question and records its answer in its own `README.md`.
- Nothing from `third_party/` is committed. Nord's DLLs are proprietary and
  `libtelio` is GPL-3.0; both are fetched or copied per machine.
- No secrets in the tree. The access token and private key live in the OS
  secret store.
