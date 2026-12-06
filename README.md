# smuga

A slim VPN client: the tunnel, a server selector, and the network guard
rails, without the 800 MB official app. NordVPN is the first backend and
Windows the first platform.

*Smuga* is Icelandic for a narrow cleft to slip through.

An independent project: not made, endorsed or supported by Nord Security
or WireGuard LLC. Free software, GPL-3.0-or-later: see
[LICENSING.md](LICENSING.md).

Status: early, and not released. The programs (a Windows service, a tray,
a set-up program and a command line) are in `crates/`; they grew in
experiment 021 and moved there on 2026-12-06. The working folder may
still be named `nord-lite`.

## Layout

| Path | Holds | Tracked in git |
|---|---|---|
| `docs/` | User documentation ([index](docs/README.md)) | Yes |
| `docs/dev/` | Architecture, design, decision records, open questions ([index](docs/dev/README.md)) | Yes |
| `experiments/` | Numbered, self-contained feasibility experiments | Yes, except `out/raw/` |
| `crates/` | The programs: one Cargo workspace, with its lock file, compiler pin, `deny.toml` and `cargo vet` records | Yes |
| `scripts/` | Building and checking them (`build.sh`, `check.sh`), and the repository's own checks | Yes |
| `built/` | Finished programs, copied out by `scripts/build.sh` | No |
| `third_party/` | Nord's source and binaries, for reference only | No |
| `.tools/` | Local toolchains: Go, capa, Ghidra | No |

## Rules

- Product code never depends on anything under `experiments/`.
- An experiment answers one question and records its answer in its own `README.md`.
- Nothing from `third_party/` is committed. Nord's DLLs are proprietary and
  `libtelio` is GPL-3.0; both are fetched or copied per machine.
- No secrets in the tree. The access token and private key live in the OS
  secret store.
