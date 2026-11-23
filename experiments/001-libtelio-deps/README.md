# 001: libtelio and nordvpnlite dependency tree

## Question

How many crates does Nord's open-source core pull in, and are any known
vulnerable?

## Inputs

- `NordSecurity/libtelio` at commit `daa0e4963006b749f17b90abefcce10fe00ddbc6`
  (2026-11-21), cloned to `third_party/libtelio`
- Rust 1.99.1, the version the repo pins

## Method

```bash
cd third_party/libtelio
cargo tree --locked -p <package> --target <triple> -e normal,build --prefix none \
  | sed 's/ (\*)$//' | sort -u
cargo audit
```

## Result

| Package | Target | Unique crates |
|---|---|---|
| `nordvpnlite` | `x86_64-pc-windows-msvc` | 404 |
| `nordvpnlite` | `x86_64-unknown-linux-gnu` | 407 |
| `telio-core` | `x86_64-pc-windows-msvc` | 403 |
| `telio` | `x86_64-pc-windows-msvc` | 424 |

- `cargo audit` on 2026-11-21: no vulnerabilities. Four "unmaintained"
  warnings: `basic-toml`, `bincode`, `daemonize`, `paste`. This result has
  since expired: see `experiments/006-release-verification` for an advisory
  published the day before that reached the database afterwards.
- Nearly the whole tree comes from `telio-core`. `nordvpnlite` adds about 25
  crates (CLI parsing, daemon plumbing).
- Seven dependencies are Nord forks pulled from git: `neptun`, `trust-dns`
  (as `hickory-*`), `libpnet`, `rust-igd`, `nat-detect`, `boot_time`,
  `wireguard-nt-rust-wrapper`, plus `wireguard-uapi-rs`.
- The analytics crate `telio-lana` is a mock that logs to a local file unless
  the `moose` feature is enabled.

Full lists are in `out/`.

## Caveats

- `cargo tree` resolves dependencies without compiling. A Windows build of
  `nordvpnlite` has not been attempted; it uses `nix`, `daemonize` and
  `signal-hook`, which are Unix-only.
- Crate count is not binary size or RAM. Neither has been measured.
