# 005: building libtelio and nordvpnlite for Windows

## Question

Does Nord's open-source core build from source on Windows, how big is the
result, and what stops `nordvpnlite` from building there?

## Inputs

- `third_party/libtelio` at commit `daa0e4963006b749f17b90abefcce10fe00ddbc6`
- Rust 1.99.1, target `x86_64-pc-windows-msvc`
- Visual Studio 2022 Community (C++ and Clang tools), CMake, portable
  `protoc` 36.2, Go 1.27.4
- Not installed: TDM-GCC and NASM, although Nord's README lists TDM-GCC as
  required on Windows

## Method

```bash
cd third_party/libtelio
export BYPASS_LLT_SECRETS=1
export LIBCLANG_PATH='C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin'
export PATH="<repo>/.tools/protoc/bin:<repo>/.tools/go/bin:$PATH"

cargo check --locked -p nordvpnlite --target x86_64-pc-windows-msvc
cargo build --locked --release -p telio --target x86_64-pc-windows-msvc
```

`BYPASS_LLT_SECRETS=1` is the switch Nord's README gives for building outside
their CI.

## Result: the core builds

| | Built here | Shipped by Nord |
|---|---|---|
| `telio.dll` size | 9.24 MB | 13.98 MB |
| Version | 8.2.0 (repo head) | 7.0.10 |
| Analytics libraries (`moose`, `moose-events`) linked in | No | Yes |
| Build time, clean, release | 4 min 43 s | |

- The release build succeeded first time, without TDM-GCC or NASM.
- SHA-256 of the built DLL:
  `309f40c2cb166a100a71fd81c6c91bff93bf7620766b990d989d297d7bb2a3e0`.
- The build directory is 3.4 GB.
- Git-sourced dependencies found in the built DLL: `libpnet`, `neptun`,
  `rust-igd`, `trust-dns`, `wireguard-nt-rust-wrapper`. Nord's shipped DLL
  additionally has `moose` and `moose-events`.

## Result: nordvpnlite does not build, as expected

`cargo check` stopped at the first Unix-only dependency: the `daemonize`
crate, 51 errors (missing `fork`, `setsid`, `uid_t` and similar). Cargo does
not go on to check `nordvpnlite` itself once a dependency fails, so the
compiler has not yet reported on its own source.

A source inventory of `clis/nordvpnlite/src` shows what a port has to
replace:

| Unix-only usage | Where | Count |
|---|---|---|
| External commands for network setup | `interface.rs` | 89 `Command::new` calls: `uci` 61, `ip` 12, `nft` 4, `sysctl` 4, `networksetup` 4, OpenWrt init scripts 4 |
| Hard-coded Unix paths (`/etc`, `/var`, ...) | `config.rs` 24, `comms.rs` 6, `interface.rs` 5, others 3 | 38 |
| `nix` crate | `config.rs`, `comms.rs`, `daemon.rs`, `auth.rs` | 9 |
| `std::os::unix` | `config.rs` | 3 |
| `daemonize`, `signal_hook`, `libc` | `daemon.rs`, `main.rs` | 4 |

So the port is concentrated in two files:

- `interface.rs` (1,122 lines) configures addresses, routes and firewall by
  shelling out to Linux, OpenWrt and macOS tools. On Windows this becomes the
  `Tunnel` and `KillSwitch` platform code, written against Windows APIs.
- `daemon.rs` (641 lines) forks into the background and handles signals. On
  Windows this becomes a Windows service.

The API client (`core_api.rs`), auth, config parsing and the command listener
have little or no OS-specific code.

## Caveats

- The built DLL was not loaded or run. Nothing here shows a tunnel works.
- Idle memory was not measured. That needs a live tunnel, which needs the
  owner's Nord token and administrator rights.
- The 9.24 MB figure is the full `telio` library with default features and
  Nord's size-optimised release profile. A static link into our own binary
  with unused features off may differ in either direction.
- Without the `moose` feature, `telio-lana` uses a mock that appends each
  analytics call to a local file named `events-moose.log`. The mock only
  starts if the host application configures the `lana` feature
  (`crates/telio-core/src/device.rs`, `if let Some(lana) = &features.lana`).
  `FeaturesDefaultsBuilder::new()` leaves it unset and `nordvpnlite` never
  calls `enable_lana`, so by reading the source the file is not written in
  our use. Not yet observed at run time.
- The source inventory is a text search, not a compile. The real error list
  comes only once the Unix-only dependencies are gated out.
