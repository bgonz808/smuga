# Nord's Windows app beside ours, measured

Each row is one run of `scripts/nord-compare.sh record`. Anything said
elsewhere about Nord's size or age should name a row here.

`scripts/check.sh updates` fails when Nord ships a version newer than
the last row, until a new row is added.

## What a row holds

- **Nord's side:** the newest version in winget's manifest, its release
  date, and its installer's length and SHA-256 (first 16 digits; the
  whole is in the manifest). The installer is not downloaded by the
  script.
- **Our side:** the four programs of `scripts/build.sh winhttp`, and
  the same with `wireguard.dll` (WireGuard's own, not ours), at the
  commit named.

An installer is compressed and our programs are not, so a row compares
unlike things, in Nord's favour. The next section is like for like.

## What the installer unpacks to

Listed on a GitHub runner (`.github/workflows/nord-files.yml`, which
runs `scripts/nord-compare.sh files`): the installer fetched there,
checked against winget's SHA-256, and unpacked by innoextract built
from a pinned commit. Nothing of Nord's is run, and nothing of it
reaches a development computer. `scripts/nord-compare.sh keep <run>`
puts the run's summary in `nord-files/`.

| Nord version | Files | Unpacked, bytes | Driver files (`.sys`) | WireGuard-NT | Summary |
|---|---|---|---|---|---|
| 8.17.2.0 | 806 | 439960802 | 12 (8 different) | WireGuard's own 0.10.1 by SHA-256, inside `NordSecurity.Telio.dll` | [nord-files/8.17.2.0.txt](nord-files/8.17.2.0.txt) |

- **Against ours:** 439,960,802 bytes to 3,654,240 (with
  `wireguard.dll`), about 120 times.
- **Unpacked is not installed.** The installer holds drivers for more
  than one Windows, and a second copy of many libraries under
  `Diagnostics`. What lands on one computer, and what it adds outside
  its own folder (services, drivers in Windows' store, the registry),
  is seen only by installing. Not done.
- **WireGuard-NT, how it is known:**
  - 8.16.1.0, as installed on 2026-11-21: a file `wireguard.dll`, by
    SHA-256 the one in WireGuard's own 0.10.1 (experiment 021).
  - 8.17.2.0: no file of that name. `NordSecurity.Telio.dll` holds it
    whole: 1,340,728 bytes starting at byte 14,301,028, by SHA-256
    (`d2ad6ce25634776f...`) WireGuard's own 0.10.1 for x64, its
    signature included. Found and hashed on the runner by
    `scripts/inside.py` (run 47711840521).
  - So in both versions the library is WireGuard's as published: an
    old one (October 2021), not a changed one.
  - The same file holds `telio.dll` 7.0.10 whole (13,984,072 bytes,
    SHA-256 `fccad1b2e84c2d51...`): the very file 8.16.1.0 installed
    under its own name. Between the two versions the packing changed,
    not the tunnel code.
  - libtelio's public source opens `wireguard.dll` by that name
    (`crates/telio-wg/src/adapter/windows_native_wg.rs`), so a copy
    held inside another file has to be written out before it is used.
    Where to, is seen only by running the app. Not done.
- **What each does.** Nord's app does more than ours. The numbers say
  how much there is, not whether it is needed.

## Rows

| Measured | Nord version | Released | Nord's installer, bytes | Its SHA-256 | Our four programs, bytes | With wireguard.dll | Our commit |
|---|---|---|---|---|---|---|---|
| 2026-12-06 | 8.17.2.0 | 2026-12-03 | 98448136 | `442ebe27b343a85a` | 2301440 | 3654240 | `b4394fc` |
