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

## What it does not hold

- **What Nord installs.** An installer is compressed; ours are the
  programs as they sit on disk. Nord's installed size is larger than
  its installer, so the rows flatter Nord.
- **The files inside.** The installer is Inno Setup 6.3.0. innoextract
  1.9 (Ubuntu 24.04's) stops at its headers (tried 2026-12-06, on the
  installer of 8.17.2.0, its SHA-256 first checked against winget's).
  Until something reads it, or the app is installed in the virtual
  machine and its folder listed, there is no list of files.
- **Nord's WireGuard driver.** 0.10.1 (2021-10-16) in the copy read in
  experiment 021. Not read again for the versions below.
- **What each does.** Nord's app does more than ours. The numbers say
  how much is installed, not whether it is needed.

## Rows

| Measured | Nord version | Released | Nord's installer, bytes | Its SHA-256 | Our four programs, bytes | With wireguard.dll | Our commit |
|---|---|---|---|---|---|---|---|
| 2026-12-06 | 8.17.2.0 | 2026-12-03 | 98448136 | `442ebe27b343a85a` | 2301440 | 3654240 | `b4394fc` |
