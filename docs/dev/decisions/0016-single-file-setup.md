# 0016: Setup is one file: it carries the other programs, packed by Windows' own LZMS in one block

Status: Accepted (2026-12-06); not implemented
Date: 2026-12-06

## Context

Today the product is five loose files. `smuga-setup install` copies the
other four from the folder it was started in
(`crates/setup/src/install.rs`). Only `wireguard.dll` is checked first.
So whatever lies there under the other names is installed, one of them
as a SYSTEM service; a file swapped in that folder after the elevation
is approved is installed too.

Ways to make one file of it, weighed 2026-12-06:

- **A self-extractor or an installer maker** (7-Zip SFX, Inno Setup,
  NSIS): another maker's code runs elevated before ours, and unpacks to
  a temporary folder to run from it. The container is opaque: to list
  Nord's we needed an innoextract not yet released
  (`docs/dev/nord-compare.md`).
- **MSI:** a toolchain of its own, and custom actions for the service,
  the key and the rules.
- **MSIX:** by Microsoft's pages it carries no driver and must be
  signed by a certificate the computer trusts. Its one gain here,
  fetching only changed blocks on update, saves nothing at this size.
- **Setup carries the files itself.** Nothing new runs; the reader of
  the packed bytes is already in Windows.

Measured (experiment 031): the four files are 3,377,248 bytes. Windows'
LZMS in one block makes 1,017,220 of them, within 3.2% of LZMA. Left to
its own block size it makes 1,425,576. Deflate, which Windows also reads
(as MSZIP), stops at 1,468,965 by zopfli's best.

Agreed 2026-12-06: "single-file setup, LZMS one block".

## Decision

1. **One file.** `smuga-setup.exe` carries `smuga-service.exe`,
   `smuga-tray.exe`, `smuga.exe` and `wireguard.dll` inside itself.
   Nothing is read from the folder it is started in.
2. **Packed by LZMS, in one block:** the four end to end, one stream,
   the block size set to at least their length.
3. **Unpacked by Windows' Compression API** (`cabinet.dll`). No
   compression code of ours, or of a crate, in any program.
4. **Written straight into the install folder,** which only
   administrators and SYSTEM can write. No temporary folder. Nothing is
   run from anywhere else.
5. **Checked after unpacking.** Setup holds the SHA-256 of each file as
   built. Each file written is read back and compared before anything
   is registered or started; on a difference the files written are
   removed. A packed stream with a bit changed can unpack with no error
   (experiment 031).
6. **`wireguard.dll` stays WireGuard's own file,** byte for byte: the
   SHA-256 in `verify.rs`, its signature whole. The service still
   checks it at each start.
7. **The build checks its own packing.** The three programs are built
   first; the payload is packed, unpacked again and compared; setup is
   built around it. The build stops if what unpacks is not what went
   in.
8. **Setup can say what it carries** without installing: each file's
   name, length and SHA-256. A packed copy cannot be found from outside
   (`scripts/inside.py` finds only copies held as they are).
9. **When files are signed:** the three programs before they are
   packed, setup after. `wireguard.dll` is not signed again.

## Consequences

- One SHA-256, and one signature, covers everything installed.
- The file to fetch is about 1.3 MB: setup as it is today (276,992
  bytes), the packed payload (1,017,220), and the code that unpacks.
  Nord's installer of 2026-12-06 is about 76 times that.
- The installed copy of setup, kept for `uninstall` and `unblock`, is
  the same file: about 1 MB more on disk than today.
- Setup gains `cabinet.dll` among what it can ask Windows for
  (`crates/imports-setup.txt`). The service does not.
- **What repeats exactly:** the three programs do, as today. The packed
  stream is what this Windows' compressor writes: the same bytes twice
  on one Windows (seen), not known across versions of Windows. Until it
  is seen the same on the runner, a release is compared with a build by
  what it carries (rule 8), not by setup's own SHA-256.
- `wireguard.dll` is carried whole and written out unchanged. We take
  that for passing it on alongside software that uses it through its
  published interface, which is what its licence allows. Nord's app
  carries it the same way. Not a lawyer's reading.
- Tests of the kind 0008 asks for:
  - a `smuga-service.exe` planted beside setup is not what gets
    installed (it is, today);
  - a setup with one byte of its payload changed installs nothing and
    leaves nothing registered.
