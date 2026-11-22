# 002: static audit of quench.dll (NordWhisper)

## Question

What does Nord's closed-source obfuscation library contain, how current are
its dependencies, and does Nord publish anything that vouches for it?

## Inputs

Copied from `C:\Program Files\NordVPN\8.16.1.0\` to `third_party/nord-bins/`.

| File | SHA-256 | Signed |
|---|---|---|
| `quench.dll` | `ab7daf3f909f4a1cfe110768dd3c0a6d1fa6ae2e9da4b1ac5c1f366203f441a2` | nordvpn s.a., 2026-11-12 |
| `telio.dll` | `fccad1b2e84c2d5117566ab28d627376def7fa7670a93057a48ba2d705112d07` | nordvpn s.a., 2026-10-26 |

## Method

```bash
B=third_party/nord-bins
S=experiments/002-quench-static-audit/scripts
uv run --no-project --python 3.13 --with pefile python -I $S/pe_info.py $B/quench.dll
python -I $S/crates_from_bin.py $B/quench.dll --osv
python -I $S/vuln_summary.py $B/quench.dll
```

- `pe_info.py`: sections, hardening flags, imports, exports.
- `crates_from_bin.py`: recovers crate name and version pairs from cargo
  source paths left in panic messages, then queries OSV.
- `vuln_summary.py`: merges advisory aliases, reports severity and fixed
  versions.
- `sections.py`: checks for an embedded `cargo-auditable` manifest.

## Result

- **Shape:** 5.5 MB Rust library. ASLR, high-entropy ASLR, DEP and Control
  Flow Guard are on.
- **Transport:** QUIC and HTTP/3 (forked `quinn`, `h3`), `hyper`, `rustls`
  with encrypted client hello, AWS-LC 1.59.0, `wintun` adapter.
- **Interface:** small. Create a virtual NIC, set options, connect,
  disconnect, plus log and state callbacks. Interface metadata is exported
  (`UNIFFI_META_UDL_QUENCH`).
- **Imports:** sockets, routing table, certificate store, file I/O, dynamic
  library loading. No process-creation or registry APIs.
- **Age:** 37 crate versions recovered, from early 2025: `tokio` 1.43.0,
  `rustls` 0.23.23, `rustls-webpki` 0.102.8, `aws-lc-sys` 0.31.0.
  `telio.dll` is current by comparison (`tokio` 1.54.1, `aws-lc-sys` 0.45.0).
- **Advisories:** 18 distinct. 5 High, 4 Moderate, 4 Low, 1 unrated,
  4 informational. All 18 have a fixed release. See
  `out/quench-vuln-summary.txt`.
- **Backports unlikely:** 1,210 embedded paths point at the public crates.io
  registry directory. Only `quinn` comes from a git checkout (`1bc3ff8`).
- **Vendor claims:** none found. No SBOM, no `cargo-auditable` section, no
  GitHub attestation for either hash, no VEX.
- **telio.dll** has Nord's `moose` analytics libraries compiled in.

## Caveats

- The 37 crates are only those that left a path in the binary; the real list
  is longer.
- A version match does not show the vulnerable code is reachable. Reachability
  has not been analysed.
- `nordvpn.com/.well-known/security.txt` could not be fetched (bot check), and
  Nord's website trust pages were not reviewed.
