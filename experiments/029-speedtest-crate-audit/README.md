# 029: two Rust speed tests, audited without running them

Status: **done for everything that needs no build** (2026-12-05).
cackle, geiger and the release binaries wait: each runs or builds
their code (below).

## Question

Experiment 027 measures with Windows' own `curl.exe`. Asked whether a
Rust speed test exists, two were proposed: `cfspeedtest` and
`cf_speedtest`, both unofficial clients of speed.cloudflare.com. The
owner: "Would you be able to supply chain audit / cackle / caps / vulns
/ mal check the two proposed rust speedtests? Want to know attack
surface and SBOM."

| | Version | sha256 of the .crate (crates.io's, matched) |
|---|---|---|
| cfspeedtest | 2.3.1 | `6951644bee53ac1555b184e5efaf6c1e7f12b0ade2a6252483ddfc7351e584e4` |
| cfspeedtest (for comparison) | 2.2.2 | `983448a253412955cd591a01e107e9fc3d4b39a83114b1e36d7a80cb86cce62e` |
| cf_speedtest | 0.8.1 | `fa7cda272cda0f31b8f1d2ab8969c22d97d6c15586371940169af2cff4f9c778` |

## Rule: none of their code ran here

- Each .crate in an empty folder of its own, its hash checked, unpacked
  by tarfile's `data` filter (`scripts/unpack.py`).
- cargo never ran in their folders (cf_speedtest ships a
  `.cargo/config.toml`, which cargo would obey there). It ran in a clean
  folder holding only the manifest and lockfile, with empty files at the
  target paths (`scripts/clean_resolve_dir.py`), and its own
  `CARGO_HOME`, so their dependencies stayed apart from ours.
- Only reading: `cargo metadata`, `cargo tree`, `cargo audit`,
  `cargo deny`, `cargo vet`, `cargo cyclonedx`. None builds; no build
  script or proc-macro ran.

## Results

### Who and where from: two separate projects, each package its repo

| | cfspeedtest | cf_speedtest |
|---|---|---|
| Owner on crates.io | one, the GitHub owner of the repo | one, the GitHub owner of the repo |
| Since | 2023-02 | 2023-11 |
| Downloads (recent) | 51,072 (1,954) | 8,931 (65) |
| Published by | the owner, all 35 versions | the owner, all 14 versions |
| Trusted Publishing | no: by a personal token | no |
| Yanked versions | none | none |
| The commit the package names | on `master`, tagged `v2.3.1`; unsigned | on `master`, untagged; unsigned |
| Package against that commit (`scripts/provenance.py`) | 25 of 25 files identical | 16 identical, 1 differs only in line endings |

Not typosquats of each other: different owners and repositories, each
its own project. Nothing is in either package that is not in its public
repository at the commit it names.

**cfspeedtest 2.3.1 is four days old** (2026-12-01; 2.3.0 on 11-29,
after eight months without a release) and the package doubled
(32.7 to 65.9 KB). The growth is in the repo, as above; and it ships,
new in 2.3.0, an AI agent's "skill" (`.agents/skills/interactive-cli-pr/`:
instructions and a Python recorder for the project's own pull requests,
read here as data; nothing in it steers an agent elsewhere). Cargo runs
none of it; it is a packaging slip (`exclude` names only `.github/`).

### The crates' own code

Neither has a build script or is a proc-macro, so building either runs
none of its own code. Neither's own code uses `unsafe`, files, other
programs or the environment; no long encoded strings or byte tables.

- **cfspeedtest** speaks only to `--server`, by default
  `https://speed.cloudflare.com` (other addresses in its source are in
  tests, against mock servers on 127.0.0.1).
- **cf_speedtest's default server is not Cloudflare's.** Since 0.8.0
  (2026-04-28, "configurable server and TLS cipher") `--server` defaults
  to `https://speedtest.obscenegaming.net`, a privately run domain,
  while its README still says "powered by https://speed.cloudflare.com".
  It asks that server Cloudflare's paths (`/meta`, `/cdn-cgi/trace`,
  `/__down`, `/__up`): whoever runs it sees each user's address and
  tests. `--server https://speed.cloudflare.com` takes it back.
- cf_speedtest counts download speed by reading the socket's encrypted
  bytes without decrypting them (`src/raw_socket.rs`). The handshake is
  checked against Mozilla's roots compiled in (webpki-roots), so the
  server is who it says; the bytes counted are not authenticated, so
  anyone on the path could make the figure higher. Nothing parses them,
  so they are no way in.

### The trees, as built for Windows x64

Counted by `cargo tree` (`scripts/recount.py`), which resolves features
as a build does; `cargo metadata` merges them across every
configuration and named 17 more for cfspeedtest (QUIC's `quinn`, `ring`
and others) that no Windows build of it uses.

| | cfspeedtest 2.3.1 | cf_speedtest 0.8.1 |
|---|---|---|
| Crates built | **152**: 127 in the program, 25 only while building | **53**: 39 in the program, 14 only while building |
| Code that runs while building | 16 build scripts, 8 proc-macros | 9 build scripts, 3 proc-macros |
| C compiled | **aws-lc-sys** (AWS's crypto library, by cmake and cc) | ring's C and assembly |
| TLS | rustls on aws-lc-rs | rustls on ring |
| Trusted roots | Windows' own store (rustls-platform-verifier) | Mozilla's, compiled in (webpki-roots) |
| HTTP | reqwest (blocking) over hyper and tokio | ureq, no async runtime |
| Not from crates.io | none | none |

Every build script and proc-macro in either tree is from a widely used
crate (serde, proc-macro2, quote, syn, ring, rustls, libc, httparse,
aws-lc-*, clap_derive, the icu and zerovec family, zmij...).

What each crate's source reaches for, counted by pattern
(`out/*.capabilities.txt`), is a heuristic: macros and re-exports are
missed, comments and same-named types counted (clap's `Command::new`
builds a command line, not a process). That is what cackle is for.

### Known vulnerabilities (RustSec, 2026-12-05)

- **cfspeedtest 2.3.1: none.** One yanked crate in the lockfile
  (`pin-project-lite` 0.2.18; 0.2.15 to 0.2.18 are all yanked, no reason
  given).
- **cf_speedtest 0.8.1: six, all in TLS, all fixed upstream.** Its
  lockfile pins rustls 0.23.43, rustls-webpki 0.103.14 and webpki-roots
  1.0.9:

  | Advisory | Crate | Fixed in | What |
  |---|---|---|---|
  | RUSTSEC-2026-0285 | rustls | 0.23.45 | TLS 1.3 handshake messages accepted across encryption levels |
  | RUSTSEC-2026-0346 | rustls | 0.23.46 | `Debug` of client session values shows TLS secrets |
  | RUSTSEC-2026-0348 | rustls | 0.23.46 | Brotli certificate decompression may allocate 1 GiB before authentication |
  | RUSTSEC-2026-0349 | rustls | 0.23.46 | Unauthenticated ServerHello can downgrade later connections to classical key exchange |
  | RUSTSEC-2026-0382 | rustls-webpki | 0.103.16 | Certificate checks may accept distrusted intermediates |
  | RUSTSEC-2026-0381 | webpki-roots | 1.0.10 | Bundled roots trust distrusted emSign intermediates |

  Also `chrono` unmaintained (RUSTSEC-2026-0543) and `pin-project-lite`
  0.2.17 yanked. `cargo install --locked`, or a binary built from this
  lockfile, carries them; a plain `cargo install` resolves newer
  versions, which nobody has then checked either.

### Reviewed by anyone? (cargo vet, the imports of this repo's product)

Mozilla, Google, Bytecode Alliance, ISRG, Zcash and Embark, no
exemptions: of what is built for Windows, **27 of 152** crates of
cfspeedtest's tree and **10 of 52** of cf_speedtest's are vetted at the
version locked. Most of the rest are reviewed at older versions only.
Neither speed test itself has been reviewed by any of them.

### SBOM

`out/cfspeedtest-2.3.1.windows-x64.cdx.json` and
`out/cf_speedtest-0.8.1.windows-x64.cdx.json`: **CycloneDX 1.7**, from
`cargo cyclonedx` 0.5.10 (first made as 1.5 by 0.5.9; below), every
component with purl, SHA-256, license and structured `authors`.
Corrected by `scripts/sbom_fix.py`: limited to what `cargo tree`
builds (cfspeedtest's came with the 17 above), and the root named by
its crates.io purl instead of a path on this computer. The lists of
crates built: `out/*.built.txt`.

**Valid against the official 1.7 schema** (`scripts/cdx_validate.py`,
Draft 7, offline), both as generated and as corrected, with every schema
it references, fetched from cyclonedx.org on 2026-12-05:

| Schema | sha256 |
|---|---|
| bom-1.7.schema.json | `71152f97948eeeca2fd4a1434a9d29aab35d377be11828b504d029dfeeb1925a` |
| spdx.schema.json | `33863a360fc4d348e183d89c1ca7aa0877f481e7eb55be2d4102a30386188a10` |
| jsf-0.82.schema.json | `2faf5eb3651f2ae5f46091a131770d8d847bbd121139d19c85fc7051bfa58c46` |
| cryptography-defs.schema.json | `95897594e42f7229523fd7a03272da284e0591b1c49550a8b62a355df6357249` |

And it refuses: copies spoiled three ways (a component of type
"virus", a hash named MD4, no `bomFormat`) each failed with that fault
named. `metadata.tools` is still the array form (deprecated since 1.5,
allowed in 1.7).

### The SBOM tool itself, for CycloneDX 1.7

CycloneDX 1.7 came out in October 2025 (ECMA-424, 2nd edition,
December 2025). The SBOMs above are 1.5 because the installed
cargo-cyclonedx 0.5.9 goes no further; that was not said when they
were made, and should have been. 0.5.10 (2026-11-06) writes 1.6 and
1.7, through cyclonedx-bom 0.9.0. Before building it here, the same
checks, against the 0.5.9 already installed:

- Both .crate files match crates.io's sha256; published by the
  project's automation account (`cdx-automation`); owners include the
  project's lead.
- Against the repo at the commit each names (both merges signed by
  GitHub's web key): cargo-cyclonedx 0.5.10, 17 files identical;
  cyclonedx-bom 0.9.0, 344. `LICENSE` differs only as a link in the
  repo (`../LICENSE`), packaged as the file it points to (identical).
  The tag `cargo-cyclonedx-0.5.10` is four days later, a descendant,
  differing only in the release workflow and the root manifest.
- Lockfile, 0.5.9 to 0.5.10 (`scripts/lock_diff.py`): 4 crates added
  (env_filter, serde_core, toml_parser, toml_writer), 4 removed, 18 at
  other versions; all from crates.io, from the serde, toml, cargo and
  env_logger authors.
- Advisories: `time` 0.3.36 (RUSTSEC-2026-0009, denial of service) and
  `url` 2.5.4 (RUSTSEC-2026-0592, stack overflow in `Url::origin()`),
  and warnings for anyhow, rand, humantime, xml-rs: **the same in
  0.5.9's lockfile**, so updating adds none. Neither crate's own code
  calls `Url::origin()`; `time` parses only date-times in a BOM.
- Installed on the owner's word, `cargo install --locked` (its own
  audited lockfile; cargo checks the package against the index's hash),
  1 min 30 s, replacing 0.5.9.

Found on the way: `provenance.py` read files by `git show <sha>:<path>`,
which first asks whether its argument names a file; with a full hash,
a long path and a deep folder that passed Windows' 260 characters
("Filename too long"). Now `git cat-file blob`; the speed tests'
comparisons give the same result by it.

### Ourselves, the same way (2026-12-05)

The owner: "we gotta check ourselves in case we accidentally picked up
anything suspicious too". `scripts/self_check.py`, read-only, no
network:

- **Cargo configuration:** none for the user; the repo's 14
  `.cargo/config.toml` set only `target-dir` and our own `rustflags`
  (static CRT; the product's also `/Brepro`, Control Flow Guard,
  `/DEPENDENTLOADFLAG:0x800` and soft-crypto `cfg`s). No wrapper, source
  replacement, runner, alias or `[env]`.
- **Environment:** no variable cargo or rustc obeys is set.
- **~/.cargo/bin:** every program accounted for by `cargo install
  --list` or rustup. Installed: the audit tools, cargo-binstall,
  cargo-update, cargo-nextest, cargo-outdated, cargo-bloat, and
  tauri-cli and create-tauri-app (not this project's).
- **git:** no hooks; nothing in the repo's or the global configuration
  that runs code; the system's has git-lfs's filters and a credential
  helper (Git for Windows' own).
- **Files for AI agents in our dependencies:** of 543 crates pinned by
  our 20 lockfiles, three ship an `AGENTS.md` (smawk 0.3.3, textwrap
  0.16.4, zerocopy 0.8.63): how to build, test and write for each
  project, nothing reaching outside it. All three only in experiments
  007 to 020, none in the product's (021).

## Not done, and why

- **cackle**: builds the tree, running every build script and
  proc-macro above; it ran in WSL for experiment 023 with its sandbox
  off. cargo-acl is no longer installed there; reinstalling it builds
  its own tree, and sandboxing theirs wants bubblewrap (apt, sudo). It
  would also judge the Linux build, not Windows'. On the owner's word.
- **cargo geiger**: builds too (it runs `cargo clean` then `cargo
  check`). Only `--forbid-only`, which just reads whether each crate
  declares `#![forbid(unsafe_code)]`, does not.
- **cargo-scan** (an effects audit): not static either, though its
  name suggests so. It loads the tree through rust-analyzer with build
  scripts run and proc-macros expanded by the sysroot's server
  (`src/resolution/name_resolution.rs`, `LoadCargoConfig` with
  `ProcMacroServerChoice::Sysroot`, read 2026-12-05). A virtual machine
  at best.
- **Release binaries** (what most people run): not fetched. capa
  (`.tools/capa`) could read them without running them; whether they
  were built by CI from the tagged commit is a separate question.
- **The domain cf_speedtest defaults to**: not looked up.

## In short

No sign of malice in either: each package is its repository, neither
runs code at build, neither reaches anywhere but its server. For a test
of the tunnel, neither is needed (027's script does it with Windows'
curl and nothing to install).

- **cfspeedtest**: clean of advisories and Cloudflare by default, at
  the cost of three times the code, C crypto built with cmake, and a
  release four days old.
- **cf_speedtest**: a third the size, but its default sends you to a
  private server, and its lockfile pins six fixed TLS flaws; usable
  only with `--server https://speed.cloudflare.com` and a fresh
  resolution, audited again.

## Scripts

All take paths as arguments; Python with `-I -B`.

| Script | Does |
|---|---|
| `meta_summary.py` | crates.io's record of a crate: owners, versions, publishers, hashes |
| `unpack.py` | checks a .crate's hash, unpacks it safely, flags build scripts, cargo config, toolchain pins, binaries |
| `provenance.py` | every packaged file against the git tree at the commit the package names |
| `clean_resolve_dir.py` | a folder with only the manifest and lockfile, for cargo to read |
| `tree.py` | per crate of `cargo metadata`: build scripts, proc-macros, pattern counts |
| `recount.py` | the same limited to what `cargo tree` builds |
| `sbom_fix.py` | an SBOM limited to what is built, no local paths |
