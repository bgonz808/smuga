# Experiment 030: where aws-lc's assembly comes from, and what ECH costs

Asked 2026-12-06, of a build with aws-lc in it (decision 0014's opt-in
build):

1. aws-lc's Windows assembly comes ready-made inside its crate when
   there is no NASM. Can those objects be checked? Should we assemble
   them ourselves?
2. How many bytes does Encrypted Client Hello (ECH) add?
3. Does ECH do what it says against Nord's API?

## What was built

`echlab.exe` (`harness/`): one small HTTPS client.

- rustls 0.23.47 on aws-lc (aws-lc-rs 1.19.0, aws-lc-sys 0.47.0), the
  versions of experiment 026's lock file.
- TLS 1.3 only. The certificate is checked by Windows.
- HTTP/1.1 written by hand. No runtime, no HTTP library.
- Feature `ech`: the host's HTTPS record read for its ECH configuration,
  and the handshake made with it.

Three builds (`./build.sh`):

| Build | aws-lc's assembly | ECH |
|---|---|---|
| `prebuilt` | the crate's ready-made objects | no |
| `nasm` | assembled here, by the NASM `scripts/fetch-nasm.sh` pins | no |
| `nasm-ech` | assembled here | yes |

After each, `build.sh` compares the objects that were linked with the
crate's ready-made ones and says how many are which.

## Results

### Size

| Build | Bytes | SHA-256 begins | Assembly linked |
|---|---|---|---|
| `prebuilt` | 1,190,400 | `68ead0b674039f95` | 26 ready-made, 0 assembled here |
| `nasm` | 1,190,400 | `68ead0b674039f95` | 0 ready-made, 26 assembled here |
| `nasm-ech` | 1,229,312 | `5c2a607c76924660` | 0 ready-made, 26 assembled here |

- **ECH adds 38,912 bytes** (3.3%): the record read, the configuration
  parsed, HPKE, and rustls's own ECH code.
- **The ready-made build and the one assembled here are the same file,**
  byte for byte (linked with `/Brepro`, as the product is).
- **Assembling here saves nothing.** A build for size gives NASM two
  definitions the ready-made objects cannot have (`OPENSSL_SMALL`,
  `MY_ASSEMBLER_IS_TOO_OLD_FOR_512AVX`); aws-lc-sys warns of it. In this
  program they change no byte that the linker keeps.

For scale: the product's whole service, on Windows' HTTP client, is
1,182,720 bytes.

### The ready-made objects, checked (`./build.sh objects`)

- **There are 26,** in the crate's `builder/prebuilt-nasm/`.
- **Each is what NASM 3.02 makes of the crate's own `.asm`.** Assembled
  as the crate's build script would (win64, its three include folders,
  its symbol prefix), then compared: every section's bytes and
  relocations, every symbol, every name. All 26 the same.
- **They differ in two places only:** the time in the object's header,
  and the path of the source file as the assembler was given it.
- **Control:** one instruction changed in a copy of one `.asm`
  (`mov rax,1` to `mov rax,2`, in `rdrand-x86_64`): that object is
  reported as differing and the check fails; the other 25 are unchanged.
- The crate says its own CI checks this. Here it is checked on the copy
  cargo downloaded, with our assembler.

### ECH against Nord's API (`./build.sh run`, 2026-12-06)

`results/run-2026-12-06.txt` is the output. The page asked for is
`/cdn-cgi/trace`, which says how the server saw the handshake.

| Mode | rustls says | `api.nordvpn.com` in the bytes sent | The server says | Reply |
|---|---|---|---|---|
| `plain` | not offered | yes (of 1,675) | `sni=plaintext` | 200 |
| `ech` | accepted | no (of 2,092); `cloudflare-ech.com` is | `sni=encrypted` | 200 |
| `ech-broken` (one byte of the key changed) | rejected | no | nothing: rustls goes no further | refused |

- Each run fails unless all three witnesses agree with its mode. All
  four runs ended "as expected".
- **No name was looked up in the clear:** the address and the HTTPS
  record were asked over DoH, of a resolver reached by its address.
- **Key exchange:** X25519MLKEM768 in every run, by rustls's account and
  the server's.
- **The configuration:** 71 bytes, public name `cloudflare-ech.com`.
- **What a watcher still sees:** a connection to an address of
  Cloudflare's, naming `cloudflare-ech.com`; and afterwards WireGuard to
  a server of Nord's (experiment 021's README, 2026-11-29).

### NASM

- **3.02** (2026-06-29 by winget's manifest).
- **nasm.us publishes no checksums and signs nothing.** `nasm.exe`
  carries no signature.
- **What is checked** (`scripts/fetch-nasm.sh`): the installer against
  the SHA-256 in winget's manifest for the same file; `nasm.exe` taken
  out of it against a SHA-256 of our own. The installer is unpacked,
  never run. Two unpackers (7-Zip 23.01 on Ubuntu, NanaZip) gave the
  same `nasm.exe`.
- **Tried:** a byte added to `nasm.exe`: the script refuses it.
- **aws-lc-sys runs whichever `nasm` is first on PATH.** With
  `AWS_LC_SYS_PREBUILT_NASM=0` a missing NASM stops the build
  (`builder/main.rs`, `use_prebuilt_nasm`).

### Policy (`./build.sh deny`)

Bans, licences and sources pass, with and without `ech`. ring is in no
build (`cargo tree -i ring`: nothing): one cryptography library.

## What follows

- **A build with aws-lc:** NASM from `scripts/fetch-nasm.sh` first on
  PATH, and `AWS_LC_SYS_PREBUILT_NASM=0`. Nothing is then linked that was
  not assembled here, and a missing NASM cannot go unnoticed. It costs
  no bytes and saves none.
- **`objects.py` at each new aws-lc-sys:** it says whether the crate's
  ready-made objects are still what its sources assemble to.
- **ECH** is 38 KB on top of a build that already has aws-lc, and none
  of it is in the default build.

## Not done

- A second assembler (Ubuntu's packaged NASM) on the same files.
- Experiment 026's resolver rebuilt with NASM.
- ECH on HTTP/2 or HTTP/3, or to any host but Nord's API.
