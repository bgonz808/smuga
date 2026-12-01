# 024: DNSSEC's signatures checked by Windows' own cryptography

Status: built and run on 2026-12-01, on the development machine
(Windows 11 build 26300). Nothing here touches an adapter, a route or
a firewall rule, nothing of Nord or a key was involved, and nothing
here is in smuga. Not yet run in the clean virtual machine.

## Question

Experiment 023 put hickory's DNSSEC validator over our own asking and
found that checking signatures here costs 557 KB, most of it `ring`,
the cryptography library hickory uses. The owner (2026-11-30): "maybe
our vendor/patch rules can make us target windows vs static crypto?
should still be able to support non-windows builds, but for our
windows first class I like being able to target native if we want?"

So: can Windows' own cryptography (CNG, `bcrypt.dll`, already loaded
into every one of our programs) do what `ring` does there, how much
does that save, and how would anyone know it judges signatures the
same?

## Answer

Yes. **588,288 bytes against 863,744**: 275,456 bytes saved, which is
half of what checking DNSSEC here cost.

| Build | Bytes | Over the pass-through |
|---|---|---|
| The pass-through alone (023) | 306,688 | |
| With hickory's validator and `ring` (023) | 863,744 | 557,056 |
| With hickory's validator and Windows' cryptography (here) | 588,288 | 281,600 |

hickory's source is not changed at all. It was put to both libraries,
on about 10,300 good and damaged inputs made here and on 18 real
zones kept on the internet for the purpose, and **they said the same
of every one**.

## How: a stand-in for `ring`, not a patch to hickory

Experiment 023's reading was that hickory would need a third module
beside its two (`ring`, `aws-lc-rs`) and its signer cut out. Not
needed. Everything hickory takes from `ring` is some thirty names
(`hickory-proto/src/dnssec/mod.rs`, `ring_impl`), so
`ring-by-windows/` is a crate of our own that is *called* `ring`,
gives those names, and is put in ring's place by one line of
cargo's:

```toml
[patch.crates-io]
ring = { path = "../ring-by-windows" }
```

hickory is then the crate as published, checksum and all. A build for
anything but Windows leaves that line out (experiment 023's manifest)
and gets the real `ring`; the stand-in refuses to compile there.

| What hickory asks of `ring` | Done here by |
|---|---|
| SHA-1, SHA-256, SHA-384, SHA-512 | Windows (`BCryptCreateHash`) |
| ECDSA P-256 and P-384, checking | Windows (`BCryptVerifySignature`) |
| RSA, checking | Windows for the arithmetic (`BCryptEncrypt`, no padding); the padding rebuilt and compared here |
| Ed25519, checking | `curve25519-dalek` 4.1.3, with Windows' SHA-512 |
| HMAC (TSIG, which nothing of ours uses) | Windows (`BCryptHash` with a key) |
| Signing, making keys | Nothing: every way of making a private key refuses |

About 870 lines with their comments and tests, 170 of them the file
that calls Windows (`src/windows.rs`).
The program's import table gains eight functions of `bcrypt.dll` and
nothing else (`harness/imports.txt`, 144 lines; 023's has 136).

Three things had to be decided on the way.

### Windows has no Ed25519

Asked of this machine (`BCryptEnumAlgorithms`): its signature
algorithms are DSA, ECDSA, RSA and ML-DSA, and ECDSA refuses the curve
(`STATUS_NOT_SUPPORTED`). hickory counts Ed25519 among the algorithms
it supports whatever is underneath, so a stand-in without it would
make every zone signed that way look forged. The product already
carries `curve25519-dalek` for WireGuard's key agreement, so the check
is written over it (`src/signature.rs`, 25 lines, the same steps as
ring's own file): no curve arithmetic of ours.

### Windows' check of RSA padding is more forgiving than ring's

The first version asked Windows to check the whole RSA signature
(`BCryptVerifySignature`). The comparison then found one kind of
signature Windows accepts and `ring` refuses, on all seven keys tried:
one whose record of which hash was used leaves out its empty parameter
(a spelling older software wrote; RFC 8017 gives the other as the one
to write, and RFC 5702 gives DNSSEC's bytes outright). Only the holder
of the key can make one, so it is not a forgery. But the aim was to
accept nothing `ring` refuses.

So Windows now does the arithmetic alone, and the stand-in builds the
one padded message a proper signature must open to and compares it
byte for byte (`src/rsa.rs`). Nothing is parsed, so nothing can be
parsed leniently. That is also how `ring` does it, and the known
forgeries of RSA signatures (2006 onward) were all against checkers
that read the padding instead of rebuilding it. Before Windows is
asked, the key is held to `ring`'s own limits (1,024 to 8,192 bits,
odd; exponent odd, 3 to 2^33 - 1; no leading zeros; the signature as
long as the modulus and below it).

### The curve library must be built with its plain arithmetic

Two findings, one of them a known flaw.

- **RUSTSEC-2026-0620** (first seen by our checks today):
  `curve25519-dalek` up to 5.0.0 can multiply wrongly in its AVX-512
  code. In 4.1.3 that code is built in when the compiler is a nightly
  (ours is, for the standard library) and picked at run time on a
  processor that has it. The multiplication concerned is the one an
  Ed25519 check does, with a point the other side chose.
- Built for smallest size, as the product is, the library's AVX2 code
  took **2.39 ms** for one check, fifty times `ring`'s.

Both go away with one setting, `curve25519_dalek_backend="serial"`,
which is the advisory's own answer for this version and which the
product has had since experiment 021 (so that the code that runs does
not depend on the processor). Here `.cargo/config.toml` sets it and
`src/lib.rs` refuses to compile without it, tried:
`error: build with --cfg curve25519_dalek_backend="serial" ...`.

The product so far uses the library for x25519 only, which the
advisory says is not affected on any setting. Its checks failed on the
advisory all the same, so the decision is now written in experiment
021's `deny.toml`, and its `check.sh` passes the same list to
`cargo audit` (it had no way to before).

## How it was compared with ring

`ring-by-windows/tests/against_ring.rs` has the real `ring` 0.17.14 as
a test dependency under another name. Each test makes inputs from a
generator with a fixed seed, puts each to both, and fails unless both
say the same; and where the right answer is known beforehand (a good
signature holds, one changed bit does not) that is asserted as well.

| | Inputs | Held by both | Refused by both | Differing |
|---|---|---|---|---|
| SHA-1, 256, 384, 512 | 1,200, each also fed in pieces | | | 0 |
| HMAC, four hashes | 800 | | | 0 |
| ECDSA P-256 | 3,000 | 300 | 2,700 | 0 |
| ECDSA P-384 | 3,000 | 300 | 2,700 | 0 |
| Ed25519 | 2,128 | 210 | 1,918 | 0 |
| RSA, 1,024 to 4,096 bits, three hashes | about 2,180 | 126 | about 2,050 | 0 |

The damaged ones: a bit changed in the signature, the key or the
message; a byte short or long; `r` or `s` nought, the group's order,
all ones; the other `s` that fits the same ECDSA signature (taken by
both, as DNSSEC allows); `s` plus the order for Ed25519 and the
signature plus the modulus for RSA (the same number, another spelling:
refused by both); keys that are not points, in the short form, or of
the other curve's length; RSA exponents of 1, 3 and an even number;
leading zeros; the other RSA padding (PSS); a signature made for
another hash; and RSA signatures whose padding was written by hand:
bytes after the digest, no record of the hash, and the record without
its empty parameter.

RSA keys and signatures for the test are made by Windows (`ring` makes
no RSA keys); ECDSA and Ed25519 ones by the real `ring`.

**Odd Ed25519 keys.** Keys of order 1, 2, 4 and 8, and keys spelt in
ways that are not the one proper way, were put to both with a
signature that only such a key can pass. Both libraries accept the
same ten of eleven. So this is how `ring` behaves, and every program
that checks Ed25519 with it. Such a key can only be published by the
owner of a zone, and only weakens that zone.

**On real zones** (`scripts/algorithms.sh`): SURF's and NLnet Labs'
"root canary" zones, one for each way of signing, asked of the build
with `ring` and the build with Windows.

| Zones | With `ring` | With Windows |
|---|---|---|
| RSA/SHA-1 (5, and 7 with NSEC3), RSA/SHA-256 (8, NSEC and NSEC3), RSA/SHA-512 (10), P-256 (13, NSEC and NSEC3), P-384 (14), Ed25519 (15); DS records by SHA-1, SHA-256 and SHA-384: 11 zones | Signed | Signed |
| Ed448 (16), which neither can check | Unsigned | Unsigned |
| The same with a signature that does not fit, for 5, 8, 10, 13, 14, 15: 6 zones | Wrong | Wrong |

And experiment 023's own tests (32) pass with the stand-in underneath,
as does its test that asks real resolvers about six names whose
verdicts are known.

## Speed

One check, built as the product is (`cargo test --release -- --ignored
--nocapture` in `ring-by-windows/`), by the clock that only goes
forward:

| | Windows | `ring` |
|---|---|---|
| ECDSA P-256 | 145 us | 59.0 us |
| ECDSA P-384 | 272 us | 665 us |
| Ed25519 | 58.2 us | 53.2 us |
| RSA 1,024 | 11.7 us | 7.20 us |
| RSA 2,048 | 30.2 us | 22.5 us |
| RSA 4,096 | 103 us | 78.7 us |
| SHA-256 of 300 bytes | 341 ns | 307 ns |

Windows' time includes taking the key in each time (it is not kept
between checks). P-256, the commonest, is two and a half times
slower; P-384 two and a half times faster.

A whole name, every signature from the root down, checked again from
answers already held (`resolvelab ask ... check`, the line "again"):

| | Windows | `ring` |
|---|---|---|
| www.cloudflare.com | 889 us | 426 us |
| ietf.org | 392 us | 215 us |
| ed25519.nl | 417 us | 312 us |

Under a millisecond either way, against the tens of milliseconds the
asking takes, and paid once for as long as the answer is kept.

## More, later the same day

The owner asked what the testing raises beyond "the two agree", and
whether the differences in speed are worth chasing.

**More real zones.** `scripts/algorithms.sh` now also asks about the
zones of extended-dns-errors.com, each broken in one named way: 49
names in all, and the two builds differ on none (19 signed, 8
unsigned, 22 wrong, by both).

| What is wrong with the zone | Both say |
|---|---|
| Nothing; not signed at all; no DS record | Signed; Unsigned; Unsigned |
| DS record with the wrong key tag, the wrong algorithm, a digest that fits nothing | Wrong |
| DS record naming an algorithm nobody has assigned | Unsigned |
| Signatures out of date, or not yet in date (all, or the one asked for) | Wrong |
| Zone key or key-signing key missing or not the right one | Wrong |
| Signed with Ed448, DSA or RSA/MD5 | Unsigned |
| The proof that a name is not there is broken (wrong hash, wrong next name, wrong signature, wrong salt, no parameters), and a name that is not there is asked for | Wrong |
| The same zones, asked for a name that is there | Signed |
| That proof made with 200 rounds of hashing (RFC 9276 says to stop trusting above a limit) | Unsigned |

A mistake of mine on the way, kept here because it is the kind that
hides a failure: the broken proofs were first asked about with a name
that exists, which never touches the proof, and came back "Signed".
The table is of the question that does touch it.

**What the comparison raised that is not about Windows or ring:**

- A name that fails is asked for again every time: the second
  question about a failing name went to the resolvers again (5.9 ms)
  where a good answer comes from memory (2 us). Experiment 023 keeps
  no failures. RFC 9520 says a resolver must, for at least a second,
  or a broken name becomes a way to make us ask without end.
- Zones signed with RSA/SHA-1 (algorithms 5 and 7), and DS records by
  SHA-1, count as signed, in both builds: hickory's choice. The IETF
  has been retiring SHA-1 in DNSSEC; what a validator should do with
  such zones today was not looked up.
- Zones signed only with what neither build can check (Ed448) are
  taken as unsigned, which is what the RFCs ask and also means such a
  zone gets no protection from us.
- Both libraries accept Ed25519 keys of small order (above).
- None of this tests hickory's limits on work per answer (how many
  signatures or keys it will try for one hostile answer). With a check
  costing 0.06 to 0.27 ms, that limit times that cost is the most a
  hostile zone can make us compute. Not read, not measured.

**Where Windows' time goes** (`src/windows.rs`, the ignored test
`where_the_time_of_a_check_goes`):

| | Taking the key in | The check itself |
|---|---|---|
| P-256 | 22.5 us | 115 us |
| P-384 | 26.1 us | 250 us |

So keeping keys between checks would save a sixth at most, and the
rest is how fast Windows' own curve code is: about half the speed of
ring's hand-written P-256, two and a half times the speed of ring's
P-384. Nothing of ours to tune. Not chased further.

**Where the bytes are now** (`./build.sh bloat`): the cryptography is
no longer on the list. The curve library is 6.9 KiB and the stand-in
under one. What is, and belongs to nobody's cryptography: hickory's
reading of every kind of record (17 KiB in one function), a general
base-32 encoder used for one thing (18 KiB), the parts of async code
that one-shot questions drag in (15 KiB), the standard library's
printer of symbol names for a panic's backtrace (12 KiB, and likely in
every program of the product), international names (6 KiB) for names
that arrive as ASCII, and a random-number generator (3 KiB) for
question numbers that our own asking never uses.

**Many at once** (`tests/against_ring.rs`, `many_at_once`): ECDSA
P-256 checks a second, by threads.

| Threads | Windows | `ring` |
|---|---|---|
| 1 | 7,032 | 15,218 |
| 4 | 21,838 | 52,044 |
| 8 | 33,037 | 72,752 |
| 20 | 42,443 | 100,849 |
| 40 | 39,240 | 96,900 |

Both rise in the same shape (this computer has 20 logical processors,
not all alike), so nothing in Windows' cryptography makes threads wait
for one another. And experiment 023 now keeps its validator between
names, after which a name already checked costs 20 us with either
library: see its README, "One validator, kept".

**Real chains, every signed bit changed** (experiment 023's recordings
and its test `every_bit_of_everything_signed`, run here over the
stand-in): eleven chains of signatures as they really were, covering
every algorithm, and each bit of everything signed in them changed in
turn.

| | Changes | Called wrong | Could not be settled | Let through |
|---|---|---|---|---|
| With `ring` | 249,283 | 248,040 | 1,243 | 0 |
| With Windows' cryptography | 249,283 | 248,040 | 1,243 | 0 |

The same to the last number: on a quarter of a million spoiled
answers the two did not once judge differently. (686 seconds against
614, in a build made for testing.)

## What else changes

- **No C is compiled.** `ring` is built from C and assembly by a build
  script; with it go `cc`, `find-msvc-tools`, `shlex`, `untrusted`,
  `getrandom` 0.2 and a second `windows-sys`. The lock file has 88
  packages for 023's 99, five of them new (`curve25519-dalek`, its
  macro crate, `cpufeatures`, `fiat-crypto`, `subtle`), all already in
  the product's. `deny.toml` now refuses `cc` and `untrusted`, so the real
  `ring` cannot come back unseen.
- **Windows' cryptography is updated by Windows**, not by us: a flaw
  in it is mended by Windows Update, and one in `ring` by our
  rebuilding. It is also the code Windows trusts for its own
  signatures.
- `cargo deny check`: advisories, bans, licences and sources pass,
  with the one decision above. `cargo audit` the same. `cargo vet` and
  cackle were not run here; 023's results cover everything but the
  five crates above.

## What it does not show

- The stand-in is ours, some 870 lines beside cryptography. It has
  been compared with `ring` on what is listed above and on nothing
  else. A difference on some input not tried would be a wrong verdict.
- hickory's own test suite was not run against it. Most of those
  tests make keys and sign with them, which the stand-in refuses to
  do; the ones that only check were not picked out.
- `ring`'s code was written to take the same time whatever the secret.
  Nothing here handles a secret (every key is public, every signature
  public), so that property is not needed for checking; it would be
  for signing, which is why there is none.
- The fixed handles used for the algorithms
  (`BCRYPT_SHA256_ALG_HANDLE` and the rest) need a Windows 10 of 2018
  or later by Microsoft's documentation as I remember it; not looked
  up again, and run only on build 26300.
- Whether Windows in "FIPS mode" refuses SHA-1 here was not tried.
- Not run in the clean virtual machine.

## Running it

```
./build.sh            built/native/resolvelab.exe, and the three sizes
./build.sh test       the stand-in against ring, then 023's tests over it
./build.sh bloat      where the bytes are, by crate
scripts/algorithms.sh both builds on the real test zones
```

`ring-by-windows/` and `harness/` each have a lock file; `harness/` is
experiment 023's source with a manifest that differs by the `[patch]`.
