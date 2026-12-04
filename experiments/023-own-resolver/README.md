# 023: a resolver of our own, as small as it can be, and what checking DNSSEC here would add

Status: built and run on 2026-11-30, on the development machine (on a
loopback port: no adapter, route or firewall rule touched) and in the
experiment 013 virtual machine (Windows 11 build 26300), where Windows'
own DNS Client was pointed at it. **Both shapes work.** Nothing here is
in smuga, and nothing of Nord or a key was involved.

## Questions

Experiment 021's README ("Taking somebody's resolver and cutting it
down") left four choices and the owner chose two to try
(2026-11-30: "option 2 and option 3 are good ideas for experimenting",
"yes fetch hickory and ring and do the security checking and vuln
checking, cackle too"):

2. **A pass-through of our own**: DNS questions in by UDP and TCP, out
   to several resolvers at once over HTTPS by Windows' own HTTP client
   (experiment 021's `shared/http.rs`, as it is), the answers compared.
3. **The same, with DNSSEC checked here** by hickory's validator
   (`hickory-net` 0.26.4, feature `dnssec-ring`), over our asking: none
   of hickory's own networking compiled in.

And beside it (owner: "go ahead and test in VM. Locally fine too if my
adapter doesn't get disturbed"): what a network can be known by without
asking anyone outside it: the router's own word for its outer address,
and the first routers on the way out.

## What was built

`harness/` builds `resolvelab.exe`, twice (`./build.sh`): without and
with the feature `validate`. Edition 2024. Built as the product is
(the standard library compiled in for size, `opt-level = "z"`, LTO, one
codegen unit, panics abort), so that sizes compare.

| File | What it is |
|---|---|
| `src/wire.rs` | As much of a DNS message as a pass-through reads: the question; what kind of answer came back; how long it may be kept; where its TTLs are. Everything else is passed on as the bytes it came as |
| `src/cache.rs` | What was answered lately: 512 entries, in memory |
| `src/ask.rs` | One kept HTTPS session to each resolver; every question to all of them at once; the decision |
| `src/validate.rs` | Our asking, as hickory's `DnsHandle`; hickory's `DnssecDnsHandle` around it |
| `src/signals.rs` | NAT-PMP, UPnP, and the steps out. No address is written |
| `cackle-probe/` | The validator's part alone, in a form that builds on Linux, for cackle |

### How an answer is decided

Every question goes to every resolver named, at once. Each answer is
read as one of four kinds: **found**, **nothing of that kind**, **no
such name**, **could not say**. When two have said the same kind, the
first of those two to arrive goes back to the asker, and is kept. The
addresses are not what is compared: of 42 names asked of three
resolvers, 14 came back with different addresses from different
resolvers, honestly (a large site gives each asker servers near it).

If no two agree, the most cautious answer goes back and nothing is
kept: "could not say" before "no such name" before an answer. A
resolver that checks DNSSEC says "could not say" of a forgery, and one
that filters says "no such name" of what it blocks; so a block or a
refusal by one is honoured against an answer by another. That is a
policy, and would be a setting.

### What is checked of every answer before it is used

It comes from outside, over TLS that says who sent it and not that it
is right:

- it is a well-formed answer, with nothing after the records it
  counts, and no length that runs past its end (names are stepped
  over, never followed, so a name that points at itself cannot loop);
- it answers the question that was sent: the same name, kind and
  class. A well-formed answer about another name would otherwise be
  kept under this one;
- its TTLs are cut to an hour, and "no such name" to five minutes.

One that fails is counted against its resolver (`unusable`) and not
used. A question that is not an ordinary one (an update, two
questions) is not passed on, and is counted. The test
`damaged_messages_are_harmless` damages real messages at random two
hundred thousand times (cut short, bytes changed, lengths and counts
raised) and requires that nothing panics.

**Every kind of record is carried**, because none is interpreted: the
frame around a record (name, kind, TTL, length) is the same for all of
them, known or not (RFC 3597). Only three are looked into: addresses
(to count how often resolvers differ), SOA (for how long "no such
name" may be kept) and the EDNS record. Windows' DNS Client asked for
A, AAAA, MX, TXT, SRV and DNSKEY through it in the virtual machine.

### The memory

A whole answer is kept under its whole question (name, kind, class,
whether signatures were wanted, whether it was asked for unchecked).
Never a record by itself: the classic poisoning is an answer that
carries extra records about some other name, and a memory of whole
answers has nowhere to put them.

- An answer: for its least TTL, at most an hour.
- "No such name" and "nothing of that kind": yes, kept, for what the
  zone's SOA record allows (RFC 2308), at most five minutes. Without
  it every program that asks for a name that is not there asks every
  resolver every time.
- "Could not say": not kept. The failure may pass.
- An answer on which the resolvers did not agree: not kept.
- 512 entries; when full, what is out of date goes, then whatever
  would have gone soonest. Nothing on disk.

Why so small, and not a cache library (the owner asked about `moka`):
Windows' DNS Client keeps answers too and is the only one that may ask
(experiment 022's lock), so most repeats never arrive. What this
memory is for is our own questions (a validator asks for the same zone
keys again and again: 1,057 of 1,254 questions in the run below were
served from it) and being emptied when the tunnel changes. `moka` is
made for hundreds of thousands of entries under many threads, with
admission by frequency; it brings `crossbeam-channel` (which
experiment 021 removed from libtelio by rule and bans),
`crossbeam-epoch`, `parking_lot`, `uuid` and `tagptr`. hickory's own
resolver uses it; hickory's validator uses the older `lru-cache`.

### hickory's validator over our asking

hickory 0.26 is in pieces: `hickory-proto` is the messages (no
network), `hickory-net` has the validator, `DnssecDnsHandle<H>`, which
wraps anything that implements `DnsHandle`: given a question, give
answers. `src/validate.rs` is that for our asking, in about forty
lines; the rest of the file is the "runtime" hickory's traits want
named (sockets and timers), which the validator does not use: ours
has sockets of a type with no values.

What it does with it: asks, through our handle, for the name; then for
the keys (DNSKEY) and the parent's word for them (DS) of each zone up
to the root, whose two keys (2017's and 2024's) are compiled into
hickory; and checks each signature with `ring`. Our handle sets the
"whether or not the signatures hold" flag (CD) on what it sends, so
that a resolver hands over a forged answer instead of refusing it, and
the judging is done here.

One thing that cost an hour: hickory treats `ietf.org` and `ietf.org.`
as different names, and with the first every answer looked like an
answer to another question and was called forged.

## Results

### Sizes

| | Bytes |
|---|---|
| The pass-through alone | 295,936 |
| With the validator, as hickory comes | 972,800 |
| With the validator, international-name tables left out | 855,040 |
| **What checking here adds** | **559,104** |

(The second row is from before the TCP listener was added, when the
figure below it was 854,016: the tables are 118,784 bytes.) (The service is 1,168,384 bytes; some of the 559 KB is shared with what
it already has, so the true figure there is a little less and is only
known by building it in.)

Where the 559 KB is, from the linker's map and `cargo bloat`:

| | KiB |
|---|---|
| `ring`'s table for the P-256 curve (`ecp_nistz256_precomputed`) | 148 |
| `ring`'s table for Ed25519 | 24 |
| hickory-proto (reading and writing every kind of record) | 85 |
| hickory-net (the validator) | 38 |
| `core`, instantiated for the above | 39 |
| `ring`'s code | about 33 |
| data-encoding (base64 and hex, for showing keys) | 18 |
| futures-util | 15 |
| idna (the code, without its tables) | 10 |

What was tried for size:

- **International-name tables left out: 119 KB less** (118,784 bytes). hickory-proto
  depends on `idna` so that a caller can hand it a name typed in any
  script and have it turned into the `xn--` form DNS carries. A
  resolver never does that: names reach it already in that form, put
  so by the browser or by Windows, and DNSSEC signs and compares the
  bytes. `idna`'s authors provide for this (`idna_adapter`'s README,
  "Turning off IDNA support"): pin `idna_adapter` to 1.0.0, and the
  Unicode tables (twenty-one crates of ICU4X) are not built. Checked:
  `xn--mnchen-3ya.de` resolves and is judged (unsigned), and a missing
  `xn--` name under `.example` is proved missing (signed). What would
  break is our own code handing hickory a name with non-ASCII letters
  in it, which it has no reason to do. `deny.toml` refuses the tables,
  so that a `cargo update` cannot bring them back unnoticed.
- hickory's log lines switched off (`tracing`, `release_max_level_off`):
  2.5 KB.
- Printing a time as a fraction (`{:.2}`) cost 14 KB, for the code
  that prints fractions. Times are printed from whole numbers.
- Not possible without a fork: `ring`'s two tables (it needs them to
  check the two commonest kinds of signature), and hickory's readers
  for every kind of record.

### Speed

All times by the clock that only goes forward (`Instant`;
`perf_counter_ns` in the script), in nanoseconds, shown to the
microsecond. `scripts/ask.py`: twenty names, A and AAAA of each, to
the program on a loopback port of the development machine; then the
same again. Three resolvers.

| | Pass-through | With checking |
|---|---|---|
| A question from nothing, middle | 10.4 ms | 22.7 ms |
| nine in ten within | 44.2 ms | 79.6 ms |
| The same question again (from memory), middle | 0.32 ms | 0.85 ms |
| Questions put to resolvers for the 40 asked | 42 | 197 |

- Waiting for a second resolver to agree cost 3.8 ms at the middle
  (from the first answer to the decision).
- Quad9 was first 34 times of 42 (middle 5.1 ms), Cloudflare 4 (16.6
  ms), DNS.SB 4 (7.1 ms, and no answer three times).
- Checking a name not seen before took 14.2 ms at the middle, nearly
  all of it the extra questions (the zones' keys); checking one whose
  keys are in memory, 0.47 ms.
- Checking here multiplies what is asked of the resolvers by about
  five on a cold start. The extra questions are for zone names the
  original question already named: nothing more about the user goes
  out, only more often.

### Checking, against names made to be wrong

| Name | Resolvers said | Checked here |
|---|---|---|
| ietf.org, www.cloudflare.com, nlnetlabs.nl, sigok.verteiltesysteme.net | found, "checked" | signed |
| google.com | found | unsigned (proved so) |
| no-such-name-zz9.ietf.org | nothing, "checked" | signed (its absence is proved) |
| dnssec-failed.org | could not say | **wrong** |
| sigfail.verteiltesysteme.net | could not say | **wrong** |
| brokendnssec.net | could not say | **wrong** |
| rhybar.cz | could not say (one of two in time) | **wrong** |

Four of four deliberately broken zones were judged wrong here, from
the records themselves, not on the resolvers' word.

### The supply-chain checks

For the 99 crates in `harness/Cargo.lock`:

- `cargo deny check`: advisories ok, licences ok, sources ok (crates.io
  only), bans ok. The bans are this experiment's own: no tokio, rustls,
  h2 or quinn (hickory's networking must stay out), no ICU tables, and
  `ring` only through hickory.
- `cargo audit`: no advisory against any of the 99.
- Build scripts (`scripts/build_scripts.py` of experiment 021, now
  taking another experiment's folder): twelve. One is new to the
  project, `portable-atomic`'s (through `once_cell`): read; it runs
  the compiler to learn its version and prints settings. `ring`'s
  compiles C and assembly, as in the product's own-TLS build.
- `cargo vet`, against the six organisations' reviews the product
  imports: 75 of the 99 have no review that covers the version here,
  among them hickory-proto, hickory-net, `time`, `data-encoding`,
  `ipnet` and `ring` 0.17.14. (The product itself lists 240 exemptions
  for the same reason, `ring` among them.) hickory has never been
  reviewed by any of the six.
- **cackle** (cargo-acl 0.9.1; Linux only, so run in WSL on
  `cackle-probe/`, 95 crates): **at run time no crate in the
  validator's tree uses files, the network or other programs.**
  hickory-proto and hickory-net use nothing at all, not even `unsafe`.
  46 crates use `unsafe` (`ring`, `time`, the futures crates and
  others). Files, programs and environment are used by build scripts
  only (`ring`, `proc-macro2`, `thiserror`, `libc`, `portable-atomic`,
  `quote`). `cackle-probe/cackle.toml` is what it wrote.

### Windows' own DNS Client, through it (virtual machine)

The guest's adapter was given 127.0.0.1 as its only resolver, with
`resolvelab serve 127.0.0.1:53 ... check` running. See the last
section for the three runs.

### Signs of the network that ask nobody outside

`resolvelab signals`, on the development machine's network and in the
guest (which is behind Hyper-V's router, then the real one):

| | Development machine | Guest |
|---|---|---|
| NAT-PMP to the router | no answer (1.78 s) | no answer |
| UPnP search | nothing answered (1.8 s). Windows' own search (`HNetCfg.NATUPnP`) finds no gateway either | nothing answered |
| Steps out: first router with a public address | the 2nd, in 3 to 5 ms | the 3rd |
| Five steps walked | 14 to 22 ms | 26 ms, or 420 ms when a router kept silent |
| The same routers each of three walks | yes | the public one yes; the home router answered once in three |

- This router tells nobody its outer address. Where one does, the
  answer is the router's own outer address, which behind a carrier's
  NAT is not what the internet sees. And asking costs 1.75 s of
  waiting when there is no answer: never in the way of a connection.
- **The first public router on the way out is there in 5 ms, was the
  same every time, and is learnt from the provider's own routers,
  which carry everything anyway.** It is not our address. But what
  the service wants is not the address: it wants to know whether this
  network's place in the world is what it was when the search was
  made, and a change of provider (the case a changed address is a
  sign of) changes this router too. Routers may keep silent (the home
  router did, twice of three, to the guest), so it is the first
  *public* one that is compared, and silence means "not known", never
  "changed".
- Not built into the service. As a first signal before the page at
  Cloudflare is asked, it would make that request unnecessary on a
  network seen before.

## What this does not do yet

Found by running it, or known and not built:

- **One thread for each question**, and looking at its two sockets in
  turn every fifth of a second. Right for a lab. The service would
  wait on both, woken by Windows when something arrives (tokio is
  already there), with a limit on how many questions are in hand, and
  one asking shared by everyone asking the same thing at once.
- **Names that must never go to a public resolver do**: the guest
  asked for `wpad.mshome.net` unprompted, and it went out. RFC 6761's
  names (`localhost`, `invalid`, `test`), `.local` (6762), `.onion`
  (7686), `home.arpa` (8375), the reverse names of private addresses
  (6303) and WPAD are to be answered here, as missing.
- Answers with private addresses for public names (rebinding) are not
  looked for.
- In the lab the validated path asks twice (once as the asker did,
  once with signatures); a product would give the asker the validated
  answer.
- A resolver that keeps giving unusable answers is counted and still
  asked.
- "ANY" questions are passed on (RFC 8482 would answer them short).
- Nothing is served past its time when no resolver answers (RFC 8767).
- No hostile resolver was stood up to send bad answers over HTTPS; the
  reading of answers was tested with damaged messages, not through a
  connection.

**Where each stands on 2026-12-02** (the list above is as it was
written on 2026-11-30):

- Threads: kept and used again ("Threads kept", "Threads for asking:
  quicker, and bounded"). Waiting on both sockets, woken by Windows, is
  still for the service.
- Names that must stay here: answered here as missing, the same
  evening ("Added the same evening"; `wire.rs`, tests in `ask.rs` and
  `validate.rs`).
- Rebinding: refused, on by default ("No address of this computer or
  its network for a public name").
- Asking twice: gone. The name is asked once, with its signatures, and
  the asker is given the answer that was judged ("What is served is
  what was judged").
- A resolver that keeps giving unusable answers: **still counted and
  still asked.**
- "ANY": declined here, nobody asked ("not implemented", RFC 8482 4.1).
- Past its time: served for a day ("Later still: answers past their
  time").
- A hostile resolver over HTTPS: **still not done.**

## Added the same evening

After the owner's questions on the first results (2026-11-30). The
program is now 303,104 bytes, 860,160 with the validator (which adds
557,056). 29 tests.

- **Names that never leave** (`wire::kept_here`): a name of one part;
  `localhost`, `invalid`, `test`, `local`, `onion`, `home.arpa`,
  `internal`, `lan`, `home`, `corp`, `mail`, `mshome.net`; `wpad`
  wherever it is asked for; the backwards names of private addresses.
  Answered here as missing, counted (`Here`), and no resolver is
  asked: a test stands up resolvers that count their questions and
  requires the count to stay at nothing. What it leaves undone: a
  network that really has such names wants them asked of its own
  resolver.
- **"No such name" is kept for the name, whatever was asked of it**
  (RFC 2308, section 5, "DNS NCACHE"): a name that is not there has no
  records of any kind, so its IPv6 address, mail servers and the rest
  are answered from the one kept answer. "Nothing of that kind" stays
  with the kind asked.
- **Resolvers that lie**, stood up in tests at the point where an
  answer arrives (`ask.rs`, tests): one that denies what two find, or
  finds what two deny, is outvoted; an answer to another question, and
  rubbish, are counted against their resolver and never used; no two
  alike gives the cautious answer and keeps nothing; one alone is used
  and not kept. **And what asking several cannot do**, as a test that
  says so: two that both "find" a name are believed whatever addresses
  they give, and the faster one's goes back. Agreement catches denial
  and refusal. It does not catch a wrong address; only the name's own
  signature does, where it has one.
- **Counters** beside those there were: answers with a private address
  for a public name (counted and passed on: some services do it on
  purpose); questions for names in international form (`xn--`:
  counted, and otherwise names like any other); answers put out of
  the memory while still good (if ever not nothing, it is too small).
- **Times in histograms** (`hist.rs`): four bins to each doubling, so
  what is read back is within a quarter of the truth at any size; 560
  bytes however many times are counted; two added bin by bin are the
  histogram of both, which gives one for each resolver, each way of
  deciding, and (`Rolling`) the last so-many spans beside the whole
  session. Finding a bin is a count of leading zeros and a shift. It
  knows nothing of DNS and is written to be lifted into the product.
- **Times shown** as three figures and a unit going up by thousands
  (`show.rs`): `3.58 us`, `7.34 ms`, `1.77 s`. Kept in whole
  nanoseconds by the clock that only goes forward.

A run with these, forty questions twice, three resolvers: from memory,
middle 3.58 us (the lookup itself; 281 us as the asker sees it, over
loopback); asked anew, middle 7.34 ms, nine in ten within 33.6 ms.

**The name our HTTPS requests give** (`resolvelab agent`, in the
virtual machine, after experiment 021's `shared/http.rs` was changed):
to anyone, none (`""`); to a server with its authority pinned, as
Nord's API is, `smuga`. Before the change it was `smuga` to everyone.

Not done: the same questions put to Unbound (told to forward) and
dnscrypt-proxy in the virtual machine, for comparison. Agreed to by
the owner; the programs have not been fetched.

## Later still: answers past their time, a larger memory, padding taken off

After the owner's second round (2026-11-30: "serve stale while
re-asking i like. cache size maybe more? also should we consider
compression in memory"). 306,688 bytes; 863,744 with the validator.
32 tests, and one more that asks for real.

- **An answer past its time** (RFC 8767) is held for a day more.
  Asked for within an hour of running out, it is given at once, with
  thirty seconds to live, and asked for again behind the asker's back;
  the next asker gets the new one. Only one asking-again runs for a
  name at a time. Later than that hour it is given only if no resolver
  answers. Nothing is asked that nobody asked for: the question behind
  is the asker's own, answered sooner. What it costs is an address up
  to an hour out of date, once.
- **The memory holds 4,096 answers**, about a megabyte at the most.
- **Padding is taken off an answer when it arrives.** Resolvers pad to
  468 bytes so that length says less on the wire; here that is done
  with. An answer that came as 468 bytes is kept, and given to the
  asker, as 69 or 91. That is the compression worth having: what is
  left is a few dozen bytes DNS has already packed (each name written
  once and pointed to), and a general compressor would spend more
  code and time than it saved on things this small.
- **A mistake of the same evening, found only by asking for real.**
  The rule that a name of one part never leaves also stopped the
  validator's own questions about `org` and the root (their keys, the
  root's word for them), and every signed name was then judged
  forged. Every test passed. One-part names asked about as zones
  (name servers, start of authority, DS, DNSKEY) now go out, and
  `validate.rs` has a test that asks real resolvers about six names
  whose verdicts are known: `./build.sh test live_ --ignored`.

### Checking signatures with Windows' own cryptography: read, not built

The owner (2026-11-30): "maybe our vendor/patch rules can make us
target windows vs static crypto? should still be able to support
non-windows builds". It can be done as a patch carried by rules, and
hickory is laid out for it: everything it takes from `ring` comes
through one name, `ring_like` (`hickory-proto/src/dnssec/mod.rs`),
which is `ring` or `aws-lc-rs` by feature. A third module of the same
shape over Windows' CNG, chosen for Windows alone, leaves other
systems on `ring`.

What the module has to give, for checking only: SHA-1, SHA-256 and
SHA-384 (`BCryptHash`); RSA signatures with either of two hashes, and
ECDSA on P-256 and P-384, which DNSSEC writes as the two numbers end
to end, the form `BCryptVerifySignature` takes. What stands in the
way:

- **Ed25519.** Whether CNG checks it was not found documented. Without
  it, zones signed that way alone must count as unsigned (hickory has
  a list of the algorithms it supports, to be shortened by one), not
  as forged; or a small Ed25519 in Rust is kept beside (the product
  already carries the curve, for WireGuard).
- **Signing.** `ring_like` also carries key pairs and random numbers
  for hickory's signer (544 lines), which a resolver never uses and
  which would have to be cut out under the same rule.
- It is a patch to cryptographic code, to be proved against hickory's
  own tests and the broken zones here before it is believed.

What it would save: `ring`, about 230 KB of the 557.

**Built since, as experiment 024**, and more simply than read here:
hickory is not patched at all. A crate of ours named `ring` gives the
names hickory uses and is put in by a `[patch]` line. 275 KB saved,
not 230. Windows has no Ed25519 (asked), so that check is over the
curve library the product already carries. See
`../024-native-checking/README.md`.

## The three runs in the virtual machine

`scripts/vm-resolver-lab.ps1`; the log is `third_party/vm/resolver-lab.log`
(not tracked).

1. **Long answers failed**: TXT of google.com and DNSKEY of org came
   back "Bad DNS packet" after 1.6 s. The program cut them to "ask
   again by TCP", Windows did, and nothing listened on TCP. Everything
   else worked. TCP (RFC 7766) is not optional.
2. With a TCP listener: thirteen of thirteen. But PowerShell had split
   `cloudflare,quad9,dnssb` into three words, and the guest asked
   Cloudflare alone.
3. Quoted, with three resolvers: see below.

Run 3, what Windows' DNS Client got (its own timing, whole
milliseconds):

| Asked | Got | Time |
|---|---|---|
| example.com, the ordinary way | 2 addresses | 65 ms |
| the same again | 2 addresses | 1 ms (Windows' own memory) |
| A and AAAA of ietf.org (signed) | 2 records each | 72 and 33 ms |
| dnssec-failed.org | "DNS server failure" | 36 ms |
| google.com (unsigned) | 6 records | 46 ms |
| MX of microsoft.com; SRV of _sip._tls.microsoft.com | 1 record each | 40 and 43 ms |
| TXT of google.com (1,176 bytes) | 17 records, by TCP | 210 ms |
| DNSKEY of org (869 bytes) | 4 records, by TCP | 178 ms |
| a name that is not there | the zone's word that it is missing | 24 ms |
| https://example.com, https://www.wikipedia.org | HTTP 200 | 130 and 107 ms |

What the resolver counted: 193 questions (its own, for zone keys,
among them), 120 from memory, 73 on which two resolvers agreed, none
split, none alone; two TCP connections; nothing unusable. An answer
from memory took 2 to 6 microseconds to find. The long answers cost
Windows about 150 ms more than the short ones: a UDP question, the
"ask by TCP" answer, then the TCP connection.

## 2026-12-01: questions in flight together, a leak, and every RFC

The owner: "we must ensure we are not a broken proxy nor broken
resolver", "should we have some threading model so we don't
bottleneck? Consider if we had multiple in flight?", "we should have
full internal is not escaped/leaked accidentally testing, right?"

### A leak, found by the first test that looked at the whole path

Until today the only test of "local names never leave" was of the rule
that decides it. `validate.rs` now has
`what_is_local_never_reaches_a_resolver`: two resolvers that write
down every question reaching them, 34 local names in three spellings,
fourteen kinds of record, with and without signatures asked for, and
each also put through the checking of signatures. 2,856 questions.

With signature checking on, **3,180 questions reached a resolver**.
The validator, told by us that `printer` does not exist, set out to
prove it and asked the resolvers about `printer` as a zone. Two
changes:

- a name that never leaves is not handed to the validator at all;
- a name of one part asked about as a zone (`org`'s keys) goes out only
  when our own validator asks on its way to a public name. From
  anybody else it is a private name. So `nslookup -type=ns com`
  through this resolver now says "no such name": a cost, taken for
  the default; it could be a setting.

The test was run with each change taken out, to see it fail. It also
holds the other side: checking `www.example.com` asks about that name
and the zones above it and nothing else.

Also kept here from today: `resolver.arpa` (RFC 9462: it had been
passed on, and a public resolver answered with a description of
itself) and `alt` (RFC 9476).

### One validator, kept

`check` made a new validator for every name, so the root's keys and
each top zone's keys were checked again every time. One is now kept
for the life of the resolver (`Core::kept`), remembering 16,384
checked sets of records where hickory's default is 1,048,576. A whole
name checked again from answers already held:

| | A new validator each time | One kept |
|---|---|---|
| www.cloudflare.com, with ring | 401 us | 21.1 us |
| www.cloudflare.com, with Windows' cryptography | 798 us | 19.3 us |
| ietf.org, with ring | 217 us | 15.7 us |
| ietf.org, with Windows' cryptography | 483 us | 19.3 us |

The difference between the two libraries (experiment 024) goes with
it: neither is asked.

### Forty at once (`scripts/burst.py`)

| | All answered after | Middle | Slowest |
|---|---|---|---|
| Forty different questions, from nothing | 625 ms | 190 ms | 625 ms |
| The same forty, again | 3.14 ms | 1.91 ms | 3.51 ms |
| One new name, forty times at once | 126 ms | 36.3 ms | 125 ms |
| That name forty times, again | 4.94 ms | 2.99 ms | 5.11 ms |

One at a time, a question from nothing took 7 to 14 ms (above). Forty
together take 190 ms each. The program's own counts say why: **424
askings of the resolvers for 208 different things**. A question for
something already being asked for does not wait for that answer: it
asks again. Forty questions for one new name are forty askings, and
each walks the same chain of keys. Half of everything sent was a
copy.

What this says about the owner's questions:

- **Checking signatures is not the bottleneck.** With the validator
  kept it is 20 us of a 190 ms wait.
- **Threads do help with checks**, and Windows' cryptography does not
  get in its own way: 7,000 checks a second on one thread, 42,400 on
  twenty (ring: 15,200 and 100,800; experiment 024, `many_at_once`).
- **Gathering checks into batches would lose.** A batch pays when
  starting the work costs more than the work, or when the arithmetic
  is cheaper for many at once. Here a check starts for nothing (it is
  a call on the thread that wants the answer), and neither ECDSA nor
  RSA is cheaper by the dozen. A wait of any length to fill a batch is
  that much added to every answer, for nothing back.
- **What would help**, in the order the numbers give: one asking
  shared by everyone waiting for the same thing; failures remembered
  (RFC 9520), which is the same waste one question at a time; and a
  limit on how many questions are in hand at once, which is for not
  being knocked over, not for speed.

None of the three is built.

### Every RFC

`RFCS.md`, written by `scripts/rfc_ledger.py` from the RFC Editor's
own index: 369 RFCs about the DNS that have not been replaced, each in
one place. 91 bind a resolver like this one: 26 kept, 17 partly, 6 not
kept, 24 not examined, 18 not used. 22 more are about what the DNS is
carried by. The six that bind us and are not done: limits on TCP
(9210), remembering failures (9520), SHA-1 signatures still trusted
(9905), the root's key cannot be learnt anew without a rebuild (5011,
9718), and no reason given when an answer is refused (8914).

RFC 5625, guidelines for a DNS proxy, is the one written for exactly
this program. It stands as "not examined": going through it point by
point is the next thing to do with that list.

## 2026-12-01, later: RFC 5625 point by point, and the rest of the list

The owner: "Do we have a way of ingesting RFCs from the canonical
APIs? ... 5625 and related shall be examined and tested, as well as
any further testing building you had planned."

### Taking the RFCs in

`scripts/rfc_ingest.py` reads the RFC Editor's own index
(`rfc-index.xml`: every RFC with its status, working group, what
replaces and updates what, and whether errata are reported), rewrites
`rfcs/index.tsv`, and says what changed since it was last read:
new RFCs, changed status, RFCs replaced, and loudest any of those that
`RFCS.md` lists as binding us. `text` fetches RFCs to read (into a
cache outside the repository) and `errata` lists what has been
reported against one. `rfc_ledger.py` then stops if any RFC is
unsorted, and lists every RFC that says of itself that it updates one
that binds us and was sorted as not binding.

### What RFC 5625 asks, and what was found

Read in full. Each point has a test in `harness/src/serve.rs` that
goes through real sockets on this computer's own address, with
made-up resolvers behind (the listener was moved out of `main.rs`
into that file to make this possible).

| Section | What it asks | Before today | Now |
|---|---|---|---|
| 4.1 | Flags it does not know must not stop a question | Held | Held, tested: nine combinations |
| 4.2 | With or without compression | Held for answers | Tested: an uncompressed answer with unknown records comes back byte for byte |
| 4.3 | Any kind, any class | **A record of kind 41 among the answers was taken off as if it were our EDNS record** | Mended; 28 kinds in 9 classes go through and come back as they were |
| 4.4 | Cut only when it must, and say so; never take the mark off | Held | Tested, with an answer that arrives already cut (and is then not kept) |
| 4.4.1 | TCP | Held | Tested |
| 4.4.2 | Do not refuse EDNS | Held, but **the asker's options went on to the resolvers** (a cookie; its network's address if it sent one), **a version that does not exist was passed on**, and **"bad version" coming back would have been read as an empty answer and kept** | The question for a resolver is written afresh; "bad version" is answered here; an answer's code is read in full |
| 4.4.3 | 4,096 bytes by UDP | Held | Tested: 3,000 bytes whole to an asker that takes 4,096 |
| 4.5 | A signed message goes on as it came | Held by accident | Tested, and nothing of it is kept |
| 6.1 | Each asker its own answer | Held | Tested: forty at once, each with its own number and spelling |
| 6.2 | Not reachable from outside | **Listened wherever it was told** | Refuses any address but this computer's own |
| 6.3 | An error answer, not silence | **Every packet it could not read was dropped**: an update, two questions, a damaged name. The asker waited out its retries | "Not implemented" or "format error" at once; an answer sent to us is still never answered |

Section 3 (be transparent) is not kept and is not meant to be: this
keeps answers, asks several resolvers, answers local names itself.
Section 5 is about DHCP.

From the RFCs beside it:

- **RFC 6891**: an asker that sends an EDNS record gets one back in
  every answer, also the ones written here (they had none); two EDNS
  records are a format error.
- **RFC 9210**: at most 32 TCP connections, one closed after five
  seconds of saying nothing, at most 256 questions in hand. Past a
  limit a question is told "could not say" at once and a connection
  is closed: 16 questions at once against a limit of 4 gave 4 answers
  and 12 refusals, the refusals well before the answers, and nothing
  unanswered.
- **RFC 8914**: the reason is said, to an asker that can read it:
  signed and wrong (6), nobody answered (23), past its time (3, 19).
- **RFC 9520**: failures are remembered (below).

- **RFC 8906** ("failure to communicate"), read after 5625: a flag
  not understood is not copied into the answer; a resolver's own EDNS
  size, version and flags are replaced by ours on the way back; **an
  answer cut short to "ask again by TCP" had lost its EDNS record**,
  and now keeps one.
- **RFC 2181, 8**: a time with its highest bit set is no time at all.
  It had been read as 68 years and cut to our hour.
- **RFC 6604**: "no such name" reached through an alias had been kept
  as "this name does not exist, whatever is asked of it". The name
  does exist (it is an alias); what it points to does not.

### The three things planned

**One asking for all who wait for it.** Forty questions at once for
one new name: each resolver asked once, thirty-nine waited (4 ms
each); all answered after 23.6 ms where it had been 126 ms. The whole
run of `scripts/burst.py`: **204 askings for 204 different things**
(before: 424 for 208), 272 questions answered by waiting.

**Failures remembered** (RFC 9520). A resolver says it cannot say:
not asked again for five seconds, then ten, to five minutes. Nobody
answers at all: one second, then two, to thirty, since that is more
likely our own connection; and forgotten when the caller says the
connection has changed. A failure never takes the place of an answer
past its time: with the resolvers gone, a name with an old answer was
asked for again at every question and each asker waited two seconds
for nothing; now the old answer is given at once.

**A limit on what is in hand.** Above.

And what the measuring showed beside: the first question after
starting pays for three TLS connections. Forty different questions
from nothing take 178 ms each in the middle; after one question by
itself first, 75 ms (`burst.py --after-one`). A service that asked
for the root's keys when it started would have its connections open
and those keys checked before anybody asked for anything, and would
tell nobody anything by it.

### Is each test worth having

`scripts/each_fix_out.sh` takes out, one at a time, twenty things the
resolver does on purpose (the two leak fixes, the error answers, bad
version, the address check, both limits, the shared asking, both
kinds of remembered failure, and eleven points of reading, writing
and keeping messages) and runs the test meant to notice. All twenty
fail when they should. It first requires every test to pass as the
code stands: without that, a test failing for some other reason was
once counted as noticing. It is to be run whenever one of those tests is changed,
and added to with every fix.

Tests: 58 (33 yesterday), and the test of damaged messages now puts
all 200,000 through every function that reads or writes one, and
requires every answer written here to be one we can read ourselves.

### Still open in `RFCS.md`

Three that bind us and are not done: SHA-1 signatures still trusted
(RFC 9905), and the root's key cannot be learnt anew without a
rebuild (5011, 9718). Twenty-two not examined, most of them what
hickory does for us.

## 2026-12-01, last: real chains of signatures, kept and tampered with

Until now "a forged answer is refused" rested on test zones somebody
else keeps broken on the internet (49 names, experiment 024), which
can be asked only while they are there and only in the ways they are
broken. Now:

**Eleven chains recorded** (`resolvelab record`, files in
`harness/src/recorded/`, 82 KB): every answer the checking of one name
used, from the root's keys down, as one resolver gave them. Between
them every algorithm in use (RSA/SHA-256, RSA/SHA-512, ECDSA P-256 and
P-384, Ed25519); names that are there; names that are not, proved the
old way (NSEC), the hashed way (NSEC3) and the short way large
operators use (RFC 9824, as ietf.org answers); and names with nothing
of the kind asked for. Public records of public names.

**Checked again offline**, by made-up resolvers that say what was
recorded, with the validator's clock stopped at the time of recording
(the signatures were in date for about two weeks; the tests are to
pass for good). Forty days earlier and a year later every chain is
refused.

**Tampered with.** One bit changed in anything that is signed, in any
answer of a chain; then the name must be called neither signed nor
unsigned. In the ordinary tests 984 such changes (three seconds); as
`every_bit_of_everything_signed`, every bit there is:

| | Changes | Called wrong | Could not be settled | Let through | Took |
|---|---|---|---|---|---|
| With `ring` | 249,283 | 248,040 | 1,243 | 0 | 614 s |
| With Windows' cryptography (experiment 024) | 249,283 | 248,040 | 1,243 | 0 | 686 s |

The same numbers to the last one: on a quarter of a million spoiled
answers the two libraries did not once judge differently.

What that found, in the order it found it:

1. **A changed signature that changed nothing**: a zone with one key,
   that key named by its parent's DS record, and a bit changed in the
   signature the key carries over itself. Still "signed". Read in
   hickory's source before it was believed: each key is first held
   against the parent's DS records, and the keys' own signature is
   needed only to take on keys the parent does not name. Nothing rests
   on that signature when the parent vouches for every key, so the
   test leaves exactly that case out, and says why.
2. **`com` spelt `Com`** as the signer's name in a signature: the same
   name, signed in lower case whatever its spelling (RFC 4034, 6.2).
   Left out likewise, for the letters of such names only.
3. **A hole of ours.** Of the changes, about one in 250 ends not in
   "wrong" but in "could not be settled" (a changed byte that makes a
   record unreadable, mostly). The listener refused only "wrong". An
   answer goes to the asker now only when the checking ends in "signed
   and holds" or "proved unsigned" (`Checked::refused_for`); what
   cannot be settled is refused with its own reason (RFC 8914, 5).
   The cost: when the keys to check a name by cannot be fetched, the
   name is refused. That is what a validator is.

The whole way to the asker is tested with the same recordings
(`only_what_is_signed_and_holds_reaches_the_asker`): the answer as
recorded goes through; with one bit changed, "could not say" and the
reason.

### What is served is what was judged

Thinking through that last hole showed a larger one. With checking
on, the asker's question went to the resolvers as it came, and that
answer went back to the asker; then the name was asked for *again*,
with signatures, and that second answer was the one judged. A
resolver could give the true, signed records to the second and
anything at all to the first. (The two that must agree agree on the
kind of answer, not on the addresses in it.)

Now there is one answer (`validate.rs`, `judged`). The name is asked
for once, with its signatures. That answer is put in the validator's
hand, which judges it and asks only for the keys above it. If it
holds, the same bytes are made into the asker's answer: under its own
number, cut to its size, and without the signatures and proofs if it
did not ask for them (RFC 4035, 3.2.1: read and written again by
hickory, since taking records out of a message means rewriting every
pointer after them).

Tested with resolvers made two-faced for the purpose
(`what_is_served_is_what_was_judged`): the forged address does not
reach the asker and the question that would fetch it is never put;
and with one that says one thing the first time and another the
second (`the_answer_in_hand_is_the_one_that_is_judged`). One question
fewer goes to the resolvers for every name, besides.

The two flags of checking now mean what RFC 4035 says (3.2.2, 3.2.3)
and RFC 6840 (5.8, 5.9): "checking disabled" from an asker means it
gets the records unjudged, to check itself, and its flag back;
"authentic data" in an answer is set only when we checked, it holds,
and the asker asked to be told. A resolver's own claim to have
checked is no longer passed on as ours.

### An answer lost, one run in ten

Running the tests over and over while something else kept the
processors busy, one of them failed about one time in ten: a question
got no answer at all. It was never the same question twice.

The listener waited for packets with a time limit (to look up and see
whether it had been told to stop). Microsoft's documentation of that
limit says: "If a send or receive operation times out on a socket,
the socket state is indeterminate, and should not be used". A packet
arriving just as the wait gives up can be lost, and with a wait of
ten milliseconds that moment comes often. The listener now waits
without limit, a thread to each socket, and is woken to stop by a
packet from this program itself (`serve.rs`, `run`). 140 runs since,
none lost.

Worth remembering wherever else a socket is given a time limit and
then used again: experiment 021's own code has not been looked
through for it.

### What the RFCs' own text corrected

`scripts/rfc_ingest.py text N` puts the RFC in front of whoever is
writing about it. Four things written here from memory were wrong or
incomplete, found by reading:

- **RFC 9476 (`alt`)** says a caching resolver should treat such names
  like any other. I had written that it asks for them to be kept
  here. They are still kept here (a name typed into some other naming
  system is not sent to three resolvers, and the answer is "no such
  name" either way), but as our choice against the RFC's advice, and
  `RFCS.md` now says so (a standing of its own: "otherwise").
- **RFC 6761 (`localhost`)** asks a caching resolver for the loopback
  address, not "no such name". Mended.
- **RFC 9462 (`resolver.arpa`)** asks for "nothing of that kind", not
  "no such name", from a resolver with no encrypted way to offer.
  Mended.
- **RFC 8767 (stale answers)**: its example waits 1.8 seconds for a
  fresh answer before giving an old one. Ours gives the old one at
  once and asks behind, by the owner's choice; said so now.

### Where the tests stand tonight

64 tests in the ordinary run (33 yesterday), one more of every bit
(ten minutes), and ten that ask real resolvers.

`scripts/each_fix_out.sh` now takes out 29 things in turn. Twice
tonight it showed a test that could not notice its own subject:

- the test that the validator judges the answer in hand passed with
  that taken out, because the second asking was answered from memory
  with the first answer. The resolver in the test now says its answers
  may not be kept;
- the test that what cannot be settled is refused passed with that
  taken out, because every such change found so far also leaves the
  answer unreadable, and that stops it a second time. The rule is now
  tested directly as well, and with an answer that has had everything
  taken out of it (refused).

And once it did not finish: with the check of the listening address
taken out, the listener was asked to listen everywhere, could not then
be woken to stop, and the test waited for ever. Each run now has five
minutes.

The lesson of all three is the one the owner drew before any of them:
a test that passes says little until it has been seen to fail.

Asked for real after all of it (2026-12-01, with checking on, through
the listener, Windows' cryptography underneath): forty questions, all
answered; dnssec-failed.org refused four times of four; the six names
with known verdicts and the 49 test zones judged as before by both
builds. From memory a question is answered, signatures checked, in
255 us in the middle.

Sizes now: 322,048 bytes without checking (306,688 this morning),
888,832 with `ring`, 612,864 with Windows' cryptography.

`RFCS.md` at the end of the day: of the 92 RFCs that bind a resolver
like this one, 30 kept, 28 partly, 3 not kept (SHA-1 still trusted;
the root's key cannot be learnt anew, twice over), 1 done otherwise on
purpose (`alt`), 8 not examined, 22 not used. In the morning: 26, 17,
6, none, 24, 18.

## 2026-12-01, evening: the wire watched from outside

The tests watch what reaches a resolver from inside the program. In
the clean virtual machine the wire itself was recorded
(`scripts/vm-leak-lab.ps1`: Windows' own packet monitor on the guest's
adapter; `scripts/wire_check.py` reads the recording), while Windows'
DNS Client, pointed at `resolvelab serve` on 127.0.0.1 with checking
on and Windows' cryptography underneath, was asked for fifteen names
that must stay on the computer, each carrying a word found nowhere
else, and then for public names. 972 packets.

| Part of the run | The word readable on the wire | Plain DNS (port 53) | To the resolvers |
|---|---|---|---|
| Local names, asked of DNS alone | In no packet | None | HTTPS only (for names Windows itself was asking: its update and telemetry services, seventeen of them in the resolver's list) |
| The same names "the ordinary way" | **Yes: by mDNS, LLMNR and NetBIOS** | None | Two packets |
| Public names | In no packet | None | HTTPS only |

**Our part holds.** All 28 questions carrying the word that reached
the resolver were answered here; none went up; no packet anywhere in
the recording was plain DNS.

**Windows' own part does not, and that is outside this program.**
Asked for a name the ordinary way, Windows first asks DNS (us: "no
such name") and then calls out on the local network by its three
other ways of finding a name. `zzleak7q-printer` went out by LLMNR and
(cut to fifteen letters) by NetBIOS; `zzleak7q.local` and
`zzleak7q-printer.local` by mDNS. Anybody on the same network hears
those. Names of more than one part other than `.local` did not go out.
This is how Windows behaves with any resolver; what the product should
do about it while a tunnel is up (the kill switch may already stop
it, which has not been looked at) is a decision, not a bug here.

Seen on the way:

- `org` asked for its keys (DNSKEY) by Windows was answered "no such
  name" here: the cost, named this morning, of keeping names of one
  part from leaving when anybody but our own validator asks.
- `localhost` got the loopback address and `resolver.arpa` "nothing of
  that kind", as their RFCs word it; the name signed wrongly on
  purpose got "server failure"; a long answer came by TCP.
- Windows' `Resolve-DnsName` cannot ask for kinds 64 and 65 at all, so
  those two were not asked.

## 2026-12-01: the root's key, read up (RFC 9718, 5011)

The owner: "Do read 9718 and follow the chains of related, does ingest
already cover that?" It did not: `rfc_ingest.py chain N` now prints
what an RFC replaces, updates and cites, and what does so to it, each
with where `RFCS.md` has it (or "NOT IN OUR LIST").

RFC 9718 replaces 7958 and cites, of what matters here, 5011 (learning
a new key in band), 4034 (how a key's digest is made) and 5652 (the
signature format of the published file). It is a complement to 5011,
not a substitute, in its own words: "one way to establish an initial
trust anchor".

What it gives: a file at
`https://data.iana.org/root-anchors/root-anchors.xml` with, for each
root key past, present and to come, its tag, algorithm and digest, the
date it is good from and (once retired) the date it is good until. Two
reasons to believe the file: it came over HTTPS from that host, or a
signature beside it (`root-anchors.p7s`) made under an authority of
ICANN's own, whose certificate one must already have. Its two rules
for whoever uses the file: not to use a key outside its dates, and not
to use one whose digest does not fit its key.

The state of things today, seen and not assumed: hickory has two keys
compiled in (20326, 38696). In today's recordings the root's key set
is signed by 38696 and still lists 20326. So a change has lately been
made, and this program came through it only because the newer key was
already compiled in.

A plan, for the owner to accept or not (nothing is built):

1. **Keys come with the program**, as now, and a new release carries
   new ones. Enough as long as people update between a new key's
   publication and the old one's retirement, which has been more than
   a year.
2. **A look at IANA's file now and then** (monthly, say; over the
   tunnel when there is one), by the HTTPS client we already have. A
   key in the file that we do not have is taken on only if the root's
   own key set, fetched as any answer is, contains it **and** is
   signed by a key we already trust. That is 5011's safeguard (the old
   key vouches for the new) without its thirty-day wait and its
   bookkeeping, and it means a false certificate for data.iana.org
   alone gets an attacker nothing. What is taken on is kept in a file
   only SYSTEM can write.
3. **When nothing we hold fits any more** (a copy not run or updated
   through a whole change of keys): everything signed is refused, and
   the program must say so plainly and say that it needs updating. It
   could instead believe IANA's file on the strength of HTTPS alone
   (or of ICANN's signature, checked with Windows' own means); that is
   a decision about whom to trust when the chain of trust is broken,
   and should be the owner's, not a default.

Not in the plan: RFC 5011 as written. Its waiting time is counted in
days of watching, which suits a resolver that is always on and not a
laptop.

## 2026-12-01, night: was the list complete; what else leaves the machine

### The chains of everything already in the list

The owner: "did we need to ingest all the other previously ingested
but with their chains? In case the work earlier was incomplete?" The
text of all 114 RFCs in `RFCS.md` (92 that bind us, 22 that carry the
DNS) was fetched and read for what each cites, and the index for what
each replaces and updates. 633 different RFCs are cited; 428 of them
are not in our list. None of the 428 is about how names are asked for
or answered. They are the words every RFC begins with (2119, 8174),
the protocols underneath (TLS, TCP, HTTP, IPv6, their older versions),
the registries of addresses, encodings and ciphers. So the first
sorting, by working group and by title, missed nothing of its own
subject. What the pass does turn up worth knowing for the next
question is about addresses and privacy, not names: 7721, 7824 and
4941 (what a computer's address and its DHCP requests give away).

### What else leaves the machine

In the recording of the virtual machine (972 packets), beside our
HTTPS to the resolvers:

- LLMNR: the marker, and **the computer's own name**, asked for by
  Windows itself;
- mDNS: the marker under `.local`; a browser's own search for devices
  to cast to; and a real device on the network answering it, which
  means multicast from the network the host is on reaches the guest;
- NetBIOS names: the marker;
- plain HTTP (port 80) to public addresses, four packets (in the
  resolver's list at the time: a certificate-status host of
  Microsoft's, and its update and telemetry hosts by HTTPS).

What the product's kill switch does with these, read in experiment
021's `service/src/wfp.rs` and not yet seen on a wire: while it is
engaged everything is blocked on every adapter but loopback, the
tunnel's adapter, the VPN server's own address, DHCP with IPv6's
discovery of neighbours and routers, and DNS to named resolvers
through the tunnel alone. So on the ordinary network LLMNR, mDNS and
NetBIOS are stopped. **On the tunnel's adapter nothing is stopped**,
and whether Windows sends those calls into the tunnel (where the VPN
provider would read the names) is not known: it needs a recording on
a real connection. While not connected nothing of ours is in the way,
and Windows behaves as Windows does.

Other ways a name or the computer's identity gets out that are known
of and were not exercised in that run, to be gone through one by one:
DHCP (the request carries the computer's name; permitted, since the
machine needs an address); a browser's own encrypted DNS (it goes
round any resolver of ours, though through the tunnel); resolvers
that a network names for IPv6 by router advertisement; the search for
a proxy (WPAD) by DHCP and by LLMNR; Windows' connectivity test (a
DNS question and a plain HTTP request to Microsoft); the time service;
discovery of devices (SSDP, WS-Discovery) and file sharing's own
names; certificate-status requests in plain HTTP.

### How much SHA-1 there is, and what it risks

From the root zone itself (read 2026-12-01, serial 2026120102): of
1,435 top zones 1,349 are signed, and **three** of those with a SHA-1
algorithm and no other (`gd`, `la` and Laos's name in its own script).
Among second-level names the registry of `.nl` reports 0.15 per cent
of its signed names on a SHA-1 algorithm (SIDN; found by search, the
date of the figure not given). No measure of our own.

What the choice means in those terms: the RFC's way makes everything
under those three top zones unsigned to us, including names there that
are themselves signed well, because the chain passes through the top
zone. hickory's way keeps checking them.

The risk on the other side, as those who worked it out in 2020 put it
(Tony Finch at Cambridge, and APNIC's write-up, after the first
"chosen-prefix" collision on SHA-1, which cost some tens of thousands
of dollars of rented machines): a signature can be forged in a zone
where the attacker can get records of his own choosing signed, as in
a zone many parties share. A zone that signs only its own data was
judged not at immediate risk. So counting SHA-1 is a risk in shared
zones signed with it, and no risk elsewhere; not counting it gives up
the protection of every name under those zones.

### How often the root's key changes, and a watch on it

`scripts/root_keys.py` asks IANA's list (RFC 9718) which of the
root's keys are in force and holds them against the two compiled into
hickory, by tag and by digest. Today: IANA lists three keys; 19036
retired on 2019-01-11; 20326 good since 2017-02-02; 38696 good since
2024-07-18; we hold both that are good, and their digests are IANA's.
So three keys in sixteen years, and the newest was on IANA's list more
than two years before it was seen signing (today). The script exits
with an error the day IANA lists a key the program does not hold:
that is the day a release is owed, with a year or more to make it.

### Beside Unbound and dnscrypt-proxy

`scripts/vm-baseline-lab.ps1`, in the virtual machine (2026-12-01,
with the owner's leave; both downloaded inside the guest and held to
their makers' SHA-256). Ours with checking on and Windows'
cryptography (experiment 024); Unbound 1.26.2 checking signatures and
forwarding by TLS to Cloudflare and Quad9; dnscrypt-proxy 2.1.21 with
its example settings as they come. `resolvelab probe` put the same 36
questions to each. Where they differ:

| Question | Ours | Unbound | dnscrypt-proxy |
|---|---|---|---|
| An operation that is not a question (status, update) | not implemented | not implemented | **answered as if it were a question** |
| No question in it; two counted and one there; two EDNS records | format error | format error | no answer |
| EDNS in a version that does not exist | bad version | bad version | answered |
| An asker with no EDNS | none back | none back | an EDNS record back all the same |
| A long answer to an asker who takes 512 bytes | cut short, come back by TCP | the same | **1,187 bytes sent** |
| An answer sent as if it were a question | no answer | no answer | **answered** |
| Any kind (255) | **server failure, "wrongly signed"** (wrong: see below) | 3 records | 3 records |
| A name signed wrongly on purpose | refused, with the reason (6) | refused, no reason | refused, no reason |
| `localhost` | the loopback address | the same | no such name |
| `probe.local` | no such name | server failure | no such name |
| `_dns.resolver.arpa` | there, with nothing | no such name | no such name |
| The keys of a top zone (`org`) | **no such name** (ours keeps one-part names here) | 5 records, checked | 5 records, checked |
| The class Chaos | passed on | answered | no such name |

Everything else came out the same from all three. The measures:

| | Ours | Unbound | dnscrypt-proxy |
|---|---|---|---|
| Twenty names from nothing, middle | 50 ms | 117 ms | 268 ms |
| The same again, middle (too coarse to compare: see below) | 0.79 ms | 0.33 ms | 0.39 ms |
| Memory of its own after that | 5.6 MB | 5.9 MB | 67 MB |
| Programs and libraries on disk | 0.6 MB | 69 MB | 12 MB |
| Packets on the wire for the whole set | 2,667 (591 kB) | 786 (255 kB) | 5,817 (2.3 MB, most of it fetching and trying its list of servers) |
| Plain DNS sent | none | none | two names, to find its lists |

What this says of ours:

- **One real fault, mended.** To "any kind", and to the other
  questions that are for no kind of record (signatures by themselves,
  46; hashed proofs, 50; 249 to 255), hickory's validator says
  "wrongly signed" of whatever comes back, and ours passed that on as
  a refusal with the reason "wrongly signed": an accusation of forgery
  where there was none. With checking on, such a question is now
  declined here ("not implemented", reason "not supported", RFC 8914
  code 21) and nobody is asked. RFC 8482, 4.1: whoever answers "MAY
  decline to provide a conventional ANY response". The other way,
  passing on what a resolver said unchecked, was not taken: it would
  let through the one thing checking is for. An asker that sets
  "checking disabled" still has its question sent on. Test
  `what_is_no_kind_of_record_is_declined_here_and_nobody_is_accused`,
  which fails with the fix out (seen), and is in `each_fix_out.sh`
  (30 there now). Seen live afterwards.
- **A remembered answer: the figures above cannot say.** The first
  writing of this section said ours was twice as slow as theirs "since
  every answer is judged afresh". That was read off too coarse a
  measure and the reason was a guess; measured properly the same
  night, on the development machine (two thousand questions down one
  socket, every time kept): 89 microseconds in the middle with
  checking off, 108 to 173 with it on (by which names: a signed one
  costs more to judge again), 99 in 100 within 0.28 ms. So judging a
  remembered answer again costs 25 to 85 microseconds on a path of 89,
  and keeping the verdict with the answer would save that much and no
  more. What the two lines of the table are: twenty samples, a socket
  opened for each, read out of a histogram whose steps below a
  millisecond are a quarter of one wide (0.79 against 0.33 is three
  steps against one); and in the virtual machine ours was writing a
  line for every question down a pipe to PowerShell, which the others
  were not. `probe` now ends with the two thousand down one socket, so
  the next run beside the others will say. Not yet run there.
- **Three times the packets.** Each question goes to two resolvers at
  once, and the keys and proofs are asked for as questions of their
  own; Unbound sends each once down one connection. The price of
  asking two and believing neither.
- **`org`'s keys.** Both others answer; ours does not, since a name of
  one part is taken for a computer's name on the local network. Open
  (see the decisions).
- dnscrypt-proxy with its example settings is the loosest of the
  three as a proxy (it answers what is not a question, and overruns
  an asker's 512 bytes). Not a mark against its privacy, which was not
  measured here.

Also in that recording: while ours ran, Windows in the guest asked
its own resolver (the virtual network's, by plain DNS) for a
telemetry host of Microsoft's. Nothing of ours: the run does not
point Windows at the resolver under test.

## 2026-12-01, late: the chain of keys asked for at once

What checking costs a name not seen before (twenty of them, one after
another, through the listener): 20 things asked of the resolvers with
checking off, 143 with it on, 8 ms in the middle against 59. The
validator asks for each zone's keys and its parent's word for them one
after another, each waiting on the one before.

**Built:** when a name is asked for that is not in memory, the
questions the validator goes on to ask (as the recorded chains show
them: the root's keys, and for the name and each zone above it the
keys and the parent's word) are put at once, each on a thread, into
the resolver's memory (`validate.rs`, `chain_at_once`). The validator
finds them there, or finds them on their way and waits for that one
asking. It gives away nothing new: the same questions to the same
resolvers about the name and the zones above it. A name that stays
here is never asked about; with that guard out the test saw `nas`
reach a resolver. Test `the_chain_is_asked_for_at_once_and_gives_
nothing_new_away`; in `each_fix_out.sh` (31 there now).

Also built, and measured as worth nothing: the root's keys and those
of twelve top zones fetched at the start and looked at again every
five minutes (`main.rs`, `WARM`).

Measured (four runs of each, taken in turn; `RESOLVELAB_CHAIN_IN_TURN`
and `RESOLVELAB_START_COLD` are the settings):

| | Middle | Nine in ten | Slowest | All twenty | Answers from resolvers | Kept |
|---|---|---|---|---|---|---|
| One after another, nothing warm (as before) | 49 ms | 173 ms | 425 ms | 1,333 ms | 286 | 143 |
| At once, nothing warm | 37 ms | 116 ms | 133 ms | 971 ms | 372 | 186 |
| At once, twelve zones warm | 36 ms | 117 ms | 170 ms | 934 ms | 376 | 188 |

- At once: a quarter off the middle, a third off the slow end, and the
  worst case of 425 ms gone. Less than hoped for (10 to 20 ms was the
  guess): names that are aliases lead into other zones (a content
  network's), whose chains are not known until the answer is in and
  are still walked one after another. Asking for those at once when
  the answer arrives is the next step.
- It costs 30 per cent more questions, not "a few": for a name in a
  zone that is not signed (14 of the 20) the validator stops at the
  first zone whose parent says so, and what was asked ahead below that
  was not needed. Each is kept, so memory holds 30 per cent more for
  such names.
- Warming top zones adds nothing that can be measured once the chain
  is asked for at once: their keys come back in the same trip as the
  rest. So neither a longer list, nor one learned from use, nor every
  top zone (about 2,800 questions at each start and two thirds of the
  memory's 4,096 places) would buy anything. A candidate for taking
  out again.

## 2026-12-01, last of the night: what it costs the computer

The owner: "for our DNS solution to be the best it can we should
audit not just binary size, but also PF and deltas, cswitches and
delta, latency? how much memory goes into caching those 4096 slots?
we never decided if that was right sized or not."

`scripts/audit.py`, against `./build.sh count` (the validator's build
with every allocation counted, feature `count`: for measuring only).
Sixty names not asked for before, then 4,000 questions for the same
names, on the development machine.

| | Checking off | Checking on |
|---|---|---|
| At rest before anything is asked: memory of its own | 1.5 MB | 9.5 MB (connections already open: it asks ahead at the start) |
| **A new name**: allocations | 126 | 1,541 |
| bytes asked of the allocator | 9 kB | 262 kB |
| page faults | 70 | 388 |
| processor time (its own and the system's, half each) | 7 ms | 24 ms |
| **A remembered answer**: allocations | 17 | 95 |
| bytes asked of the allocator | 0.9 kB | 21 kB |
| page faults | 5 | 8 |
| processor time | 0.35 ms, more than half of it the system's | 0.39 ms |
| After all of it: memory of its own | 6.2 MB | 14.8 MB |
| of which held through the allocator | 0.13 MB | 1.0 MB |
| Answers remembered | 60 (6.9 kB) | 518 (141 kB) |
| Threads, handles | 17, 1,260 | 31, 1,328 |

Processor time comes in steps of 15.6 ms and is good only as a sum.
Switches between threads could not be measured: Windows keeps no
total for a process that outlives its threads, and the count for the
whole computer swung between 16,000 and 45,000 a second at rest. The
times in this run are not the resolver's: it was writing a line for
every question down a pipe (429 microseconds for a remembered answer
here, 89 to 108 when it writes to nowhere). Which is what it was doing
beside Unbound in the virtual machine.

What it says:

- **The memory is not where it was thought to be.** Everything that
  goes through the allocator comes to 1 MB with checking on. The rest
  of 14.8 MB is Windows' own HTTPS (the connections to three
  resolvers) and the threads' stacks.
- **Our memory of answers is small.** An answer kept costs its own
  bytes (272 in the middle of this mix, 1,244 at most), its name, and
  112 bytes besides. 518 of them: about 210 kB. All 4,096 places full
  of such answers: about 2 MB.
- **The validator's memory is the larger and nobody sized it.** Of
  the 1 MB held, ours is a fifth; most of the rest is what hickory
  remembers of what it has checked, as records taken apart, which is
  the same data a second time in a fatter form. Its limit was set at
  16,384 sets by a guess (`CHECKED_KEPT`). At what this run suggests a
  set weighs (about 1.4 kB) that is some 23 MB if it ever fills. Not
  measured at that size.
- **With checking, a name is not one place in memory but nine.** 60
  names made 518 entries (the answer, and the keys and proofs of each
  zone above it). So 4,096 places hold about 475 names, not 4,096.
  The comment in `cache.rs` that sized it ("a few hundred different
  names in an hour") was written before checking.
- **Judging a remembered answer again is cheap in time and dear in
  churn**: 78 more allocations and 20 kB through the allocator for
  every answer given from memory. Keeping the verdict with the answer
  it was reached on would remove that. (Said on 2026-12-01 to be not
  worth doing, on the time alone.)
- **A thread for every question** is most of what a remembered answer
  costs: 5 page faults (a new stack each time) and about 0.2 ms of the
  system's time, with checking off. The listener also keeps the
  handles of threads that have ended until 1,024 have gathered.
- **When the memory is full, every new answer walks all of it** twice
  (once to drop what is out of date, once to find what would go
  soonest). Never reached in these runs.

### Packing what is kept

82 recorded answers as the memory keeps them with checking on (39 kB):

| | Bytes saved | Come out no smaller |
|---|---|---|
| deflate, level 6 | 2.0% | 35 of 82 |
| zstd, level 3 | 3.4% | 22 of 82 |
| zstd, level 19 | 3.6% | 23 of 82 |

82 per cent of those bytes are keys, signatures and hashes, which no
packer can shorten. (A dictionary made from the same 82 answers saved
56 per cent: it had learnt them by heart, the same zones' keys being in
several of the recordings. Not a result.) So a second, packed level of
memory would hold almost nothing more than the first. What would save
memory is not holding the same records twice, once as they came and
once taken apart by the validator.

### Threads kept, and what an allocation costs

**Threads kept** (`serve.rs`, `Threads`; the owner: "Thread pool yes,
of course"). A thread that has answered waits for the next question;
one more is started only when more questions are waiting than threads
are idle, up to as many as may be in hand (256); one idle for thirty
seconds ends. The same audit as above, a remembered answer:

| | Checking off, before | after | Checking on, before | after |
|---|---|---|---|---|
| Page faults | 5.0 | 0.02 | 8.1 | 0.04 |
| Processor time | 0.35 ms | 0.07 ms | 0.39 ms | 0.23 ms |
| Handles held after 4,000 questions | 1,260 | 281 | 1,328 | 346 |

Allocations are as they were (16 and 93). With the threads out of
the way, judging a remembered answer again is now most of what such
an answer costs with checking on (0.23 ms against 0.07). The test
(`threads_are_kept_and_used_again...`) found a fault in the first
writing: each idle thread that ended woke the others, which began
their thirty seconds afresh, so forty idle threads would have taken
twenty minutes to go. With the rule for starting a thread taken out,
forty slow questions took six seconds in place of 0.15 (seen); in
`each_fix_out.sh` (32 there now). New names were measured again
afterwards, both ways of asking for the chain: both a fifth slower
than two hours before, by the same share, so the resolvers and not
the change.

**What one allocation costs** (Windows' own allocator as Rust uses
it, a small program of its own): 30 ns to take a block and give it
back, 57 ns with a thousand blocks held and one replaced, 90 ns with
eight threads doing so at once. Against the counts above: under 1 per
cent of a remembered answer with checking off, 3 to 5 per cent with
it on, under 1 per cent of a new name. So another allocator could win
a few per cent at most, and the well-known fast ones (mimalloc,
jemalloc, snmalloc, rpmalloc) all compile C or C++ from a build
script, which this project's rules refuse (`deny.toml` bans `cc`).
What is worth doing is allocating less: copying an answer into a
buffer that is kept costs 4 to 10 ns.

### Does what is asked ahead pay off later

The owner: "can that also help other lookups later too?" Twenty names
asked for an address; then the same names for AAAA and HTTPS, as
Windows and a browser ask; then twenty other names in the same zones.
Three runs each way:

| | Chain one after another | Chain at once |
|---|---|---|
| Answers from resolvers, all hundred questions | 488 | 650 |
| Kept in memory | 244 | 324 |
| First, an address: middle, nine in ten | 39 ms, 424 ms | 36 ms, 96 ms |
| Then AAAA and HTTPS of the same | 7.3 ms, 34 ms | 6.3 ms, 11 ms |
| Then other names in the same zones | 17.5 ms, 201 ms | 12.2 ms, 37 ms |
| All hundred, one after another | 1,736 ms | 1,432 ms |

It pays off in time, most of all at the slow end (three to five times
shorter, for every part), and it is not paid back in questions: a
third more throughout, since every new name brings its own two that an
unsigned zone did not need.

(The first writing of this measurement stood still: it read the
resolver's log down a pipe and did not read it, and the lab's
resolver, which writes a line for every question before going on,
stopped answering when the pipe was full. A resolver for use must
never wait on its own log.)

### How long each kind is good for

From the recorded answers, as the resolvers gave them (their own
memory's remaining time, so at most what the zone set):

| | Least | Middle | Most |
|---|---|---|---|
| An address | 1 min | 5 min | 1 h |
| A zone's keys, below the top zones | 55 s | 1 min | 1 h |
| Its parent's word for them (DS) | 56 s | 47 min | 10 h |
| A top zone's keys | 31 min | 4 h | 4 h |
| The root's word for a top zone (DS) | 7 h | 9 h | 11 h |
| The root's keys | 3 h | 3 h | 9 h |

What is at the top of every chain is good for fifty to a hundred
times as long as the answers under it. The memory, when full, puts out
whatever would go out of date soonest: so the top of the chain is the
last to go, without anybody having meant it. A rule that went by what
was used last would put it out first, since the validator, once it
has checked a zone's keys, does not ask for them again.

## 2026-12-02: a verdict kept with its answer

The owner: "Keep verdicts, sig expiry, and tests, that could become a
security gap", and then: "handle the allocation reduction, without
making code dangerous? Report back the improvements".

### What was built

1. **The verdict is kept with the answer it was reached on**
   (`cache.rs`, `Stamp` and `vouch`; `validate.rs`,
   `keep_the_verdict`). An answer given again from memory is not
   judged again while the verdict stands.
2. **The judged answer is kept as an asker gets it** (`ask.rs`,
   `keep_judged` and `judged_before`): with the records that are only
   for checking already taken out, under the asker's own question,
   with the same verdict for the same time. Taking them out again for
   every asker was 36 allocations, a message read and written by
   hickory each time.
3. **Nothing warmed at the start** (the owner, 2026-12-02: approved).
   Instead the top of every chain (the root's keys, a top zone's keys
   and the root's word for them) is the last thing the memory puts
   out to make room, said outright in `cache.rs` and no longer left to
   follow from the rule that happens to be there.

No `unsafe` and no new crate in any of it.

### What keeps it from vouching for more than was checked

- Only "signed" and "unsigned" are kept. "Wrong" and "could not be
  settled" are reached afresh every time.
- A verdict is written against one putting-into-memory, which has a
  number of its own, and no other. If the answer was replaced while it
  was being judged, nothing is written.
- An answer given past its time (RFC 8767) carries no stamp. It is
  judged at the hour it is given, as before, and is refused if its
  signatures have ended by then (the owner, 2026-12-02: keep
  refusing).
- A verdict stands no longer than the least of three times, less a
  second: the time the answer is kept as good; the times the validator
  itself puts on what it checked, which it has cut to the end of the
  signatures (RFC 4035, 5.3.3: "a value no greater than ... the
  difference of the RRSIG RR's Signature Expiration time and the
  current time"); and the soonest end of any signature in the answer,
  read here from the bytes a second time.
- "Signed" with no signature to be seen in the answer is not kept.
- The answer kept ready for askers is given only with a verdict that
  stands. An answer under the same question that nobody judged has no
  verdict and is never given that way.

### The tests, and each guard taken out

- `a_verdict_is_kept_with_its_answer_and_no_longer_than_its_signatures_hold`:
  a recorded answer, good for minutes, whose signature ends in thirty
  seconds. Judged once; given again from memory with the same records
  and the same "checked"; and forty seconds on, judged afresh.
- `an_answer_in_memory_that_nobody_judged_is_not_given_as_judged`: a
  forged address is put in memory under the asker's own question by
  asking without checking. With checking on, the true address is
  given, and it is the true one that is kept ready afterwards.
- `a_verdict_is_written_against_the_answer_that_was_judged_and_no_other`
  and `the_top_of_every_chain_is_the_last_to_be_put_out`, in
  `cache.rs`.

Each of six guards was taken out and a test failed each time (in
`each_fix_out.sh`, 38 there now). A seventh could not be caught and
is marked in the code as belt and braces: the verdict's time is also
cut to the answer's own, and an answer past its time is not given
with a stamp in any case.

Found on the way: an edit of 2026-12-01 had left one line of
`serve.rs` reading `let judged =if`, which compiles, and which the
script's entry for "the asker is given the judged answer" no longer
matched. The script says "NO CHANGE MADE" for such an entry and
counts it as missed; it had not been run in full since that edit.

### What it bought

`scripts/audit.py`, sixty names and 4,000 questions for them again.
A remembered answer:

| | Checking off | Checking on |
|---|---|---|
| Allocations, 2026-12-01 evening | 17.4 | 95.2 |
| with the threads kept | 15.5 | 92.8 |
| with the verdict kept | 15.5 | 51.6 |
| with the answer kept ready, and one key fewer made | 14.4 | 17.2 |
| Bytes through the allocator, before and now | 890, 744 | 21,233, 1,363 |
| Page faults, before and now | 5.0, 0.0 | 8.1, 0.1 |
| Time in this harness, before and now | 429 us, 40 us | 435 us, 38 us |

With checking on, an answer from memory now costs what it costs with
checking off. Memory holds one more entry for each name asked for
without signatures (577 against 518 in this run, 4 kB more).
At rest before anything is asked, the program now holds 1.5 MB with
checking on, where it held 9.5: the warming had opened the
connections.

What is left, about 14 allocations an answer: the question's bytes
copied for the thread, the thread's job, the name written out twice
(once to read the question, once as the key it is looked up by), the
kept answer copied out of the memory, its parts listed to rewrite its
times, the answer written, and a line for the log. At 30 to 60 ns
each that is under a microsecond of forty. Getting them to none means
keeping an answer in memory in a form that needs no reading before it
is sent, which is a change to the code every answer passes through
(`wire::incoming`) and is not made here.

## 2026-12-02, later: what a connection weighs, a burst, and a zone signed twice

### What Windows' HTTPS holds for each resolver

The same work with one, two and three resolvers, checking off, memory
the process alone holds:

| | One | Two | Three |
|---|---|---|---|
| At rest, nothing asked | 1.5 MB | 1.4 MB | 1.5 MB |
| After the first question | 2.6 MB | 2.9 MB | 4.3 MB |
| After sixty names | 2.9 MB | 4.0 MB | 6.3 MB |
| After 4,000 more, and twenty seconds at rest | 2.9 MB | 4.1 MB | 5.8 MB |
| Threads, handles | 16, 251 | 15, 262 | 19, 273 |

Of that, 0.04 MB went through Rust's allocator. So a connection kept
to a resolver costs 1.2 to 2 MB of memory that is Windows' own (its
HTTPS, its TLS, HTTP/2's buffers) with five or so of its threads, and
it is not given back while the connection is kept. What inside WinHTTP
it is was not looked into: that needs Windows' own heap tools. The
rest of the "memory in use" figure (13 MB) is Windows' libraries
mapped into the process (kernelbase, combase, crypt32, winhttp and
the tables for sorting text), which every process that uses them
shares.

### A hundred new names at once

| | Checking off | Checking on |
|---|---|---|
| Threads before, at the most, a second after | 18, 291, 105 | 40, 817, 139 |
| Memory of its own before, at the most, after | 4.0, 31.6, 15.3 MB | 12.8, 81.0, 28.5 MB |
| All answered within | 158 ms | 299 ms |

**Not bounded, and it must be.** The threads that answer are kept and
counted (`Threads`, 256 at most), but each of them starts a thread
for every resolver it asks, and with checking on a thread for each of
up to thirteen questions about the chain, each of which starts its
own for every resolver. Nothing caps the product. A page that names a
few hundred hosts would do this. To be mended: the asking, and the
asking ahead, given to a set of threads of a fixed size with a line
to wait in.

### A zone signed with two algorithms was refused (mended)

In that burst ten of the hundred names came back "could not say":
every one under debian.org. Not the load: asked alone they failed the
same way. debian.org is signed with two algorithms at once (8 and 13),
so every set of records has two signatures or three. The validator
checks the set by one and leaves the others marked "not determined";
this program counted any such mark as "could not be settled" and
refused the answer. For names that exist the marks did not appear, so
it showed only for names that are not there and kinds a name does not
have: a failure in place of "no such name" for every such question
under a zone signed that way, or in the middle of changing its key.

RFC 6840, 5.4: "a resolver SHOULD accept any valid RRSIG as
sufficient, and only determine that an RRset is Bogus if all RRSIGs
fail validation", and of the stricter way, that it "is also
vulnerable to malicious insertion of gibberish signatures".

**The rule now** (`validate.rs`, `check_for`): the verdict is reached
on the records that say something, not on the signatures over them.
All of those secure: signed, whatever is said of a spare signature.
Otherwise, a signature anywhere that does not hold: wrong (as
before; the first writing of the new rule left this out, and a test
of long standing caught it: a spoiled address was still refused, but
as "not settled" where it had been "wrongly signed"). The answer for
a name that is not there under debian.org is recorded
(`recorded/two-signatures-no-name.txt`) and checked with the rest;
with the old rule put back that check fails (seen; 39 in
`each_fix_out.sh` now).

Unbound gave "no such name" for such names; so did every resolver we
ask. This was ours alone.

Also found: two of the newer tests measured time too closely and
failed when the computer was busy with something else (another
project's build). They now leave room, without losing what they
show.

The check of every bit of everything signed was run again over all
twelve recordings with the new rule (half an hour): 277,086 changes of
one bit, 275,693 called wrong, 1,393 not settled, none let through.

## 2026-12-02, afternoon: sizes, limits, and threads for asking

The owner: "lets have counters for the size case buckets so we'd know
where to tune if ever, counts, and time spent"; "Hint at the obvious
hard limits for now and see if things improve?"; "HTTPS also yes drop
the size to 64K as well (or would it be 64k + fudge?)"; and of a
bounded set of threads for asking, "Does it speed things up for us in
any way or is it strictly to flow control?"

### How long answers are

1,129 answers as resolvers gave them, signatures and all (about a
hundred questions with everything the validator asked for them, and
ten text records chosen for being long):

| | Middle | 99 in 100 | Longest |
|---|---|---|---|
| Addresses (A, AAAA) | 172, 201 | 796, 359 | 796 |
| The parent's word for a zone's keys (DS) | 367 | 1,179 | 1,325 |
| A zone's keys (DNSKEY) | 1,139 | 1,171 | 1,972 |
| Text (TXT) | 1,842 | 6,307 | 6,307 |
| All | 313 | 1,179 | 6,307 |

69.7 per cent within 512 bytes, 99.4 within 1,232, 99.6 within 2,048,
99.8 within 4,096. The long ones are the text records of a few large
companies. The protocol's own limit is 65,535.

### What is bounded now

| | Was | Is |
|---|---|---|
| An answer kept in memory | any length | 4,096 bytes at most; a longer one is given to the asker and not kept (`LONGEST_KEPT`) |
| All answers kept | 4,096 of any length (268 MB if all were the longest) | 4,096, and 2 MB of them (`MOST_BYTES`) |
| A resolver's reply over HTTPS | 1 MB | 65,535 bytes, exactly: a DNS message's length is written in two bytes, the body of the reply is the message and nothing else, and headers are counted apart |
| Connections Windows keeps to one resolver | any number | 2 |
| Headers taken in a resolver's reply | 64 kB | 16 kB |
| Threads asking resolvers | one started for every asking | 16 kept for each resolver, the rest of the askings in their turn |
| Threads asking ahead, or again behind an old answer | one started for each | 32 kept |

The counts by size are in what the resolver says of itself when it
stops (`main.rs`; `ask.rs`, `OfASize`): for answers from resolvers
and for answers given from memory, in six ranges, how many, their
bytes, and the time each took on average; and how many answers were
too long to keep.

### Telling Windows the limits changed nothing in memory

Three were tried: connections to a server, bytes of headers, and the
bytes an HTTP/2 stream may send before it is told to go on. With all
three, three resolvers and the same work: 7.4 MB held by the process;
with none, 7.2. No difference that can be measured. The first two are
kept, as limits and not as savings.

The third has a trap. Set to 65,535 (the longest DNS message, the
natural thing to say), Windows takes it without complaint and every
request after that fails. 65,536 and more work. It is not said unless
asked for (`RESOLVELAB_HINTS`).

### Threads for asking: quicker, and bounded

The same hundred new names at once as this morning:

| | Checking off, before | now | Checking on, before | now |
|---|---|---|---|---|
| Threads at the most | 291 | 167 | 817 | 204 |
| Memory of its own at the most | 31.6 MB | 23.4 MB | 81.0 MB | 34.5 MB |
| All answered within | 158 ms | 71 ms | 299 ms | 155 ms |

Of the 204, a hundred are the ones each holding one of the hundred
questions. By how many threads ask (all resolvers together, checking
on): 6, 783 ms and 21 MB; 12, 516 ms and 25 MB; 24, 220 ms and 28 MB;
48 (as built), 155 ms and 35 MB; 96, 107 ms and 43 MB. So it is both:
most of the time two or three threads are used again where thirty-odd
were started for every new name, and in a burst the rest wait their
turn, which turned out quicker than starting eight hundred threads.

A new name, from the audit:

| | Checking off, before | now | Checking on, before | now |
|---|---|---|---|---|
| Page faults | 63 | 35 | 377 to 422 | 106 |
| Allocations | 123 | 118 | 1,546 | 1,508 |

Processor time for a new name is too coarse a measure to call (7 to
14 ms before, 11 now). A remembered answer is as it was: 36 to 37
microseconds, 14 to 17 allocations, checking on or off. Twenty new
names one after another, the same hour: 26 ms in the middle with the
chain asked at once, 34 with it asked in turn.

What it costs: the threads that asked stay for thirty seconds in case
they are wanted again, so just after sixty new names the process
holds 17 MB where it held 13 to 16, with 72 threads. Each kept thread
is about 0.15 MB. Time spent waiting for a thread counts against the
two seconds a question may take: a burst too large for the threads
would have its last questions fail, in place of the process growing
without limit.

Two sets of threads and not one, on purpose: an asking ahead is a
whole question, which waits for askings of resolvers. If both drew on
the same threads, the ones waiting could hold every thread that the
things they wait for need.

## 2026-12-02, evening: the settings in between

The owner: "can we find any more bounds to add? sounds like we didn't
try any in between options? Also would we wish to still cache the
large answers, but just up to a smaller amt? Also 4k slot vs 1k slot
size?" and, while it was being done: "lower memory and reuse can
coexist via elasticity. bursts need not contract immediately, but
reasonably."

### What the validator itself remembers: 16,384 sets to 256

Sixty new names with checking on, by how many checked sets hickory
may keep (`CHECKED_KEPT`):

| Sets | Held through the allocator afterwards | Allocations for a new name |
|---|---|---|
| 16 | 0.35 MB | 1,576 |
| 128 | 0.54 MB | 1,494 |
| 1,024 | 0.93 MB | 1,487 |
| 16,384 (as it was) | 0.93 MB | 1,488 |

A set weighs about 1.5 kB, so 16,384 could come to 24 MB. With 128
or more nothing is checked twice; with 16 a little is. Set to 256:
0.4 MB at the most. (Times were not usable that hour: another
project's build had the processors.)

### What Windows holds for a connection, by kind and number

Three resolvers, the same work, memory of the process's own:

| | After 4,000 questions |
|---|---|
| HTTP/2, two connections to a resolver (as built) | 7.7 MB |
| HTTP/2, one connection | 8.8 MB |
| HTTP/1.1 only, two connections | 6.6 MB |
| HTTP/1.1 only, six connections | 7.3 MB |

Run to run this moves by half a megabyte or more, so: the number of
connections makes no difference, and HTTP/1.1 may save a megabyte in
seven. Not taken: over HTTP/1.1 a connection carries one question at
a time, and the asking ahead and every burst would wait in line for
two connections.

### Long answers: a room of their own

An answer longer than 4,096 bytes was given to the asker and not
kept. Now it is kept, in 128 kB that all such answers share
(`LONG_BYTES`: two of the longest there can be, twenty of the longest
seen), the soonest out of date going for the newest. An ordinary
answer is never put out for one. The test put sixty answers of 6,000
bytes among a hundred ordinary ones: never more than the room, the
newest always there, every ordinary one still there. (The first
writing emptied the room for an answer longer than the room itself
before finding that it would not fit. The test saw it.)

### 4,096 or 1,232 for an ordinary answer

99.8 per cent of answers fall within the first and 99.4 within the
second. Nothing would be saved by the lower: an answer takes the room
of its own length, and the whole is bounded at 2 MB whatever the
longest. And what lies between the two is not a scattering of odd
answers. Of the five measured there, two were the keys of a zone
(europa.eu, 1,972 bytes) and a parent's word for a zone's keys (1,325
bytes): the top of chains, wanted for every name under them. A limit
at 1,232 would have asked for them again each time. It would matter
only if every place were of one fixed size, when 4,096 places of
4,096 bytes are 16 MB and of 1,232 bytes 5 MB, three quarters of
either empty (the middle answer is 313 bytes). That is why places are
not of a fixed size.

### Threads let go by halves

Kept threads all waited the same time (thirty seconds, then five)
and went together. Now a set of threads grows at once and shrinks by
stages (`threads.rs`): of the idle threads beyond a few that are
kept, half may go every two seconds; the few stay for a minute of
quiet. After a hundred new names at once, checking on:

| Seconds after | 0 | 1 | 2 | 4 | 6 | 10 | 16 | 30 |
|---|---|---|---|---|---|---|---|---|
| Threads | 201 | 201 | 112 | 72 | 52 | 35 | 26 | 24 |
| Memory of its own, MB | 32.8 | 29.0 | 22.5 | 19.5 | 18.1 | 16.9 | 15.2 | 15.2 |

(Before the burst: 53 threads, 8.6 MB. Of the 24 at the end about
nineteen are Windows' own for its HTTPS.) Kept through a quiet time:
one thread that answers, one for each resolver, one that asks ahead.

### One more line with an end

Askings ahead that wait for a thread: 256 at the most
(`AHEAD_WAITING`). Past that they are not taken, and nothing is lost:
the validator asks for what it needs when it comes to need it.

### What is bounded, all of it

| | Bound |
|---|---|
| A question taken | 4,096 bytes; a name 255, by the protocol |
| Questions in hand | 256; over that, "could not say" at once |
| Connections by TCP | 32, each idle for 5 s at most |
| Threads that answer | 256 |
| Threads that ask resolvers | 16 for each resolver |
| Threads that ask ahead; askings ahead waiting | 32; 256 |
| Time for one question | 2 s |
| A resolver's reply | 65,535 bytes; headers 16 kB |
| Connections to a resolver | 2 |
| Answers kept | 4,096, and 2 MB of them |
| An ordinary answer kept; long ones together | 4,096 bytes; 128 kB |
| How long an answer is kept | an hour; five minutes if "no"; a day past its time |
| Checked sets the validator keeps | 256 |
| Work the validator does for one answer | hickory's own limits (signatures tried, keys with one tag, rounds of hashing) |

Not bounded by us: what Windows holds for its HTTPS (1.2 to 2 MB a
resolver, and its own threads), and how much one thread's stack comes
to (about 0.15 MB each as measured).

A correction to the commit that brought this in (138d6df): it was made
while `each_fix_out.sh` had stopped at its first step, the tests as
they stand, because the test of letting threads go by halves had
failed (about one run in three: it counted its stages from when the
last thread finished, not from before the first could begin to wait).
That is mended (stages counted from before the work was given; fifteen
runs of fifteen pass; with the halving taken out it fails), and the
whole of `each_fix_out.sh` has since run: 44 of 44 caught.

## 2026-12-02, afternoon: where we and the public resolvers disagree

`scripts/disagree.py` puts the same questions to the public resolvers
(which of them set "authentic data") and to this resolver's listener
with checking on (what a computer using it is given: the answer code,
"authentic data", the reason), for names chosen from the root zone as
IANA publishes it to cover every kind of signing there is: for 25 top
zones of each (and all of the rarer ones), `nic.<zone>` and a name that
is not there; and for sixty well-known names, MX, CAA and HTTPS, which
most do not have. 444 questions. Nothing of the owner's is asked.

| | First run | Last |
|---|---|---|
| Agree | 354 | 443 |
| Refused here, answered there | 19 | 0 |
| "Authentic data" here, from none of them | 71 | 0 |
| The other way about | 0 | 1 (the resolvers themselves disagree; RFC 5155 9.2 is with us) |

(The first runs went through `resolvelab ask ... check`, which checks
the answer one resolver gave; the last through the listener, which is
what is served. See "A second opinion" below for why that matters.)

### Four faults, all mended

1. **A denial through an alias was refused** (19). For `www.iana.org`
   MX: an alias to `www.iana.org.cdn.cloudflare.net`, then the proof
   that the target has no MX, in Cloudflare's zone. hickory checked the
   proof against the name asked, found the SOA was for another zone, and
   called it bogus; with NSEC3 it also took the alias's own signature
   for the sign of a wildcard. RFC 6604, 3: the answer is about "the
   final query cycle". Mended in hickory-net by rules (`rules.toml`,
   applied by `scripts/vendor.py`): the proof is checked for the end of
   the chain, with no answers. Not when anything in the answer was made
   from a wildcard: then hickory's own way stands. Recordings
   `alias-nodata-nsec`, `-nsec3`, `-wildcard`.
2. **An alias with no proof about its target was vouched for.** Found
   by reading hickory's open issue #4232 while looking for the first:
   strip the proof out of that same answer and hickory calls it secure.
   Here one lying resolver would have been enough: it and an honest one
   disagree, the more cautious answer ("nothing of that kind") is
   served, and it was called checked. Any CAA, HTTPS or TLSA record of an
   alias's target could be hidden so. Mended by a rule: such an answer
   needs the target's zone shown unsigned, or it is bogus. Test
   `an_alias_is_no_proof_about_its_target`, on the three real
   recordings with the proof taken out: signed without the rule (seen),
   wrong with it.
3. **"Authentic data" on proofs with opt-out** (71). Every one a name
   that is not there under a top zone that proves with NSEC3 whose
   Opt-Out flag is set. RFC 5155, 9.2: the AD bit "MUST NOT be set"
   then. hickory called them secure. Mended by rules; recording
   `opt-out-no-name` (`.it`). The rule's second arm (a name right under
   the apex sent without the apex's record) was reached by no zone and
   by no answer built from a real one, and stands on the RFC alone.
4. **A second opinion.** DNS.SB, and Quad9 at times, send a "no such
   record" through a wildcard without the record that proves the
   wildcard has none (`www.nasa.gov` MX, CAA, HTTPS); Cloudflare sends
   it. Refusing such an answer is right; but two resolvers had agreed,
   the first to arrive was taken, and if it was the short one the name
   was refused with the whole answer in hand. Now, when the answer
   taken fails its check, the others that came are judged in turn, and
   the first that holds is served and kept in its place
   (`validate.rs`, `judged`). Nothing is taken on trust by it: each is
   judged on its own. Test
   `when_the_first_answer_fails_its_check_the_others_are_judged`.

Each has an entry in `each_fix_out.sh` (48 now); the three on hickory
change `rules.toml`, and the build unpacks hickory afresh without them.

### hickory-net is no longer the crate as published

Experiments 023, 024 and 025 now build with hickory-net 0.26.4 plus the
ten rules in `rules.toml`, unpacked into `third_party/` by
`scripts/vendor.py` (at the root of the repository; experiment 025's
own copy, which did the same for hickory-proto, became it). The crate
file is held to the SHA-256 in the lock files; what is unpacked is left
alone when it is already exactly the crate and the rules, so that a
test run does not build hickory again. Each lock file changed by two
lines: hickory-net's source and checksum, now that it comes from a
folder.

### Kept outside the repository: what may go back upstream

A folder `upstream-findings` beside this repository, so nothing there
is ignored or committed here (the owner, 2026-12-02: "Any possible bug
sightings, should be put in a folder we can service later that isn't
directly in repo"). Each finding says whether it is sighted, validated,
known upstream or offered, and what validation still lacks. Nothing
goes upstream without the owner's word, finding by finding. Now there:
the three hickory faults above (two not reported anywhere that could be
found; the third is #4232), a fourth only sighted (a chain that cannot
be fetched is called bogus, not indeterminate: `.kp`, whose servers
were failing that day), and DNS.SB leaving the wildcard's proof out.

### What is kept is shared, not copied

The owner: "do the Arc<[u8]> cache change too". An answer in memory is
now written once (`Arc<[u8]>`, `cache.rs`) and handed out by raising a
count; until now each look made a copy of it (an allocation and its
bytes) on the way to the copy that is written for the asker, which must
be made whatever the memory holds (the asker's number, the times counted
down). `scripts/audit.py`, a remembered answer, two runs each:

| | Before | After |
|---|---|---|
| Allocations, checking off | 14.4 | 13.4 |
| Bytes through the allocator, checking off | 727 | 615 to 621 |
| Allocations, checking on | 18.0 | 16.2 to 16.4 |
| Bytes through the allocator, checking on | 1,595 | 1,254 to 1,289 |

Time: no change that can be told from the computer's other work (40 to
52 microseconds). What it is for is less copying of long answers, now
that some are kept (up to 64 kB), and a plain statement that what is
kept is not changed once kept. A test sees that two looks give the
same bytes, not two copies.

### A fault in the second opinion, found by a review of the commit

As first committed (22ea7f8), the second opinion judged the other
answers from one list, with the answer first taken filtered out, and
took the bytes to keep from another list, not filtered. So the answer
judged good was paired with the one before it: the first answer, which
had failed, was kept in memory with the good one's verdict on it, and
the next asker was given it as checked. A first resolver that lied,
with an honest second one, would have had its answer vouched for from
then on. The test did not see it: it looked at whether the second asker
was told "checked", not at what it was given. Mended (`validate.rs`,
`judged`: what is judged and what is kept are made from one answer in
one step), and the test now asks a third time wanting the proofs, which
shows what memory holds: the whole answer, the one that was judged. It
failed on the code as committed (seen) and passes now; and
`each_fix_out.sh` puts the mispairing back (49 entries).

### The test of every bit, over the seventeen recordings

After the rules and the second opinion, the test that changes every
bit of everything signed, one at a time, let 52 changes through of
411,909. None was a hole in the checking; one was a hole in ours:

- 51 were the case of a letter in an alias's target
  (`www.iana.org` CNAME to `Www.iana.org...`). The target is signed in
  lower case whatever its spelling (RFC 4034, 6.2, 3, which lists
  CNAME), so it is the same answer, rightly called signed. The test
  knew this for signers' names and the SOA's, and now for aliases.
- 1 was the low byte of a compression pointer inside an SOA, which led
  to the same name another way: the same records, read back. The test
  now leaves alone any change that reads back as the same records.
- Looking into that one showed a real hole, though not that one: since
  the opt-out rules, hickory reports many proofs that a name is not
  there as insecure, by an error that says "Insecure" and nothing of
  the records with it, and this program read only those words. A
  forged NSEC3 record slipped in beside a genuine opt-out proof was
  called unsigned. Now any record in such an answer whose signature
  fails makes it wrong (`check_for`; test
  `a_record_that_fails_in_an_insecure_denial_makes_it_wrong`, which
  without it says unsigned).

Run again: 411,545 changes, 409,169 called wrong, 2,376 could not be
settled, 0 let through; 1,423 left alone as the same records read
another way. `each_fix_out.sh`: 50 of 50 caught.

### A buffer for answers, kept by each thread; and case

The owner: "add per-thread send buffers too", and "aren't there case
encoded information leaks? are we safe against those?"

- Each thread now writes the answers it sends in a buffer of its own,
  given back once sent and used for the next (`wire.rs`, `buffer` and
  `give_back`), and the listener no longer makes a copy of each reply.
  Given back, a buffer is wiped first (every byte the answer had), so
  nothing of one answer stays in memory beyond its sending (the
  owner's decision of 2026-12-02: what is let go is wiped). A
  remembered answer: 13.4 allocations to 11.4 with checking off (about
  618 bytes through the allocator to 405), 16.3 to 14.1 with it on
  (about 1,270 to 1,042). Time unchanged. Test
  `a_buffer_given_back_is_wiped_and_used_again`.
- Case. Questions leave in lower case (and with number 0, our own EDNS
  record, nothing of the asker's), so an asker's spelling never reaches
  a resolver, as a mark or as bits carried. Each asker is given back
  its own spelling, and only its own: test
  `one_askers_spelling_of_a_name_never_reaches_another`, with resolvers
  that copy the question's spelling into their records, as some do; it
  fails when the lowering is taken out (seen). A resolver can still
  choose the case of names in its answers (signatures do not see case:
  RFC 4034, 6.2), which tells it nothing and gives it nothing it could
  not do with the answer itself. 52 entries in `each_fix_out.sh`.

### The owner's four decisions, the counters, and what an asker is told

The owner, 2026-12-02, on the four decisions in
`docs/dev/design/dns-caches.md`: "1 yes, 2 one day, 3 yes 15 min, 4
now". That note has the reasoning; this is what was done.

1. **Both memories emptied before the computer sleeps.**
   `Core::forget_everything` empties the memory of answers and drops
   the validator, so the next check makes a new one. Until now the
   validator's memory was never emptied: it was set once, for the
   resolver's life. `power.rs` asks Windows to say when the computer is
   about to suspend (`PowerRegisterSuspendResumeNotification`), and on
   `PBT_APMSUSPEND` empties both. Tests:
   `forgetting_empties_both_memories` (a new validator after, nothing
   remembered), `the_computer_about_to_sleep_empties_the_memories` (and
   waking changes nothing), `windows_is_asked_and_the_resolver_given_back`.
   **Not yet known: whether Windows sends it on this computer.** Its
   sleep states are Modern Standby and hibernation; it has no S3
   (`powercfg /a`). Microsoft's pages say desktop programs are
   suspended in Modern Standby, and do not say that `PBT_APMSUSPEND` is
   sent before either. `resolvelab power <seconds>` writes down every
   power event with the time, and a line every ten seconds (a gap in
   those is the program suspended): run it, sleep the computer, wake
   it, hibernate it, wake it, and read what it wrote.
2. **The stale window: a day.** Unchanged.
3. **An answer nobody has found signed is kept a quarter of an hour at
   most** (`LONGEST_UNCHECKED`, 900 s; it was the hour). Found signed,
   it is kept for its TTL up to the hour, as long as the verdict
   stands (`vouch`). Zones' keys and their parents' word keep their
   TTL up to the hour: they are checked each time they are used. One
   rule for both the memory and what an asker is told
   (`longest_unchecked`). Test
   `what_is_not_known_to_be_signed_is_kept_a_quarter_of_an_hour`.
4. **What is let go is wiped.** Each answer in memory (`Shared`) and
   each name it is kept under (`Name`) is wiped, every byte, by
   whoever lets go of it last: put out for room, put again in its
   place, out of date, the memory emptied, or the asker that still held
   it when it was put out. Test `what_is_let_go_is_wiped`. The first
   writing of its check on names counted the times a name was let go,
   not the times it was wiped: `each_fix_out.sh` took the wipe out and
   the test still passed. It now counts a wipe only if every byte reads
   nothing after it. Not wiped: the passing copies while a question is
   answered, and the validator's records (hickory's).

**What an asker is told (a finding).** The TTLs an asker was given were
the resolvers', counted down by the time kept, and never cut to the
time this resolver keeps the answer. A resolver that says a day was
passed on as a day: Windows' own DNS cache, downstream of this one,
would keep for a day what this one keeps for a quarter of an hour (and
before decision 3, for an hour), and the cap on a lie's life would hold
here and nowhere after. Now an asker is never told more than what is
left of the answer's time here (`wire::Age`): new, the quarter of an
hour (five minutes for "no such name"); from memory, what is left, up
to the hour for an answer found signed. The validator's own questions
keep the TTLs as they came (`Question::judging`), or it could not say a
signed answer is good for its hour. Tests
`no_asker_is_told_to_keep_an_answer_longer_than_it_is_kept_here`
(through the listener: a day becomes 900, then about 300 from memory
ten minutes on, and 300 for "no such name") and
`a_signed_answer_is_kept_its_hour_and_no_asker_is_told_longer` (checked,
the ed25519 recording: 900 new, about 2,599 from memory a thousand
seconds on). Each fails with its part taken out. What is left: an
answer up to an hour past its time is given at once while it is asked
for again, once, with 30 seconds and the word that it is stale (RFC
8914, 4.4).

**The counters** (at the end of `serve`; the owner: "Build the
additional counters so you have actionable feedback"):

- given from memory and not there, by kind: answers, zones' keys and
  their parents' word, the tops of chains;
- given past their time;
- put out while still good, with the life they had left (in all, and
  the most);
- **ghost hits**: questions for an answer put out while still good,
  which more room would have answered (the hashes of the last `MOST`
  put out are remembered, with a key of the memory's own, and emptied
  with it);
- the time spent making room (in all, and the most);
- the most answers held at once, and the most bytes;
- the table's slots and what keeping costs besides the answers;
- what the answers held would take in blocks of fixed sizes.

**First readings** (`serve ... check` for 25 seconds, with `probe`
against it: 232 answers held, 60,180 bytes of them):

- Given from memory: 2,048 answers, 62 zones' keys and parents' word,
  79 tops of chains; not there: 96, 100 and 13. Nothing put out while
  still good and no ghost hits: 4,096 was not the limit.
- The table: 512 slots of 152 bytes for 232 answers. Keeping them cost
  85,241 bytes besides the 60,180 of the answers.
- The same answers in blocks of fixed sizes, against their own 60,180
  bytes:

  | Blocks | Bytes | More |
  |---|---|---|
  | one size, 4,096 (fixed slots) | 950,272 | +1,479% |
  | powers of two | 89,728 | +49% |
  | steps of 256 | 90,368 | +50% |
  | steps of 64 | 67,136 | +12% |
  | four to each power of two | 65,280 | +8% |
  | steps of 16 | 61,792 | +3% |

  Fixed slots of the longest answer kept would cost sixteen times the
  answers. Answers are small (259 bytes on average here) and spread
  out, so coarse classes waste half. Four classes to each doubling, or
  steps of 64, come within about a tenth. One run's names only: the
  counters print this at the end of every `serve`, for a longer
  reading.

**The table, measured.** The memory is the standard library's map,
which is hashbrown's: a table of more than 8 slots is filled to 7 in 8
at most, and slots come in powers of two (hashbrown 0.17.1,
`bucket_mask_to_capacity`; test
`the_slots_are_counted_as_the_map_has_them`, which holds the map to
it). So 4,096 answers take 8,192 slots, half of them empty: 1.25 MB at
152 bytes a slot, beside at most 2 MB of answers. 3,584 answers (7 in 8
of 4,096) would take 4,096 slots, 0.62 MB. For tuning `MOST`: 3,584,
7,168 and 14,336 are the counts that fill their tables; one more
doubles the table.

**Making room** (`what_making_room_costs_by_size`, release build, one
run). It walks the whole memory, under its lock:

| Room for | A new answer when full | Making room, at the most |
|---|---|---|
| 1,000 | 7.9 µs | 21 µs |
| 4,096 | 37 µs | 49 µs |
| 16,384 | 226 µs | 371 µs |
| 100,000 | 1.9 ms | 2.1 ms |

At 4,096 it follows a trip to the resolvers of tens of milliseconds and
is fine. Room for many more needs a queue by time and a running count
of bytes first.

### No address of this computer or its network for a public name

Approved by the owner, 2026-12-02 ("in this order: yes approved"), on
by default. A page from anywhere can have its own name answered with
127.0.0.1 or 192.168.1.1; the browser then talks to this computer's
services, or the router, as if they were the page's site ("DNS
rebinding"). The kill switch keeps the local network out of reach
while connected, but not this computer, and not a tailnet.

- **Refused:** an answer for a name of the public DNS that holds an
  address of 0.0.0.0/8, 10/8, 100.64/10 (a carrier's network, and a
  tailnet's), 127/8, 169.254/16, 172.16/12 or 192.168/16; ::, ::1,
  fc00::/7 or fe80::/10; or any of the first lot written as IPv6
  (::ffff:a.b.c.d). Looked for in address records of the internet's
  class in every section, and in the address hints of SVCB and HTTPS
  records (keys 4 and 6, RFC 9460, 7.3). The whole answer is refused,
  as "the server failed", with the reason "Blocked" (RFC 8914, 4.16,
  the nearest of its codes) to an asker that sent EDNS. It is not cut
  down to what is public: one name with a public and a private address
  is the trick itself.
- **Failing closed:** a service record of the internet's class that
  cannot be read is refused too. Nobody can say it holds no such hint,
  and a client that reads it more loosely than RFC 9460 allows (a
  target written with a pointer) might find one. This is the one
  exception to passing any kind through untouched, written into the
  RFC 5625 test.
- **Not refused:** names answered here (`localhost` and the like); names
  the owner allows, and the names under them
  (`RESOLVELAB_PRIVATE_NAMES`, commas between; `*` turns the guard
  off). Some services hand out such names on purpose (a media server's
  names for the addresses of a home network, for example): those are
  for the owner to allow, by name. The memory keeps what came; only the
  asker's copy is refused.
- The count of answers with such an address, made where the resolvers'
  answers are read, now uses the guard's own idea of "not public" (it
  had its own, narrower: no 0.0.0.0/8 past 0.0.0.0, no 100.64/10, no
  IPv6 forms), so the two cannot disagree.

Tests `an_address_of_this_computer_or_its_network_is_never_given_for_a_public_name`
(through the listener: a router's address, this computer's, 0.0.0.0, a
tailnet's, one beside a public one, a ULA, a mapped IPv4, a hint, an
unreadable service record; then what is public, an allowed name and
one under it, `localhost`, and the guard off) and
`an_address_that_is_not_public_is_found_where_it_can_be_used` (the
ranges' edges, other classes, a target written with a pointer). Five
entries in `each_fix_out.sh`, each caught (66 in all;
`EACH_FIX_ONLY=<pattern>` now runs only the entries whose words
match). A live run with checking on, the probe's names: none refused.

### Windows' segment heap, measured

Approved by the owner, 2026-12-02 (the third of "in this order"). A
program gets Windows' older heap unless its manifest asks for the
"segment heap", which Microsoft says "will generally reduce your
overall memory usage" (Windows 10 2004 and later; the element is
ignored before). `./build.sh segment-heap` is `./build.sh count` with
`harness/segment-heap.manifest` given to the linker
(`/MANIFEST:EMBED /MANIFESTINPUT`; no crate, no resource compiler), so
the manifest is the only difference: both count every allocation, and
the counts came out the same. The program carries the manifest's words
and the other does not (looked for in both). `scripts/audit.py --build
segment-heap` measures it.

Each figure twice, the two builds taking turns:

| | The older heap | The segment heap |
|---|---|---|
| Private memory at rest after the audit, checking off | 7.0, 6.4 MB | 3.9, 4.1 MB |
| The same, checking on | 15.9, 15.7 MB | 7.8, 8.4 MB |
| Most in use (working set), checking on | 23.2, 24.4 MB | 18.9, 20.3 MB |
| 100 new names at once, checking on: most private memory | 34.1, 34.5 MB | 29.1, 29.2 MB |
| The same, 16 seconds after | 15.0, 14.9 MB | 7.1, 7.3 MB |
| A remembered answer, middle | 41.0 to 42.4 µs | 41.7 to 44.3 µs |
| A new name, middle, checking on | 20.3, 20.7 ms | 18.7, 21.9 ms |

Half the memory held at rest, a sixth less at the most, and no time
lost that the noise does not cover. It also gives memory back sooner
after a burst. The figures were the Windows heap's doing, not ours: the
bytes asked for were the same. Not yet in the product: whether the
product's build takes the same manifest is the owner's to say.

## 2026-12-02, night: wildcards and DNAME, the two the ledger had not examined

The owner approved looking where `RFCS.md` said "not examined" in
checking signatures: RFC 4592 (wildcards) and RFC 6672 (DNAME). Both
hid faults that refused real, signed names. Both failed closed: refused,
never wrongly believed. One of the two wildcard faults could have let a
wrong answer through had the first not stopped it first.

### What was found, live

`resolvelab ask cloudflare,quad9 <name> A check`; each answered by both
resolvers with "checked" (AD) set:

| Name | Why it is special | Here, before |
|---|---|---|
| `www.lancaster.ac.uk` | `lancaster.ac.uk` is a DNAME to `lancs.ac.uk` | Wrong: the CNAME made from the DNAME "Bogus" |
| `zq7k2x9w.go-vip.net` | answered from `*.go-vip.net`, proved with NSEC | Wrong |
| `www.nasa.gov` | an alias to a name answered from `*.go-vip.net` | Wrong |
| `zq7k2x9w.forpsi.com` | answered from `*.forpsi.com` (itself an alias), proved with NSEC3 | Signed (right) |

So, with checking on, every name under a signed DNAME, and every name
answered from a wildcard in a zone that proves with NSEC (WordPress VIP
hosts many sites that way, NASA's among them), could not be looked up.
A made-up name under each of 64 zones was tried to find wildcards in
signed zones: the large hosts' wildcards (GitHub Pages, Netlify,
Vercel, Shopify and the like) are in unsigned zones, and most signed
zones have none.

### Why, in hickory-net 0.26.4

- **Wildcards with NSEC.** The proof for an answer made from a wildcard
  must show that the name asked for does not exist, nor any name
  between it and the wildcard's parent (RFC 4035, 5.3.4). hickory asked
  for an NSEC covering `*.` plus the parent of the name asked for. One
  label under the wildcard's parent, the common case, that is the
  wildcard that was used: it exists, nothing covers it, and the answer
  was called bogus. Two labels under (RFC 4035's own example, B.6), it
  was accepted, without any look at whether the name in between exists.
  So a real `*.zone` answer could be replayed for `a.b.zone` where
  `b.zone` exists. That is the hole the first fault hid.
- **Through an alias** the proof was checked against the name asked for
  (`www.nasa.gov`), not the name the wildcard answered.
- **DNAME.** hickory has no DNAME (it reads one as a kind it does not
  know). The CNAME a server makes from a DNAME is never signed (RFC
  6672, 5.3.1: the DNAME's signature and the CNAME being the one it
  makes are proof enough). hickory checked the CNAME on its own, asked
  NS and DS questions about the name to find the zone's cut, and called
  it bogus.

Upstream: hickory's `main` rewrote wildcard checking on 2026-11-06
(`eb3c719ad`, every set of records, the "next closer" name proved
absent), which reads as fixing all three wildcard points; it is in no
release (0.26.4 is on a line that left `main` before). DNAME is not
supported upstream (issues #1098, #3562, both open; neither is the
validator's side). Written up outside the repository with the
recordings, as findings 005 and 006, for the owner to decide on.

### What was changed

Rules on the crate (`rules.toml`; 17 now):

- **"wildcard-answer, NSEC"**: proved by the NSEC covering the name
  asked for, and the closest encloser that NSEC shows (the longest
  ancestor of the name that is an ancestor of its owner or of its next
  name) being exactly the wildcard's parent, as the signature's label
  count says.
- **"wildcard-answer-through-an-alias"**: when exactly one name in the
  answers was made from a wildcard and it is on the chain of aliases
  from the name asked for, the proof is checked for that name.
- **"dname"**: a CNAME no signature covers, where a DNAME among the same
  records makes every CNAME at that name, is not checked on its own; it
  keeps its place and takes the DNAME's proof (secure, insecure or bogus
  alike). Nothing is asked on the side.

The DNAME rule's first form made the CNAME secure after hickory had
judged it. The quick bit-flip test (`nothing_tampered_with_is_called_signed_or_unsigned`,
twelve bits in each answer) then found 24 changes "let through",
all in answers to the NS questions hickory had asked on the side:
nothing in them could change the verdict, so changing them changed
nothing. Not a hole; questions with no use, two or so for every name
under a DNAME. The rule was redone to decide before those questions,
and the recording made again: 12 answers to 10.

### Tests, and each taken out

Four recordings (`src/recorded/`, 21 now): `wildcard-a`,
`alias-wildcard-a`, `nsec3-wildcard-a`, `dname-a`. The first two were
recorded while this program refused them; their verdict line was
written by hand, with a note saying so and why (both resolvers called
them checked). `dname-a` was recorded again with the rule in.

- `recorded_chains_check_as_they_did`: each recording checks as it
  should, and a year off is wrong.
- `a_wildcard_answers_only_where_no_closer_name_exists`: the real
  `*.go-vip.net` answer given for another name one label under (signed)
  and for `x.thesuncouk.go-vip.net`, under a name the recorded NSEC
  shows exists (wrong). hickory's own code called the first bogus and
  the second secure.
- `a_cname_made_from_a_dname_is_believed_only_if_the_dname_makes_it`:
  the CNAME's target changed by a letter, the DNAME taken out, a second
  CNAME put beside the right one. Each is wrong, and the CNAME's own
  proof is bogus. The proof is asserted as well as the verdict because
  `each_fix_out.sh` showed the verdict alone did not depend on the
  rule: where a forged CNAME leads nowhere in the answer, the rule for
  a denial through an alias refuses it as well. The rule is what
  stands when the forged CNAME leads to a zone the forger can show is
  unsigned (then the answer would be "unsigned", and served).

Six entries in `each_fix_out.sh`, each caught. Two were not caught at
first, for the reason just given.

`RFCS.md`: 4592 and 6672 from "not examined" to "partly" (30 kept, 31
partly, 2 not kept, 6 not examined). Still missing: a wildcard answer
with NSEC3 reached through an alias, and a DNAME in an unsigned zone;
neither was found to record.

The test of every bit, over the 21 recordings: 510,597 changes of one
bit (411,545 before the four new recordings), 507,809 called wrong,
2,788 not settled, **0 let through**; 1,619 left alone as only the case
of a letter in a name; 13 minutes. Tests: 95 with the validator, 76
without.

## 2026-12-02, night: the root's keys learnt as they change (RFC 5011)

The owner, asked how a new root key should be taken on while a working
one is held: "Let's go your recommended", RFC 5011 as written. Asked
what to do when nothing held can check the root's keys any more: IANA's
file, believed only if both its HTTPS certificate and ICANN's signature
on it hold, with the root's set self-signed by a key in it, and the user
told (RFC 9718; not yet built).

### A correction to 2026-12-01

The plan of 2026-12-01 left RFC 5011 out because "its waiting time is
counted in days of watching, which suits a resolver that is always on
and not a laptop". Its text says otherwise: the thirty days are counted
by the clock between two sightings of the new key in a checked set
(2.2, 2.4.1), with nothing required in between but that no checked set
leave the key out. A laptop off for weeks loses nothing, as long as it
runs once in the first thirty days of a new key and once after; new
root keys have been in the root's set more than a year before signing.

### What was built (`roots.rs`; `validate.rs`, `Roots`)

- The validator trusts the keys held: those built into hickory (20326,
  38696), or what was written down (`RESOLVELAB_ROOT_KEYS`, a file).
- The root's key set is looked at as it passes to the validator
  (`Ours::send`), and asked for when due if nothing has looked at it
  (2.3: the larger of an hour and the least of fifteen days, half its
  TTL and half its signature's time left: a day for the root's; after
  a failure, an hour).
- A set counts only if a key held as trusted signs it, in date.
- A new key for signing keys in a checked set waits thirty days (or
  the set's TTL, if longer) and is trusted the first time a checked set
  lists it after that. A checked set without it ends its wait; so does
  the revoking of every key that vouched for it.
- A key held that the set lists with its REVOKE flag, signing the set
  itself, is dropped at once and for good (2.1). Its own signature is
  enough, from any set: it takes the key's private half.
- A trusted key the set no longer lists stays trusted until revoked.
- What changes is written down (written beside, then put in place);
  when which keys are trusted changes, both memories are emptied, so
  nothing checked with the old keys is used again.

A damaged file: said so, and the keys built in are used (it is written
over at the next change, and what it held, a revocation say, is lost).
The product's file is to be one only the system may write; not yet.
The thirty days are the computer's clock, which can be set wrong: the
product's open question of a clock to trust.

### Tests, and each taken out

Seven in `roots.rs`, on a made-up root whose keys are Ed25519 keys made
for the test and whose clock is run forward: trusted when seen again
thirty days on (not at 29; a set's TTL longer than thirty days sets the
wait); a wait ended by a set without the key, and started anew; revoked
at once and for good, by its own signature only, ending a wait it alone
vouched for; nothing believed from a set no trusted key signs, or signed
out of date; a trusted key no longer listed kept; written and read back;
and the root's real set (recorded with `ietf-a`) checked by the keys
built in with nothing changed, the query interval a day. Held with only
20326, which the real set lists but no longer signs with, it is not
checked: a copy never told of the newer key, the case IANA's file is
for.

Three in `validate.rs`, through the validator: it trusts the keys held
and no others (`ietf-a` signed with the keys built in, wrong with 20326
alone), and the root's set is seen on its way; asked for when due and
no sooner, and an hour after a failure; a change written down, and a key
trusted anew emptying both memories.

Seventeen entries in `each_fix_out.sh`. The whole run (89 entries)
caught 87: the two not caught were the two ways the root's set is seen
(on its way to the validator, and asked for when due), each covering
for the other in the test, where a new validator always wants the
root's set. Now the test runs twice, once with the asking not due (only
the way to the validator can see the set), and a count of askings made
because they were due is checked; both caught. Live: names checked as
before, nothing written while nothing changes.

`RFCS.md`: 5011 from "not kept" to "partly" (32 partly, 1 not kept:
9718). Following the chains of 5011 and of the RFCs cited today (the
owner: "need we have another ingest and spider out from the 5011 and
related") added 5652 (CMS, the form of the signature on IANA's file)
and 9001 (TLS inside QUIC, for DoH over HTTP/3); the index read again
had no new RFC about the DNS.

## 2026-12-02, night: when nothing held can check the root's keys, IANA's file (RFC 9718)

The owner's choice: IANA's file, believed only if both its HTTPS
certificate and ICANN's signature on it hold; a key from it taken only
if it signs the root's set; and the user told. For a copy that was not
run or updated through a whole change of the root's keys, or whose
every key was revoked: without this it refuses everything signed until
it is updated.

### ICANN's authorities, built in, from two sources

RFC 9718, 3.2: the signature chains to an authority of ICANN's, which
one must have "received ... in a trusted out-of-band fashion". IANA
publishes two (`icannbundle.pem`): ICANN Root CA (2009 to 2029, which
signs the file today, through a certificate "DNSSEC Trust Anchor
Verification" good to March 2029) and ICANN Root CA v2 (2025 to 2045).
Both fetched from data.iana.org over HTTPS on 2026-12-02 and compared
with the copies built into Unbound's `unbound-anchor` (its source on
GitHub, read the same day): byte for byte the same. Built in as DER
(`src/icann/`); a test holds their SHA-256 (`aee89906...603d`,
`d8eee1b7...bfc3`).

### What was built (`iana.rs`; `validate.rs`, `learn_from_iana_if_due`)

- When a root key set comes that no key held signs in date, IANA's
  file and its signature are fetched, once a day at most.
- data.iana.org's address is asked for without checking. When this is
  needed nothing signed can be checked, and iana.org is signed: through
  the product's own resolver, the name could not be looked up at the
  moment it is needed. What is believed rests on HTTPS and ICANN's
  signature, not on the address. (Found in the designing, not by a test.)
- HTTPS: Windows' check of data.iana.org's certificate, a root added on
  this computer refused (`http.rs`, as for Nord's API).
- ICANN's signature: Windows' own cryptography. The detached CMS
  signature checked over the file (`CryptVerifyDetachedMessageSignature`),
  then the signer's chain built by an engine whose only roots are
  ICANN's two ("exclusive root"), with the certificates the signature
  carries and nothing fetched, the base policy, and the chain's top
  compared byte for byte with ours. Revocation not looked at.
- The file read (a small reader of its few elements); a digest used only
  between its dates (4.1.1), only where a key it gives is the one
  digested (4.1.2), only SHA-256, and a key taken only if its digest is
  one the file gives for now and it signs the root's set itself, in
  date. Then written down, both memories emptied, and said ("the root's
  keys learnt anew from IANA's file, signed by ICANN: [38696]").

### Tests, and each taken out

The file and its signature as published (`src/recorded/iana/`), and the
root's real set recorded with `ietf-a`.

- The signature, by Windows, as OpenSSL says (`openssl cms -verify`,
  run first): the file as published holds; one hex digit changed does
  not; nor with the v2 root alone (today's chains to the first); nor
  with no root of ICANN's (no root of this computer's may stand in);
  nor with the signature damaged.
- The file read, its dates in seconds; another zone, or a number that
  is not one, refused.
- Holding 20326 alone, which the real set lists but no longer signs
  with: 38696 learnt, not 20326; then the set is checked. Not yet valid,
  no longer valid, another digest (with and without a key given), a key
  given that is not the one digested, the set out of date: nothing.
- Through the validator: the name signed, 38696 learnt; the file one
  space off (every key in it as it was, ICANN's signature no longer
  over it): nothing learnt, the name not signed, not fetched again that
  day; learnt on the way to a validator already made: it is let go.

Nine entries in `each_fix_out.sh`. Not caught at first: the comparing
of digests, which the check that a key given is the one digested covered
for in the test; a case where the file gives no key now shows it alone.
The chain policy and the comparing of the chain's top cover for each
other: taken out together, caught.

**Live**: a keys file holding only 20326; `resolvelab ask cloudflare,quad9
www.ietf.org A check` fetched IANA's file over HTTPS, found ICANN's
signature good, learnt 38696, checked the name as signed in 220 ms (the
fetching included; 64 us again from memory) and wrote 38696 down.

`RFCS.md`: 9718 kept, 5652 kept; nothing that binds us is "not kept"
(31 kept, 32 partly).

The whole of `each_fix_out.sh` afterwards: 98 entries, 98 caught. Tests:
111 with the validator, 76 without.

## 2026-12-02, night: HTTP/3 in the resolver, measured

The owner asked about UDP, DoQ, DoT and DoH, and the order to try them
in (answered in `docs/dev/design/dns.md`, "Our own resolver's order":
DoH over HTTP/3, then over HTTP/2). The resolver offered HTTP/2 only.
`RESOLVELAB_HTTP3` now offers HTTP/3 too (Windows takes it where it
can), and `serve` counts its replies by the HTTP version Windows
actually used: with it set, 609 to 624 replies by HTTP/3 and none by 2
in every run; without it, all by 2.

**Time: no difference that the network does not drown.** `burst.py`,
four times each, taking turns: forty new names at once took 224 ms to
1.59 s with HTTP/2 and 233 ms to 2.42 s with HTTP/3; the slowest run of
each came in the same minutes. `audit.py`, twice each: the middle new
name 8.5 and 6.1 ms (HTTP/2) against 6.8 and 5.3 (HTTP/3) with checking
off, 39.8 and 25.0 against 37.8 and 23.4 with it on; a remembered answer
the same.

**Memory of the process's own: less with HTTP/3.** `audit.py` (the
counting build, Windows' usual heap), twice each:

| Private memory | HTTP/2 | HTTP/3 |
|---|---|---|
| Checking off, at rest after the work | 7.65, 6.26 MB | 5.09, 5.19 MB |
| Checking on, after forty new names | 17.52, 17.57 MB | 15.27, 16.20 MB |
| Checking on, at rest after | 15.01, 15.15 MB | 14.05, 13.89 MB |

Handles fewer with HTTP/3 (245 against 285 at rest, checking off);
threads a few more. Not established: where QUIC keeps its state. Some
of it may be in Windows' kernel, outside the process, where TCP and
TLS through WinHTTP keep theirs in it; so this says the process is
lighter, not that the computer is.

**Not yet the default.** With both offered, Windows used HTTP/3 from the
first request (as in experiment 021), by means it does not document;
what it does on a network that drops UDP to port 443 is not known. To
be tried in the virtual machine (a firewall rule in the guest, gone
with its checkpoint) before HTTP/3 is offered by default.

## 2026-12-02, night: one limit for everything the memory of answers holds

The design note's open finding (`docs/dev/design/dns-caches.md`): "The
2 MB counts answers only". Beside it the table could take 1.25 MB, and
the names theirs; the whole was nowhere stated. Approved with the rest
of the list: one limit counting everything, and `MOST` at 3,584.

- `MOST_BYTES` is now everything the memory holds (`Cache::held`): the
  answers, the names they are kept under, the table's slots, the counts
  of who holds each answer, and the list of what was put out while still
  good. 3 MB. An answer is let in only if all of that, with it and with
  the table at the size it would grow to for one more, stays within.
- `MOST` 3,584 (was 4,096): a full table is 4,096 slots, not 8,192.

### A finding on the way: the table grows under churn

The first run of the new test (`everything_the_memory_holds_stays_within_its_limit`:
small answers under long names in a memory of 64 kB, put two thousand
times, the whole checked after each) failed: 219 answers held 104,597
bytes, in a table of 512 slots where 256 hold them. hashbrown (the
standard library's map, 0.17.1) grows its table when the room left in
it runs out, and the slots emptied by putting out leave marks that use
that room too. When the table is more than half full it then doubles
(`reserve_rehash`), though it holds no more than before. So "3,584
answers take 4,096 slots" (and the old "4,096 take 8,192") held only for
a memory that never puts anything out: one replacing answers steadily
could reach twice that, or four times. Now, when what is held passes
the limit after a put, the table is made the size what it holds needs
(`shrink_to`), the marks gone: once, when it happens. Counting the
answers alone would never have shown it.

### Tests, take-outs, and what it costs

The new test; the slot arithmetic held to hashbrown's (`slots_to_hold`,
and `slots_for(MOST)` 4,096); the tests of the old byte limit restated
on the whole. Four entries in `each_fix_out.sh`, each caught: the limit
on answers alone; the shrinking out; the table counted at its present
size; `MOST` back to 4,096.

Making room costs more, the memory being walked twice more for each
answer put (`what_making_room_costs_by_size`, release build, one run,
against the same before):

| Room for | Before | Now |
|---|---|---|
| 1,000 | 7.9 µs | 17.5 µs |
| 4,096 | 37 µs | 65 µs |
| 16,384 | 226 µs | 590 µs |
| 100,000 | 1.9 ms | 2.6 ms |

Tens of microseconds at this size, after a trip to a resolver of tens
of milliseconds. A running count would take it away, if a larger memory
is ever wanted (a test build without optimizing showed 430 µs at 4,096
and was first taken for a fault of the change: it is the build).

The whole of `each_fix_out.sh` afterwards: 101 of 102 caught; the one
not made was an older entry ("the memory holds no more bytes than it
may") whose line had changed, now pointed at the new check and caught.

**A test that failed twice and would not again.** Twice that night the
take-out script's first run of the tests found one failure (once in the
build without the validator, once with it), and fifty runs after, of
each build and of both as the script runs them, found none. The
script did not say which test: it now prints the name and the panic of
any test that fails in its first run. Not mended; to be caught by name
the next time.

## 2026-12-03: a resolver that misbehaves on purpose, in the virtual machine

The owner: "oooh fun how to test?", then Python's standard library and
`h2`, a lab-only switch, and now.

### How

- `scripts/hostile_doh.py`: a DoH server (HTTP/2 by `h2`, or HTTP/1.1)
  that answers each question one way: well; never; one byte a second;
  with a body without end; with a gzip bomb (100 MB of zeros in 100 kB);
  with a redirect; with a web page; about another name; with a private
  address; with a TTL of 68 years; truncated; with 2,000 addresses; too
  long for DNS; "no such name" for everything.
- `scripts/hostile_drive.py`: the asker, through the resolver's listener.
- `scripts/vm-hostile-lab.ps1`: in the clean virtual machine, put back
  after from a checkpoint. Python 3.14.10's embeddable package (every
  program and library in it signed by the Python Software Foundation,
  checked by Windows; `python314.dll` the same as this computer's
  install), `h2` 4.4.1, `hpack` 4.2.0, `hyperframe` 6.1.0 (each as PyPI
  lists it, by SHA-256).
- **The switch.** Our HTTPS refuses a chain to a root of the computer's
  own as interception, so a test authority in the guest is refused. The
  lab build for this test (`./build.sh hostile`, feature `hostile-lab`)
  lets through a chain holding one key, given when it is built
  (`RESOLVELAB_HOSTILE_KEY`), and has a resolver `hostile`. In every
  other build the function is a constant `false` (shared/http.rs,
  `hostile_lab`; a test holds it off), and experiment 021's `check.sh
  deps` fails if any manifest of the product names the feature. Two
  test authorities in the guest, made for seven days and never
  committed: the first's key pinned into that build, the second's not.

### What happened (checking on throughout; 2026-12-03, one run)

| The server | What the asker got | Notes |
|---|---|---|
| Under the second authority (interception) | SERVFAIL, reason 23, every name | **but each question reached the server first** (below) |
| Well, alone | SERVFAIL, reason 6, every name | it cannot sign: nothing can be proved, signed or unsigned |
| Never answers; one byte a second | SERVFAIL, reason 23, at 2.0 s | the wait for a resolver; HTTP/2 and 1.1 alike |
| Body without end; gzip bomb | SERVFAIL, reason 23, in 5 to 155 ms | cut at the most a DNS message can be; HTTP/2 and 1.1 alike |
| Redirect; web page; another name; too long | SERVFAIL, reason 23 | not followed; counted unusable; not the question; cut |
| Private address; TTL of 68 years; truncated; no such name | SERVFAIL, reason 6 | refused as wrongly signed |
| 2,000 addresses | SERVFAIL, reason 6 | **18.4 MB** for the moment, against about 8.5 otherwise |

The resolver's own memory stayed at 7.4 to 11.8 MB in every other run.

**Beside Cloudflare** (`hostile,cloudflare`):

| The liar | What the asker got |
|---|---|
| A made-up address for every name | SERVFAIL (reason 6) for the four names, REFUSED for 7 of 10 new ones |
| A private address; "no such name" | SERVFAIL (reason 6), every name |
| Never answers | **no answer at all within 8 s, every question**, while Cloudflare answered all 96 asked of it in about 13 ms |

### Findings

1. **A question reaches an intercepting server before it is refused.**
   The refusal comes after the reply (`http.rs`: `trust_of` after
   `WinHttpReceiveResponse`), so the request has gone: the server's log
   shows each padded question (128 bytes) arriving. Whoever intercepts
   HTTPS on the computer with a root of its own learns every name, and
   only cannot answer. The product's requests take the same way: what
   they say is the path and filters asked of Nord's API (no credential
   is sent over HTTPS: the WireGuard key is not fetched that way). The
   mend is to look at the certificate after the handshake and before
   the request goes (WinHTTP tells a program at that point; its
   callback `WINHTTP_CALLBACK_STATUS_SENDING_REQUEST`), in the product's
   own code: for the owner.
2. **A fast liar beside an honest resolver spoils every signed name.**
   "Taken from another resolver when the first failed its check": 0.
   The second opinion covers the answer to the asker's question; the
   validator's own questions (the zones' keys and their parents' word)
   take what the resolvers say together, and where they differ the
   most cautious wins, a denial before an answer. The liar's bare
   "nothing" for a DS record beats Cloudflare's records, and nothing
   signed can be proved. It fails closed: refused, never believed.
3. **One resolver that does not answer, beside one that does, stalls
   everything.** An answer is believed when two agree (`ENOUGH`); short
   of that the full wait (2 s) is waited, the lone answer given, and not
   kept. Each of the validator's questions about a name then costs 2 s,
   one after another, and no asker waited long enough. This is not a
   liar's doing alone: a resolver that is down does it, wherever two
   are asked. With three, the other two agree and nobody waits.
4. **Long answers cost memory for a moment** (18.4 MB with 2,000
   addresses in each answer).
5. **A firewall rule for our program did not stop HTTP/3.** With UDP to
   port 443 shut for `resolvelab.exe` in the guest, 118 replies of 118
   still came by HTTP/3. (The guess written here first, that Windows
   sends the QUIC packets itself, was wrong: the second run, below,
   found the UDP sockets are our program's own.)

HTTP/3 with UDP open: 118 replies by HTTP/3, names found in 24 to 277 ms.

### The second run (2026-12-03, evening): the mends, proved, and HTTP/3

The owner chose: for a resolver that does not answer, all four ways
offered (set it aside after three failures in a row; the validator's
own questions take the first usable answer, signatures deciding; three
resolvers by default; once one has answered, wait for the rest a little
only); check the certificate before sending; the HTTP/3 questions with
this run. On the liar that spoils every signed name: kept open, written
up with the RFCs (`docs/dev/design/dns-caches.md`, "Open: a liar among
the resolvers"), re-checking proposed and not built.

**The certificate judged before the question goes** (shared/http.rs).
The request is sent as its headers, with the body's length given and
the body held back (`WinHttpSendRequest` without its data), the chain
judged, and only then the body written (`WinHttpWriteData`). Microsoft's
pages were read first for the other way (WinHTTP's callback at "sending
the request"): they say neither that the handshake is done by then, nor
that the certificate can be read there, nor how to stop from inside it,
so it was not used. What the body carries is protected (for a resolver,
the question itself); the request line and headers (a GET's path and
query) still go before the judging. Live, the chain is there to judge
after `WinHttpSendRequest`, and every resolver answered as before. In
the guest: **the interceptor saw 53 requests' headers and 0 bodies**
(the first run: every question). The product's tests pass with it.

**A resolver that does not answer.** In the guest, beside Cloudflare:
the four names one after another answered in 90 to 406 ms (the first
run: none within 8 s), the silent one set aside once. But ten new names
at once all failed at 3.3 s, 39 questions ending at the 2 s wait with
nobody's answer, though Cloudflare was well. The cause, read in the
code: the threads for asking were one set for all resolvers, and every
asking of the silent one held a thread for the whole wait, so a burst
gave them all to it and Cloudflare's questions waited behind. Mended
after the run, and proved here, not yet in the guest: each resolver has
threads of its own, and one set aside is asked one question at a time
(to see it come back), not every question. Tests
`a_resolver_that_does_not_answer_is_soon_not_waited_for`,
`the_validators_own_questions_take_the_first_answer`,
`a_silent_resolver_holds_up_only_its_own_questions` (ten at once beside
a silent resolver, two threads each: all found within 600 ms; set
aside, it is put one question of the next ten). Six entries in
`each_fix_out.sh`, each caught. Three resolvers by default: written into
the proposal for the product (`docs/dev/design/resolver-of-our-own.md`).

**HTTP/3**, in the guest:

| | Replies by | What the asker got |
|---|---|---|
| UDP 443 open | HTTP/3: 118 | every name, 13 to 113 ms |
| A rule shutting UDP 443 for `resolvelab.exe` | HTTP/3: 118 | every name (the rule did nothing) |
| A rule shutting UDP 443 for every program | HTTP/2: 126, all too late | **SERVFAIL for every name, at the 2 s wait** |

- **The QUIC sockets are ours**: while asking by HTTP/3 the resolver
  held 17 UDP sockets of its own, and no other process gained one. Why
  a rule naming our program does not stop them is not known; for the
  product's kill switch, whose permits name programs, it is to be found
  out before HTTP/3 is used (with Windows' filtering platform itself,
  not the firewall's rules).
- **Windows falls back to HTTP/2 too slowly to be of use**, and does not
  stay fallen back: every question failed at the wait while the HTTP/2
  replies came after it. HTTP/3 is not to be offered by default; if it
  ever is, the falling back is ours to do (a session that has failed by
  HTTP/3 opened again with HTTP/2 alone, for that network).

## 2026-12-03, night: DNS over QUIC, in experiment 026

The owner asked for a DoQ lab on hickory with current quinn, tokio and
rustls. It is experiment 026 (`../026-doq/README.md`), and these sources
carry it:

- **`ask.rs`, module `doq`:** compiled only with the feature `doq`, for
  resolver words ending in `-doq`.
- **This manifest** declares `doq` empty, so the crates it needs (quinn,
  rustls, tokio) never enter this lock file or this policy, which bans
  them. Switched on here, the program does not compile.
- **024 and 025** declare `doq` and `hostile-lab` empty for the same
  reason: their builds compile these sources.

In short:

- AdGuard and Quad9 answered DoQ. Cloudflare and dns.sb did not, at
  the addresses tried.
- The program is 914 KB (91%) larger.
- It was no quicker than DoH/2 to the same resolver.
- Quad9's DoQ left 2 to 5 streams in 150 unanswered for good, until
  026 asked again on a second stream after 400 ms.
