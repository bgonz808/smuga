# 026: DNS over QUIC, by hickory's own client

Status: built and run on 2026-12-03, on the development machine.
Nothing here touches an adapter, a route or a firewall rule, and
nothing here is in smuga.

## Question

What DNS over QUIC (DoQ, RFC 9250) costs and gains beside experiment
023's DNS over HTTPS through Windows' own HTTP client (WinHTTP).
WinHTTP speaks neither DoQ nor DoT, so DoQ means bringing a QUIC and a
TLS library into the program.

The owner (2026-12-03): "We should use modern quinn, rustls, and
tokio", and then "let's try a doq lab on hickory with up to date please
quinn/tokio/rustls (we may be behind)".

## What was built

The program is 023's (`../023-own-resolver/harness/src`). Its `doq`
feature (`ask.rs`, module `doq`) asks a resolver whose word ends in
`-doq` over QUIC on UDP port 853. This folder holds only the manifest,
the lock file and the policy (`harness/deny.toml`), so that quinn,
rustls and tokio never enter 023's lock file or its checks. 023 declares
the feature empty, and switching it on there does not compile.

- **The client** is hickory-net 0.26.4's own (`QuicClientStream`,
  feature `quic-ring`), on quinn and rustls. This build uses ring only:
  one cryptography library per build (decision 0014; the aws-lc build
  is under "Post-quantum" below). It allows TLS 1.3 only,
  which QUIC requires anyway. Windows checks the certificate, through
  `rustls-platform-verifier`.
- **Threads and connections:** each DoQ resolver has a tokio runtime
  with one worker thread and one connection, opened when first needed.
  The askers' own threads (023's, one pool per resolver) wait on the
  runtime with `block_on`.
- **A connection that fails** (for example closed by quinn after 30 s
  of quiet) is replaced once, within the same question. The connection
  kept is numbered, so a thread that finds its connection at fault
  closes it only if it is still the one kept, never a newer one another
  thread has just opened.
- **Asked again after 400 ms** (`AGAIN_AFTER`) on a second stream of
  the same connection, if the first stream has not answered. The first
  answer from either stream is taken. The reason is under "Quad9's DoQ
  leaves streams unanswered" below.
- **For finding out only:**
  - `RESOLVELAB_TRACE=1` prints each question's connection, second
    asking, answer or failure, with times, to standard error.
  - `RESOLVELAB_DOQ_WAIT_MS` sets how long hickory waits on a stream.
    023's asking still gives up at 2 s, so this only shows whether a
    stalled stream would ever have been answered.

## Versions, as of 2026-12-03, and decision 0011

"We may be behind": we were not. The lock file has the newest version of
each crate that hickory 0.26.4's requirements allow (quinn ^0.11.2,
rustls ^0.23.23, tokio ^1.36, rustls-platform-verifier ^0.7). quinn-udp
0.6 exists, but it is for a newer quinn than 0.11, so 0.5.16 is the
newest this quinn takes.

The exception is rustls, which was not taken at its newest:

- **0.23.47** (published 2026-12-02) is inside decision 0011's 14 days.
  It was taken because it fixes a QUIC client fault (early data's size
  limit). Its difference from 0.23.46 was read: it has no network, file,
  environment or `unsafe` changes.
- **0.23.48** (published 2026-12-03) waits its 14 days. It deprecates
  ring's `default_provider()` because ring has no post-quantum key
  exchange.

| New to the Windows build | Version | Published | Days old |
|---|---|---|---|
| quinn | 0.11.12 | 2026-09-14 | 80 |
| quinn-proto | 0.11.19 | 2026-09-30 | 64 |
| quinn-udp | 0.5.16 | 2026-09-30 | 64 |
| rustls | 0.23.47 | 2026-12-02 | 1 (the fix exception) |
| rustls-webpki | 0.103.17 | 2026-11-12 | 21 |
| rustls-platform-verifier | 0.7.1 | 2026-09-24 | 70 |
| tokio | 1.54.1 | 2026-10-21 | 43 |
| tokio-macros | 2.7.2 | 2026-07-29 | 127 |
| tokio-rustls | 0.26.6 | 2026-09-28 | 66 |
| mio | 1.2.5 | 2026-11-13 | 20 |
| socket2 | 0.6.5 | 2026-07-13 | 143 |
| rand_pcg | 0.10.3 | 2026-11-18 | 15 |
| lru-slab, rustc-hash, cfg_aliases, subtle | | | 81 to 892 |

The lock file also lists crates for other systems (security-framework,
core-foundation, wasm-bindgen and others). The Windows build does not
compile them.

## Policy and build scripts

`harness/deny.toml` is 023's, with these differences:

- quinn, rustls and tokio are allowed. h2 is still banned, because DoQ
  needs no HTTP.
- aws-lc-rs and aws-lc-sys are kept out of this build (one cryptography
  library per build; here it is ring). `cargo tree` finds no aws-lc
  in the Windows build: hickory, quinn, rustls-platform-verifier and
  this manifest all switch rustls's defaults off.
- ring may be used by rustls, rustls-webpki and quinn-proto, as well as
  by the validator.

`./build.sh deny` passes. Three of the new crates have build scripts,
and all three were read before they were allowed:

- **quinn and quinn-udp:** only `cfg_aliases!`, which gives names to
  sets of target conditions.
- **rustls:** an empty `main()`, unless its `read_buf` feature is on.
  It is off here. When on, the script prints one `cfg` line on a nightly
  compiler.

None of the three touches a file or the network or runs a command.

## Which resolvers answer DoQ (2026-12-03, from here)

| Word | Name, address | Over DoQ |
|---|---|---|
| `adguard-doq` | dns.adguard-dns.com, 94.140.14.14 | Answers |
| `quad9-doq` | dns.quad9.net, 9.9.9.9 | Answers |
| `cloudflare-doq` | cloudflare-dns.com, 1.1.1.1 | No answer within 2 s |
| `dnssb-doq` | dot.sb, 185.222.222.222 | No answer within 2 s |

The last two may offer DoQ at other addresses. Only these addresses
were tried.

## What it costs: size

| Build | Bytes |
|---|---|
| 023, validator (`built/validate`) | 1,003,520 |
| 026, validator and DoQ on ring (then `built/doq`, now `built/ring`) | 1,917,952 |

That is 914 KB more, or 91%. Both builds link the C runtime statically,
as 023's does; this folder's `harness/.cargo/config.toml` is 023's.
Before that file was copied, the DoQ build came out 113 KB smaller and
needed VCRUNTIME140.dll.

`cargo bloat` puts the code section at 628 KB without DoQ and 1.3 MB
with it. Most of the difference:

| Crate | Code |
|---|---|
| rustls | 198 KB |
| quinn-proto | 118 KB |
| ring | 69 KB (20 KB without DoQ, for DNSSEC alone) |
| core, alloc, std | about 100 KB more |
| webpki | 40 KB |
| tokio | 33 KB |
| resolvelab itself | 29 KB more |
| hickory-net | 19 KB more |
| quinn | 17 KB |

## What it gains: time, against DoH over HTTP/2 to the same resolver

Measured with `scripts/doq_measure.py`, using Quad9 for both. All
figures are from this network and should be read as noisy.

**A new process's first question:**

| Asked by | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Quad9, DoH/2 | 37 to 78 ms | 30 to 35 ms | 25 to 47 ms |
| Quad9, DoQ | 41 to 78 ms | 38 to 118 ms | 32 to 47 ms |
| AdGuard, DoQ (farther from here) | 164 to 331 ms | 166 to 423 ms | 164 to 406 ms |

DoQ opens its connection in one round trip, where TCP and then TLS take
two. On this network that difference was smaller than the noise.

**On a warm connection:** 5 to 11 ms either way, except one DoH/2
question at 148 ms.

**After a quiet spell**, either one may have to open a new connection:

- quinn closes a connection after 30 s of quiet. That is the lesser of
  the two sides' idle limits, and hickory's client sends nothing to
  keep it open.
- WinHTTP keeps its connection longer: one to two minutes
  (`docs/dev/design/dns.md`).
- After 40 s, DoQ took 42 to 162 ms where DoH took 8 to 33. After 150 s,
  DoQ took 25 to 65 ms and DoH 28 to 169.
- In the trace, a closed connection is found within 0.1 ms ("timed
  out"), and the question is answered on a new one in 22 to 30 ms.

**Forty new names at once:**

- DoH/2 always had everything answered within 41 to 303 ms.
- DoQ before the second asking:
  - In five runs taken in turns with DoH/2, 3 to 10 questions were
    given up at the 2 s wait each time.
  - In later traced runs, 0 to 3 streams of a burst stalled.
- My first measuring run held both transports up to 8 s, and is not
  counted: my script left the program's output pipe unread.
- DoQ with the second asking: everything answered within 500 ms in
  seven traced bursts. One untraced burst still had one name at 2 s.
  Its cause was not seen.

**Memory:** the two came out alike. Private memory after a burst, with
one process per resolver: DoQ 6.9 and 7.1 MB against DoH/2 7.1 and
8.0 MB. DoQ adds one tokio worker thread per resolver.

## Quad9's DoQ leaves streams unanswered

Measured with `scripts/doq_drops.py`: 150 new names, asked one at a
time.

| Asked by | Unanswered within 2 s |
|---|---|
| Quad9, DoQ | 5, and 2 in a second run |
| Quad9, DoH/2 | 0 |
| AdGuard, DoQ, all on one connection | 0 |

What happens to an unanswered stream:

- **It is never answered.** With hickory allowed to wait 15 s, five
  streams stalled across six bursts, and none of the five got anything.
- **The connection is not at fault.** It goes on answering every other
  question. The same name, asked again on a new connection, was
  answered 19 to 36 ms later.
- **The cause on Quad9's side is not known.**

RFC 9250 (4.2) calls these "dangling" streams. It lets either side
watch for them and close the connection when there are too many. It
says nothing about asking again.

**The remedy here** is to ask again on a second stream of the same
connection after 400 ms. With it:

- **Quad9:** 300 names asked one at a time were all answered, on one
  connection each run. Eight were asked again, and the second stream
  answered all eight.
- **AdGuard:** one name in 150 was asked again. It was a slow answer,
  and the first stream answered it.

The cost is that an answer slower than 400 ms gets asked for twice.

My first version opened a new connection instead, and that cost a
handshake each time. A connection that does not answer at all is still
closed: after a question gets no answer on either stream, the next
question opens a new connection.

## What RFC 9250 asks, and where this stands

The text was read from the RFC itself (`rfc_ingest.py text 9250`).

- **4.1.1:** UDP port 853 unless agreed otherwise. Met.
- **4.2:** a stream per question, ID 0, and FIN after the question.
  hickory does all three.
- **4.3.1:** a client that cancels a request "MUST issue a QUIC
  STOP_SENDING, and it SHOULD use the error code DOQ_REQUEST_CANCELLED".
  - When the second asking wins, the first stream is dropped (and the
    other way round). quinn then sends STOP_SENDING (`RecvStream`'s
    `Drop`, in quinn 0.11.12's `recv_stream.rs`), which meets the MUST.
  - The code it sends is 0 (DOQ_NO_ERROR), not 0x3, so the SHOULD is
    not met. hickory does not hand out the stream, so the code cannot
    be chosen without a rule.
  - hickory's own timeout drops a stream the same way.
- **4.5:** 0-RTT is not used. rustls's `enable_early_data` is left off.
- **5.2:** after timeouts, refusals or failed handshakes, a client
  "SHOULD NOT attempt DoQ queries to a server that does not support DoQ
  for a reasonable period (such as one hour per server)". 023 sets a
  failing resolver aside for 30 s, doubling up to 5 minutes. That would
  need changing if DoQ were ever offered.
- **5.5:** long-lived connections should use QUIC's own idle timeout
  (RFC 9000, 10.1). quinn's is used, and nothing keeps the connection
  open.

## Not done

- **No automated test of the DoQ asker.** One would need a DoQ server
  here (hickory's or quinn's) with a certificate Windows trusts during
  the test. The evidence is the live runs above, with the trace.
  `./build.sh test` runs 023's 116 tests with the feature on, and they
  pass.
- **Interception check:** the program does not yet refuse a chain to a
  root of this computer's own, as `shared/http.rs` does for HTTPS.
  `rustls-platform-verifier` takes any root Windows trusts.
- **Not measured:**
  - a network that loses packets, where QUIC's argued gain over HTTP/2
    lies: one lost packet holds up only its own question. Measuring it
    needs a tool to lose packets, which is a download to be approved;
  - a resolver that misbehaves over DoQ;
  - a network that blocks UDP 853;
  - whether a firewall rule naming the program stops these QUIC sockets.
    It did not for HTTP/3's (023, 2026-12-03), and the kill switch
    depends on it.
- **Post-quantum:** with ring, rustls has no post-quantum key exchange.
  X25519MLKEM768 comes with aws-lc-rs. rustls 0.23.48 deprecating
  ring's default provider points the same way. The owner chose to try
  aws-lc on 2026-12-04: see "ring or aws-lc" below.

## How it reads (my view, for the owner)

For smuga as it is, DoQ costs a lot and, on this network, gains little:

- **Size:** it nearly doubles the program.
- **A second TLS stack:** it brings rustls and its own certificate path
  beside Windows' own, and a QUIC library to keep current.
- **Speed:** on this network it was no quicker than DoH/2 to the same
  resolver.
- **Reliability:** one of the two resolvers that answered it leaves a
  few streams in a hundred unanswered, which takes asking again to
  mend.
- **Blocking:** port 853 is easy for a network to block.

Its argued gain, under packet loss, is not measured. I would not offer
it in the product now. The lab stays, for the loss measurement when it
is wanted.

## Later the same day: were we doing it wrong?

The owner expected better results and asked for performance guides,
deep dives and prior art. Partly, yes: three things in our client hid
or hurt DoQ, and the published work agrees with what was left.

### The stalled streams: our thread layout set off a dnsdist fault

- **The fault.** hickory writes the question, then marks its end (the
  stream's FIN) just after. If quinn sends the question before the FIN
  is marked, the FIN goes in a packet of its own. That is valid QUIC,
  but dnsdist's DoQ never answers such a question.
  - Reported as hickory-dns#4256 and PowerDNS pdns#18438, both
    2026-12-02.
  - Fixed in dnsdist by pdns#18439, merged 2026-12-02, in no release
    yet.
  - Quad9 runs dnsdist in front of its resolvers, according to its own
    2021 interview with PowerDNS. Its 2026 DoQ announcement names no
    software.
- **Why we hit it often.** Each question was asked from 023's asking
  thread (`block_on`), while quinn's work for the connection ran on the
  runtime's worker thread. The worker could send the question before
  the asking thread marked the end.
- **The change.** The question now runs as a task on the runtime's one
  worker, beside quinn's own work. Nothing can run between the write and
  the marking, so the FIN goes with the question.
  `RESOLVELAB_DOQ_CALLERS_THREAD` brings back the first way, for the
  comparison.
- **Measured against Quad9**, taking turns. A second asking after 400 ms
  stands for a stall, since Quad9 answers in about 11 ms.

  | Asked | 150 names one at a time, three runs | Bursts of 40, four runs | In all |
  |---|---|---|---|
  | From the caller's thread | 5, 0, 1 | 4, 0, 0, 5 | 15 of 610 |
  | As a task beside quinn | 0, 0, 0 | 0, 0, 0, 0 | 0 of 610 |

  The task layout once asked again in a run of 150, but that was a slow
  answer: the first stream answered it.
- **The second asking stays**, for a server that leaves a stream
  unanswered for any other reason.

### Windows' certificate check was half of a new connection

- **`rustls-platform-verifier` asks Windows to check the server
  certificate's revocation** (`CERT_CHAIN_REVOCATION_CHECK_END_CERT`),
  over the network if nothing is cached, allowing 10 s for the lookup.
  Our DoH path does not ask for this: WinHTTP builds the chain and we
  judge it without revocation.
- **Timed, through a wrapper in trace mode:**
  - Quad9: 20 to 28 ms of a 37 to 50 ms connection, for the first check
    in a process.
  - AdGuard: 54 to 152 ms for the first check.
  - Any later check in the same process: under 2 ms.
- So a new process's first DoQ question carried work that DoH skips.

### 0-RTT was off, and quinn closes a quiet connection at 30 s

- **The lab switch:** `RESOLVELAB_DOQ_EARLY=1` turns on rustls's early
  data. hickory then sends the question in the first flight of a resumed
  connection (`Connecting::into_0rtt`).
- **AdGuard resumes sessions.** A reconnect after 35 s of quiet answered
  in 150 to 166 ms with 0-RTT, against 223 ms without: about one round
  trip saved.
- **Quad9's DoQ resumed nothing.** The certificate was checked again on
  every reconnect, so 0-RTT cannot help there.
- **A risk noted in the research, not seen here:** hickory throws away
  quinn's word on whether the server took the early data. If a server
  refuses it, questions sent before the handshake ends may fail rather
  than be sent again.
- **Idle limits:** quinn closes a quiet connection at 30 s (the lesser
  of the two sides' limits), and hickory sends nothing to keep it open.
  WinHTTP keeps its connection one to two minutes. With the same
  traffic, DoQ opens new connections more often.

### What the published work says

DoQ's measured gains over DoH/2 all come from opening connections in
fewer round trips:

- **Kosek et al., IMC 2022** (round trips of about 150 ms): handshakes
  of 187 ms for DoQ against 376 ms for DoH. Resolve times on a warm
  connection were alike.
- **Sengupta et al., 2023:** DoQ took 2.5 round trips for a whole lookup
  against 3.4 for DoH, and the gap grew with the round trip.
- **Bielefeld et al., PAM 2026:** about two thirds of DoQ servers now
  offer 0-RTT.

At our 5 ms, one round trip is lost in the noise. No study was found
that compares DoQ with DoH under packet loss.

### A tool for loss, without WinDivert

- **WinDivert is blocked on this Windows build** (26300): WinDivert
  issue #414, 2026-12-02, error 1275 under Microsoft's 2026 driver
  policy. clumsy is built on WinDivert. Neither was downloaded.
- **WSL instead:** this machine has Ubuntu 24.04 in WSL2 (kernel 6.18)
  with `tc` and the netem module. Both the DoH path
  (`WINHTTP_OPTION_RESOLUTION_HOSTNAME`) and the DoQ path take an
  address, so relays inside WSL, with netem adding delay and loss there,
  can carry DoH/2, DoH/3 and DoQ alike. Nothing on Windows' own network
  would change.
- **One difference to keep in mind:** for TCP, the lost packets are
  recovered by the relay's Linux stack, not Windows'.

## 2026-12-04: ring or aws-lc, one at a time

The owner: "aws-lc let's try, should we have the ability to run just
ring vs just aws-lc? Wasn't sure if letting aws-lc meant some on ring
some on aws-lc."

### Two builds, never mixed

- **One library per build.** The features `crypto-ring` (the default)
  and `crypto-aws-lc` each choose the library for DNSSEC (hickory's
  `dnssec-*`), TLS and QUIC (hickory's `quic-*`, and rustls) together.
  `ask.rs` refuses to compile with both.
- **Each build has its own policy:**
  - `deny.toml` (the ring build) keeps aws-lc out.
  - `deny-aws-lc.toml` (the aws-lc build) keeps ring out, and lets
    aws-lc in only through
    hickory, rustls, webpki and quinn-proto (aws-lc-sys only through
    aws-lc-rs).
  - `./build.sh deny` checks each build against its own, and both pass.
- **`cargo tree` agrees:** the aws-lc build has no ring, and the ring
  build no aws-lc.
- **This is the lab only.** The product's default build keeps aws-lc
  out for the same reason: one library per build, and its one is
  Windows' own (decision 0014). aws-lc is the opt-in build's.

### New crates, and what their build scripts do

All are past decision 0011's 14 days, and are the newest releases:

| Crate | Version | Published | Used |
|---|---|---|---|
| aws-lc-rs | 1.19.0 | 2026-10-28 | in the program |
| aws-lc-sys | 0.47.0 | 2026-10-28 | in the program |
| cmake | 0.1.58 | 2026-03-26 | at build time only |
| dunce | 1.0.5 | 2024-08-04 | at build time only |
| fs_extra | 1.3.0 | 2023-02-03 | at build time only |
| jobserver | 0.1.35 | 2026-07-06 | at build time only |
| untrusted | 0.7.1 | 2020-04-28 | aws-lc-rs's `ring-io`, which hickory's `dnssec-aws-lc-rs` turns on |

**aws-lc-rs's build script** reads its own variables and prints
settings.

**aws-lc-sys's build script** (about 8,000 lines in `builder/`):

- **It picks one of three ways to build:**
  - link an aws-lc found installed, through `OPENSSL_DIR`,
    `OPENSSL_INCLUDE_DIR`, `OPENSSL_LIB_DIR` or pkg-config;
  - CMake, for FIPS or when asked;
  - its own builder on the `cc` crate, the one used here.
- **It runs** the C compiler and `rustc`, and asks `nasm`, `clang-cl`,
  `bindgen` and `cmake` for their versions to see whether they exist.
- **Two batch files:**
  - `prebuilt-nasm.bat` copies one of 26 shipped `.obj` files into place
    when NASM is missing.
  - `printenv.bat` runs Visual Studio's `vcvarsall.bat`, on the CMake
    path only.
- **No network code.**
- **`build.sh` sets `AWS_LC_SYS_USE_SYSTEM=0`,** so an installed aws-lc
  is never linked.

What it reported about its own build:

- It honoured `AWS_LC_SYS_USE_SYSTEM=0` and was "Building with: CC".
- It made its small build (`OPENSSL_SMALL`, AVX-512 assembly off),
  because the release build is optimised for size.
- NASM was not found, so it used the prebuilt objects, which "cannot
  apply size-optimization definitions".
- Six files were compiled without optimisation (`/Od`). They are
  jitterentropy's, which its builder says "MUST be compiled with -O0".
- A C11 feature probe (`stdalign_check.c`) failed under MSVC. This is
  harmless.

### Size

| Build | Bytes |
|---|---|
| 023, validator only (`built/validate`) | 1,003,520 |
| 026, DoQ on ring (`built/ring`) | 1,932,288 |
| 026, DoQ on aws-lc (`built/aws-lc`) | 2,367,488 |

aws-lc is 435 KB (22%) more than ring. `cargo bloat` puts the code
section at 1.3 MB on ring and 1.7 MB on aws-lc.

aws-lc's C code is mostly not given a name by `cargo bloat`: `aws_lc_sys`
is 157 KB, and the unnamed and unknown rows hold about 250 KB more than
in the ring build. ring's whole code was 69 KB.

### Post-quantum key exchange

Traced, five handshakes each:

| | ring | aws-lc |
|---|---|---|
| Offered | X25519 (32 bytes) | X25519MLKEM768 (1,216 bytes), with X25519 alone beside it |
| AdGuard agreed | X25519 | **X25519MLKEM768** |
| Quad9 agreed | X25519 | X25519: no hybrid on its DoQ yet |

After a first handshake rustls remembers what a server took. aws-lc's
later handshakes to Quad9 offered X25519 alone.

### Time

**The hybrid costs nothing we could measure.** Eight handshakes each,
taken in turns. The figure is a new connection less the certificate
check:

| To | ring | aws-lc, hybrid offered | aws-lc, hybrid left out (`RESOLVELAB_DOQ_KX=classic`) |
|---|---|---|---|
| Quad9 | 17 ms | 66 ms | 71 ms |
| AdGuard | 84 ms | 136 ms | 129 ms |

**aws-lc's extra ~50 ms comes from its first random bytes in a
process,** not from the hybrid:

- aws-lc's first random bytes took 57 to 73 ms; ring's took 0.14 to
  0.32 ms.
- aws-lc's random-number generator is a tree whose root seed comes from
  a CPU-jitter entropy collector, set up once per process. This is in
  `tree_drbg_jitter_entropy.c`, following NIST SP 800-90C.
- With those bytes taken at start (in trace mode), first connections to
  Quad9 were alike: ring 63 to 82 ms, aws-lc 67 to 83 ms (one at 151).
- Later connections in a process were alike too, after 35 s of quiet:
  ring 19, 23 and 141 ms; aws-lc 16, 60 and 20 ms.

**The pieces are small either way:**

- **Key generation:** ring's X25519 took 0.07 to 0.15 ms, aws-lc's
  hybrid 0.3 to 0.5 ms.
- **The handshake's ECDSA P-256 signature:** ring 0.18 to 0.35 ms,
  aws-lc 0.6 to 0.9 ms. The small build has no precomputed P-256 tables.

**Tests:** 023's 116 pass on both builds, so DNSSEC is checked by
aws-lc in the one.

### How it reads (my view)

aws-lc buys a post-quantum key exchange wherever the server offers one:
AdGuard does, and Quad9's DoQ does not yet. It costs:

- **435 KB** of program;
- **a C build,** with prebuilt objects;
- **a build script many times larger** than any other we allow;
- **60 to 70 ms once per process,** which a long-running resolver can
  pay at start.

### What NASM would change: nothing in size, here

The owner asked what installing NASM would change.

- **What the build would do differently.** With NASM, a size-optimised
  build assembles aws-lc's assembly itself with `OPENSSL_SMALL=1` and
  `MY_ASSEMBLER_IS_TOO_OLD_FOR_512AVX=1` (`cc_builder.rs`,
  `small_nasm_build_options`). Without NASM it copies prebuilt objects
  that have everything in.
- **What the two definitions touch.** In the 26 generated sources they
  appear only in the four AVX-512 files: `aesni-xts-avx512`, and
  `rsaz-2k`, `rsaz-3k` and `rsaz-4k-avx512`. Each of those is wholly
  inside `%ifndef MY_ASSEMBLER_IS_TOO_OLD_FOR_512AVX`.
- **Those four are not in our program anyway.** The aws-lc build's PDB,
  which lists every object linked, names 15 of the 26 prebuilt objects
  and none of the AVX-512 ones. The linker leaves out an object that
  nothing calls.

So NASM would save next to nothing here. What it would change is where
the assembly comes from: aws-lc's generated `.asm` text, assembled on
this machine, instead of 26 prebuilt `.obj` files shipped in the crate.
That is a gain in auditability, not in size, and it needs NASM
downloaded and installed.

## 2026-12-04: under loss, DoH/2 against DoH/3 against DoQ

The owner asked how often we hit the case DoQ is built for (0-RTT, no
head-of-line blocking), and whether HTTP/2 and HTTP/3 differ "when
we're doing lotsa reqs". Then: "yes loss test".

### How

- **No WinDivert:** it is blocked on this Windows build.
- **Relays in WSL:** `scripts/wsl_relay.py` runs inside WSL (mirrored
  networking), as root for ports 443 and 853. It passes TCP 443 and UDP
  443 and 853 from WSL's 127.0.0.1 to Quad9.
- **netem in WSL:** `scripts/wsl_netem.sh` delays and drops packets to
  and from 9.9.9.9 only, in WSL's own Linux stack. No Windows adapter is
  touched.
- **Pointing the program at the relays:** `RESOLVELAB_VIA=127.0.0.1`
  sends DoH and DoQ there, keeping the resolver's name for the
  certificate.
- **One resolver per transport,** so that asking two resolvers cannot
  hide a stalled connection.
- **The settings:** 25 ms each way (about 50 ms more per round trip,
  roughly a VPN tunnel), and 0, 1, 3 and 5% random loss each way.
- **The questions** (`scripts/loss_matrix.py`): two rounds, the three
  transports in shuffled order at each loss. For each, a warm question,
  then four bursts of 40 new names and 20 questions one at a time.
  That makes 320 and 40 questions per cell.
- **The raw figures** are in `results/loss-2026-12-04.json` and `.txt`.
- **Checking the paths:** a smoke test first showed each transport on
  its own path: DoH/2 one TCP connection on 443, DoH/3 one UDP flow on
  443 (WinHTTP really used HTTP/3), DoQ one UDP flow on 853. During the
  measured parts the relays saw no new connection or flow, so nobody
  reconnected and DoH/3 never fell back to TCP.
- **Cleaning up:** netem was cleared at the end, and afterwards no relay,
  ifb device or netem queue was left in WSL.

### Bursts of 40 new names

Middle and nine in ten, in ms:

| Loss each way | DoH/2 (WinHTTP) | DoH/3 (WinHTTP) | DoQ (quinn) |
|---|---|---|---|
| 0% | 165, 264 | 121, 182 | 119, 179 |
| 1% | 166, 267 | 119, 178 | 122, 185 |
| 3% | 173, 305 | 117, 181 | 119, 204 |
| 5% | 225, 406 | 119, 180 | 162, 227 |

### One question at a time

Middle, nine in ten, and slowest, in ms:

| Loss each way | DoH/2 | DoH/3 | DoQ |
|---|---|---|---|
| 0% | 61, 68, 94 | 63, 69, 83 | 62, 66, 68 |
| 1% | 62, 68, 71 | 60, 69, 255 | 61, 68, 208 |
| 3% | 63, 125, 432 | 64, 78, 1,570 | 61, 67, 466 |
| 5% | 70, 427, 458 | 64, 157, 1,033 | 62, 78, 224 |

**Failures:** 2 of 3,840 questions, each the resolver's 2 s wait
running out. One was a DoH/2 burst at 0% loss, the other a DoH/3 burst
at 5%.

### What it shows

- **Many questions at once: QUIC is ahead even without loss.** With
  50 ms added, bursts over DoH/3 and DoQ finished about 45 ms (about one
  round trip) sooner in the middle than over DoH/2.
  - At 023's 5 ms round trip the three could not be told apart.
  - The cause is not established. One candidate: a burst's answers
    exceed TCP's first window after a quiet spell, which costs the
    server one more round trip. Another is how WinHTTP sends 40
    requests at once over HTTP/2.
- **Under loss, HTTP/2 falls behind and HTTP/3 does not.** From 0% to
  5% loss:
  - DoH/2 bursts got 60 ms slower in the middle and 140 ms slower at
    nine in ten: one lost packet holds up every question on the
    connection.
  - DoH/3 stayed flat.
  - DoQ stayed flat to 3%, then got 43 ms slower in the middle at 5%.
- **One question at a time, the middles are the same** everywhere (one
  round trip and about 10 ms). What differs is the cost when a packet
  is lost. At 5%, questions slower than 150 ms took:

  | Transport | Questions that stalled (of 40) | Middle of those |
  |---|---|---|
  | DoH/2 | 11 | 414 ms |
  | DoH/3 | 4 | 459 ms (two stalls of 1.0 and 1.6 s over the run) |
  | DoQ | 3 | 216 ms (quinn's probe timer) |

- **At 1% loss nothing changed much,** for any transport.

### Cautions

- **One resolver:** only Quad9 was tested.
- **Random loss:** netem's loss is spread evenly at random. Wi-Fi's
  comes in bursts.
- **DoH/2's recovery is not Windows':** its lost packets were recovered
  by the relay's Linux TCP and Quad9's, not by Windows' TCP. The QUIC
  transports' were recovered end to end, by our client and Quad9.
- **Other noise:** a relay in Python, Wi-Fi underneath, and two rounds.

### How it reads (my view)

- **How often do we hit the case these are built for?** Rarely. Below
  3% loss the three are alike one question at a time. The burst gap at
  a 50 ms round trip is real, but small.
- **"lotsa reqs":** yes, there is a difference. Over HTTP/3 bursts
  finish about a round trip sooner, and stay that way as loss grows.
- **DoH/3 through WinHTTP gets QUIC's gains for no code at all,** and
  in bursts it matched or beat DoQ. DoQ had the gentler cost when a
  single question met a loss, for 0.9 to 1.4 MB of program.
- **What still stands in HTTP/3's way** is what 023 found:
  - Windows falls back to HTTP/2 too late when UDP 443 is blocked.
  - A firewall rule naming the program did not stop its QUIC sockets,
    which matters for the kill switch.
- **The case for "HTTP/3 first, our own fallback to HTTP/2" is stronger
  than DoQ's.**

## 2026-12-04: HTTP/3 first? Discovery, start-up, and servers without it

The owner: "Okay h3 first if no side effects against h2? is there
discovery or startup issue? slowness? ALPN via DNS? ALPN via H1 to
bootstrap to H2/3? We can also find more DoQ and DoH/3 servers."

### What the RFCs say (read from the text)

- **HTTP/2 needs no bootstrap.** `h2` is chosen inside the TLS
  handshake by ALPN. The old upgrade from HTTP/1 ("h2c") "was never
  widely deployed and is deprecated" (RFC 9113, 3.1).
- **HTTP/3 can be found in two ways** (RFC 9114, 3.1 and 3.1.1). A
  client "MAY attempt" QUIC directly, or learn of HTTP/3 from an
  `Alt-Svc` advertisement in an HTTP/1.1 or HTTP/2 response. If QUIC
  cannot be set up (UDP blocked), "clients SHOULD attempt to use
  TCP-based versions of HTTP".
- **ALPN through DNS, for resolvers:**
  - RFC 9461 maps SVCB to DNS servers: the record at `_dns.<name>` lists
    `alpn` (`dot`, `doq`, `h2`, `h3`) and, for DoH, `dohpath`, which
    "MUST be present".
  - RFC 9462, section 5, lets a client that knows a resolver's name ask
    for that record from any resolver. Such records "SHOULD be
    available in the public DNS", and the resolver's certificate must
    be checked.
  - Our resolver never forwards `resolver.arpa` (section 4's discovery
    by address), as the ledger says. Discovery by name is open to it.

### What resolvers publish (`scripts/svcb_probe.py`, 26 names)

The raw answers are in `results/svcb-2026-12-04.json`.

| Publishes | Resolvers |
|---|---|
| `_dns` SVCB with DoQ, DoT, DoH/2 and DoH/3 | Quad9 (dns, dns11) |
| `_dns` SVCB with DoT, DoH/2 and DoH/3 | Cloudflare (both names), Google |
| An HTTPS record with h3 | Quad9, Cloudflare, Control D |
| An HTTPS record with h2 only | NextDNS |
| Neither | the other 19; dns0.eu no longer has an address |

### What answers, from here (`scripts/survey.py`, one question each)

The raw results are in `results/survey-2026-12-04.json`.

| | Resolvers |
|---|---|
| DoQ answered (8) | Quad9 (both), AdGuard (both), NextDNS, Control D (`freedns.controld.com`), Digitale Gesellschaft, AliDNS |
| DoH/3 used by WinHTTP (14) | Quad9 (both), Cloudflare (both), Google, AdGuard (both), NextDNS, Control D (both), dns.sb (both), Digitale Gesellschaft, AliDNS |
| DoH/2 only: with HTTP/3 offered, failed at our 2 s wait (10) | Mullvad (both), DNS4EU (both), LibreDNS, SWITCH, CIRA, OpenDNS, Njalla (which spoke HTTP/1.1), Applied Privacy |
| Nothing | doh.pub, by any of the three |

### What WinHTTP does with HTTP/3 offered to a server without it

With WinHTTP allowed 20 s (`RESOLVELAB_HTTP_WAIT_MS`), it fell back to
HTTP/2 after about 10 s, on every request:

- Mullvad: 11.3, 10.3 and 11.0 s.
- OpenDNS: 10.1, 10.1 and 10.1 s.

It never remembered the failure. It goes straight to QUIC: in the relay
test the first request with HTTP/3 offered opened no TCP connection at
all. The same happens on a network that drops UDP 443 (023, in the
virtual machine).

### Start-up, where HTTP/3 works

A new process's first question, six runs each, taking turns (middle,
in ms):

| Resolver | HTTP/2 | HTTP/3 |
|---|---|---|
| Quad9 | 66 | 70 |
| Cloudflare | 45 | 46 |
| Google | 130 | 62 (noisy) |
| NextDNS | 37 | 35 |

No cost at start, and no gain to see at these short distances.

### How it reads (my view)

HTTP/3 first is worth having (the loss test above), and costs nothing at
start, but **not by WinHTTP's switch alone**. It would need:

1. **Knowing which resolvers speak HTTP/3:** kept with each resolver
   offered (this survey), and refreshed from `_dns.<name>` SVCB or the
   HTTPS record where they are published.
2. **Our own fallback,** which RFC 9114 asks for:
   - two sessions per resolver, HTTP/3-and-2 and HTTP/2 alone;
   - the question asked again over HTTP/2 when HTTP/3 has not answered
     within a few of its usual round trips;
   - HTTP/3 put aside for that network after failures in a row, and
     tried again later.
3. **The kill switch question answered first.** A firewall rule naming
   our program did not stop its QUIC sockets (023), and that needs
   testing in the virtual machine.

## 2026-12-04: HTTP/3 kept off the hot path

The owner: "I honestly hate that 10s fallback in WinHTTP H3. How can we
change WinHTTP behavior? Config? Our own backstop ... Maybe we start in
H2, but bootstrap to H3 in the background so even if there's a wait
it's never in hot path?"

### WinHTTP's settings

Microsoft's option list describes `WINHTTP_OPTION_HTTP3_HANDSHAKE_TIMEOUT`
(189) as "the HTTP/3 handshake timeout in milliseconds". It says nothing
about falling back, Alt-Svc or racing. Measured by calling WinHTTP
directly (`scripts/winhttp_h3_probe.py`), three requests per session:

| Setting (session-wide) | OpenDNS, which has no HTTP/3 | Quad9, which has it |
|---|---|---|
| HTTP/2 alone | HTTP/2: 42, 7, 16 ms | HTTP/2: 33, 4, 4 ms |
| HTTP/2 and 3, as WinHTTP comes | HTTP/2 after 10,063, 10,024 and 10,013 ms | HTTP/3: 29, 4, 4 ms |
| HTTP/2 and 3, handshake 300 ms | HTTP/2 after 335, 330 and 322 ms | HTTP/3: 30, 4, 4 ms |
| HTTP/3 alone, required, handshake 300 ms | fails in about 315 ms (error 12030) | HTTP/3: 23, 4, 7 ms |

- **The 10 s is that handshake limit.** Set on the session, it cuts the
  fallback to whatever we choose.
- **It can only be set on the session:** Windows refuses it on a request
  (error 12018).
- **WinHTTP still pays it on every request.** It never remembers.
- **`shared/http.rs`** now has `Session::http3_handshake_within`, off
  unless called. The product's tests pass with it.

### HTTP/2 first, HTTP/3 promoted in the background

This is `RESOLVELAB_HTTP3=promote`, in 026's builds (`Promotion` in
`ask.rs`):

1. **Every question goes over HTTP/2** until HTTP/3 has answered one in
   the background. That background try uses a session offering HTTP/3
   alone, required, with a 1 s handshake limit
   (`RESOLVELAB_H3_HANDSHAKE_MS`).
2. **Once it has,** questions go over HTTP/3. HTTP/2 is started beside
   any question that has had no answer within 250 ms
   (`RESOLVELAB_H3_BACKSTOP_MS`), through `http::first_of`, and the
   first answer wins.
3. **Two misses in a row put HTTP/3 aside.** It is tried again in the
   background later, the wait doubling from a minute to half an hour.

Measured with `scripts/promote_test.py`, one resolver, one question
every half second (every second in the last row). "Blocked" goes
through a relay on this computer that drops all UDP silently.

| Scenario | Promoted in the background | WinHTTP's own HTTP/3 | HTTP/2 alone |
|---|---|---|---|
| Quad9 (has HTTP/3) | 1 by HTTP/2, then 29 by HTTP/3 (promoted 35 ms after the first); middle 13 ms | 30 by HTTP/3; 15 ms | 12 ms |
| OpenDNS (no HTTP/3) | all by HTTP/2, middle 17 ms, 0 failed; the background try failed in 1.0 s | every question failed (2 s) | 16 ms |
| Quad9, UDP blocked | all by HTTP/2, middle 12 ms, 0 failed | every question failed (2 s) | |
| Quad9, UDP blocked from 15 to 45 s | 100 questions, 0 failed, slowest 276 ms: promoted, put aside after two misses, promoted again after the wait | | |

**What it costs when HTTP/3 cannot work:** nothing on any question,
except about a quarter of a second on the two questions asked as UDP
stops getting through.

### IPv6, and UDP 443

- **This connection has no working IPv6.** Every ping over IPv6 to
  Quad9, Cloudflare and Google was lost, while IPv4 answered in about
  4 ms. So IPv6 against IPv4 could not be measured here.
- **The product blocks IPv6 anyway.** The kill switch's design blocks
  it, and Nord's tunnel is IPv4 (`docs/dev/design/kill-switch.md`, still
  marked unverified).
- **UDP 443 is not TCP 443.** Blocking TCP 443 breaks the web, but
  blocking UDP 443 does not, because browsers fall back to TCP, so some
  networks do block it.
- **Inside the tunnel,** our questions to a resolver leave from Nord's
  server, and the network here sees only WireGuard. With the promotion,
  a block costs nothing either way.

## 2026-12-04: can HTTP/3 or DoQ get past the kill switch?

The owner: "good to test that kill switch escape, for critical opsec".
Experiment 023 had found, in the virtual machine, that a firewall rule
naming our program did not stop WinHTTP's HTTP/3.

### How (`scripts/vm-killswitch-lab.ps1`, elevated, the guest put back after)

- **The rules:** `kslab/` installs the kill switch's own rules, with
  experiment 021's `wfp.rs` and `wfp_engine.rs` compiled unchanged, in
  four shapes:
  - **none;**
  - **the hold with our program named** (the service is named so, to
    reach Nord's API before any tunnel exists);
  - **the hold with no program named;**
  - **the engaged rules,** for a tunnel adapter that does not exist.
- **The asking:** under each shape, the resolver (026's ring build)
  asks Quad9 three new names four ways:
  - DoH over HTTP/2;
  - DoH by WinHTTP's own HTTP/3;
  - DoH with HTTP/3 promoted in the background;
  - DoQ.
- **What was recorded:**
  - what the asker got;
  - which HTTP version answered;
  - the packets to 9.9.9.9 that reached the guest's network card
    (`pktmon`, at the card only);
  - Windows' own audit of its filtering (events 5152, 5156 and 5157),
    with the program each decision was put to.

**The first run was void.** `kslab` had been built without the C
runtime linked in, did not start in the clean guest, and so no rules
were installed. The script did not check, so every shape looked like
none. It now refuses to go on unless the guest says the rules are in
place. The second run installed 31, 27 and 32 rules.

### What Windows says the traffic is

| Way | Protocol and port | Put to |
|---|---|---|
| DoH over HTTP/2 | TCP 443 | `resolvelab.exe` |
| DoQ | UDP 853 | `resolvelab.exe` (quinn's own sockets) |
| WinHTTP's HTTP/3 | UDP 443 | **System (process 4)** |

That is why a rule naming our program does not touch WinHTTP's HTTP/3.

### What got out

| Rules | HTTP/2 | WinHTTP's HTTP/3 | Promoted | DoQ |
|---|---|---|---|---|
| None | out | out | out (promoted) | out |
| Hold, our program named | out | **blocked** (8 dropped; none at the card); WinHTTP fell back to HTTP/2 after about 4 s a request, past our 2 s wait | all answered by HTTP/2; HTTP/3 set aside after 1.0 s in the background | **out**, by the name |
| Hold, nothing named | blocked | blocked | blocked | blocked |
| Engaged, tunnel absent | blocked | blocked | blocked | blocked |

Under every shape with rules, nothing reached the network card that
the rules did not let through.

### What it means

- **WinHTTP's HTTP/3 cannot get past the kill switch.** It is not our
  program's to Windows, so no permit that names a program lets it
  through. Only a permit without a program does, and the only such
  permit that would carry it to a resolver is the tunnel adapter's.
  Rule to keep: **no permit that System's traffic could match outside
  the tunnel** (for example UDP 443 to an address, with no adapter).
- **The promotion is the way to use it.** Under the hold it cost
  nothing; WinHTTP's own HTTP/3 lost every question.
- **The exposure that does exist is our own name.** While the hold
  stands, anything the named program sends from its own sockets leaves
  outside the tunnel: DoH over HTTP/2 did, and DoQ did. The name is
  there so that the service can reach Nord's API. A resolver inside the
  service would send DNS outside the tunnel through it. Proposed:
  narrow that permit to Nord's API addresses and port.
- **What it costs us:** others cannot manage our HTTP/3 by name either.
  A user's per-program rule, or a monitor that shows traffic by
  program, sees System. Our own user-mode HTTP/3 (hickory's `h3` on
  quinn) would be ours to Windows, for 0.9 to 1.4 MB.

## 2026-12-04: DoH/3 of our own, beside WinHTTP's

The owner, on WinHTTP's HTTP/3 being System's to Windows: "measure and
test both". The `doh3` feature (`./build.sh ring-h3`) adds hickory's own
HTTP/3 client on quinn, for resolver words ending in `-h3`
(`quad9-h3`, `cloudflare-h3`, `dnssb-h3`, `custom-h3`). It shares the
DoQ asker: one kept connection, the second asking, the trace.

**New crates,** none with a build script:

- h3 0.0.8 and h3-quinn 0.0.10;
- http, pinned to 1.5.0 (2026-07-29), because 1.6.0 was 3 days old
  (decision 0011);
- tokio-util, futures, futures-executor, futures-sink and fastrand.

The policy (`deny.toml`) now covers the ring build with HTTP/3, and
passes.

**Size:** 2,119,680 bytes, against 1,943,552 for the ring build without
it. That is 176 KB on top of DoQ, and about 1.1 MB over the validator
alone (1,003,520), since quinn, rustls and tokio come with it.

**It answered** from Quad9, Cloudflare, dns.sb, Google, AdGuard and
NextDNS. Mullvad, which has no HTTP/3, did not.

**A new process's first question to Quad9,** eight each, taking turns
(middle, least to most, in ms):

| Way | ms |
|---|---|
| DoH/2, WinHTTP | 36 (31-42) |
| DoH/3, WinHTTP | 33 (29-43) |
| DoH/3, hickory (ours) | 42 (39-115) |
| DoQ, hickory (ours) | 47 (36-100) |

Ours carries Windows' check of the certificate with revocation (see
above).

**Bursts of 40 new names, warm,** three rounds each: middles of 15 to
21 ms for all four ways, none unanswered. At this distance they cannot
be told apart.

**Whose it is to Windows:** quinn's sockets, as DoQ's, which the
virtual machine showed to be `resolvelab.exe`'s. That is by
construction, not yet seen for HTTP/3 itself.

**How it reads:**

| | WinHTTP's HTTP/3 | Ours |
|---|---|---|
| Program size | nothing more | about 1.1 MB more |
| Under the kill switch | fails closed | follows the rules that name our program (the hold's permit would let it out, as it did DoQ) |
| Can a user's rule or monitor see or stop it by program? | no: it is System's | yes |

## 2026-12-04: the hold narrowed, proved in the virtual machine

`scripts/vm-narrowing-lab.ps1` runs `kslab` (the product's `wfp.rs`,
compiled unchanged), named as the permitted program. It probes as that
program under four sets of rules and holds each probe against what the
set should let happen.

| Probe | No rules | The old hold | Narrowed | Narrowed, widened by 149.112.112.112 |
|---|---|---|---|---|
| TCP 443, Nord's API (built in) | through | through | through | through |
| TCP 443, a lookup resolver (9.9.9.9) | through | through | through | through |
| TCP 443, 149.112.112.112 | through | through | **refused** | through |
| TCP 443, 149.112.112.10 | through | through | **refused** | **refused** |
| TCP 80, Nord's API's address | through | through | **refused** | **refused** |
| UDP 853 (DoQ) | through | through | **refused** | **refused** |
| UDP 443 (QUIC) | through | through | **refused** | **refused** |
| UDP 53 | through | refused | refused | refused |

All 32 were as they should be.

- **How each probe was judged:** a refused TCP connection is told to the
  program at once (error 10013). A UDP datagram is "sent" whatever the
  rules say, so its verdict is Windows' own audit record. The first run
  took "sent" at its word and was wrong about UDP. Its records were
  read too early, so they ran into the next set's.
- **Whose our own HTTP/3 is:** with no rules, hickory's HTTP/3 (UDP 443)
  is `resolvelab.exe`'s to Windows, as inferred above.

## 2026-12-04: strict DNS, proved in the virtual machine

`scripts/vm-strict-dns-lab.ps1`: `kslab tunnel <adapter> 9.9.9.9
[loose]` builds the engaged rules with the guest's own adapter in the
tunnel's place, once as before (`loose`) and once strict. A program the
rules do not name probes through it.

| Probe | No rules | Loose (before) | Strict |
|---|---|---|---|
| TCP 443, 9.9.9.9 | through | through | through |
| UDP 53, the tunnel's resolver | through | through | through |
| UDP and TCP 53, 8.8.8.8 | through | refused | refused |
| TCP 853 (DoT), 9.9.9.9 and 1.1.1.1 | through | through | **refused** |
| UDP 853 (DoQ), 9.9.9.9 and 94.140.14.14 | through | through | **refused** |

All 24 were as they should be.

## 2026-12-04: Windows' TLS (Schannel) with its post-quantum group

The owner said "2) yes" to trying it, and asked "what is schannel?".
Schannel is Windows' own TLS: WinHTTP's, so our DoH's and Nord's API's,
and that of every program that uses Windows' networking. Chrome, Edge
and Firefox carry TLS of their own and do not use it.

Microsoft's page ("TLS supported groups in Windows 11 24H2 and later"):

- the group `x25519_mlkem768` (TLS 1.3) is "not enabled by default";
- it is switched on for the whole computer, by `Enable-TlsEccCurve` or
  the Group Policy "ECC Curve Order", active after the next boot;
- nothing is said of QUIC.

On this computer (build 26300) Schannel offers curve25519, P-256 and
P-384, and Windows' CNG has ML-KEM and ML-DSA.

### The run (`scripts/vm-schannel-pq-lab.ps1`, the guest put back after)

The resolver asked Cloudflare and Quad9 by WinHTTP (HTTP/2), captured at
the guest's card, before and after `Enable-TlsEccCurve -Name
x25519_mlkem768 -Position 0` and a restart. The captures were read on
the host by `scripts/tls_groups.py`.

| Server | As the guest came | With the group switched on |
|---|---|---|
| Cloudflare | offered x25519, P-256, P-384; took x25519 | took **X25519MLKEM768** (a ServerHello of 1,210 bytes, the ML-KEM ciphertext in it) |
| Quad9 | took x25519 | took x25519: no hybrid offered by its DoH, as by its DoQ |

- **The second capture missed the ClientHellos.** A 1.5 KB ClientHello
  is cut into packets by the card itself, and the capture did not keep
  it. A server takes the hybrid only if it was offered, so Cloudflare's
  answer shows that it was.
- **No restart is needed.** Settled on the owner's computer the same
  day:
  - The owner switched the group on.
  - The very next connection, from the same PowerShell window, used
    X25519MLKEM768. Cloudflare's `/cdn-cgi/trace` says `kex=` for the
    connection; PowerShell's web requests go through Schannel.
  - Nord's API (`api.nordvpn.com`, behind Cloudflare) and
    `cloudflare-dns.com` both said `kex=X25519MLKEM768`.
  - With it off, the same check said `kex=X25519`.
  - The owner left it on.
- **Not tried:** HTTP/3 (WinHTTP's QUIC), since its first packets are
  encrypted and not read here.

### What it means

- **For WinHTTP's DoH and Nord's API,** post-quantum key exchange costs
  no code of ours: one setting, for the whole computer, where the
  server offers it.
- **It is the owner's to switch on for their computer,** since it
  changes every Schannel program's TLS. It is undone by
  `Disable-TlsEccCurve -Name x25519_mlkem768`.
- **Larger ClientHellos have broken some middleboxes elsewhere** (a
  general caution, not seen here). Programs that do not use Schannel
  are not touched.

## Running it

```
./build.sh                  # built/ring and built/aws-lc, sizes beside 023's
./build.sh ring             # or: ./build.sh aws-lc, ./build.sh ring-h3
./build.sh test [aws-lc]    # 023's tests with the doq feature, on ring (or aws-lc)
./build.sh deny             # each build against its own policy
./build.sh bloat [aws-lc]   # bytes by crate
built/ring/resolvelab.exe ask quad9-doq www.ietf.org A
RESOLVELAB_TRACE=1 built/aws-lc/resolvelab.exe serve 127.0.0.1:53540 60 quad9-doq,adguard-doq
python -I -B scripts/doq_drops.py 53540 seq 150
```

The lab's switches, for finding out only:

| Switch | Does |
|---|---|
| `RESOLVELAB_TRACE=1` | Prints to standard error, for each question and connection: the connection used and how long it took to make, a second asking, the answer or failure, the certificate check, the handshake signature check, the key exchange offered and agreed, and the library's first random bytes |
| `RESOLVELAB_DOQ_WAIT_MS` | How long hickory waits on a stream |
| `RESOLVELAB_DOQ_EARLY=1` | 0-RTT |
| `RESOLVELAB_DOQ_CALLERS_THREAD=1` | Asks from the caller's thread, the first layout |
| `RESOLVELAB_DOQ_KX=classic` | Leaves out the post-quantum hybrid (aws-lc) |
| `RESOLVELAB_VIA=<address>` | Sends every resolver, DoH and DoQ, to one address, keeping its name (the loss test) |
| `RESOLVELAB_CUSTOM=host,address[,path]` | One more resolver, `custom` over HTTPS and `custom-doq` over QUIC (the survey) |
| `RESOLVELAB_HTTP_WAIT_MS` | How long WinHTTP is let take |
| `RESOLVELAB_HTTP3=promote` | HTTP/2 first, HTTP/3 promoted in the background, HTTP/2 as the backstop |
| `RESOLVELAB_H3_HANDSHAKE_MS`, `RESOLVELAB_H3_BACKSTOP_MS` | The promotion's handshake limit (default 1000) and backstop (default 250) |
