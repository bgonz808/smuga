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
  feature `quic-ring`), on quinn and rustls. It uses ring only: the ban
  on aws-lc stands (see "Post-quantum" below). It allows TLS 1.3 only,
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
- aws-lc-rs and aws-lc-sys are both banned. `cargo tree` finds no aws-lc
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
| 026, validator and DoQ (`built/doq`) | 1,917,952 |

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
  X25519MLKEM768 comes with aws-lc-rs, which is banned. rustls 0.23.48
  deprecating ring's default provider points the same way. Whether to
  revisit the ban is the owner's decision.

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

## Running it

```
./build.sh            # built/doq/resolvelab.exe, its size beside 023's
./build.sh test       # 023's tests with the doq feature
./build.sh deny       # the policy
./build.sh bloat 30   # bytes by crate
built/doq/resolvelab.exe ask quad9-doq www.ietf.org A
RESOLVELAB_TRACE=1 built/doq/resolvelab.exe serve 127.0.0.1:53540 60 quad9-doq,adguard-doq
python -I -B scripts/doq_drops.py 53540 seq 150
```
