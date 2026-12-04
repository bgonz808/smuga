# A resolver of our own in the product: proposal

Fits under: [DNS](dns.md), [the resolver's memories](dns-caches.md),
decision [0009](../decisions/0009-dns-choices.md).
Evidence: `experiments/023-own-resolver` (README, RFCS.md).

Status: **proposal, for the owner.** Decision 0009 (proposed
2026-11-24) says "smuga does not run a resolver, forwarder or
validator". Experiment 023 was built to see whether that should change.
This note sets out what it found, what moving it into the service would
take, and what is the owner's to decide. Nothing here changes the
product yet.

## What 0009 decided, and what has been learnt since

0009: the provider's resolvers by default, or one the user names, asked
through the tunnel; encrypted DNS only as Windows provides it (DoH for
the tunnel's adapter); DNSSEC reported, not enforced.

Since then, experiment 023 (2026-11-30 to 2026-12-02):

- **Checking signatures here works, and catches what others let
  through.** Every bit of 21 recorded chains changed one at a time:
  510,597 changes, none let through. Against 444 questions across every
  kind of signing in the root zone, where it and the public resolvers
  disagreed, four faults were found and mended in it.
- **It also found faults in the validator it is built on** (hickory,
  0.26.4), mended by 17 rules on the crate (`rules.toml`): denials
  through aliases, opt-out proofs called signed, wildcard answers and
  DNAME refused, a wildcard replayable under a name that exists. Each
  fix has a test that fails without it (`each_fix_out.sh`).
- **What Windows' own DoH cannot do**, it does: a second resolver's
  answer when the first fails its check; nothing of the asker's (its
  spelling of a name, its EDNS, its network) reaching a resolver; names
  that must stay on this computer or network answered here (`wpad`,
  `.local`, `home.arpa`, ...); no address of this computer or its
  network for a public name (rebinding); no asker told to keep an
  answer longer than it is kept here; answers wiped when let go, both
  memories emptied before sleep; stale answers for up to a day when no
  resolver answers; the root's keys followed as they change (RFC 5011)
  and learnt anew from IANA's file if need be (RFC 9718).
- **Standing against the RFCs**: of 92 that bind a resolver of its kind,
  31 kept, 32 partly, none not kept (`RFCS.md`).

## What it costs

| | Measured in 023 | Notes |
|---|---|---|
| Size | The lab program: 381 KB without checking, 999 KB with (2026-12-02) | The service today is about 1.2 MB (`built/winhttp`) |
| Memory at rest | 3.9 to 4.1 MB private without checking, 7.8 to 8.4 MB with, with Windows' segment heap | Without the segment heap, about twice that |
| Memory at the most | 29 MB for 100 new names at once, with checking | Bounded: 4,096 answers, 2 MB of answers (the table and names on top) |
| Time | A remembered answer 41 to 44 us through the listener; a new name, the trip to a resolver | |
| Code to keep | `wire`, `cache`, `ask`, `serve`, `validate`, `roots`, `iana`: some 10,000 lines with tests | And 17 rules on hickory-net, re-checked at each hickory update |
| Upkeep | Root keys followed and learnt (built); RFC and root-key watches (`watches.yml`) | |
| Risk | A fault in it is no names at all | It fails closed: refused, never wrongly believed |

## How it would sit in the product

- **The service runs it**, on 127.0.0.1 port 53, and Windows' DNS client
  is pointed at it. The listener takes questions from this computer
  only (as now), and should be locked to Windows' DNS client by the
  firewall (the client's service identity; experiment 021, "Locking a
  resolver of ours"). Programs that do their own lookups (`nslookup`, a
  browser's own DoH) are a choice: refused, or let through to the
  chosen resolver.
- **Its questions go through the tunnel**, to the resolvers chosen,
  over DoH (HTTP/2; HTTP/3 not by default, see [DNS](dns.md), "Our own
  resolver's order"). When the tunnel is down and the kill switch holds, nothing
  leaves, as now.
- **Its threads become the service's tasks** (tokio is already there).
- **Power**: told of sleep by the service's control handler
  (`SERVICE_CONTROL_POWEREVENT`), not the callback the lab uses; to be
  tested on this computer's Modern Standby, as the lab's is.
- **Files**: the root's keys in the service's own folder, which only the
  system may write.
- **The segment heap**: the service's manifest asks for it.
- **Settings, with safe defaults** (the owner: "make sane defaults, but
  give flexibility"):
  - checking signatures: on;
  - the resolvers: three, of different operators (the owner, 2026-12-03: with two, one that is down or lies holds the other up; experiment 023, the hostile resolver);
  - names allowed a private address: none (the owner to say);
  - the stale window: a day;
  - an answer not known to be signed: a quarter of an hour at most.
- **What the user is told**: when a resolver keeps failing; when the
  root's keys were learnt from IANA's file; counters in the log.

## Asking: HTTP/3 kept off the hot path (the owner, 2026-12-04)

- **The default:** WinHTTP, DoH over HTTP/2, with HTTP/3 promoted in the
  background and HTTP/2 as the backstop (experiment 026, "HTTP/3 kept
  off the hot path"). It adds nothing to the program. WinHTTP's HTTP/3
  is System's to Windows, and under the kill switch it fails closed
  (026, in the virtual machine).
- **One opt-in build:** our own QUIC (hickory's HTTP/3 and DoQ, on
  quinn), about 1.1 MB more. Its traffic is the program's own to
  Windows, so it can be seen and ruled on by program.

## Programs that bring their own DNS (the owner, 2026-12-04: strict)

The owner chose strict, and asked whether programs that use their own
resolver could be rerouted to ours.

- **Windows' resolver is pointed at ours,** on 127.0.0.1, port 53.
  Programs that ask Windows are then asked through us, and most do.
- **Everything else is blocked, for every program but ours:**
  - port 53 anywhere but loopback (the kill switch already blocks it);
  - DoT and DoQ, port 853 TCP and UDP (to add);
  - our resolver itself reaches resolvers only through the tunnel.
- **Not rerouting.** Windows offers no address translation for a
  computer's own outgoing traffic. Redirecting a connection with the
  filtering platform needs a kernel callout driver: a signed driver of
  our own, the kind Windows' 2026 driver policy now holds to the
  strictest signing (WinDivert, blocked on this build). Blocked, most
  programs fall back to Windows' resolver, and so to ours. The few that
  will not, fail where they can be seen.
- **Seen and said:** the filtering platform reports each blocked
  attempt, by program. "This program tried its own DNS (where, how), and
  it was blocked" can be shown, with exceptions per program, through the
  tunnel only, as an advanced setting.
- **A program's own DoH (port 443)** cannot be told from HTTPS without
  reading the traffic, and is not blocked in general. Two levers to
  verify before relying on them:
  - Firefox's: its default DoH turns off where `use-application-dns.net`
    is answered "no such name".
  - Chrome's automatic mode, said to upgrade only resolvers it knows,
    which 127.0.0.1 is not.

## DNS statistics (the owner, 2026-12-04: "DNS stats overall would be cool")

Most of it is counted already: experiment 023's `serve` prints it at its
end. The product would show it (in `smuga status`, and the tray) as
counts and times, and **never names**. There would be no list of what
was asked, unless the owner asks for one kept in memory only.

- **Asking:**
  - questions;
  - how many were answered from memory;
  - the time to an answer (middle, nine in ten);
  - for each resolver: answered, first, silent, unusable, how often set
    aside, its times;
  - replies by transport (HTTP/2, HTTP/3, DoQ), and how often HTTP/3 was
    set aside.
- **Checking (DNSSEC):** answers found signed and checked, unsigned, and
  refused for a failed check; and how often a checked verdict was reused.
- **Guarding:** answers refused for naming a private address (the
  rebinding guard), and questions turned away at a limit.
- **Strict DNS:** attempts blocked, for each program, and where they
  went (an address and port 53 or 853). This comes from the filtering
  platform's reports of what it dropped; whether Windows collects those
  by default is to be read in the virtual machine (it needs an
  administrator).

## Steps, each with the tests it carries

1. The decision (below), and a decision record replacing 0009's line.
2. The resolver as a library the service and the lab both build, so
   that the lab's tests and `each_fix_out.sh` keep running on the code
   the product ships.
3. Its asking on tokio; the listener; Windows' DNS client pointed at
   it, and put back when the service stops (and after a crash: the
   installation's record of what was changed).
4. The firewall lock to Windows' DNS client, and its tests.
5. Power events through the service; the root keys' file in the
   service's folder; the manifest.
6. A run in the virtual machine as the product would be used, the
   hostile resolver among the resolvers (the owner's test, planned),
   then on this computer.

## For the owner to decide

1. **Whether to replace 0009's "no resolver of our own"** with this.
   The alternative stands: Windows' DoH, no checking here.
2. If so: checking on by default (recommended), and the default
   resolvers.
3. Whether programs that do their own lookups are refused or let
   through.
4. The rest is listed above, each with a default.
