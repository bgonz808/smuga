# Experiment 019: cutting libtelio by rules

Status: built, measured, and run once on the owner's machine. Not part
of the product.

## Question

libtelio's core carries meshnet parts we never switch on (relay, NAT
traversal with STUN and UPnP, a DNS server, multicast, telemetry). They
stay in our service because libtelio decides at run time whether to start
them. Can a short, declarative list of cuts, applied to the vendored
source before a build, make the compiler drop them, without a fork and
without a patch file that breaks when lines move?

## What is here

| File | What |
|---|---|
| `rules.toml` | The cuts: file, exact text to find, replacement, reason. Ten rules, all in `telio-core/src/device.rs` |
| `slim.py` | `check`, `apply`, `revert`, `status`. A rule whose text does not occur exactly once stops everything and nothing is changed |
| `crates-after.txt` | Code by crate in the slim service (`cargo bloat --crates`) |

Rules anchor on code text, not line numbers. They were written against
libtelio `daa0e49`.

## Two kinds of cut

| Kind | How | Result |
|---|---|---|
| constant | A condition where a part starts is made constant-false | The start code goes. Almost nothing else does |
| never | The part is given a field of a type with no values, so it cannot exist | Every "if it exists" elsewhere goes too, with no rule per use |

## Result (2026-11-27)

Service built as in experiment 018 (`cargo auditable`, same profile),
into this folder's own `target`, then libtelio reverted.

| Build | File | Code (`.text`) |
|---|---|---|
| Experiment 018, no cuts | 5,602,304 bytes | 3.7 MiB |
| Four constant cuts only | 5,596,672 bytes (5.6 KB less) | 3.7 MiB |
| Ten rules, constant and never | 5,220,864 bytes (381 KB less, 6.8%) | 3.4 MiB |

By crate, before and after the ten rules (KiB):

| Crate | Before | After |
|---|---|---|
| UPnP (`igd`) and XML (`xml`, `xmltree`) | 87 | 0 |
| HTTP client (`hyper`, `hyper_util`, `reqwest`) | 296 | 228 |
| Standard library | 778 | 739 |
| `telio_core` | 238 | 209 |
| Telemetry (`telio_nurse`) | 112 | 111 |
| NAT traversal (`telio_traversal`) | 100 | 98 |
| DNS (`hickory_*`, `telio_dns`) | 155 | 155 |
| STUN (`stun_codec`, `bytecodec`) | 46 | 46 |

## What this shows

- The mechanism works: ten rules, about 35 added lines in one file, applied
  and reverted by a script, type-checked first time.
- Cutting only where a part starts is not enough. The start functions
  went (`start_meshnet_entities`, `start_dns`, `Nurse::start_with` are
  absent from the program) and the file shrank by 5.6 KB.
- Making the part impossible removed UPnP entirely, and a quarter of the
  HTTP client with it (UPnP was its other user).
- About 410 KiB of telemetry, traversal, DNS and STUN remains. What
  survives is reached through `wg_controller.rs`, whose functions take
  these parts as arguments of generic type
  (`consolidate_wg_peers<DynamicWg, UdpProxy, CrossPingCheck, ...>`). The
  caller now always passes "none", but the compiler does not carry that
  into a large separate function, so the code using them stays.

## Not done

- Run once only (2026-11-27, owner's machine): connect with post-quantum
  2.8 s, switch on the same adapter 0.85 s, samples taken, disconnect
  and release clean. Not run: kill of the service, network change, link
  detection.
- Rules inside `wg_controller.rs` for what remains. Not tried; the count
  is unknown.
- The crates are still compiled and still in `Cargo.lock`, so advisory
  scanners still list them.
- Threads: unchanged by this; the runtime is still libtelio's.

## Reproduce

```
python slim.py check
python slim.py apply
# build as in experiment 018, with CARGO_TARGET_DIR pointing here
python slim.py revert
```
