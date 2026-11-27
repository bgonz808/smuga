# Experiment 019: cutting libtelio by rules

Status: built, measured, and run once on the owner's machine (the ten-rule
build). Not part of the product. Experiment 020 carries the result forward.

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
| `rules.toml` | The cuts: file, exact text to find, replacement, reason. Thirteen rules now: eight in `telio-core/src/device.rs`, five in `device/wg_controller.rs` |
| `who_refers.py` | Walks upward from a symbol in the linked program: what refers to it, and what refers to that |
| `slim.py` | `check`, `apply`, `revert`, `status`. A rule whose text does not occur exactly once stops everything and nothing is changed |
| `crates-after.txt` | Code by crate in the slim service (`cargo bloat --crates`), fifteen rules |
| `winhttp_pin.py`, `winhttp_terminator.py` | The WinHTTP tests under "Windows' own HTTP client" below |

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
| Fifteen rules (five more inside the controller) | 5,212,160 bytes (390 KB less, 7.0%) | 3.4 MiB |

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
- About 410 KiB of telemetry, traversal, DNS and STUN remains. The first
  guess was that it is reached through `wg_controller.rs`, whose
  functions take these parts as arguments of generic type. See the next
  section: that guess was wrong, or not the whole story.

## The five controller rules did almost nothing

The guess above was tested: five rules say "none" inside each controller
function, and the type that cannot exist was made to hold nothing, so
that an `Option` of it has no room for a value even in generic code.
Saving: 8.7 KB. Telemetry (111 KiB), traversal (98), DNS (152) and STUN
(46) are unchanged.

What is known: the functions that start these parts are gone from the
program (`Nurse::start_with` is absent), yet the tasks they would have
spawned are present (`tokio::runtime::task::raw::poll` for
`telio_nurse::nurse::State`, and its `run_loop`). Something other than
a call from live code keeps them. What, is not known: finding it needs a
view of who refers to whom in the linked program, which `cargo bloat`
does not give. Rules were not the limit here; knowing where to aim them
was.

## What was holding the code (later the same day)

`who_refers.py` reads LLVM's text form of the whole linked program
(`cargo rustc ... -- --emit=llvm-ir`, 64 to 89 MB) and walks upward from
a symbol. It showed:

- libtelio's start routine still contained the code that starts
  telemetry, although the rule had made its condition constant-false.
  The same form of cut at the top of two other functions had worked. Why
  it did not here is not known; the routine is a large `async fn`.
- A constant set inside a function ("this argument is none") does not
  reach a closure or `async` block inside that function. The controller
  still calls `UpnpEndpointProvider::get_current_endpoints` from such a
  closure.

So the rule forms, by how far they can be trusted:

| Form | How | Trust |
|---|---|---|
| removed | `#[cfg(any())]` on a statement, or on a function after giving it a short stand-in of the same name. One added line; the code is never compiled | Certain |
| never | A type with no values, holding nothing, in place of the part | Good outside `async` and closures |
| constant | A condition or value fixed in place | Poor: worked in two places, not in a third |

Changing the telemetry rule from constant to removed took a further
96 KB off (measured on experiment 020's build: 2,672,128 to 2,575,872
bytes). Doing the same to the meshnet and DNS start functions changed
512 bytes: those were already gone. Two rules that edited code now not
compiled were dropped, leaving thirteen.

What still holds traversal and DNS code: the controller's closures,
which call methods on the endpoint providers and the resolver through
generic type parameters. Removing that needs either stand-in types that
implement those traits and do nothing (not counted, not tried), or
leaving `telio-core` altogether.

## Names in the size tables

`cargo bloat` and the symbol names are not a reliable guide to which
crate code belongs to. The compiler merges functions with identical
bodies and keeps one name: `who_refers.py` found a `Vec` drop named for
a `stun_codec` type being called from our own `close_trays` and
`service_main`. So "46 KiB of STUN" in the tables above is partly code
that everything uses under a STUN name. The file size is the figure to
trust.

## Standard library rebuilt for size (nightly)

The fifteen-rule service, built with `-Z build-std=std,panic_abort
-Z build-std-features=optimize_for_size`. Built with plain `cargo build`,
so without the few KB of audit data the other rows carry.

| Build | File |
|---|---|
| Stable 1.99.1, fifteen rules | 5,212,160 bytes |
| Nightly 1.99.0 (2026-08-07), library rebuilt for size | 5,045,760 bytes (166 KB less) |
| The same, aborting on panic | 3,161,088 bytes (2,051 KB less than the first row) |

- Nightly 1.101.0 (2026-10-08) could not build the library at all
  ("duplicate lang item in crate `core`"), with or without the parts
  named. The August nightly could. That is the cost of nightly in one
  line: it works on some days.
- Neither nightly build has been run.

## Aborting on panic: the largest saving found, and on stable

The row above prompted this one: the same fifteen-rule service on stable
1.99.1, as in experiment 018 (`cargo auditable`), with one profile
setting changed (`panic = "abort"`, here by
`CARGO_PROFILE_RELEASE_PANIC=abort`).

| Build | File |
|---|---|
| Stable, fifteen rules, unwinding (as now) | 5,212,160 bytes |
| Stable, fifteen rules, abort on panic | 3,371,520 bytes (1,841 KB less, 35%) |
| Nightly, library rebuilt for size, abort on panic | 3,161,088 bytes (a further 210 KB) |

The bytes are the tables and clean-up code every function carries so
that a panic can unwind through it. Experiment 017 found the same in the
tray (578 KB to 488 KB) and did not adopt it.

What changes in behaviour, from reading our code, not from a run:

- Our panic hook still runs before the abort, so the log line and the
  worker's `exit(70)` stay.
- A panic in any thread now ends the process, including one inside a
  libtelio task that tokio would today catch and survive. Windows
  restarts the service and it resumes under the held rules (experiment
  018), so the failure is a few seconds' interruption instead of a
  half-alive service. Whether that is better is the owner's call.
- The kill switch's `Drop` already does nothing during a panic, so
  nothing is lost there.

Not run. The setting is per workspace, so the tray would abort too.

## Windows' own HTTP client can pin an address

Experiment 017 kept `reqwest` and `rustls` in the service on the belief
that WinHTTP cannot connect to a chosen address while checking the
certificate against the hostname. That was wrong.
`WINHTTP_OPTION_RESOLUTION_HOSTNAME` (165), set on the request, replaces
the name WinHTTP looks up, and an address is accepted there.
`winhttp_pin.py`, on the owner's machine, 2026-11-27:

| Case | Result |
|---|---|
| No override | HTTP 200 |
| Resolve as the API's real address | HTTP 200 |
| Resolve as an address nobody answers (192.0.2.1) | Timed out (12002): the override is what is connected to |
| Resolve as another site's address (github.com) | Refused (12175, certificate): the name is still checked |
| A name that does not exist, resolved as the real address | HTTP 530 from Nord's provider: no lookup of the name was needed |

Microsoft documents the option as taking a hostname; that an address
works is observed, not promised.

Experiment 020 put this in the service and requests failed some of the
time with "name not resolved" (12007). First blamed on blocked lookups;
the cause was ours. The address must end in a NUL: WinHTTP ignores the
length it is given and reads on. `winhttp_terminator.py`:

| What follows the address in memory (length given correctly) | Result |
|---|---|
| The end of the text | HTTP 200 |
| "xyz" | 12007 after 93 ms |
| ".junk.example" | 12007 after 109 ms |

Every case here ran with working lookups. Whether a correct request
works with lookups blocked is experiment 020's test.

## Not done

- Run once only (2026-11-27, owner's machine): connect with post-quantum
  2.8 s, switch on the same adapter 0.85 s, samples taken, disconnect
  and release clean. Not run: kill of the service, network change, link
  detection.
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
