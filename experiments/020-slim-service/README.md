# Experiment 020: a slim service

Code removed 2026-12-06: what it grew into is in `crates/`. This file and
the results stay; paths below are as they were. The code as it last
stood: `git checkout 539247e -- experiments/020-slim-service`.

Status: installed and run on the owner's machine (connect, disconnect). The
menu rework is built and not yet seen. Not part of the product.

## Question

Experiment 019 found three ways to make the service smaller. Do they
work together, and does the result still do everything experiment 018's
does?

## What changed from experiment 018

The harness is a copy of 018's, with:

| Change | Where | Why |
|---|---|---|
| Abort on panic | `harness/Cargo.toml` (`panic = "abort"`) | Owner, 2026-11-27: a restart under held rules is cleaner than a service running on with a dead task inside it. Also removes the unwinding tables |
| ~~Windows' own HTTP client in the service~~ | Tried and withdrawn the same day; see below. The module stays in `harness/shared/http.rs` for the tray | |
| libtelio cut by rules | `build.sh` applies `../019-slim-rules/rules.toml` before the build and reverts after | Telemetry, the meshnet parts and the DNS server are never used |
| Unused helpers removed | `service/src/helpers.rs` | `fetch_key`, `fetch_server`, `insights` and the two client builders had no callers |

The service's API requests go out with no proxy: it runs as SYSTEM,
which has no user proxy settings, and the kill switch lets the program
out directly. The tray uses the signed-in user's proxy settings, as
before.

## Result (2026-11-27, built only)

| | Experiment 018 | Experiment 020 |
|---|---|---|
| Service file | 5,602,304 bytes | 2,576,384 bytes (54% less) |
| Tray file | 584,192 bytes | 501,760 bytes |
| Service code (`.text`) | 3.7 MiB | 1.7 MiB |

`crates.txt` has the service's code by crate. Names there are a guide
only: see "Names in the size tables" in experiment 019.

## Run (2026-11-27, owner's machine)

Connect to France 2.4 s and to Portugal 12.6 s, both with post-quantum
and held from the request; disconnects clean. So the API request works
through WinHTTP, as SYSTEM, with the kill switch already holding. The
Portugal delay was 11 s in the step that asks Nord's API; the cause is
unknown because a failed attempt was not logged then. It is now.

Memory and activity, not connected, over 30 s
(`Win32_PerfRawData_PerfProc_Process` and `_Thread`):

| | Working set | Private working set | Threads | Context switches | Page faults |
|---|---|---|---|---|---|
| Service, experiment 018 | 18.6 MB | 3.5 MB | 10 | 22 | not noted |
| Service, experiment 020 | 10.7 MB | 1.6 MB | 5 | 15 | 70 |
| Tray, experiment 020 | 21.2 MB | 2.6 MB | 5 | 58 | 4 |
| Nord's main service, same moment | 260.3 MB | 96.0 MB | 90 | | |

Not measured: any of this while connected.

## Audit by state (2026-11-27, owner's machine, `winhttp` build)

`scripts/audit.py` drives the service through its pipe (connect to
"fastest", measure, disconnect) and `scripts/sample.ps1` reads Windows'
raw counters twice and subtracts. Windows of about 69 s; the owner was
using the computer throughout.

Files installed: service 2,578,432 bytes, tray 510,464, `wireguard.dll`
1,340,728.

Service:

| State | Working set | Private | Threads (that ran) | Context switches | Page faults | CPU | I/O operations |
|---|---|---|---|---|---|---|---|
| Idle, never connected since start (earlier run) | 10.7 MB | 1.6 MB | 5 | 15 per 30 s | 70 per 30 s | | |
| Idle, after earlier sessions | 18.3 MB | 3.2 MB | 7 (3) | 42 | 130 | 0 ms | 130 |
| Connected, nobody looking | 20.2 MB | 5.1 MB | 39 (11) | 423 | 147 | 31 ms | 532 |
| Connected, asked for status and a round trip every second | 20.2 MB | 5.1 MB | 34 (10) | 886 | 1,536 | 125 ms | 2,046 |
| After disconnect | 18.9 MB | 3.8 MB | 13 (6) | 225 | 967 | 47 ms | 960 |

Tray: working set 32.8 MB, private 4.1 MB, 5 threads in every state.
Context switches 110, 112 and 136 in the first three windows; then
1,885, and 512 in a repeat of idle. The tray asks for the status
whenever the pointer passes over its icon, so its figure follows what
the person at the screen is doing; these are not a clean idle reading.

What the figures say:

- Idle is not free. 130 page faults and 130 I/O operations in a minute
  with nothing happening is the tray asking for the status every 5 s:
  each question costs the service a new pipe instance and two new
  threads (`pipe.rs`), and new threads touch new memory.
- The same cost shows when watched: 138 questions, 1,536 page faults,
  about eleven per question, and threads coming and going.
- Connected, 39 threads exist and 11 do anything; about 6 context
  switches a second. These are libtelio's.
- Memory does not return to where it started: 1.6 MB private before any
  session, 3.2 to 3.8 MB after. Threads linger too (5, then 7 to 13).
- The tray's working set grew from 21 MB to 33 MB once its menu and map
  had been used; its private memory from 2.6 to 4.1 MB.

Not measured: the tray with its menu open or its map open (they need a
person at the screen), and anything over hours.

## After the pipe and polling changes (2026-11-27, later)

Three changes, then the same audit:

- The pipe is served by a fixed set of instances and threads made at
  start (four on the ordinary pipe, two on the administrators'), with
  one thread per pipe that cuts a slow read or write and otherwise
  sleeps. Before, each request made a pipe instance and two threads.
- `Watch`: a connection the tray keeps, on which the service sends the
  status when it changes. The tray no longer asks by timer or when the
  pointer passes over its icon.
- The tray asks Windows to take back unused memory three seconds after
  its menu or map closes, or the country list arrives.

`scripts/pipe_checks.py` (experiment 018's, with four checks added for
`Watch`): 16 of 16 pass, run as an ordinary user. Not run: `Watch` on
the administrators' pipe, which needs an administrator.

Service, windows of about 69 s:

| State | Context switches, before | now | Page faults, before | now | I/O operations, before | now |
|---|---|---|---|---|---|---|
| Idle | 42 | 16 | 130 | 0 | 130 | 0 |
| Connected, nobody looking | 423 | 453 | 147 | 7 | 532 | 513 |
| Connected, asked every second | 886 | 1,122 | 1,536 | 73 | 2,046 | 1,833 |
| After disconnect | 225 | 23 | 967 | 0 | 960 | 0 |

Tray:

| | Before | Now |
|---|---|---|
| Working set | 32.8 MB | 3.7 to 5.2 MB |
| Private working set | 4.1 MB | 1.3 to 1.4 MB |
| Context switches, connected and unwatched | 112 | 0 |
| Page faults, same | 4 | 0 |

- The first idle window began 20 s after the tray started and shows it
  settling (37 switches, 496 page faults, the trim among them). The two
  later windows with nobody looking show 0 and 0.
- The service has more threads than before when idle (13, of which 2
  ran): the pipe threads now exist all the time instead of coming and
  going. They sleep.
- What is left in the idle service is its own worker waking every 5 s.
- Connected, nothing changed, as expected: those are libtelio's threads.
- "Asked every second" has more context switches than before because
  each answer is now also sent on to the tray.

## The menu

- Status rows at the top: state; place (with the step while connecting:
  "asking Nord", "handshake, pt138"); when connected, a figures row
  ("pt138 · 139 ms · load 11%"); and "Internet: VPN only" or
  "Internet: open".
- While the menu is open the tray asks the service for a fresh echo
  through the tunnel each second (the service sends at most one every
  two seconds, and does not write these to the history), and the rows
  are rewritten in place.
- Disconnect sits with Quick connect and Recent. Recent ticks the place
  in use.
- Every row that raises the elevation prompt carries Windows' shield and
  no other row does (`asks_for_admin`). Today that is the kill switch.
- "On server loss" with "Keep trying" and "Move to similar (30 s)".

## WinHTTP in the service: the failure was our bug (2026-11-27, later)

The section after this one blamed blocked lookups. That was wrong. The
log it quotes also has a 12007 with the kill switch off and the tunnel
up, when lookups worked, which that explanation cannot cover.

The cause: the address was handed to WinHTTP as text with a length and
no terminating NUL. WinHTTP ignores the length and reads on to the first
NUL, so whatever followed in memory became part of the name. Sometimes
that was a NUL (it worked), sometimes not (12007 at once, or after a
lookup of the garbage name timed out). `../019-slim-rules/winhttp_terminator.py`
shows it: the same address followed by "xyz" in the buffer, with the
correct length given, fails with 12007.

Fixed in `harness/shared/http.rs`. Still unproven, and the point of the
next test: that a correct request works with lookups blocked and the
name not in Windows' cache.

The HTTP client is now a build choice:

| Build | Command | Service file |
|---|---|---|
| Own HTTP and TLS (default; as in experiment 018) | `./build.sh` | 3,278,336 bytes |
| Windows' client | `./build.sh winhttp` (into `harness/target/winhttp`) | 2,578,432 bytes |

The test that decides it: install the `winhttp` build, kill switch on,
disconnected; empty Windows' name cache (`ipconfig /flushdns`); connect.
The API request is then made with the rules holding, no tunnel, and no
cached name. Repeat several times. Any "api: no answer" line with 12007
means WinHTTP does need a lookup and the default build stays.

### The test, run (2026-11-27, owner's machine, `winhttp` build)

Kill switch on, name cache emptied by the owner. `cached.py` asks
Windows' cache without sending a query (no elevation needed) and showed
`api.nordvpn.com` absent before the run and after it, for A, AAAA and
HTTPS records.

| Connection | Conditions | Result |
|---|---|---|
| Panama, from disconnected | Rules holding, no tunnel, name not cached | Connected in 2.4 s |
| New Orleans, Kuwait, Slovenia, Zambia | Switches, asked through the tunnel | 0.4 to 1.6 s each |
| Quick connect, from disconnected | Rules holding, no tunnel, name not cached | Chicago in 2.1 s |

No "api: no answer" line on this build; the build with the bug had 13.
Two of the six connections are the case that matters. That is evidence
that a correct request needs no lookup, not yet a long record: the
default build is unchanged until the owner decides.

## WinHTTP in the service: withdrawn (2026-11-27) [explanation superseded above]

The service used WinHTTP with `WINHTTP_OPTION_RESOLUTION_HOSTNAME` set
to the API's address for about an hour. Under the kill switch, with
name lookups blocked, requests failed:

```
api: no answer from 104.16.208.203 after 11099 ms: sending the request: error 12007
api: no answer from 104.19.159.190 after 8917 ms: sending the request: error 12002
api: no answer from 104.16.208.203 after 4 ms: sending the request: error 12007
```

12007 is "name not resolved". So WinHTTP still looks something up even
when told the address: first slowly (about 11 s, a lookup timing out),
then at once (the failure remembered). The addresses are Cloudflare's,
shared by many sites, and are Nord's API's public addresses.

Why experiment 019's test and the first run here passed: both had
working lookups, or the name already in Windows' cache (the tray had
just fetched the country list). What exactly is looked up is not known;
a guess is the HTTPS record for the name. Not investigated further.

The service is back on `reqwest` with a pinned address and `rustls`
over `ring`, as in experiment 018, which never looks a name up. Cost:
about 0.7 MB of the saving.

The user saw this as: connects taking 12 to 20 s, Quick connect failing
twice, and working again when the kill switch was turned off.

## Quick connect while connected

Nord chooses "fastest" by the address the question comes from. Asked
through a tunnel, that is the exit: connected to Paraguay, Quick connect
chose Asuncion again. Now, when "fastest" is answered from our own
address (not connected), the city Nord chose is written to
`data\secret\home`; when Quick connect is asked for while connected,
the service asks for that city instead. Not yet run.

## To check when it runs

| Check | Why it could fail |
|---|---|
| Kill the service while connected | It must resume as in 018 |
| A panic in the worker (`crash_at_start=1` in `data\options`) | With abort, the hook must still log and Windows must restart it |

## Reproduce

```
./build.sh
```
