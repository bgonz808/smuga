# Experiment 020: a slim service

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

## The menu (built, not yet seen)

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
