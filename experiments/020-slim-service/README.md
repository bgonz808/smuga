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
| Windows' own HTTP client in the service | `harness/shared/http.rs`, used by both programs; `reqwest` and `rustls` removed from the service | The tray already used WinHTTP. The service needs to reach the API at a known address while names cannot be looked up; `WINHTTP_OPTION_RESOLUTION_HOSTNAME` does that and the certificate is still checked against the name (tested in 019) |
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

## To check when it runs

| Check | Why it could fail |
|---|---|
| Connect from disconnected | The API request is now WinHTTP, made while the kill switch already holds |
| Switch, and reconnect after a network change | Same request, with lookups blocked |
| The API's clock reading in the log | The Date header now comes from WinHTTP |
| Kill the service while connected | It must resume as in 018 |
| A panic in the worker (`crash_at_start=1` in `data\options`) | With abort, the hook must still log and Windows must restart it |

## Reproduce

```
./build.sh
```
