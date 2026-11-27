# Experiment 020: a slim service

Status: built; not yet installed or run. Not part of the product.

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
