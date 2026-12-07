# 007: does a source-built libtelio bring up a real tunnel on Windows?

Status: run on 2026-11-22 (local time). Both modes pass.

The code this ran with was an early form of the service, and is no
longer kept here: what it showed went into the product
(`crates/service`). It is in the history as it stood, at commit
`67ba25d`; `git worktree add <folder> 67ba25d` brings back the whole
tree of that day. Where this page says `harness/` or `scripts/`, it
means that code.

## Question

1. Does `libtelio`, built from source, complete a NordLynx handshake on
   Windows and carry traffic, classic and post-quantum?
2. How much memory does the process hold while the tunnel idles? The figure
   to beat is 336 MB for the official client.

## Inputs

- `third_party/libtelio` at commit `daa0e4963006b749f17b90abefcce10fe00ddbc6`
- Rust 1.99.1; build environment as in `experiments/005-windows-build`
- `wireguard.dll` (WireGuardNT) from the installed NordVPN client, SHA-256
  `d2ad6ce25634776f5067fd9d5750a5e3d2add1adde98eb1f56a2df194d0e9cbb`. The
  same file the official app already loads, so the kernel driver on the
  machine is not changed by this test.

## What the harness does

`harness/` is a standalone Cargo workspace that depends on `telio-core` by
path, with the same features as Nord's `nordvpnlite` (no firewall, no ENS).

1. Reads the access token from `NORD_TOKEN`, removes it from its own
   environment, and exchanges it for the NordLynx key. The token is never
   stored. The key is cached, encrypted with DPAPI under the current user,
   at `%LOCALAPPDATA%\smuga\dev\nordlynx-key.dpapi`; later runs use the
   cache and need no token. `--forget` deletes it.
2. Asks Nord's API for one recommended WireGuard server.
3. Asks Nord's `ips/insights` endpoint what address it sees, over the
   normal route.
4. Starts `libtelio` with the Windows native WireGuard adapter, named
   `smuga007`, and gives it `10.5.0.2/16` as Nord's client does. If another
   adapter that is not up already holds that address, the harness removes
   it there first and adds it back at the end. If the holder is up, it
   refuses.
5. Adds one `/32` route: a single address of `api.nordvpn.com` via the
   adapter. Nothing else is routed through the tunnel.
6. Connects, waits for the exit node to report connected, and asks
   `ips/insights` again. Pass means `protected: true` and a different
   address.
7. Idles (120 s by default), sampling working set and private bytes every
   5 s, then probes once more.
8. Stops the device, which removes the adapter and its routes.

Not touched: the default route, DNS, Tailscale and Nord's service. Nord's
idle `NordLynx` adapter lends its address for the run. There is no kill
switch.

## Method

Build (any shell):

```bash
# environment as in experiments/005-windows-build
cd experiments/007-live-tunnel/harness
cargo auditable build --locked --release --target x86_64-pc-windows-msvc
cp ../../../third_party/nord-bins/wireguard.dll \
   target/x86_64-pc-windows-msvc/release/
```

Run (elevated Git Bash, official Nord app disconnected):

```bash
experiments/007-live-tunnel/scripts/run.sh
```

The harness sets the adapter's address and route through the Windows IP
Helper API, not `netsh`. The script prompts for the token
without echo only when no cached key exists, runs classic then
post-quantum, and writes `out/result-classic.txt` and `out/result-pq.txt`.
Those files hold the server hostname, timings, memory figures and pass or
fail, followed by a provenance block: finish time, SHA-256 of the harness
and of `wireguard.dll`, the smuga and `libtelio` commits, and whether the
harness source was modified. They do not hold the token, the key, or any
IP address. `libtelio`'s
own log goes to `out/raw/`, which is not tracked.

## Result

Third run, harness SHA-256 `544aea3b…f7ad`, built from a clean tree at
commit `3c46834`. Full output with provenance is in `out/`.

| | Classic | Post-quantum |
|---|---|---|
| Result | PASS | PASS |
| Server | `us13475.nordvpn.com` | `us13429.nordvpn.com` |
| Time from connect call to "connected" | 119 ms | 156 ms |
| Nord reports the probe as protected | Yes, before and after idle | Yes, before and after idle |
| Idle working set, median of 24 samples | 21.8 MB | 22.1 MB |
| Idle private bytes, median | 6.2 MB | 6.5 MB |
| Working set before `libtelio` starts | 16.6 MB | 16.5 MB |

- **The tunnel works.** A source-built `libtelio`, unmodified, completes a
  NordLynx handshake on Windows and carries traffic.
- **Post-quantum works.** In the post-quantum run `libtelio`'s log shows the
  peer with a preshared key (masked) and a peer update exactly 90 s after
  connect, matching its rekey interval. The classic run shows no preshared
  key.
- **Memory:** about 22 MB working set against 336 MB for the official
  client, roughly a fifteenth. Memory was flat across the two-minute window
  (0.1 MB spread).
- **Key cache works.** The first run fetched the key with the token and
  cached it; the second read it from DPAPI with no token.
- **Address borrow works.** `10.5.0.2` was taken from the idle `NordLynx`
  adapter and returned in both runs; the adapter shows it again afterwards
  and no `smuga007` adapter remains.

## How it got there

- The harness compiles against `telio-core` unmodified: 3 min 6 s, a
  6,536,704-byte executable, 493 packages in its lockfile against 624 in
  `libtelio`'s workspace lockfile.
- `cargo audit bin` on the executable reports the same single advisory as
  `experiments/006` (`url` 2.5.8).
- The harness refuses to start without a token, with a malformed token, or
  without elevation (tested).
- First run, 2026-11-22: the token exchange, server lookup and adapter
  creation all worked, then both modes failed at the `netsh` command that
  assigned the adapter's address. `netsh` was replaced with direct IP Helper
  calls (`CreateUnicastIpAddressEntry`, `CreateIpForwardEntry2`). The
  `netsh` error text was not captured; failures are now written to the
  result file.
- Second run: `CreateUnicastIpAddressEntry` failed with Windows error 5010
  (object already exists). Cause: Nord's idle `NordLynx` adapter keeps
  `10.5.0.2/16` assigned permanently, and Windows will not put one address
  on two adapters. The harness now borrows it (step 4). **This applies to
  the product too:** smuga and an installed Nord client collide on this
  address.
- Windows Firewall prompted for the harness executable on first run (owner's
  report). `libtelio` opens listening sockets; the product will need its
  own firewall rule at install time.
- Unit tests pass for the DPAPI round trip, DPAPI tamper rejection and the
  address-table walk.

## Caveats

- One run per mode, one machine, one network, US servers a few
  milliseconds away. The handshake times are not a benchmark.
- Two idle minutes show no growth, not the absence of a slow leak.
- Throughput was not measured.
- "Connected" is `libtelio`'s own event. The independent evidence is Nord's
  `protected: true` on the probe.
- The cached key is protected by DPAPI at user scope: any program running
  as the same user can ask Windows to decrypt it. The product's design is
  machine scope plus a restrictive ACL (decision 0005).
- A borrowed address is added back through the IP Helper API. Whether that
  matches how Nord's client assigned it (persistent or not) was not
  checked; Nord's client is expected to set it again on connect.
- Memory figures cover the harness process only. The WireGuardNT kernel
  driver's memory is not included, and neither is a service wrapper, IPC or
  a tray front end, which the real client will add.
- `libtelio` loads `wireguard.dll` by bare name, so Windows searches for
  it. The harness relies on the copy beside the executable being found
  first. The product must load it by full path.
- The probe address is one of several behind `api.nordvpn.com`; the harness
  pins its requests to that one address for the whole run.
- If the harness is killed mid-run the adapter may be left behind.
  `libtelio` removes orphaned adapters of the same name on the next start;
  this was read in the source, not tested.
- Whether the official app must be disconnected, or merely idle, was not
  tested. It was disconnected when the harness was written.
