# 008: does a WFP kill switch hold when the tunnel drops?

Status: run on 2026-11-23 and 2026-11-24. **The kill switch holds**, inbound
and outbound, with Tailscale connected (no exit node), for up to 196 s.

The code this ran with was an early form of the service and of its kill
switch, and is no longer kept here: what it showed went into the
product (`crates/service/src/wfp.rs`). It is in the history as it
stood, at commit `6734f29`; `git worktree add <folder> 6734f29` brings
back the whole tree of that day. Where this page says `harness/` or
`scripts/`, it means that code.

## Question

Using the Windows Filtering Platform (WFP), can we block everything except
the tunnel, so that when the tunnel drops, traffic stops instead of leaking
onto the normal network? And do the permits in the
[kill switch design](../../docs/dev/design/kill-switch.md) work as written?

## Inputs

- As `experiments/007-live-tunnel`: same `libtelio` commit, toolchain and
  `wireguard.dll`, and the NordLynx key that 007 cached with DPAPI.

## What the harness does

`harness/src/wfp.rs` is the prototype. It adds one WFP sublayer with
filters at the outbound connection layers (`ALE_AUTH_CONNECT`, IPv4 and
IPv6):

| Filter | Action |
|---|---|
| Everything | Block (low weight) |
| Loopback | Permit |
| The tunnel adapter | Permit |
| UDP to the VPN server's address and port | Permit |
| DHCP | Permit |
| The Tailscale adapter and `tailscaled.exe`, if present | Permit |

The sequence, with the same four probes after each step:

| Step | State | Nord probe | Outside address | Loopback |
|---|---|---|---|---|
| 1 | Baseline | Reachable, not protected | Reachable | Reachable |
| 2 | Tunnel up | Protected | Reachable | Reachable |
| 3 | Kill switch on, tunnel up | Protected | **Blocked** | Reachable |
| 4 | Kill switch on, tunnel dropped | **Blocked** | **Blocked** | Reachable |
| 5 | Kill switch off | Reachable, not protected | Reachable | Reachable |

Step 4 is the one that matters. As in 007, only one address (the Nord
probe) is routed through the tunnel, so when the tunnel drops that address
falls back to the normal network. Without a kill switch it would answer
"not protected"; with one it must not answer at all.

The fourth probe is a DNS query to Tailscale's resolver. Whatever it does
at baseline, it must keep doing at every step.

## Safety

- The filters live in a **dynamic** WFP session. Windows deletes them when
  the harness exits, crashes or is killed. Nothing is persisted.
- While engaged (steps 3 and 4, roughly 15 s in total) **all other outbound
  connections on the machine are blocked**, and existing ones may be reset.
- The tunnel address is borrowed from Nord's idle adapter and returned, as
  in 007.

## Method

Build (any shell; environment as in `experiments/005-windows-build`):

```bash
cd experiments/008-kill-switch/harness
cargo auditable build --locked --release --target x86_64-pc-windows-msvc
cp ../../../third_party/nord-bins/wireguard.dll \
   target/x86_64-pc-windows-msvc/release/
```

Run (elevated Git Bash, official Nord app disconnected):

```bash
experiments/008-kill-switch/scripts/run.sh               # tunnel and kill switch
experiments/008-kill-switch/scripts/run.sh --no-tunnel   # kill switch only
```

Results go to `out/result-tunnel.txt` or `out/result-no-tunnel.txt`, with
the same provenance block as 007.

## Result

Both runs used the binary built at commit `64a1b9e` (SHA-256 `f0946803...`;
full provenance in the result files).

| Run | Filters | Result | Evidence |
|---|---|---|---|
| Kill switch only | 9 | PASS | `out/result-no-tunnel.txt` |
| Tunnel and kill switch (`us13774.nordvpn.com`) | 12 | PASS | `out/result-tunnel.txt` |

Every probe at every step matched the table above. In particular:

- **Step 4 held.** With the tunnel dropped and the kill switch on, the Nord
  probe got no answer; at baseline the same probe answered "not protected".
- **Step 3 held.** With both on, the tunnel kept working and the outside
  address was blocked.
- **Loopback and Tailscale's resolver answered at every step.**
- All WFP calls succeeded on the first attempt, and the network returned as
  soon as the filters were released (step 5).

What the result does not show:

- **The engaged window was 1.3 s**, not the 15 s estimated: blocked
  connections fail at once instead of timing out. Nothing slow (a WireGuard
  rekey, DHCP renewal, Tailscale reconnecting) happened inside it.
- **The permit for the VPN server's address is not proven necessary.** The
  tunnel worked with it in place; no run tested the tunnel without it.
  WireGuardNT sends from the kernel and may not pass through this layer.
- **Tailscale is only shown at its resolver**, which answers locally. No
  tailnet peer was contacted, so the permit for `tailscaled.exe` was
  installed but not shown to matter.

## Follow-up runs (prepared, not yet run)

`scripts/followup.sh` runs four variants to close the gaps above, in a
quick part (the two `engage-first` runs, about 1 minute) and a long part:

| Result file | Variant | Question |
|---|---|---|
| `result-hold.txt` | Hold 200 s, probing every 15 s, plus a tailnet device | Does it hold across WireGuard rekeys, with Tailscale traffic flowing? |
| `result-engage-first.txt` | Kill switch on before the tunnel connects | Can the tunnel connect, as it must on reconnect? |
| `result-engage-first-no-endpoint.txt` | As above, without the server permit | Is that permit needed? A FAIL means yes |
| `result-no-tailscale-app.txt` | Hold 90 s without the `tailscaled.exe` permit | Is that permit needed? A FAIL means yes |

### First attempt, 2026-11-23: inconclusive

The machine's uplink changed during run 1: the owner moved from wired
Ethernet to a mobile hotspot about 155 s into the hold (Windows logged the
change at 17:16:40 UTC). The four result files are kept as a record.

| Run | Outcome | What it shows |
|---|---|---|
| Hold | FAIL from +165 s | The 10 samples up to +150 s were all as expected, including the tailnet device. After the uplink change nothing recovered before the run ended |
| Other three | Did not start | No network yet: the server lookup failed |

- **Valid:** 150 s of hold with the tunnel, the kill switch and a tailnet
  device all working. Whether a WireGuard rekey happened in that time was
  not checked.
- **Not shown either way:** whether the kill switch slowed the move to the
  new network. Wi-Fi associated at 17:16:43 but dropped again at 17:17:36,
  while the kill switch was on; the working lease came at 17:22:17, three
  minutes after the kill switch was released. This may be the hotspot, or
  it may be something the filters block (IPv6 neighbour discovery, for
  one). It needs its own test.
- **Not a kill-switch leak:** the outside address stayed blocked throughout.

The block needs a rerun on a network that stays put.

### Quick part, 2026-11-23 (on a mobile hotspot)

| Run | Result | What it shows |
|---|---|---|
| Kill switch first, then connect (`us13441.nordvpn.com`) | PASS | The tunnel completes a handshake with the kill switch already on, as a reconnect must. Tailnet device reachable at every step |
| The same without the server permit (`us13432.nordvpn.com`) | FAIL, unconfirmed | No handshake in 45 s, which is what "the permit is needed" looks like. But the hotspot dropped one second after the kill switch was released, so a failing link cannot be ruled out. Rerun on a stable network |

The first attempt at the second run did not start (server lookup timed
out); it is kept as `out/raw/` only.

**A pattern to check, from two events only:** both times the kill switch
was on over the hotspot for more than a few seconds, Windows logged
"disconnected by the driver" 47 to 49 s later, then "no connectable access
point visible". The owner's reading is that the hotspot turned its radio
off while it had no upstream, in a moving vehicle. Another reading is that
the hotspot saw an idle client, because the kill switch blocks nearly all
traffic. The data cannot separate them.

### Long part, 2026-11-24 (home Wi-Fi, Tailscale connected, no exit node)

| Run | Result | What it shows |
|---|---|---|
| Hold 200 s (`us13421.nordvpn.com`) | PASS | 13 samples, 15 s apart, the last at +195 s: tunnel protected, outside blocked, loopback, Tailscale resolver and a tailnet device all working. WireGuard refuses keys older than 180 s, so a rekey completed under the kill switch |
| Hold 90 s without the `tailscaled.exe` permit (`us13422.nordvpn.com`) | PASS | The tailnet device stayed reachable for 90 s without that permit |

- Wi-Fi did not drop in either run. The drops seen on the phone hotspot
  are therefore not something the kill switch does on every network.
- **The second result does not show the Tailscale program permit is
  unnecessary.** This prototype does not filter inbound connections, and
  Microsoft documents that a flow accepted inbound carries outbound
  packets unchecked
  ([research note](../../docs/dev/design/kill-switch-wfp-research.md)).
  Tailscale's traffic may have been riding such flows. Retest once the
  inbound layers are blocked.

### Extended prototype (2026-11-24)

Following the [research note](../../docs/dev/design/kill-switch-wfp-research.md),
`wfp.rs` now filters four layers and adds the permits the first version
lacked. `--outbound-only` reproduces the first version.

| Added | Detail |
|---|---|
| Inbound accept layers, IPv4 and IPv6 | Block all; permit loopback, the permitted adapters and programs |
| DHCP replies | Inbound UDP, port 67 to 68 |
| DHCPv6 | UDP 546 and 547, both directions |
| IPv6 neighbour and router discovery | ICMPv6 types 133, 135, 136 out; 134 to 137 in |

Looser than the reference clients: the DHCPv6 and discovery permits have
no address conditions.

**Run on 2026-11-24, home Wi-Fi, Tailscale connected, no exit node.**
All four layers, 28 to 32 filters, every filter call succeeded first time.

| Run | Result | What it shows |
|---|---|---|
| Kill switch first, then connect | PASS | The tunnel connects with inbound and outbound both blocked |
| The same without the server permit | FAIL, as a finding | No handshake in 45 s; everything else as expected and the network returned at once. **The server permit is needed.** Confirms the hotspot run |
| Hold 200 s with a forced DHCP renewal | PASS | 13 of 13 samples as expected; the renewal succeeded under the kill switch; a rekey completed |
| Hold 240 s without the `tailscaled.exe` permit | FAIL, as a finding | The tailnet device was unreachable from the first sample to the last, and still unreachable seconds after release. Tailscale's resolver kept answering. **The program permit is needed**; the earlier pass was the inbound gap |

- With the permit in place the tailnet device was reachable at every
  sample of the 200 s hold, so Tailscale coexists with all four layers
  filtered.
- Tailscale recovered by itself after the last run; the device answered
  again within a couple of minutes at most (checked once, afterwards).
- Not tested here: IPv6 (this network has none, so the discovery and
  DHCPv6 permits were installed but not exercised), and anything inbound
  from another machine.

## Caveats

- Outbound only. Inbound layers are not filtered.
- IPv6 is blocked outright apart from loopback and permitted adapters. A
  product must also permit neighbour discovery and DHCPv6, or IPv6 breaks
  on return; over 15 s this was judged not to matter, but it is untested.
- DNS is not handled: with the kill switch on, the system resolver is
  blocked like everything else. The harness resolves names before engaging.
- The tunnel carries one routed address, not the default route. Whether
  WireGuardNT's own packets avoid a default route through the tunnel is a
  separate question.
- The product needs persistent filters that survive a service crash and a
  recovery command that removes them. This prototype deliberately has
  neither.
