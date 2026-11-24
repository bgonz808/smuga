# 011: does the tunnel carry all traffic, and does DNS stay inside it?

Status: harness built; **not yet run**.

## Question

Experiments 007 and 008 routed one address through the tunnel. With every
route through it:

- Do the tunnel's own packets to the VPN server avoid looping back into
  the tunnel, or do we need a route for the server?
- With the kill switch on, do other programs keep working through the
  tunnel?
- Do names resolve, and only through the resolvers we allow?
- Do the two DLL-loading defences from `experiments/009` work with the
  real `libtelio` and `wireguard.dll`?

## Inputs

- As `experiments/008-kill-switch`: same `libtelio` commit, toolchain,
  `wireguard.dll` and cached key. `wfp.rs` is 008's, plus DNS rules.
- Nord's resolvers, `103.86.96.100` and `103.86.99.100`, as hard-coded in
  `nordvpnlite`'s `config.rs`.

## What the harness does

| Step | State |
|---|---|
| 1 | Baseline |
| 2 | Tunnel up with two half-default routes (`0.0.0.0/1`, `128.0.0.0/1`) and Nord's resolvers set on the tunnel adapter |
| 3 | Kill switch on, held 60 s |
| 4 | Tunnel dropped, kill switch still on |
| 5 | Kill switch off |

DNS rules, after WireGuard for Windows: port 53 is blocked on every
adapter, then permitted to Nord's two resolvers, to Tailscale's resolver
and on loopback.

Probes after each step, and what is expected:

| Probe | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| Nord says "protected" | No | Yes | Yes | Unreachable | No |
| Outside address (`1.1.1.1:443`) | Yes | Yes | Yes | No | Yes |
| System resolver, uncacheable name | Yes | Yes | Yes | No | Yes |
| Direct query to Nord's resolver | Baseline | Yes | Yes | No | Baseline |
| Direct query to another resolver (`9.9.9.9`) | Baseline | Yes | **No** | No | Baseline |
| Direct query to the local gateway | Baseline | Baseline | **No** | No | Baseline |
| Tailscale's resolver, tailnet device, loopback | Baseline at every step |

Two variants, run one after the other: no route for the VPN server (left
to the driver), and an explicit host route through the normal gateway.
If the tunnel carries nothing at step 2, the run stops there.

Both DLL defences are on in both variants.

## Method

Build as in `experiments/008-kill-switch`, in `harness/`. Run, elevated,
with Nord's app disconnected:

```bash
PEER=100.x.y.z:22 experiments/011-full-tunnel-dns/scripts/run.sh
```

## Caveats

- The system-resolver probe uses nip.io, a third-party wildcard DNS
  service, to get names that cannot be cached. If it fails at baseline the
  probe proves nothing; the report says so.
- "Any response" counts as an answer for the direct DNS probes.
- The DNS permits match on the resolver's address, not on the adapter.
  Mullvad's are stricter (resolver and tunnel adapter together).
- The tunnel adapter's interface metric is left alone, so which resolver
  Windows prefers is observed, not controlled.
- IPv4 only. IPv6 has no route into the tunnel and is blocked by the kill
  switch; before step 3 it is untouched, which would leak on a network
  that has IPv6.
- Tailscale's own DNS settings on this machine are not inspected. If its
  resolver forwards queries to resolvers we block, names may fail at
  step 3; that would be a finding.
