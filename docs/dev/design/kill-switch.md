# Kill switch and leak protection (Windows)

Fits under: [architecture overview](../architecture/overview.md), the
`KillSwitch` platform interface.

Status: design intent, partly tested. `experiments/008-kill-switch` showed
that a block-all filter with permits for loopback, the tunnel adapter, the
server's address, DHCP and Tailscale holds when the tunnel drops. It tested
outbound connections only, for 1.3 s, with one routed address. DNS rules,
the local network, persistence and recovery are untested.

## Purpose

While the VPN is on or reconnecting, no traffic leaves the machine outside
the tunnel, except what is listed below.

## Rules

| Rule | Reason |
|---|---|
| Block all outbound traffic not on the tunnel adapter | The kill switch itself |
| Permit the tunnel's own packets to the chosen server | Otherwise the tunnel cannot start |
| Block IPv6 | Nord's WireGuard service is IPv4-only (unverified) |
| Permit DNS only to the tunnel's resolvers | Prevents DNS leaks |
| Permit the Tailscale adapter and its service | Tailscale keeps working |
| Permit `100.100.100.100` on the Tailscale adapter | Tailscale's own DNS |
| Permit the local network, if enabled | Printers and local devices |
| Permit DHCP | Otherwise the machine loses its address |

Rules are installed through the Windows firewall API by the service and
removed when the user disconnects on purpose. They persist across a service
crash, so a crash fails closed.

## Tailscale

- Routing needs nothing: Tailscale's `100.64.0.0/10` route is more specific
  than the tunnel's default route.
- Tailscale's own traffic to peers and relays travels inside the VPN tunnel.
  Direct peer connections become less likely.
- A Tailscale exit node and this tunnel both claim the default route. Only
  one can be active.
- Nord's tunnel uses `10.5.0.0/16`. A tailnet subnet route overlapping it
  would conflict.

## Captive portals

Hotel and airport logins cannot load behind the kill switch. "Pause" lifts
the rules for a fixed time, with the tunnel down, then restores them. It is
always a deliberate user action.

## Recovery

Uninstalling or a failed start must not leave the machine offline. A
`smuga killswitch off` command removes the rules without needing the service.

## Open points

- Whether the kill switch or Tailscale wins if they turn out to conflict in
  testing is the owner's call. See [open questions](../open-questions.md).
- Per-application split tunnelling is a later pass. On Windows it needs
  either a kernel driver or a userspace engine that routes per process.
