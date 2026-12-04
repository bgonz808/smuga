# Kill switch and leak protection (Windows)

Fits under: [architecture overview](../architecture/overview.md), the
`KillSwitch` platform interface.

See also: [what Microsoft's documentation and other clients do](kill-switch-wfp-research.md).

Status: design intent, partly tested. `experiments/008` and
`experiments/011` showed that a block-all filter at the inbound and
outbound connection layers, with permits for loopback, the tunnel adapter,
the server's address, DHCP and Tailscale (its adapter and its program),
holds when the tunnel drops and across a rekey, with all traffic routed
through the tunnel. DNS is confined to the tunnel's resolvers by blocking
port 53 and permitting each resolver only through its own adapter. `experiments/015` showed, with a minimal policy in a virtual machine, that
persistent filters hold across a reboot and that a separate process can
remove them, and that in that machine nothing could leave during boot
before they loaded. The local network, IPv6, roaming, early boot on
physical hardware, and persistence of the full policy are untested.
What happens before login: [decision 0010](../decisions/0010-before-login.md).

## Purpose

While the VPN is on or reconnecting, no traffic leaves the machine outside
the tunnel, except what is listed below.

## Rules

| Rule | Reason |
|---|---|
| Block all outbound traffic not on the tunnel adapter | The kill switch itself |
| Permit the tunnel's own packets to the chosen server | Otherwise the tunnel cannot start |
| Block IPv6 | Nord's WireGuard service is IPv4-only (unverified) |
| Permit DNS only to the tunnel's resolvers; block DNS over TLS and over QUIC (port 853) everywhere, the tunnel too (2026-12-04, strict) | Prevents DNS leaks, and programs bringing their own DNS |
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

## Who decides what

Owner's direction, 2026-11-23: choices that trade privacy against
convenience are the user's, not fixed at build time.

| Setting | Surfaces |
|---|---|
| Kill switch on or off | Tray menu checkbox, CLI |
| Allow the local network | Tray menu checkbox, CLI |
| Tailscale coexistence, and which wins if a Tailscale exit node is active | Tray menu or a settings dialog, CLI |
| Pause for a captive portal | Tray menu, CLI |

- The service owns the settings and applies them. The tray and the CLI
  only ask it to.
- Changing a setting is access-controlled, so another program on the
  machine cannot switch the kill switch off quietly. How (pipe ACL, group
  membership, elevation prompt) is not designed yet.
- Defaults fail closed.
- "Right" differs by user: a traveller on hostile networks, someone who
  mainly wants Tailscale to keep working, and someone sharing a home
  network want different trade-offs. Settings are offered as named choices
  with their consequence stated, not as raw firewall options. Which
  classes of user we serve, and their defaults, is not yet decided.
- Protections for secrets are not settings.

## Open points

- **The named program's permit in the hold: narrowed (2026-12-04).**
  - **Before:** while the hold stood, everything the service sent from
    its own sockets left outside the tunnel. DoH over HTTP/2 and DoQ
    did, in the virtual machine (experiment 026).
  - **Now:** the service only, outbound, by TCP to port 443, at Nord's
    API (kept and built-in addresses) and the seven resolvers it looks
    the API up with (`net::api_reach`). A lookup that finds the API
    elsewhere while the hold stands adds those addresses, by the same
    narrow means, at most 8 (`wfp::widen`). They are counted with the
    rules, so one cannot stand in for a removed rule, and removed with
    them.
  - **Proved** in the virtual machine, with the product's `wfp.rs`
    (026's `scripts/vm-narrowing-lab.ps1`): every one of 32 probes as it
    should be. The old hold let through seven that the narrowed one
    stops (other addresses by TCP 443, port 80, DoQ, QUIC), and widening
    opened exactly the address added.
  - **Still open:** a resolver inside the service could reach those
    seven resolvers over TCP 443 while the hold stands. Keep the
    resolver a program of its own, or have it not ask while there is no
    tunnel.
- **WinHTTP's HTTP/3 is System's to Windows,** not the program's that
  asked: the filtering platform's audit gives it process 4. No permit
  that names a program lets it through. It got out under no shape of
  the rules (experiment 026). Rule to keep: no permit that System's
  traffic could match outside the tunnel, such as a port or an address
  with no adapter.

- Whether the kill switch or Tailscale wins if they turn out to conflict in
  testing is the owner's call. See [open questions](../open-questions.md).
- Per-application split tunnelling is a later pass. On Windows it needs
  either a kernel driver or a userspace engine that routes per process.
