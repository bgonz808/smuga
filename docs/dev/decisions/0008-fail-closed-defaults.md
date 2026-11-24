# 0008: Fail-closed defaults for protection settings

Status: Accepted (2026-11-24)
Date: 2026-11-24

## Context

Choices that trade privacy against convenience are the user's to make
([kill switch design](../design/kill-switch.md)). Each still needs a
default, and "right" differs between a traveller on hostile networks and
someone at home. `experiments/008` showed the kill switch works, and that
the setting which survives a reboot is the one able to leave a machine
offline.

## Decision

| Setting | Default |
|---|---|
| Kill switch | On whenever the VPN is connected or reconnecting |
| After our service crashes | Stay blocked until it restarts, the user disconnects, or a reboot |
| Blocking across a reboot, before login | Off; offered as "always require VPN" |
| Local network access | Blocked |
| Tailscale, no exit node | Allowed |
| Tailscale exit node active | Refuse to connect, and say why |
| DNS | Only the tunnel's resolvers, plus Tailscale's on its own adapter |
| IPv6 outside the tunnel | Blocked, apart from the discovery and DHCPv6 traffic the link needs |
| Captive-portal pause | Off; manual, time-limited, tunnel down while paused |
| Address collision with Nord's client | Borrow and return, with a notice |
| Post-quantum | On |
| Who may change these | Any local user may connect and disconnect; weakening a protection needs elevation |

## Consequences

- The service's command channel must tell "use" requests from "weaken"
  requests and check the caller for the second kind.
- Blocking across a reboot stays opt-in until the crash and reboot
  behaviour is tested in a virtual machine and the recovery command is
  proven. It may then become the default for a traveller profile.
- Printers and file shares do not work with the VPN on until the user
  allows the local network.
- Users who do not trust every device on their tailnet, or who want to
  hide that they use Tailscale, must switch Tailscale off themselves.
- None of these defaults is implemented yet.
