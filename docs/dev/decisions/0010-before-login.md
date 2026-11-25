# 0010: What the machine does before login is the user's choice among three named modes

Status: Proposed
Date: 2026-11-24

## Context

Decision 0008 set the default: no blocking across a reboot, with "always
require VPN" offered. The owner asked what the choices before login
should be, whether Tailscale can be treated separately, and for the
consequences of each to be spelled out. `experiments/015` showed that
persistent filters hold across a reboot, that a separate process can
remove them, and that in the test virtual machine nothing could leave
before they loaded.

## Decision

Three modes, chosen by the user. Changing to a weaker one needs
elevation, as decision 0008 requires.

| Mode | Before login | Default |
|---|---|---|
| Open | The network works normally; protection starts when the user connects | Yes (decision 0008) |
| Blocked until connected | Nothing leaves except what the tunnel needs; the tunnel starts after login | No |
| Connected before login | Our service brings the tunnel up at boot; blocked until it is up | No |

Tailscale is a separate switch within the two blocking modes: "allow my
tailnet while blocked", off by default.

### Consequences of each, to show the user when choosing

Open:
- Between power-on and connecting, everything the machine sends (update
  checks, sync, mail) uses the local network unprotected.
- Nothing can lock the user out.

Blocked until connected:
- No leak before the tunnel, including on a hostile network.
- Signing in with an account that must be checked online fails: a
  Microsoft or domain account on first use, or after a password change
  elsewhere. Cached sign-in and a PIN work. This is our reading of how
  Windows sign-in works; not tested.
- A captive portal's login page cannot load.
- A machine reached remotely is unreachable after a reboot until someone
  logs in at it, unless the tailnet switch is on.
- The clock cannot be set from the network; a badly wrong clock can
  break the secure connection to Nord's service that fetches server
  details. A cached server address avoids needing that connection.
- If our software is broken or removed badly, the machine stays offline
  until the recovery command is run.

Connected before login:
- As above, except the tunnel is normally up before anyone signs in, so
  online sign-in and remote access through the VPN's network work.
- The NordLynx key must be readable by the service without a user
  signed in. Today it is encrypted for the Windows user (decision 0005).
  Here it would be encrypted for the machine: any program running as
  SYSTEM, or as an administrator who can become SYSTEM, can read it.
- Everyone who uses the machine is on the VPN under one Nord account.
- If the tunnel cannot come up (no network, Nord unreachable, expired
  credentials), the machine stays blocked. It does not open by itself.

Allow my tailnet while blocked:
- The Tailscale adapter and the Tailscale program are permitted in the
  persistent rules, so a blocked machine stays reachable and can reach
  the tailnet.
- The Tailscale program can then send traffic outside the tunnel on any
  network: that is how it connects to peers and relays. Anyone able to
  replace that program gains the same permit.
- Whether such a permit can also exist in the boot-time rules is not
  known. Without it the tailnet is blocked for the moments before the
  filtering service starts, which costs nothing in practice.

### Ways out

A blocking mode must never be a trap. Each way out is a deliberate act
and none happens by itself.

| Way out | Who | Standing |
|---|---|---|
| `smuga killswitch off`: removes every rule without our service | An administrator, at the machine or through the tailnet permit | Shown to work in `experiments/015` |
| The uninstaller removes the rules, the driver and the settings | An administrator | Required; not built |
| Captive-portal pause: time-limited, tunnel down while paused, re-blocks by itself (decision 0008) | The signed-in user, with elevation | Design only |
| Changing the mode | An administrator | Design only |
| Safe Mode with Networking, then the recovery command | An administrator at the machine | Not a way out by itself: `experiments/015` showed the rules load there and nothing connects. The recovery command there is untested |
| Safe Mode without networking | Nobody | Not a way out: no network, and the recovery command cannot run (`experiments/015`) |
| Restoring from another system (recovery environment, another disk) | Anyone with physical access | Inherent; the rules live in the registry |

Not offered: opening automatically after a timeout, or when the tunnel
fails. That would let whoever controls the network wait the protection
out.

### Who chooses what

The three modes are not offered as "user types". A suggested mapping
from kinds of user to these settings, with sources, is in
[Safe Mode and who the settings are for](../design/kill-switch-safe-mode.md);
it is a proposal for the owner.

## Consequences

- The service needs a machine-scope key store for the third mode, and
  the user must be told what that changes.
- The persistent rules must be written without the adapter identifiers
  and server address that change between runs, or be rewritten at each
  connect; see the open questions.
- The settings screen has to show the consequences above next to each
  mode, not behind a help link.
- Boot-time rules are installed with the persistent ones. They cost
  nothing, and `experiments/015` could neither show them needed nor
  show them working.
