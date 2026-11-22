# Architecture overview

## Purpose

smuga is a small VPN client: a tunnel, a server selector, and the network
guard rails around them. NordVPN is the first provider and Windows the first
platform. It replaces an official install measured at 799 MB on disk and
336 MB of RAM in background services alone.

## Goals

- Core VPN function at parity with the official app, including Nord's
  post-quantum key exchange.
- Small footprint, in binary size, memory, and dependency count.
- No telemetry.
- Secrets held in the operating system's own store.
- Coexistence with Tailscale.

## Non-goals

- Meshnet, file sharing, and Threat Protection Pro.
- A graphical main window or map.
- Supporting several providers at once. The boundary for a second provider
  exists; the second provider does not.

## Components

```
                ┌──────────────────── smugad (service) ────────────────────┐
 smuga-cli ───▶ │ core      provider adapter (Nord), selection, cache,     │
 smuga-tray ──▶ │           history, profiles                    no OS code│
  (local IPC)   │ platform  Tunnel · KillSwitch · SecretStore · ServiceHost│
                └──────┬──────────────────────────────┬────────────────────┘
                       │ default                      │ travel mode (opt-in)
                WireGuard kernel driver        isolated helper process
                (via libtelio)                 (engine undecided)

 Tailscale: separate adapter, untouched, permitted through the kill switch
```

| Component | Role | Privilege |
|---|---|---|
| `smugad` | The service. Owns the tunnel, the kill switch, and the secrets. | SYSTEM (Windows) |
| `smuga-cli` | Command line. Sends requests to the service. | User |
| `smuga-tray` | Windows notification-area menu. Sends requests to the service. | User |
| Travel helper | Runs an obfuscating transport when asked. | Restricted |

## Boundaries

- **Front end to service:** a local IPC channel (a named pipe with an access
  list on Windows). Front ends hold no secrets and draw no conclusions about
  network state; they ask the service.
- **Core to platform:** four interfaces. Core code compiles without any
  operating system API.

  | Interface | Windows implementation |
  |---|---|
  | `Tunnel` | libtelio with its Windows native WireGuard adapter |
  | `KillSwitch` | Windows firewall rules |
  | `SecretStore` | DPAPI |
  | `ServiceHost` | Windows service |

- **Core to provider:** one adapter interface covering catalogue fetch,
  credential exchange, and server classes. Nord-specific code stays behind it.
- **Service to travel helper:** a separate process, so a closed or
  fast-moving transport never shares memory with the service.

## What is reused and what is written

| Reused | Source |
|---|---|
| Tunnel, post-quantum exchange | Nord's `libtelio`, built from source |
| API client, config, command structure | Nord's `nordvpnlite`, as the starting point |
| WireGuard kernel driver | WireGuard LLC's signed driver |

| Written here | Why |
|---|---|
| Windows service and network setup | `nordvpnlite` targets Linux, OpenWrt and macOS |
| Kill switch and leak rules | `nordvpnlite` documents none |
| Secret storage | `nordvpnlite` writes its token to a plain file |
| Selector, cache, history, profiles, tray | Not present upstream |

Dependency facts are in `experiments/001-libtelio-deps`.

## Main flows

1. **Onboarding:** the user pastes an access token; the service exchanges it
   for the NordLynx private key, stores the key, and discards the token.
2. **Connect:** a front end names a location, class and transport; the
   service picks a server, raises the kill switch, and starts the tunnel.
3. **Catalogue refresh:** live API, then a mirror, then the last snapshot on
   disk, then the snapshot built into the binary.

## Related

- [Security](security.md)
- Decisions [0001](../decisions/0001-rust.md),
  [0002](../decisions/0002-libtelio-from-source.md),
  [0003](../decisions/0003-windows-first-platform-interfaces.md)
