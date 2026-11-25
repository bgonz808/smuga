# Other VPN clients: WiFiman's adapter, and how to detect a tunnel that is not ours

Fits under: [kill switch design](kill-switch.md) and
[protection settings](protection-settings.md).

Status: research notes, 2026-11-25. Two kinds of evidence, kept apart:
**observed** on the owner's Windows 11 machine that day without
elevation, and **published**, gathered by a research agent and read from
the linked page unless marked **summary only** or **unverified**.
Nothing here is built or tested by us against a live WiFiman tunnel.

## WiFiman Desktop (Teleport)

Observed, version 1.3.0, installed but not connected:

| What | Value |
|---|---|
| Install folder | `C:\Program Files\WiFiman Desktop`, 11 files, 54.6 MB |
| Service | `wifiman-desktop`, runs `wifiman-desktopd.exe` (24.5 MB) as LocalSystem, automatic start, running, 33 MB of memory |
| Window program | `wifiman-desktop.exe` (21.5 MB) |
| Tunnel engine | The official WireGuard for Windows client, `WireGuard\wireguard.exe` version 0.5.3 (7.8 MB), and `wg.exe` |
| Adapter while disconnected | None |

Published:

- The installer is 17,620,400 bytes (size reported by Ubiquiti's
  download server; nothing was downloaded).
  [winget manifest](https://github.com/microsoft/winget-pkgs/tree/master/manifests/u/Ubiquiti/WiFimanDesktop/1.3.0)
- The adapter is named `wgwfm` and eight hex digits from 1.3.0, `wg` and
  eight hex digits before. It takes all traffic with the route pair
  `0.0.0.0/1` and `128.0.0.0/1`.
  [toggen.com.au](https://toggen.com.au/it-tips/stop-a-wifiman-desktop-teleport-tunnel-being-the-default-gateway-for-all-traffic/)
- **Unverified**, inferred from how WireGuard for Windows works: the
  adapter's description is "WireGuard Tunnel", it exists only while a
  service named `WireGuardTunnel$<adapter>` runs, and that service adds
  firewall objects named "WireGuard" in a dynamic session.
  [enterprise.md](https://raw.githubusercontent.com/WireGuard/wireguard-windows/master/docs/enterprise.md),
  [blocker.go](https://github.com/WireGuard/wireguard-windows/blob/master/tunnel/firewall/blocker.go)
- WiFiman has left its adapter and tunnel service behind after a failed
  connection, still holding routes (**summary only**); the 1.2.8 notes
  say a stuck-adapter fault was fixed.
  [Ubiquiti community](https://community.ui.com/questions/Bug-WiFiMan-Windows-leaves-Wireguard-service-running-after-connection-failure/95b5dd53-7d0a-4eaf-941a-5ff44bfb01bc)
- A community report says the bundled 0.5.3 crashes Windows 11 24H2 on
  disconnect (read from Ubiquiti's forum feed, not the thread).
  [feed](https://community.ui.com/rss/topics/wifiman)
- Not found: Teleport's ports, the hosts it contacts, the tunnel's
  address range, or any report of a clash with Tailscale or a kill
  switch.

What follows for us:

- WiFiman and smuga would share one WireGuard kernel driver, at whatever
  version was installed last. Experiment 013 used `wireguard.dll`
  0.10.1; which driver version WireGuard for Windows 0.5.3 carries was
  not checked. This needs a test before we call it coexistence.
- A permit for Teleport cannot name the adapter in advance: its name
  changes per connection. It would have to match by description and by
  the WiFiman program's path.
- To test: connect Teleport on this machine with our kill switch on and
  see what breaks. Needs the owner at a UniFi site.

## Adapters seen on one real machine

Observed with `Get-NetAdapter -IncludeHidden`. Every adapter in the
first group was present although only Tailscale was connected.

| Product | Description | Component ID | Interface type | State |
|---|---|---|---|---|
| Nord app | NordLynx Tunnel | `WireGuard` | 53 | Disconnected |
| Nord app | OpenVPN Data Channel Offload #2 | `ovpn-dco` | 53 | Disconnected |
| Nord app | TAP-NordVPN Windows Adapter V9 | `tapnordvpn` | 53 | Disconnected |
| OpenVPN Connect | OpenVPN Data Channel Offload | `ovpn-dco` | 53 | Disconnected |
| OpenVPN Connect | TAP-Windows Adapter V9 for OpenVPN Connect | `tap_ovpnconnect` | 53 | Disconnected |
| Tailscale | Tailscale Tunnel | `Wintun` | 53 | Up |
| Windows built-in VPN | WAN Miniport (IKEv2, L2TP, PPTP, SSTP) | `ms_agilevpnminiport` and similar | 131 | Disconnected, hidden |
| Windows built-in VPN | WAN Miniport (PPPOE) | `ms_pppoeminiport` | 23 | Disconnected, hidden |

Not VPNs, and present on the same machine: Hyper-V virtual Ethernet and
switch adapters (type 6, Up), Bluetooth PAN (type 6), WAN Miniport (IP,
IPv6, Network Monitor: type 6, Up), Teredo, 6to4 and IP-HTTPS (type 131,
not present).

Services seen: `nordvpn-service`, `Tailscale`, `wifiman-desktop`,
`agent_ovpnconnect`, `ovpnhelper_service`. All five were running, though
only Tailscale had a tunnel up, so a running service says "installed".

## What published code does

- Chromium and Firefox treat an adapter of type PPP (23) as a VPN and
  nothing else; Firefox's developer noted a VPN that reported type 53
  and wrote "not sure if we can get this 100% right".
  [Chromium](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/dns/dns_config_service_win.cc),
  [Firefox bug](https://bugzilla.mozilla.org/show_bug.cgi?id=1565004)
- Chromium skips adapters that are not Up, and VMware's host adapters by
  name.
  [Chromium](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/base/network_interfaces_win.cc)
- Tailscale recognises only itself (by description) and has no general
  detection of other VPNs on Windows.
  [tsconst.go](https://github.com/tailscale/tailscale/blob/main/tsconst/tsconst.go),
  [issue 2231](https://github.com/tailscale/tailscale/issues/2231)
- An adapter made with the WireGuard library is described as
  "<tunnel type> Tunnel": hence "NordLynx Tunnel", "Mullvad Tunnel",
  "WireGuard Tunnel".
  [adapter.c](https://github.com/WireGuard/wireguard-nt/blob/master/api/adapter.c)
- Firewall objects by product: Mullvad uses fixed identifiers
  ([guids.rs](https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-winfw/src/guids.rs));
  WireGuard for Windows and Tailscale use random ones and can only be
  matched by name
  ([firewall.go](https://github.com/tailscale/tailscale/blob/main/wf/firewall.go)).
  Listing them needs administrator rights or similar, by our reading of
  [Microsoft's access-control page](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control);
  not tested. Our service will have them.
- Not found: any open-source client with general "another VPN is
  running" detection to copy, and identifiers for ExpressVPN, Surfshark,
  Cloudflare WARP, Cisco, Fortinet or GlobalProtect.

## Proposed detection

Three answers, each from a different signal, because no single one
works:

| Question | Signal | Why |
|---|---|---|
| Is another VPN **installed**? | A known component ID or description from the tables above | Cheap; true on this machine for three products with none connected, so it must never block anything |
| Is another tunnel **carrying traffic**? | An adapter that is Up, is not ours and not a physical or Hyper-V one, and holds `0.0.0.0/0` or the `0.0.0.0/1` and `128.0.0.0/1` pair; or an active Windows VPN connection | The route is what conflicts with us, whoever made it. Works for products we have never heard of |
| Is another product **filtering**? | Firewall providers that are not ours or Windows' | Explains "connected but nothing works" |

- Tailscale is Up on this machine and holds no default route, so the
  second test correctly ignores it unless an exit node is in use.
- An adapter that is Up with no such route (a split tunnel to an office
  network) is reported as present, not as a conflict.
- The names are for telling the user what we saw ("NordVPN's tunnel is
  active"); the decision rests on the route.

What we do with the answer (owner, 2026-11-25, in conversation: we do
not take over): say what was found and let the user choose. We never
remove another product's adapters, routes or firewall objects.

Open:

- Whether a stale adapter with routes and no traffic (the WiFiman fault
  above) can be told from a live tunnel.
- The same survey with elevation: firewall providers present with the
  Nord app and Tailscale running.
- Whether route tests hold with IPv6 default routes.
