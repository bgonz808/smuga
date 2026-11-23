# Kill switch on Windows: what the documentation and prior art say

Fits under: [kill switch design](kill-switch.md).

Status: research notes, gathered 2026-11-23 by a research agent from
Microsoft's documentation and three open-source clients. The quotes and
links were fetched that day; they have not been re-checked line by line.
Items marked **unverified** are exactly that.

## What changes in our design

| Finding | Consequence for smuga | Source |
|---|---|---|
| A flow accepted inbound carries outbound packets without passing the outbound connection layer | Block the inbound accept layers as well. `experiments/008` filters outbound only, which is incomplete | [ALE re-authorization][reauth] |
| All three clients filter the same four layers: connect and receive-accept, IPv4 and IPv6 | Adopt the same four | [WireGuard][wg-rules], [Mullvad][mv-rules], [Tailscale][ts-fw] |
| Adding a filter makes existing flows re-authorise on their next packet | Engaging the kill switch does cut connections already open | [ALE re-authorization][reauth] |
| WireGuardNT's sockets belong to the process that brought the adapter up, and WireGuard permits them by program identity | The tunnel's own packets do pass these layers, so a permit is needed. This matches the unconfirmed 008 run where the tunnel could not connect without one. A permit for our service is an alternative to a permit per server | [wireguard-nt socket.c][wgnt-socket], [netquirk][wg-netquirk]. Microsoft does not state it: **unverified** |
| A block cannot be overridden by a permit in another sublayer; a plain permit can be blocked from any sublayer | Windows Firewall allow rules cannot punch through our block. Equally, Tailscale's own kill switch (on only with an exit node) would block our tunnel. With an exit node the two conflict at the firewall, not only in routing | [Filter arbitration][arb], [Tailscale router][ts-router] |
| Dynamic filters die with the process. Static ones survive a crash but not a reboot. Persistent ones survive a reboot but only from when the filtering service starts. Boot-time ones cover the gap before that | To fail closed across crash and reboot: static filters while running, plus a persistent set and a boot-time set installed together. Mullvad does this; WireGuard and Tailscale do not | [Object management][objmgmt], [Basic operation][basicop], [Mullvad persistent.rs][mv-persist] |
| A persistent filter must belong to a persistent sublayer and provider | Register our own provider with fixed identifiers | [Object management][objmgmt] |
| If a provider names a service that is not set to start automatically, its persistent filters are not loaded | Leave the service name off the provider, as Mullvad does, or keep the service on automatic start. Microsoft's pages disagree with each other here: test it | [FwpmProviderAdd0][provadd] |
| A recovery tool in a dynamic session cannot delete filters it did not add | `smuga killswitch off` must use an ordinary session, find our objects by provider, and delete filters, then sublayers, then the provider | [FwpmFilterDeleteByKey0][delkey], [Mullvad objects.rs][mv-objects] |
| Any elevated process can delete our filters by default | Accept it (administrators own the machine) or set a security descriptor on our objects | [Access control][acl] |

## Permits the prototype lacks

Agreed on by all three clients ([WireGuard][wg-rules], [Mullvad][mv-rules],
[Tailscale][ts-fw]):

| Permit | Detail |
|---|---|
| DHCP replies | Inbound UDP from port 67 to port 68. The prototype permits only the outbound half |
| DHCPv6 | UDP 546 to 547 between link-local addresses and the DHCPv6 multicast groups |
| IPv6 neighbour and router discovery | ICMPv6 types 133 to 137, mostly link-local |

`experiments/008` blocks all of IPv6 neighbour discovery. That is one
candidate for the trouble joining a new network with the kill switch on;
it is not shown to be the cause.

None of the three permits captive-portal detection.

## DNS

| Client | Method |
|---|---|
| WireGuard | Blocks port 53 everywhere except to the tunnel's resolvers. Stated reason: Windows queries resolvers on every adapter | 
| Mullvad | A second sublayer for port 53: allowed to listed resolvers on the tunnel adapter only |
| Tailscale | No firewall rule. A catch-all name resolution policy (NRPT) rule pointing at its own resolver |

Microsoft documents the behaviour being defended against: queries go to
the preferred adapter, then to all adapters
([VPN name resolution][vpn-dns]). Blocking port 53 does not cover
encrypted DNS, which does not matter while everything outside the tunnel
is blocked.

Tailscale's NRPT rule and ours would compete if we also used NRPT. A
firewall rule on port 53 avoids that, but must leave `100.100.100.100`
reachable on the Tailscale adapter.

## Asking the service to change settings

| Client | Who may control it |
|---|---|
| WireGuard | Administrators, or optionally the Network Configuration Operators group with a reduced command set. No named pipe: the service starts the UI with inherited handles |
| Tailscale | Any local user may connect to the pipe; the service reads the caller's identity and authorises each request |
| Mullvad | Any local process. Protecting against that is stated to be outside its threat model |

Windows facts that bear on it
([named pipe security][pipe-sec], [CreateNamedPipe][pipe-create],
[service SIDs][svc-sid]):

- A pipe's default security does not let an ordinary user write to it, so
  an explicit access list is needed either way.
- `FILE_FLAG_FIRST_PIPE_INSTANCE` stops another program claiming the pipe
  name first; `PIPE_REJECT_REMOTE_CLIENTS` keeps it local.
- A service can have its own identity, `NT SERVICE\<name>`, usable in
  access lists.

The owner wants settings changes access-controlled. Tailscale's model
(connect freely, authorise per request by caller identity) and
WireGuard's (a named group) are the two worked examples.

## Rust

Mullvad's Windows firewall code is now Rust (`talpid-winfw`), built on a
crate named `wfp`. Its licence and fitness as a dependency are
**unverified**.

## Not found or unresolved

- What is enforced while the Windows filtering service itself is stopped
  or restarting. Microsoft documents no guarantee.
- Whether program-identity conditions work in boot-time filters. Mullvad's
  boot-time filters are unconditional blocks.
- Whether traffic injected below the IP stack by a driver reaches these
  layers. **Unverified**; believed not.
- Microsoft publishes no minimum allow-list for a lockdown firewall.

[reauth]: https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization
[arb]: https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration
[objmgmt]: https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
[basicop]: https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation
[provadd]: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmprovideradd0
[delkey]: https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilterdeletebykey0
[acl]: https://learn.microsoft.com/en-us/windows/win32/fwp/access-control
[vpn-dns]: https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-name-resolution
[pipe-sec]: https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
[pipe-create]: https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea
[svc-sid]: https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info
[wg-rules]: https://github.com/WireGuard/wireguard-windows/blob/master/tunnel/firewall/rules.go
[wg-netquirk]: https://github.com/WireGuard/wireguard-windows/blob/master/docs/netquirk.md
[wgnt-socket]: https://github.com/WireGuard/wireguard-nt/blob/master/driver/socket.c
[mv-rules]: https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-winfw/src/rules.rs
[mv-persist]: https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-winfw/src/persistent.rs
[mv-objects]: https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-winfw/src/objects.rs
[ts-fw]: https://github.com/tailscale/tailscale/blob/main/wf/firewall.go
[ts-router]: https://github.com/tailscale/tailscale/blob/main/wgengine/router/osrouter/router_windows.go
