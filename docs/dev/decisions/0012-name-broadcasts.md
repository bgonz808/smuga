# 0012: What Windows calls out to the local network never enters the tunnel

Status: Accepted (2026-12-01); not implemented, and not yet seen on a wire
Date: 2026-12-01

## Context

Beside DNS, Windows asks for names by calling out to whoever is on
the same network: LLMNR (UDP 5355), mDNS (UDP 5353) and NetBIOS names
(UDP 137). In a recording of a virtual machine (experiment 023,
2026-12-01) it sent the name being looked for by all three, and the
computer's own name by LLMNR. Devices are found the same way (SSDP,
UDP 1900; WS-Discovery, UDP 3702).

Nothing between Windows and the VPN server stops these from going
into the tunnel:

- WireGuard does not tell kinds of packet apart. The driver's own
  source describes the adapter to Windows as one that takes broadcasts
  (`NET_IF_ACCESS_BROADCAST`, and multicast and broadcast among its
  packet filters), and sends any packet whose destination is among the
  peer's allowed addresses (`device.c`, read 2026-12-01).
- Ours are `0.0.0.0/0`, which holds the multicast addresses
  (224.0.0.251, 224.0.0.252) and the broadcast address.
- Our kill switch permits everything on the tunnel's adapter, as the
  official WireGuard client's does (`rules.go`: the one condition is
  the adapter).
- libtelio does nothing about it. Its "multicast" feature is the
  opposite thing, carrying multicast between one's own meshnet devices
  on purpose, and our rules took it out. What Nord's Windows program
  did with firewall rules of its own was never recorded here.

Whether Windows does hand such packets to the tunnel's adapter is an
inference from the above and has not been seen. If it does, the names
a computer asks its own network for go, encrypted, to the VPN
provider, who cannot answer them and can read them.

Others: Mullvad blocks, outbound on the tunnel's adapter, the same
networks it lets through outside the tunnel when the local network is
allowed, multicast and broadcast among them (its `docs/security.md`).
Microsoft has said it means to leave mDNS as the only one of the three
on by default; the CIS benchmarks turn LLMNR off, and for Windows 11
mDNS too. TunnelCrack ("LocalNet": a network that calls public
addresses local, so that traffic to them goes round the tunnel)
recommends that local network access be off when the local network's
addresses are public ones.

## Decision

| Where | What | Setting |
|---|---|---|
| Into the tunnel | LLMNR, mDNS, NetBIOS names and datagrams (UDP 137, 138), SSDP, WS-Discovery, and anything else to a multicast or broadcast address: never | None. There is nobody at the far end to answer |
| The local network, kill switch engaged, local network not allowed (the default, 0008) | Blocked with everything else | "Allow the local network" (0008: weakening needs elevation) |
| The local network, allowed | mDNS, SSDP and WS-Discovery pass, since printers and screens are found by them. LLMNR and NetBIOS names stay blocked: they are the two an attacker on the network answers falsely to collect logins, and the two Microsoft is retiring | A second switch, off by default, for a network that still needs them |
| The local network, allowed, and its addresses are public ones | Not treated as local | None |
| Not connected, kill switch not engaged | Windows as Windows is. We change no setting of Windows' own (its LLMNR, mDNS or NetBIOS switches), which would outlast us | None |

Enforced twice over, so that either alone holds:

1. The peer's allowed addresses leave out multicast (224.0.0.0/4) and
   the broadcast address: the driver then has no peer for such a
   packet and drops it.
2. Rules of the kill switch's own that block them outbound on the
   tunnel's adapter, above the rule that permits the adapter.

The settings are shown where the other protection settings are, with
what each lets out in a sentence.

## Consequences

- To be seen before it is built: what Windows hands a WireGuard
  adapter with these allowed addresses. It can be recorded in the
  virtual machine, on the adapter itself, with no real connection.
- Leaving addresses out of the allowed set must be checked against
  how routes are made from it (libtelio's, and ours), on a real
  connection, with the owner's leave.
- Tests of the kind 0008 asks for: a recording with the tunnel up in
  which none of these appear on the tunnel's adapter or beyond it,
  proven to fail with either enforcement taken out.
- A device at home reached by its `.local` name stops answering while
  connected unless the local network is allowed. That is already so
  for the device itself under 0008.
- DHCP still carries the computer's name to the local network's own
  server: it is how the machine gets an address, and it goes no
  further than that network.
