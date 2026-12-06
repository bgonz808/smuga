# 0015: Local names are answered on the local network, and never enter the tunnel

Status: Accepted (2026-12-06); not implemented
Date: 2026-12-06

## Context

A device at home is often reached by a name the router gives it
(`printer.lan`), asked of the router's own resolver. That is ordinary
DNS, not one of the broadcasts of 0012.

Today, while the kill switch stands, port 53 is blocked everywhere and
then allowed to the tunnel's resolvers only (`crates/service/src/wfp.rs`).
So a lookup of a local name goes into the tunnel: the resolver there is
told the name, and answers that there is none.

The resolver of 0013, as designed, answers such names itself and sends
them nowhere. That ends the telling; it does not find the device.

Agreed 2026-12-06: "we still want to be able to resolve our local
devices, so long as we aren't sharing that info INTO the VPN tunnel".

## Decision

1. **Never into the tunnel.** A name under a local suffix is sent to no
   resolver that is reached through the tunnel.
2. **With "Allow the local network" on (0008),** a name under the
   network's own suffix is asked of the network's own resolver, outside
   the tunnel, and only when all of these hold:
   - the suffix and the resolver's address are what Windows holds for
     the adapter (as DHCP gave them). We carry no DHCP code;
   - the suffix is not a public one. The list is settled when this is
     built, each entry from the text that sets it aside;
   - the resolver's address is on the local network, and is not a
     public one (as 0012 treats such a network);
   - the answer holds addresses of the local network only. Any other
     answer is dropped.
3. **With the local network not allowed (the default),** such a name is
   answered here as not existing.
4. **The kill switch** lets port 53 out to that one address, on that
   adapter, from the resolver's program only.
5. **Built with the resolver of 0013,** not before. Until then local
   names go into the tunnel and fail, as today.

## Consequences

- A network can answer for its own suffix, with its own addresses, and
  nothing else. It could already answer for those devices.
- A network whose suffix is a public name (a company's) is not served
  by this. Company names stay with 0013's later mode.
- Nothing is checked by DNSSEC on this path: there is nothing signed to
  check. Answers from it are kept apart from the others, and dropped
  when the network changes.
- Names of one label, with no suffix added by Windows: to be settled
  when built.
- Tests of the kind 0008 asks for: a recording in which a local name
  appears on the tunnel's adapter in neither setting, and on the local
  network only with the setting on; each proven to fail with its rule
  taken out.
