# 027: checks with the tunnel up

Status: written 2026-12-04, **not yet run**. Both scripts connect and
disconnect the VPN through the installed product (`smuga-poc`), so each
runs only on the owner's word.

## Questions

- **How fast is the tunnel?** The owner: "Curious if the VPN tunnel
  itself is maximally performant vs hamstrung by some poor transport or
  layer weaknesses?" The product's tunnel carries its packets in the
  kernel's WireGuard driver (wireguard-nt), Windows' fastest WireGuard.
  Nord's key exchange (NepTUN, cut to that part) only sets it up. No
  throughput had been measured.
- **Does anything leave by IPv6 while connected?** Nord's tunnel is
  IPv4. The kill switch blocks IPv6 at the same layers as IPv4, but for
  address discovery. To be proved on a network that gives IPv6 (the
  owner's LAN, once Prefix Delegation is on for it).

## Scripts

- **`scripts/tunnel_speed.ps1`:** the same measurements without and with
  the tunnel:
  - the round trip, by ICMP and by TCP connect;
  - download, one stream and four at once, and upload (Cloudflare's speed
    test endpoint, by Windows' own `curl.exe`);
  - processor time while downloading: the System process, where the
    driver works, and our service;
  - through the tunnel, the largest packet that passes unfragmented.

  Refuses to start while connected.
- **`scripts/ipv6_leak.ps1`:**
  - checks that the network gives IPv6 (a global address and a default
    route) and that IPv6 reaches three resolvers without the tunnel;
  - connects, and the same must fail while IPv4 works;
  - disconnects, and IPv6 must work again.

  It prints a verdict and no address.

## Results

None yet.
