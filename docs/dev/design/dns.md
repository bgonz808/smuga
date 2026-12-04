# DNS

Fits under: [architecture overview](../architecture/overview.md), the
`Tunnel` and `KillSwitch` platform interfaces.
Measurements: `experiments/011-full-tunnel-dns`, `experiments/012-nord-resolvers`.
Decision: [0009](../decisions/0009-dns-choices.md) (Proposed).

Status: design intent. The default path is tested. The encrypted choice
is built in experiment 021 (`dns_over_https=` in `data\options`,
2026-11-30) and not yet tried in a connection; the rest is not built.

As built the same day, it departs from this note in two things, both
for the owner to confirm: the choice is in the tray's menu and asks for
an administrator (this note has it open to any user), and three
resolvers are named there (this note names none until checked: they
were read up and tested that day; experiment 021's README says which
and why).

## Purpose

Names are resolved only where the user has chosen, and never outside the
tunnel unless the user has deliberately allowed it.

## What is tested

- Nord's resolvers set on the tunnel adapter; Windows resolves through them.
- Port 53 blocked on every adapter, then permitted to each allowed
  resolver through its own adapter only. Without the adapter condition,
  queries leak when the tunnel is down (`experiments/011`).
- Tailscale's resolver stays reachable on the Tailscale adapter.

## Who sees what

| | VPN's resolver | Other resolver, plain, in the tunnel | Other resolver, encrypted, in the tunnel |
|---|---|---|---|
| The VPN provider sees the names | Yes | Yes | No |
| The resolver knows who is asking | Yes | No, it sees the VPN's address | No |
| Parties who see the names | One | Two | One, and not the one carrying the traffic |

The provider still sees destination addresses. A separate resolver narrows
what it learns; it does not hide where traffic goes.

## Choices offered

| Setting | What it does | Who may choose it |
|---|---|---|
| VPN's resolver (default) | The provider's resolvers, through the tunnel | Any user |
| Separate resolver, encrypted | A chosen resolver over an encrypted transport, through the tunnel | Any user |
| Separate resolver, plain | Addresses the user types in, port 53, through the tunnel. Shown with a warning that the provider can read it | Any user |
| Leave DNS alone | We set nothing. Safe only while the kill switch is on | Any user; advanced |
| Resolver on the local network | Queries leave outside the tunnel. A deliberate hole | Needs elevation |

smuga does not run a resolver or forwarder. The encrypted option relies on
Windows' own support for encrypted DNS on an adapter. `experiments/014`
showed our settings call turns on DNS over HTTPS for the tunnel adapter.
DNS over TLS has no equivalent in that call, and Windows offers no DNS
over QUIC, so the encrypted option means DoH.

## Transports

| Transport | Port | Hides names from the path | Notes |
|---|---|---|---|
| Plain DNS | 53, UDP and TCP | No | Can be read and altered by anyone on the path |
| DNS over TLS (DoT) | 853, TCP | Yes | Its own port, so easy for a network to block |
| DNS over HTTPS (DoH) | 443, TCP | Yes | Looks like web traffic |
| DoH over HTTP/3 | 443, UDP (QUIC) | Yes | Web traffic as browsers send it; a network can block UDP 443 without breaking the web, since browsers fall back to TCP |
| DNS over QUIC (DoQ) | 853, UDP | Yes | Newer; fewer resolvers and clients support it |

Inside the tunnel the path is already encrypted as far as the provider, so
the transport matters for two things: keeping names from the provider,
and protecting the leg from the provider's exit to the resolver.

On the Windows build tested: DoH and DoT are offered by the system's own
DNS settings; only DoH can be set per adapter through the call we use;
DoQ is not offered at all. A user who wants DoQ can run their own local
forwarder and point DNS at it: DNS on loopback is permitted, and the
forwarder's traffic goes through the tunnel.

**Our own resolver's order** (experiment 023; the owner asked
2026-12-02 whether to use UDP where it is not blocked, and about DoQ):

1. DoH over HTTP/3, then 2. DoH over HTTP/2 when UDP 443 is blocked.
   Both are Windows' own HTTP client (WinHTTP) and TLS: nothing added
   to the program. HTTP/3 worked through WinHTTP to all five resolvers
   tried, with a flag and nothing else (experiment 021, 2026-11-30). Its
   gains are QUIC's: one lost packet does not hold up the other
   questions on the connection (the reason RFC 9250 gives for DoQ), and
   one trip fewer to open a connection. Measured in the resolver
   (experiment 023, 2026-12-03): no quicker there, the network's noise
   being larger than the difference. **Not to be offered by default**:
   with UDP to port 443 shut, Windows fell back to HTTP/2 too late for
   any question (every name failed at the 2 s wait), and a firewall rule
   naming our program did not stop our own QUIC sockets, which matters
   for the kill switch. If it is ever offered, the falling back is ours
   to do.
3. Never plain DNS to a public resolver, not even where it is not
   blocked: every network on the way can read and change it, inside the
   tunnel too once past the provider's server. DNSSEC catches changes to
   signed names only, and hides nothing. On speed it buys little: on a
   connection kept open a DoH question costs one trip, as plain DNS does
   (Cloudflare 4-11 ms against 4-6, Quad9 2-3 against 3; experiment 021,
   2026-11-30). The difference is the first question after Windows has
   closed an idle connection (one to two minutes): 10 to 30 ms more to a
   near resolver.
4. Not DoT or DoQ: no quicker than DoH on the same transport once
   connected; port 853 is easy to block; and WinHTTP speaks neither, so
   each would bring its own TLS or QUIC code. DoQ was measured
   (experiment 026, 2026-12-03: hickory's client on quinn and rustls with
   ring):
   - The program was 914 KB (91%) larger.
   - It was no quicker than DoH/2 to Quad9, cold or warm.
   - Quad9's DoQ left a few streams in a hundred unanswered until they
     were asked again on a second stream.
   - Of four resolvers tried, AdGuard and Quad9 answered DoQ; Cloudflare
     and dns.sb did not, at the addresses tried.
   - **Under loss** (experiment 026, 2026-12-04: one resolver, about
     50 ms added to the round trip, through relays in WSL):
     - In bursts of 40 new names, DoH/3 and DoQ finished about one round
       trip sooner than DoH/2 even with no loss.
     - DoH/2 fell further behind as loss grew (at 5%: 60 ms slower in
       the middle, 140 ms at nine in ten), while DoH/3 stayed flat.
     - One question at a time, the three were alike below 3% loss.
     - DoQ's gain over DoH/3 there was small. DoH/3 costs no code, but
       still has the two faults named in point 2.

Port 443 cannot be blocked without breaking the web, but the well-known
resolvers' addresses can be, and some networks do. Inside the tunnel the
local network sees only WireGuard; outside it, a list that includes
less known resolvers helps.

Encrypted DNS started by other programs (a browser's own DoH, for
example) is ordinary traffic to our rules: inside the tunnel when it is
up, blocked when it is down. We do not try to block or redirect it.

## DNSSEC

DNSSEC and encrypted transports solve different problems.

| | Protects | Does not protect |
|---|---|---|
| Encrypted transport | The hop from this machine to the resolver: nobody on the path reads or alters it | Against a resolver that lies |
| DNSSEC | The answer itself, for signed zones: a forged answer fails validation | Privacy; unsigned zones |

- Validation is normally done by the resolver. Windows does not validate
  by itself (**unverified** in detail), so DNSSEC is a property of the
  resolver the user picks, and it only reaches this machine intact over an
  encrypted transport.
- **Nord's resolvers did not validate** when probed (`experiments/012`).
  Quad9 and Cloudflare did.
- smuga can test any configured resolver the same way and show the
  result. It cannot enforce validation without running a validator, which
  is out of scope.

So "defence in depth" in practice is: a separate resolver that validates,
reached over an encrypted transport, through the tunnel.

## Suggested resolvers

None is listed until each claim about it is checked. Candidates, from
memory: Quad9, Cloudflare, Mullvad DNS, AdGuard DNS, NextDNS. A custom
entry is always allowed. Each listing states who runs it, whether it
filters, whether it validates DNSSEC, and which transports it offers.

Nord's own resolvers offer TLS on ports 853 and 443 under the name
`dns1.nordvpn.com` (`experiments/012`), so "VPN's resolver, encrypted" may
also be possible. It would protect the hop but not hide names from Nord.

## Tailscale

- A tailnet that only resolves its own names (as the owner's does) needs
  nothing from us.
- A tailnet that sets resolvers for everything sends every query through
  Tailscale's service. Whether those leave outside the tunnel is an
  [open question](../open-questions.md).

## Open points

- Windows keeps per-adapter encrypted-DNS settings in the registry after
  the adapter is removed (`experiments/014`). The service must delete
  them on disconnect and on start, and the uninstaller must too.

- The gap between tunnel up and kill switch on: the product engages the
  kill switch first.
- IPv6 resolvers.
