# 014: can Windows' own encrypted DNS be switched on for the tunnel adapter?

Status: harness built; **not yet run**.

## Question

[Decision 0009](../../docs/dev/decisions/0009-dns-choices.md) offers a
separate, encrypted resolver only if Windows can do the encryption, since
smuga runs no resolver. Can our process set a resolver on the tunnel
adapter and make Windows reach it over DNS over HTTPS, with no fallback
to plain DNS?

## Groundwork (2026-11-24, no elevation)

| Question | Finding |
|---|---|
| Does this Windows build do encrypted DNS? | Yes. `netsh dns add encryption` accepts a DoH template and a DoT host. No DNS over QUIC option |
| Is there a programmatic route per adapter? | For DoH, yes: `SetInterfaceDnsSettings` with a version 3 settings block and a `DNS_DOH_SERVER_SETTINGS` entry. The bindings we use (`windows-sys` 0.61) have no DoT equivalent |
| Which resolvers does Windows already know? | Quad9, Google and Cloudflare, each with its DoH template (`Get-DnsClientDohServerAddress`) |

## Inputs

- As `experiments/011-full-tunnel-dns`, whose harness this extends.
- Resolver under test: Quad9, `9.9.9.9`, template
  `https://dns.quad9.net/dns-query`.

## Method

The tunnel carries all traffic. The kill switch blocks port 53 to every
resolver, including the one under test. Then:

| Variant | Resolver set as | Expected with port 53 blocked |
|---|---|---|
| `doh` | DNS over HTTPS only | Names still resolve: the queries cannot be plain DNS |
| `plain` (control) | Plain DNS | Names stop resolving: shows the test can tell the two apart |

Also probed: a direct plain query to the resolver (must fail once the
kill switch is on), and a zone signed wrongly on purpose
(`dnssec-failed.org`), which Quad9 should refuse. The DNS cache is flushed
before every probe round.

```bash
PEER=100.x.y.z:22 experiments/014-encrypted-dns/scripts/run.sh
```

## Caveats

- Nothing is captured on the wire. "Names resolve with port 53 blocked"
  shows the queries are not plain DNS; that they are DoH is inferred from
  the setting.
- One resolver, one transport. DoT is not tested.
- Before the kill switch is on, Windows may also use the local network's
  resolver.
