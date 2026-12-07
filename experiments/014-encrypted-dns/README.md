# 014: can Windows' own encrypted DNS be switched on for the tunnel adapter?

Status: run on 2026-11-24. **Yes, for DNS over HTTPS.** The first run's
control was contaminated; the rerun, with the fix, passed both ways.

The code this ran with was an early form of the service (experiment
011's, extended), and is no longer kept here: what it showed went into
the product (`crates/shared/dns_https.rs`). It is in the history as it
stood, at commit `e9d06d4`; `git worktree add <folder> e9d06d4` brings
back the whole tree of that day. Where this page says `harness/` or
`scripts/`, it means that code.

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

## Result of the first run (2026-11-24)

Evidence: `out/first-run/`. The DoH variant ran first, then the control.

| Variant | Result | What happened |
|---|---|---|
| `doh` | PASS | With port 53 blocked to every resolver, names resolved at all three samples. The wrongly signed zone did not resolve. A direct plain query to the resolver was refused |
| `plain` (control) | FAIL | Names resolved here too, where they should not have |

**Why the control failed.** Windows stores per-adapter encrypted-DNS
settings in the registry, under
`Dnscache\InterfaceSpecificParameters\{adapter GUID}`, and keeps them
after the adapter is gone. `libtelio` gives its adapter the same GUID each
time. The DoH entry from the first variant was still there afterwards
(`DohTemplate https://dns.quad9.net/dns-query`, `DohFlags 0x2`), so the
control's adapter inherited it.

What this shows:

- **Our settings call works**: Windows recorded the DoH configuration for
  the tunnel adapter.
- **The settings outlive the adapter.** A product must remove them when
  it disconnects and check for leftovers when it starts, or a later
  choice of "plain" silently stays encrypted, and uninstalling leaves
  residue.
- Not yet shown: that names stop resolving when the resolver really is
  plain. Without that, "names resolve with port 53 blocked" is strong
  evidence of DoH, not proof.

Fix: the harness deletes that registry key when it creates the adapter
and when it drops it, and the control runs first.

## Result of the rerun (2026-11-24)

Evidence: `out/result-plain.txt`, `out/result-doh.txt`. Both PASS.

| Variant | With port 53 blocked to every resolver |
|---|---|
| `plain` (control) | Names did **not** resolve, at all three samples |
| `doh` | Names resolved, at all three samples |

- The only difference between the two is the DoH setting, so the queries
  in the `doh` variant were not plain DNS. Windows' encrypted DNS can be
  switched on for the tunnel adapter from our process.
- The wrongly signed zone was refused throughout the `doh` variant, as
  expected of Quad9.
- The harness reported and removed the entry left by the first run, and
  the key was absent after the block.
- Tailscale's resolver, a tailnet device and loopback were unaffected.

## Caveats

- Nothing is captured on the wire. "Names resolve with port 53 blocked"
  shows the queries are not plain DNS; that they are DoH is inferred from
  the setting.
- One resolver, one transport. DoT is not tested.
- Before the kill switch is on, Windows may also use the local network's
  resolver.
