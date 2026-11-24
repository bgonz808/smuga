# 012: what do Nord's resolvers do?

Status: probed on 2026-11-24, from outside the VPN. Partial.

## Question

`nordvpnlite` hard-codes two resolvers, `103.86.96.100` and
`103.86.99.100`. Do they validate DNSSEC, do they offer encrypted
transports, and who is behind them?

## Inputs

- Home network, no VPN connected, Git Bash with `nslookup`, `openssl` and
  `curl` (built without HTTP/2).

## Method

```bash
r=103.86.96.100   # and 103.86.99.100
nslookup dnssec-failed.org $r      # a zone signed wrongly on purpose
nslookup -type=txt o-o.myaddr.l.google.com $r   # shows who asks upstream
for p in 53 853 443; do timeout 4 bash -c "echo > /dev/tcp/$r/$p"; done
echo | openssl s_client -connect $r:853 | openssl x509 -noout -subject -issuer -enddate
curl --resolve dns1.nordvpn.com:443:$r "https://dns1.nordvpn.com/dns-query?dns=..."
```

The same DNSSEC query was sent to `9.9.9.9` and `1.1.1.1` for comparison.

## Result

| Question | Finding |
|---|---|
| DNSSEC validation | **Not validating.** `103.86.99.100` returned an address for `dnssec-failed.org`; `103.86.96.100` returned the name after a timeout. Quad9 and Cloudflare refused it, as validating resolvers do |
| Plain DNS over TCP | Port 53 open on both |
| DNS over TLS | Port 853 open on both; `103.86.96.100` presents a Sectigo certificate for `dns1.nordvpn.com`, valid to 2027-04-02. No query was completed over it |
| DNS over HTTPS | Port 443 open on both, same certificate. The server replied that it "implements RFC 8484" and requires HTTP/2. No query was completed: this `curl` has no HTTP/2 |
| Reachable without the VPN | Yes, for plain queries |
| Who queries upstream | Queries reach authoritative servers from `89.222.99.84` (AS212238) and `2a13:240:8888::100`. The resolver addresses themselves are in AS136787. Who those networks belong to was not looked up |
| Software | A `version.bind` query got no answer |

## Caveats

- One moment, one location, outside the VPN. Behaviour for VPN customers
  inside the tunnel may differ.
- One DNSSEC test zone. A resolver that fails this test does not
  validate; passing it would not prove full validation.
- The certificate on `103.86.99.100` was not read.
- DNS over QUIC was not probed.
- What Nord's official Windows app does with DNS (which resolvers it
  sets, and how) has not been examined.
