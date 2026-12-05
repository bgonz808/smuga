# 0009: DNS is the user's choice, kept inside the tunnel, with no resolver of our own

Status: Superseded by 0013 (2026-12-04): the owner accepted a resolver of our own
Date: 2026-11-24

## Context

The provider's resolver sees every name a user looks up, on top of the
traffic the provider already carries. The owner asked for a way not to
use it: "consider maybe we distrust parts of the VPN, or defense in
depth". Probing showed the provider's resolvers do not validate DNSSEC
(`experiments/012`). `experiments/011` showed DNS can be confined to
chosen resolvers through the tunnel.

## Decision

- The default is the provider's resolvers, through the tunnel.
- The user may instead choose a separate resolver, encrypted or plain,
  still through the tunnel; or leave DNS alone.
- A resolver on the local network is a named exception that needs
  elevation, as decision 0008 requires for anything that weakens a
  protection.
- smuga does not run a resolver, forwarder or validator. Encrypted DNS
  uses what Windows provides, or is not offered.
- smuga does not block or redirect encrypted DNS started by other
  programs.
- smuga reports whether a configured resolver validates DNSSEC; it does
  not enforce it.

Details: [DNS design](../design/dns.md).

## Consequences

- The firewall permits follow the chosen resolvers, each tied to the
  tunnel adapter.
- The provider's DNS-based features do not apply to a user who picks
  another resolver.
- The encrypted choice is DNS over HTTPS, which `experiments/014` showed
  can be enabled for the tunnel adapter. Its settings persist in the
  registry and must be cleaned up.
- Any list of suggested resolvers must be checked and kept current, since
  listing one is vouching for it.
