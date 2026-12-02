# 025: signatures made with SHA-1, counted or not, as a setting

Status: built and run on 2026-12-01, on the development machine.
Nothing here touches an adapter, a route or a firewall rule, and
nothing here is in smuga.

## Question

RFC 9905 retires SHA-1 from DNSSEC. In its own words: whoever runs a
validator "MUST treat DNSSEC signing algorithms RSASHA1 and
RSASHA1-NSEC3-SHA1 as unsupported, rendering responses insecure if
they cannot be validated by other supported signing algorithms", while
the code "MUST continue to support validation using these
algorithms". hickory 0.26.4 counts both as supported, at build time,
so experiments 023 and 024 call such a zone "signed" when its
signatures hold and refuse it when they do not.

The owner (2026-12-01): "yes let's test this and also see the impact of
one way vs the other? Is it worth being a security policy/tunable?"
and, of what it would cost to carry: "we have rule based patching so
probably easy maintenance burden".

## What was built

One rule (`rules.toml`, 25 lines of Rust) on one function of
hickory-proto, `Algorithm::is_supported`. For the two SHA-1 algorithms
the answer is now a setting read when it is asked, off unless switched
on; for every other algorithm it is as it was. Everything hickory does
with an unsupported algorithm follows from that one answer: a parent's
DS record naming such a key is passed over, a zone with no other kind
of key is unsigned, a key of that kind is not used.

`scripts/vendor.py` (at the root of the repository; this experiment's
own until 2026-12-02, when experiment 023 needed the same for
hickory-net) unpacks hickory-proto from the crate file in cargo's own
cache, holds it to the SHA-256 the lock files record, applies the
rule (its text must occur exactly once, or nothing is written) and
puts the result in `third_party/`, afresh each time. `harness/` is
experiment 024's manifest with that folder named in `[patch]`. The
resolver's own source (experiment 023's) gained four lines: with the
feature `patched-hickory`, it sets the switch from
`RESOLVELAB_TRUST_SHA1`.

Cost in the program: 512 bytes (629,760 against 629,248). The lab's 64
tests pass over it.

## The two ways, on real zones

`scripts/sha1.sh`, on the "root canary" test zones:

| Zone | SHA-1 counts for nothing (RFC 9905) | SHA-1 counts (hickory as published) |
|---|---|---|
| Signed with RSA/SHA-1 (algorithm 5) | Unsigned | Signed |
| The same with hashed proofs (algorithm 7) | Unsigned | Signed |
| Algorithm 5, signature that does not fit | Unsigned | Wrong |
| Algorithm 7, signature that does not fit | Unsigned | Wrong |
| Signed with SHA-256, its key named by the parent with a SHA-1 digest | Signed | Signed |
| Signed with RSA/SHA-256 (not touched by this) | Signed | Signed |
| The same, signature that does not fit | Wrong | Wrong |
| Signed with ECDSA P-256 | Signed | Signed |

The fifth row is the use of SHA-1 that the RFC leaves standing (a
digest in a DS record: "Use for DNSSEC Validation: RECOMMENDED"), and
it is left standing here.

## What each way means for whoever uses the resolver

For a zone signed only with SHA-1:

| | The RFC's way | hickory's way |
|---|---|---|
| Its answers | Passed on | Passed on if the signatures hold |
| Said to be checked ("authentic data") | Never | When they hold |
| Somebody on the way changes an answer | **Not noticed**: the zone is as good as unsigned | Noticed and refused, unless they can forge an RSA/SHA-1 signature |
| The zone's own signatures are broken or out of date | It resolves | It does not resolve |

The RFC's way is the more honest about what SHA-1 is worth and the
less protective today. Nobody is known to be able to forge such a
signature at will: what is practical against SHA-1 is making two
messages with the same digest, which needs the zone's owner to sign
something the attacker shaped. So "counts" still stops the ordinary
attacker, and "counts for nothing" stops nobody. What the RFC buys is
that such zones go on working as the libraries that compute SHA-1
signatures are withdrawn (a validator that can no longer check them
would otherwise call them all forged), that nothing weak is vouched
for, and pressure on the zones' owners to move.

How many zones this touches was not measured: it needs a list of
names in use, and none is at hand.

## Is it worth a setting

Yes, and there is a third position worth having beside the two:

1. **As the RFC says** (the default here): unsigned.
2. **As before**: checked, vouched for, refused when wrong.
3. **Checked but not vouched for**: the signatures are still checked
   and a wrong one still refused, but an answer that holds is passed
   on without "authentic data". The protection of 2 without its claim.
   Against the RFC in one respect: a SHA-1 zone with broken signatures
   does not resolve. Not built: it needs the resolver to know that a
   chain rested on SHA-1, which hickory's verdict does not say.

## What carrying a changed hickory costs

- hickory-proto is no longer byte for byte the crate as published
  (experiment 024 kept it so). It is the crate, checked against its
  recorded hash, plus rules in a file of ours that can be read in a
  minute.
- A new version of hickory means running `scripts/vendor.py rules.toml check`: if the
  function has changed, the rule stops fitting and says so, and
  nothing is built on a guess.
- Advisories against hickory-proto still apply to it and are still
  found by name and version. `cargo vet` would need telling that this
  copy is the audited crate plus these rules.
- If hickory takes this up itself (a setting for which algorithms are
  supported), the rule goes.

## Running it

```
./build.sh            unpack and patch, build built/sha1/resolvelab.exe
./build.sh test       unpack and patch, then 023's tests over it
scripts/sha1.sh       the table above
```

## 2026-12-02: hickory-net patched as well

This build now also takes hickory-net with experiment 023's rules (a
denial through an alias, an alias with no proof, opt-out; see 023's
README, "where we and the public resolvers disagree"), so that what is
measured here differs from 023 in the SHA-1 setting alone.

