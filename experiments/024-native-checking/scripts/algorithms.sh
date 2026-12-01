#!/usr/bin/env bash
# Ask both builds of the resolver (experiment 023's with ring, this
# experiment's with Windows' cryptography) about zones kept for the
# purpose, one for each way of signing and one for each way of being
# broken, and say where the two builds differ.
#
#   ./build.sh && (cd ../023-own-resolver && ./build.sh) && scripts/algorithms.sh
#
# The first names are SURF's and NLnet Labs' "root canary" test zones:
# d<digest of the DS record>a<algorithm>n<1 for NSEC, 3 for NSEC3>,
# and the same under "bogus." with a signature that does not fit.
# Algorithms: 5 and 7 RSA/SHA-1, 8 RSA/SHA-256, 10 RSA/SHA-512,
# 13 ECDSA P-256, 14 ECDSA P-384, 15 Ed25519, 16 Ed448 (which neither
# build can check, so both must call it unsigned, not wrong). Then the
# zones of extended-dns-errors.com, each broken in one named way.
#
# What this compares is the two builds. It does not say what the right
# verdict is: read the table for that.
#
# The questions go to the three resolvers over HTTPS, as every question
# of the resolver's does. Nothing here learns or prints an address.
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
with_ring="$here/../023-own-resolver/built/validate/resolvelab.exe"
with_windows="$here/built/native/resolvelab.exe"
verdict() {
    timeout 40 "$1" ask cloudflare,quad9,dnssb "$2" A check 2>&1 |
        grep '^first: checked here: ' | cut -d' ' -f4
}
differing=0
asked=0
both() {
    local a b note=""
    a="$(verdict "$with_ring" "$1")"
    b="$(verdict "$with_windows" "$1")"
    asked=$((asked + 1))
    if [ "$a" != "$b" ] || [ -z "$a" ]; then
        note="DIFFERENT"
        differing=$((differing + 1))
    fi
    echo "$1 | ${a:-none} | ${b:-none} | $note"
}
echo "name | with ring | with Windows |"
for zone in d2a8n1 d2a10n1 d2a13n1 d2a14n1 d2a15n1 d2a13n3 d2a8n3 d4a13n1 d1a8n1 d2a5n1 d2a7n3 d2a16n1 \
    bogus.d2a8n1 bogus.d2a10n1 bogus.d2a13n1 bogus.d2a14n1 bogus.d2a15n1 bogus.d2a5n1; do
    both "$zone.rootcanary.net"
done

# Zones each broken in one way: a wrong or missing key, a DS record
# that fits nothing, signatures out of date or not yet in date,
# algorithms nobody checks any more.
for zone in valid unsigned no-ds ds-bad-tag ds-bad-key-algo ds-unassigned-key-algo ds-bogus-digest-value \
    rrsig-exp-all rrsig-exp-a rrsig-not-yet-all rrsig-not-yet-a no-zsk bad-zsk no-ksk bad-ksk \
    ed448 dsa rsamd5 bad-nsec3-hash bad-nsec3-next bad-nsec3-rrsig nsec3-iter-1 nsec3-iter-200; do
    both "$zone.extended-dns-errors.com"
done

# And a name that is not there, under the zones whose proof that a
# name is not there is what is broken (asking for a name that is there
# never touches that proof).
for zone in valid bad-nsec3-hash bad-nsec3-next bad-nsec3-rrsig bad-nsec3param-salt no-nsec3param-nsec3 \
    nsec3-iter-1 nsec3-iter-200; do
    both "zz9-nope.$zone.extended-dns-errors.com"
done
echo "asked: $asked, differing: $differing"
exit "$differing"
