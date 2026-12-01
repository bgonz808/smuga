#!/usr/bin/env bash
# Ask both builds of the resolver (experiment 023's with ring, this
# experiment's with Windows' cryptography) about zones kept for the
# purpose, one for each way of signing, properly signed and
# deliberately broken, and say where the two builds differ.
#
#   ./build.sh && (cd ../023-own-resolver && ./build.sh) && scripts/algorithms.sh
#
# The names are SURF's and NLnet Labs' "root canary" test zones:
# d<digest of the DS record>a<algorithm>n<1 for NSEC, 3 for NSEC3>,
# and the same under "bogus." with a signature that does not fit.
# Algorithms: 5 and 7 RSA/SHA-1, 8 RSA/SHA-256, 10 RSA/SHA-512,
# 13 ECDSA P-256, 14 ECDSA P-384, 15 Ed25519, 16 Ed448 (which neither
# build can check, so both must call it unsigned, not wrong).
#
# The questions go to the three resolvers over HTTPS, as every question
# of the resolver's does. Nothing here learns or prints an address.
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
with_ring="$here/../023-own-resolver/built/validate/resolvelab.exe"
with_windows="$here/built/native/resolvelab.exe"
verdict() {
    timeout 40 "$1" ask cloudflare,quad9,dnssb "$2.rootcanary.net" A check 2>&1 |
        sed -n 's/^first: checked here: \([A-Za-z]*\).*/\1/p'
}
differing=0
printf '%-16s %-10s %-10s\n' zone "with ring" "with Windows"
for zone in d2a8n1 d2a10n1 d2a13n1 d2a14n1 d2a15n1 d2a13n3 d2a8n3 d4a13n1 d1a8n1 d2a5n1 d2a7n3 d2a16n1 \
    bogus.d2a8n1 bogus.d2a10n1 bogus.d2a13n1 bogus.d2a14n1 bogus.d2a15n1 bogus.d2a5n1; do
    a="$(verdict "$with_ring" "$zone")"
    b="$(verdict "$with_windows" "$zone")"
    note=""
    if [ "$a" != "$b" ] || [ -z "$a" ]; then
        note="DIFFERENT"
        differing=$((differing + 1))
    fi
    printf '%-16s %-10s %-10s %s\n' "$zone" "${a:-none}" "${b:-none}" "$note"
done
echo "differing: $differing"
exit "$differing"
