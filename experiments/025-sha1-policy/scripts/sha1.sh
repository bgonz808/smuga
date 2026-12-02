#!/usr/bin/env bash
# The same names judged both ways: with signatures made with SHA-1
# counting for nothing (RFC 9905, and this build's way unless told
# otherwise) and with them counting (hickory's way as published).
#
#   ./build.sh && scripts/sha1.sh
#
# The names are SURF's and NLnet Labs' "root canary" zones: algorithm 5
# is RSA/SHA-1, 7 the same with hashed proofs, 8 RSA/SHA-256 (not
# touched by any of this: there to show so). "bogus." is the same zone
# with a signature that does not fit. d1a8n1 is a zone signed with
# SHA-256 whose parent names its key by a SHA-1 digest: that use of
# SHA-1 the RFC leaves standing, and so does this.
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
exe="$here/built/sha1/resolvelab.exe"
verdict() {
    env "$@" "$exe" ask cloudflare,quad9,dnssb "$name.rootcanary.net" A check 2>&1 | grep '^first: checked here: ' | cut -d' ' -f4
}
echo "name | SHA-1 counts for nothing (RFC 9905) | SHA-1 counts (as hickory is published)"
for name in d2a5n1 d2a7n3 bogus.d2a5n1 bogus.d2a7n3 d1a8n1 d2a8n1 bogus.d2a8n1 d2a13n1; do
    echo "$name | $(verdict RESOLVELAB_NOTHING=1) | $(verdict RESOLVELAB_TRUST_SHA1=1)"
done
