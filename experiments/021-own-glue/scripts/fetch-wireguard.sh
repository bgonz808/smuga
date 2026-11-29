#!/usr/bin/env bash
# Put WireGuard-NT's archive where build.sh looks for it, if it is not
# there (build.sh takes the x64 wireguard.dll out of it).
# third_party/ is never committed, so a fresh checkout has to fetch it:
# from WireGuard's own download site, the x64 library out of the
# wireguard-nt release.
#
# Nothing here decides whether the file is the right one. build.sh does:
# it refuses any file whose SHA-256 is not the one in
# harness/service/src/verify.rs, and any without a valid signature by
# WireGuard LLC. A wrong or tampered download fails the build.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
version=1.1
zip="$repo/third_party/wireguard-nt-upstream/wireguard-nt-$version.zip"
[ -f "$zip" ] && exit 0
mkdir -p "$(dirname "$zip")"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    -o "$zip.part" "https://download.wireguard.com/wireguard-nt/wireguard-nt-$version.zip"
mv "$zip.part" "$zip"
echo "wireguard-nt-$version.zip fetched, SHA-256: $(sha256sum "$zip" | cut -d' ' -f1)"
