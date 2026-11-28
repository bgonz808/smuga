#!/usr/bin/env bash
# Put wireguard.dll where build.sh looks for it, if it is not there.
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
dll="$repo/third_party/nord-bins/wireguard.dll"
[ -f "$dll" ] && exit 0
version=0.10.1
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    -o "$work/wireguard-nt.zip" "https://download.wireguard.com/wireguard-nt/wireguard-nt-$version.zip"
echo "wireguard-nt-$version.zip SHA-256: $(sha256sum "$work/wireguard-nt.zip" | cut -d' ' -f1)"
unzip -q -j "$work/wireguard-nt.zip" "wireguard-nt/bin/amd64/wireguard.dll" -d "$work"
mkdir -p "$(dirname "$dll")"
cp "$work/wireguard.dll" "$dll"
echo "wireguard.dll fetched"
