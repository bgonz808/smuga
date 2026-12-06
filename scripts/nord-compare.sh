#!/usr/bin/env bash
# Nord's Windows app beside ours, in numbers, as of now. So that what is
# said of its size or age is a dated measurement and not a memory.
#
#   scripts/nord-compare.sh           print today's numbers
#   scripts/nord-compare.sh record    and add them to docs/dev/nord-compare.md
#   scripts/nord-compare.sh version   Nord's newest version only (updates.sh
#                                     asks, to tell when the record is stale)
#
# Nord's side:
#   - the newest version, its release date, its installer's address and
#     SHA-256, from winget's manifest (microsoft/winget-pkgs on GitHub,
#     read with git: no API, no token);
#   - the installer's length, as Nord's server states it. The installer
#     is asked about, not downloaded.
# Ours: the programs `scripts/build.sh winhttp` left in built/winhttp.
#
# Not measured here: the files inside Nord's installer (it is Inno Setup
# 6.3.0, which innoextract 1.9 cannot read; see docs/dev/nord-compare.md).
# An installer is compressed and our programs are not, so the comparison
# as it stands flatters Nord.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
record="$repo/docs/dev/nord-compare.md"
package=manifests/n/NordSecurity/NordVPN
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Only as much of winget's repository as names this one package: the
# newest commit, and the folders on the way down, fetched as asked for.
git clone --quiet --depth 1 --filter=tree:0 --no-checkout https://github.com/microsoft/winget-pkgs.git "$work/winget"
version="$(git -C "$work/winget" ls-tree --name-only HEAD "$package/" | sed 's|.*/||' | grep -E '^[0-9]+(\.[0-9]+)+$' | sort -V | tail -1)"
[ -n "$version" ] || { echo "nord-compare: no version of NordVPN found in winget's manifests" >&2; exit 1; }
if [ "${1:-}" = version ]; then
    echo "$version"
    exit 0
fi

manifest="$(git -C "$work/winget" show "HEAD:$package/$version/NordSecurity.NordVPN.installer.yaml" | tr -d '\r')"
field() { printf '%s\n' "$manifest" | sed -n "s/^ *$1: *//p" | head -1 | tr -d "'\""; }
url="$(field InstallerUrl)"
sha="$(field InstallerSha256 | tr 'A-F' 'a-f')"
released="$(field ReleaseDate)"
# The address is what a file on GitHub says. Asked only if it is Nord's.
case "$url" in
https://downloads.nordcdn.com/*) ;;
*) echo "nord-compare: the installer's address is not on Nord's download server" >&2; exit 1 ;;
esac
bytes="$(curl --fail --silent --show-error --head --location --proto '=https' --tlsv1.2 "$url" | tr -d '\r' | awk 'tolower($1) == "content-length:" { n = $2 } END { print n }')"
[ -n "$bytes" ] || { echo "nord-compare: Nord's server did not say how long the installer is" >&2; exit 1; }

ours="$repo/built/winhttp"
programs=0
for exe in smuga-service.exe smuga-tray.exe smuga.exe smuga-setup.exe; do
    [ -f "$ours/$exe" ] || { echo "nord-compare: $ours/$exe is not there (scripts/build.sh winhttp)" >&2; exit 1; }
    programs=$((programs + $(stat -c %s "$ours/$exe")))
done
driver="$(stat -c %s "$ours/wireguard.dll")"
commit="$(git -C "$repo" rev-parse --short HEAD)"
today="$(date -u +%F)"
mb() { awk -v b="$1" 'BEGIN { printf "%.1f", b / 1048576 }'; }

echo "NordVPN $version (released ${released:-unknown}): installer $bytes bytes ($(mb "$bytes") MB), SHA-256 $sha"
echo "smuga at $commit: four programs $programs bytes ($(mb "$programs") MB); with wireguard.dll $((programs + driver)) bytes ($(mb $((programs + driver))) MB)"
echo "Nord's installer is $(awk -v a="$bytes" -v b="$((programs + driver))" 'BEGIN { printf "%.0f", a / b }') times what we install"

if [ "${1:-}" = record ]; then
    echo "| $today | $version | ${released:-unknown} | $bytes | \`${sha:0:16}\` | $programs | $((programs + driver)) | \`$commit\` |" >>"$record"
    echo "added to ${record#"$repo"/}"
fi
