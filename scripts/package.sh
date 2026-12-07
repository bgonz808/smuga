#!/usr/bin/env bash
# The product as an MSIX package, not yet signed.
#
#   SMUGA_PUBLISHER='CN=...' scripts/package.sh
#       built/package/smuga-<version>.msix, from built/winhttp
#       (scripts/build.sh winhttp) and crates/package/AppxManifest.xml
#   scripts/package.sh version
#       only say the version that package would have
#
# Nothing is compiled here, and nothing is signed. In the package: the
# service, the tray, the command-line program and wireguard.dll from
# built/winhttp, byte for byte; the manifest; three plain pictures a
# package must have.
#
# SMUGA_PUBLISHER is the subject of the certificate the package will be
# signed with, letter for letter: Windows refuses a package whose
# manifest names another. It is asked for and has no default, so that
# no name is written in this repository. SMUGA_PUBLISHER_NAME is the
# name shown beside the package in Windows' list of apps (default:
# smuga).
#
# The version
#
# Four numbers, as a package must have. The first three are the last
# release's, from its tag (v1.2.3). The fourth is how many commits the
# programs' own commit is after that tag: nobody sets it, the same
# commit always gives the same version, and a later commit a higher
# one, which is what Windows asks before it puts one package over
# another. A tagged commit itself is x.y.z.0. Before any tag: 0.0.0 and
# the count of all commits.
#
# It is the version of the commit the programs were built from (their
# record in built/winhttp says which), not of whatever is checked out
# now.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
from="$repo/built/winhttp"
out="$repo/built/package"
python="$(command -v python || command -v python3)"
programs=(smuga-service.exe smuga-tray.exe smuga.exe wireguard.dll)

fail() {
    echo "package.sh: $*" >&2
    exit 1
}

# The commit the programs in built/winhttp were built from: their
# record's name ends in /vex/<commit>/<which build>.
built_from() {
    [ -f "$from/smuga.openvex.json" ] || fail "built/winhttp is not there, or has no record of its commit (scripts/build.sh winhttp)"
    "$python" -I -c "import json,sys; print(json.load(open(sys.argv[1]))['@id'].rsplit('/vex/',1)[-1].split('/')[0])" "$(cygpath -w "$from/smuga.openvex.json" 2>/dev/null || echo "$from/smuga.openvex.json")"
}

# The version of a commit, as above.
version_of() {
    local commit="$1" described base count part
    [ "$(git -C "$repo" rev-parse --is-shallow-repository)" = false ] || fail "this copy of the repository is shallow: the version counts commits, and cannot here"
    git -C "$repo" cat-file -e "$commit^{commit}" 2>/dev/null || fail "the commit the programs were built from ($commit) is not in this repository"
    if described="$(git -C "$repo" describe --tags --long --match 'v[0-9]*.[0-9]*.[0-9]*' "$commit" 2>/dev/null)"; then
        described="${described%-g*}"
        count="${described##*-}"
        base="${described%-*}"
        base="${base#v}"
    else
        base="0.0.0"
        count="$(git -C "$repo" rev-list --count "$commit")"
    fi
    [[ "$base" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "the last release's tag is not three plain numbers: v$base"
    for part in "${BASH_REMATCH[@]:1}" "$count"; do
        [ "$part" -le 65535 ] || fail "a part of the version ($part) is more than a package's version can hold (65535)"
    done
    echo "$base.$count"
}

commit="$(built_from)"
version="$(version_of "$commit")"
if [ "${1:-}" = version ]; then
    echo "$version"
    exit 0
fi
[ $# -eq 0 ] || fail "usage: SMUGA_PUBLISHER='CN=...' scripts/package.sh | scripts/package.sh version"
[ -n "${SMUGA_PUBLISHER:-}" ] || fail "SMUGA_PUBLISHER is not set: the subject of the certificate the package will be signed with, letter for letter"

kit="$(find "/c/Program Files (x86)/Windows Kits/10/bin" -maxdepth 3 -path '*/x64/makeappx.exe' 2>/dev/null | sort -V | awk 'END { print }')"
[ -n "$kit" ] || fail "makeappx.exe (the Windows SDK) is not on this computer"
for file in "${programs[@]}"; do
    [ -f "$from/$file" ] || fail "built/winhttp/$file is not there (scripts/build.sh winhttp)"
done

stage="$out/stage"
rm -rf "$out"
mkdir -p "$stage/images"
for file in "${programs[@]}"; do
    cp "$from/$file" "$stage/"
done

# The manifest, with its three values. They go into XML, so what XML
# reads as its own is written the long way.
SMUGA_VERSION="$version" SMUGA_PUBLISHER_NAME="${SMUGA_PUBLISHER_NAME:-smuga}" "$python" -I -B - \
    "$(cygpath -w "$repo/crates/package/AppxManifest.xml")" "$(cygpath -w "$stage/AppxManifest.xml")" "$(cygpath -w "$stage/images")" <<'EOF'
import os, struct, sys, zlib
from xml.sax.saxutils import escape

template, manifest, images = sys.argv[1:4]
text = open(template, encoding="utf-8").read()
values = {
    "@VERSION@": os.environ["SMUGA_VERSION"],
    "@PUBLISHER@": escape(os.environ["SMUGA_PUBLISHER"], {'"': "&quot;"}),
    "@PUBLISHER_NAME@": escape(os.environ["SMUGA_PUBLISHER_NAME"]),
}
for name, value in values.items():
    if text.count(name) != 1:
        sys.exit(f"package.sh: the manifest has {name} {text.count(name)} times, not once")
    text = text.replace(name, value)
open(manifest, "w", encoding="utf-8", newline="\n").write(text)

# A package must have its pictures: squares of one colour, until there
# are pictures of our own.
def png(path, side):
    row = bytes([0]) + bytes((40, 60, 90, 255)) * side
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    with open(path, "wb") as file:
        file.write(bytes([137, 80, 78, 71, 13, 10, 26, 10]) + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(row * side, 9)) + chunk(b"IEND", b""))
for side in (44, 50, 150):
    png(os.path.join(images, f"logo{side}.png"), side)
EOF

package="$out/smuga-$version.msix"
"$kit" pack //d "$(cygpath -w "$stage")" //p "$(cygpath -w "$package")" //o >"$out/makeappx.log" 2>&1 || {
    awk 'NR <= 40' "$out/makeappx.log" >&2
    fail "makeappx did not make the package"
}

printf '%9d  %s  %s\n' "$(stat -c %s "$package")" "$(sha256sum "$package" | cut -c1-64)" "built/package/$(basename "$package")"
echo "version $version: the programs of $commit; not signed"
echo "in it: $(cd "$stage" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | tr '\n' ' ')"
