#!/usr/bin/env bash
# Experiment 033: the test service, and the packages that carry it.
#
#   ./build.sh        built/msixlab.exe (version 1.0.0.0), the signed
#                     packages built/lab-1.0.0.0.msix and
#                     built/lab-1.0.1.0.msix, and built/lab.cer
#
# Two versions of the package, so that the second can arrive as an
# update of the first. They differ in the manifest's version and in the
# test service (which says its version); wireguard.dll and the pictures
# are the same in both.
#
# What goes into a package: the test service, WireGuard's own
# wireguard.dll (the one the product is built to accept, from
# built/winhttp), the manifest and three plain pictures a package must
# have.
#
# The certificate is made here by OpenSSL, for this test only: a key
# that exists as a file under built/ (which git ignores) and nowhere
# else. Nothing is put in any certificate store on this computer; the
# test machine is given the certificate (not the key) and forgets it
# when it is put back.
#
# The packages are for the test machine. They are not passed on to
# anyone.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="$here/built"
kit="$(find "/c/Program Files (x86)/Windows Kits/10/bin" -maxdepth 3 -path '*/x64/makeappx.exe' | sort -V | awk 'END { print }')"
[ -n "$kit" ] || { echo "build.sh: makeappx.exe (the Windows SDK) is not on this computer" >&2; exit 1; }
kit="$(dirname "$kit")"
dll="$repo/built/winhttp/wireguard.dll"
[ -f "$dll" ] || { echo "build.sh: $dll is not there (scripts/build.sh winhttp)" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$out"

# The subject is the manifest's Publisher, letter for letter. For code
# signing, not an authority, thirty days. (The subject starts with a
# slash, which this shell would otherwise take for a path and rewrite;
# so the paths are given to OpenSSL in Windows' own form.)
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -sha256 -days 30 -nodes -subj "/CN=smuga msix lab" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=codeSigning" \
    -keyout "$(cygpath -w "$out/lab-key.pem")" -out "$(cygpath -w "$out/lab-cert.pem")" 2>"$out/openssl.log" || { awk 'NR <= 20' "$out/openssl.log" >&2; exit 1; }
openssl pkcs12 -export -out "$out/lab.pfx" -inkey "$out/lab-key.pem" -in "$out/lab-cert.pem" -passout pass:lab
# The key is for the packages signed below and nothing else: however
# this script ends, it is destroyed, so that nothing more can ever be
# signed as this certificate. (Until 2026-12-09 it was left here.)
trap 'rm -f "$out/lab.pfx"' EXIT
openssl x509 -in "$out/lab-cert.pem" -outform DER -out "$out/lab.cer"
rm -f "$out/lab-key.pem" "$out/openssl.log"

for version in 1.0.0.0 1.0.1.0; do
    stage="$out/package-$version"
    mkdir -p "$stage/images"
    # The C runtime goes inside (a clean Windows has none to offer), as
    # in the product.
    (cd "$here/service" && LAB_VERSION="$version" rustc --edition 2021 -C opt-level=2 -C panic=abort -C target-feature=+crt-static -C link-arg=/DEPENDENTLOADFLAG:0x800 -C link-arg=-Brepro -o "$(cygpath -w "$stage/msixlab.exe")" main.rs)
    rm -f "$stage/msixlab.pdb"
    cp "$dll" "$stage/"
    sed "s/Version=\"1\.0\.0\.0\"/Version=\"$version\"/" "$here/package/AppxManifest.xml" >"$stage/AppxManifest.xml"
    grep -q "Identity Name=\"SmugaMsixLab\" Version=\"$version\"" "$stage/AppxManifest.xml" || { echo "build.sh: the manifest's version was not set to $version" >&2; exit 1; }
    # A package must have its pictures: squares of one colour will do.
    python -I -B - "$stage/images" <<'EOF'
import struct, sys, zlib
def png(path, side):
    row = b"\x00" + bytes((40, 60, 90, 255)) * side
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    with open(path, "wb") as file:
        file.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(row * side, 9)) + chunk(b"IEND", b""))
for side in (44, 50, 150):
    png(f"{sys.argv[1]}/logo{side}.png", side)
EOF
    "$kit/makeappx.exe" pack //d "$(cygpath -w "$stage")" //p "$(cygpath -w "$out/lab-$version.msix")" //o >"$out/makeappx-$version.log" 2>&1 || { awk 'NR <= 40' "$out/makeappx-$version.log" >&2; exit 1; }
    "$kit/signtool.exe" sign //fd SHA256 //f "$(cygpath -w "$out/lab.pfx")" //p lab "$(cygpath -w "$out/lab-$version.msix")" >"$out/signtool-$version.log" 2>&1 || { awk 'NR <= 40' "$out/signtool-$version.log" >&2; exit 1; }
done
cp "$out/package-1.0.0.0/msixlab.exe" "$out/msixlab.exe"

for file in msixlab.exe lab-1.0.0.0.msix lab-1.0.1.0.msix lab.cer; do
    printf '%9d  %s  %s\n' "$(stat -c %s "$out/$file")" "$(sha256sum "$out/$file" | cut -c1-64)" "$file"
done
echo "in each package: $(cd "$out/package-1.0.0.0" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | tr '\n' ' ')"
