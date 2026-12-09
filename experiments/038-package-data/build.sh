#!/usr/bin/env bash
# Experiment 038: the test service, its two packages, and the product's
# programs in a package once more (experiment 037's manifest), all
# signed with one certificate made for the test.
#
#   ./build.sh        built/datalab.exe, the signed packages
#                     built/datalab-1.0.0.0.msix, built/datalab-1.0.1.0.msix
#                     and built/product-1.0.0.0.msix, and built/lab.cer
#
# The two data-lab packages differ in the manifest's version and in the
# test service, which says its version in what it writes. The product's
# package holds the four programs and wireguard.dll from built/winhttp,
# byte for byte.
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
programs=(smuga-service.exe smuga-tray.exe smuga.exe smuga-setup.exe wireguard.dll)
for file in "${programs[@]}"; do
    [ -f "$repo/built/winhttp/$file" ] || { echo "build.sh: built/winhttp/$file is not there (scripts/build.sh winhttp)" >&2; exit 1; }
done

rm -rf "$out"
mkdir -p "$out"

# The subject is the manifests' Publisher, letter for letter. For code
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

# A package must have its pictures: squares of one colour will do.
pictures() {
    mkdir -p "$1/images"
    python -I -B - "$1/images" <<'EOF'
import struct, sys, zlib
def png(path, side):
    row = bytes([0]) + bytes((40, 60, 90, 255)) * side
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    with open(path, "wb") as file:
        file.write(bytes([137, 80, 78, 71, 13, 10, 26, 10]) + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(row * side, 9)) + chunk(b"IEND", b""))
for side in (44, 50, 150):
    png(f"{sys.argv[1]}/logo{side}.png", side)
EOF
}
# Pack a staged folder and sign the package.
pack() {
    "$kit/makeappx.exe" pack //d "$(cygpath -w "$1")" //p "$(cygpath -w "$2")" //o >"$2.makeappx.log" 2>&1 || { awk 'NR <= 40' "$2.makeappx.log" >&2; exit 1; }
    "$kit/signtool.exe" sign //fd SHA256 //f "$(cygpath -w "$out/lab.pfx")" //p lab "$(cygpath -w "$2")" >"$2.signtool.log" 2>&1 || { awk 'NR <= 40' "$2.signtool.log" >&2; exit 1; }
    rm -f "$2.makeappx.log" "$2.signtool.log"
}

for version in 1.0.0.0 1.0.1.0; do
    stage="$out/datalab-$version"
    pictures "$stage"
    # The C runtime goes inside (a clean Windows has none to offer), as
    # in the product.
    (cd "$here/service" && LAB_VERSION="$version" rustc --edition 2021 -C opt-level=2 -C panic=abort -C target-feature=+crt-static -C link-arg=/DEPENDENTLOADFLAG:0x800 -C link-arg=-Brepro -o "$(cygpath -w "$stage/datalab.exe")" main.rs)
    rm -f "$stage/datalab.pdb"
    sed "s/Version=\"1\.0\.0\.0\"/Version=\"$version\"/" "$here/package/AppxManifest.xml" >"$stage/AppxManifest.xml"
    grep -q "Identity Name=\"SmugaDataLab\" Version=\"$version\"" "$stage/AppxManifest.xml" || { echo "build.sh: the manifest's version was not set to $version" >&2; exit 1; }
    pack "$stage" "$out/datalab-$version.msix"
done
cp "$out/datalab-1.0.0.0/datalab.exe" "$out/datalab.exe"

stage="$out/product-1.0.0.0"
pictures "$stage"
for file in "${programs[@]}"; do
    cp "$repo/built/winhttp/$file" "$stage/"
done
cp "$repo/experiments/037-product-package/package/AppxManifest.xml" "$stage/AppxManifest.xml"
pack "$stage" "$out/product-1.0.0.0.msix"

for file in datalab.exe datalab-1.0.0.0.msix datalab-1.0.1.0.msix product-1.0.0.0.msix lab.cer; do
    printf '%9d  %s  %s\n' "$(stat -c %s "$out/$file")" "$(sha256sum "$out/$file" | cut -c1-64)" "$file"
done
echo "the product's programs are those of: $(python -I -c "import json,sys; print(json.load(open(sys.argv[1]))['@id'].rsplit('/vex/',1)[-1])" "$(cygpath -w "$repo/built/winhttp/smuga.openvex.json")")"
