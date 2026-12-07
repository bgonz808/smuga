#!/usr/bin/env bash
# Experiment 033: the test service, and the package that carries it.
#
#   ./build.sh        built/msixlab.exe, built/lab.msix (signed) and
#                     built/lab.cer
#
# What goes into the package: the test service, WireGuard's own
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
# The package is for the test machine. It is not passed on to anyone.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="$here/built"
stage="$out/package"
kit="$(find "/c/Program Files (x86)/Windows Kits/10/bin" -maxdepth 3 -path '*/x64/makeappx.exe' | sort -V | awk 'END { print }')"
[ -n "$kit" ] || { echo "build.sh: makeappx.exe (the Windows SDK) is not on this computer" >&2; exit 1; }
kit="$(dirname "$kit")"
dll="$repo/built/winhttp/wireguard.dll"
[ -f "$dll" ] || { echo "build.sh: $dll is not there (scripts/build.sh winhttp)" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$stage/images"

# The C runtime goes inside (a clean Windows has none to offer), as in
# the product.
(cd "$here/service" && rustc --edition 2021 -C opt-level=2 -C panic=abort -C target-feature=+crt-static -C link-arg=/DEPENDENTLOADFLAG:0x800 -o "$(cygpath -w "$out/msixlab.exe")" main.rs)
rm -f "$out/msixlab.pdb"

cp "$out/msixlab.exe" "$dll" "$stage/"
cp "$here/package/AppxManifest.xml" "$stage/"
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

# The subject is the manifest's Publisher, letter for letter. For code
# signing, not an authority, thirty days. (The subject starts with a
# slash, which this shell would otherwise take for a path and rewrite;
# so the paths are given to OpenSSL in Windows' own form.)
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -sha256 -days 30 -nodes -subj "/CN=smuga msix lab" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=codeSigning" \
    -keyout "$(cygpath -w "$out/lab-key.pem")" -out "$(cygpath -w "$out/lab-cert.pem")" 2>"$out/openssl.log" || { awk 'NR <= 20' "$out/openssl.log" >&2; exit 1; }
openssl pkcs12 -export -out "$out/lab.pfx" -inkey "$out/lab-key.pem" -in "$out/lab-cert.pem" -passout pass:lab
openssl x509 -in "$out/lab-cert.pem" -outform DER -out "$out/lab.cer"
rm -f "$out/lab-key.pem" "$out/openssl.log"

"$kit/makeappx.exe" pack //d "$(cygpath -w "$stage")" //p "$(cygpath -w "$out/lab.msix")" //o >"$out/makeappx.log" 2>&1 || { awk 'NR <= 40' "$out/makeappx.log" >&2; exit 1; }
"$kit/signtool.exe" sign //fd SHA256 //f "$(cygpath -w "$out/lab.pfx")" //p lab "$(cygpath -w "$out/lab.msix")" >"$out/signtool.log" 2>&1 || { awk 'NR <= 40' "$out/signtool.log" >&2; exit 1; }

for file in msixlab.exe lab.msix lab.cer; do
    printf '%9d  %s  %s\n' "$(stat -c %s "$out/$file")" "$(sha256sum "$out/$file" | cut -c1-64)" "$file"
done
echo "in the package: $(cd "$stage" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | tr '\n' ' ')"
