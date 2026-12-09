#!/usr/bin/env bash
# Experiment 040: the product's own package, signed for the test machine.
#
#   ./build.sh        built/smuga.msix (signed), built/lab.cer and
#                     built/version.txt
#   ./build.sh before what is in built/ now is kept as built/before/: the
#                     package of an earlier commit, with the certificate
#                     it was signed with, for a run that compares the two
#
# Nothing is compiled here. The package is the one scripts/package.sh
# makes from built/winhttp (scripts/build.sh winhttp) and the product's
# manifest, with this test's certificate named as its publisher.
#
# The certificate is made here by OpenSSL, for this one package: a key
# that exists as a file under built/ (which git ignores) only while the
# package is being signed, and is destroyed as soon as it is. So nothing
# else can ever be signed as this certificate, by us or by anyone who
# comes by this folder; the next run makes another. (Until 2026-12-09
# the key stayed there, in a file whose password is written below.)
# Nothing is put in any certificate store by this script; whoever is to
# accept the package is given the certificate (not the key): the test
# machine, which forgets it when it is put back.
#
# The package is for the test machine. It is not passed on to anyone.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="$here/built"
subject="CN=smuga msix lab"
kit="$(find "/c/Program Files (x86)/Windows Kits/10/bin" -maxdepth 3 -path '*/x64/signtool.exe' | sort -V | awk 'END { print }')"
[ -n "$kit" ] || { echo "build.sh: signtool.exe (the Windows SDK) is not on this computer" >&2; exit 1; }

if [ "${1:-}" = before ]; then
    for file in smuga.msix lab.cer version.txt; do
        [ -f "$out/$file" ] || { echo "build.sh: built/$file is not there to keep" >&2; exit 1; }
    done
    rm -rf "$out/before"
    mkdir -p "$out/before"
    cp "$out/smuga.msix" "$out/lab.cer" "$out/version.txt" "$out/before/"
    echo "kept as built/before: the package of version $(cat "$out/before/version.txt")"
    exit 0
fi

# All of built/ but before/ is made again.
mkdir -p "$out"
find "$out" -mindepth 1 -maxdepth 1 ! -name before -exec rm -rf {} +

# The subject is the manifest's Publisher, letter for letter. For code
# signing, not an authority, thirty days. (The subject starts with a
# slash, which this shell would otherwise take for a path and rewrite;
# so the paths are given to OpenSSL in Windows' own form.)
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -sha256 -days 30 -nodes -subj "/$subject" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=codeSigning" \
    -keyout "$(cygpath -w "$out/lab-key.pem")" -out "$(cygpath -w "$out/lab-cert.pem")" 2>"$out/openssl.log" || { awk 'NR <= 20' "$out/openssl.log" >&2; exit 1; }
openssl pkcs12 -export -out "$out/lab.pfx" -inkey "$out/lab-key.pem" -in "$out/lab-cert.pem" -passout pass:lab
openssl x509 -in "$out/lab-cert.pem" -outform DER -out "$out/lab.cer"
rm -f "$out/lab-key.pem" "$out/openssl.log"

SMUGA_PUBLISHER="$subject" "$repo/scripts/package.sh"
version="$("$repo/scripts/package.sh" version)"
cp "$repo/built/package/smuga-$version.msix" "$out/smuga.msix"
"$kit" sign //fd SHA256 //f "$(cygpath -w "$out/lab.pfx")" //p lab "$(cygpath -w "$out/smuga.msix")" >"$out/signtool.log" 2>&1 || { awk 'NR <= 40' "$out/signtool.log" >&2; exit 1; }
# The key has done all it is for.
rm -f "$out/lab.pfx"
[ ! -e "$out/lab.pfx" ] && [ ! -e "$out/lab-key.pem" ] || { echo "build.sh: the signing key could not be destroyed" >&2; exit 1; }
printf '%s\n' "$version" >"$out/version.txt"

for file in smuga.msix lab.cer; do
    printf '%9d  %s  %s\n' "$(stat -c %s "$out/$file")" "$(sha256sum "$out/$file" | cut -c1-64)" "$file"
done
echo "signed for the test machine as: $subject"
