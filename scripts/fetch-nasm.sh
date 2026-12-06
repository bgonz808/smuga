#!/usr/bin/env bash
# Put NASM in .tools/, if it is not there, and print the folder nasm.exe
# is in. NASM is the assembler aws-lc's Windows assembly is written for.
# Only a build with aws-lc needs it (decision 0014's opt-in build, and
# the experiments that try it); the default build has no assembly.
#
# Why our own: without NASM, aws-lc-sys links 26 objects that come
# ready-made inside its crate. With NASM on PATH they are assembled here
# from the crate's own .asm files, and with AWS_LC_SYS_PREBUILT_NASM=0 a
# missing NASM stops the build instead (aws-lc-sys 0.47.0,
# builder/main.rs, `use_prebuilt_nasm`).
#
# nasm.us publishes no checksums and signs nothing; nasm.exe carries no
# signature. What is checked here:
#   - the installer, against the SHA-256 that winget's manifest
#     (NASM.NASM 3.02, read 2026-12-06) gives for the same file;
#   - nasm.exe taken out of it, against the SHA-256 below.
# The installer is unpacked with 7-Zip and never run.
#
# A newer NASM is a deliberate change: both hashes, and the builds
# compared again (experiment 030).
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
version=3.02
installer_sha=0ddb40310861eb29f4d649feb9466779982a2d251c0db2b9cf0d21cf591171f3
nasm_sha=04ec2385879f7e1c45dbe76c4020970555de48eeb97c23f59620ede061328f51
dir="$repo/.tools/nasm-$version"
sha() { sha256sum "$1" | cut -d' ' -f1; }

if [ ! -f "$dir/nasm.exe" ]; then
    installer="$repo/.tools/downloads/nasm-$version-installer-x64.exe"
    if [ ! -f "$installer" ]; then
        mkdir -p "$(dirname "$installer")"
        curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
            -o "$installer.part" "https://www.nasm.us/pub/nasm/releasebuilds/$version/win64/nasm-$version-installer-x64.exe"
        mv "$installer.part" "$installer"
    fi
    if [ "$(sha "$installer")" != "$installer_sha" ]; then
        echo "fetch-nasm: $installer is not the file winget names" >&2
        exit 1
    fi
    command -v 7z >/dev/null 2>&1 || { echo "fetch-nasm: 7z is needed to unpack the installer (it is not run)" >&2; exit 1; }
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    7z x -y "-o$(cygpath -w "$work")" "$(cygpath -w "$installer")" nasm.exe LICENSE >/dev/null
    mkdir -p "$dir"
    cp "$work/nasm.exe" "$work/LICENSE" "$dir/"
fi
if [ "$(sha "$dir/nasm.exe")" != "$nasm_sha" ]; then
    echo "fetch-nasm: $dir/nasm.exe is not the pinned one" >&2
    exit 1
fi
echo "$dir"
