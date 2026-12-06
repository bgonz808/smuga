#!/usr/bin/env bash
# Experiment 030, the ECH lab: one small HTTPS client on rustls and
# aws-lc, built three ways, for what each costs in bytes.
#
#   ./build.sh            the three builds, and their sizes
#   ./build.sh prebuilt   aws-lc's assembly from the ready-made objects in
#                         its crate (what a build without NASM links)
#   ./build.sh nasm       the same files assembled here, by the NASM that
#                         scripts/fetch-nasm.sh pins
#   ./build.sh nasm-ech   that, with Encrypted Client Hello
#   ./build.sh run [host] every mode against a host (Nord's API unless
#                         named), each of which must end "as expected"
#   ./build.sh objects    the crate's ready-made objects beside the same
#                         files assembled by our NASM (objects.py)
#   ./build.sh deny       the builds against the policy
#   ./build.sh fetch      download the crates in the lock file
#
# After each build it says where the assembly came from, by comparing
# what was linked with the crate's ready-made objects.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
export CARGO_TARGET_DIR="$repo/target"
# Never an aws-lc found installed (as experiment 026).
export AWS_LC_SYS_USE_SYSTEM=0
triple=x86_64-pc-windows-msvc
remap=""
for pair in "$repo=smuga" "${CARGO_HOME:-$HOME/.cargo}=cargo" "${RUSTUP_HOME:-$HOME/.rustup}=rustup"; do
    remap="$remap'--remap-path-prefix=$(cygpath -w "${pair%%=*}")=${pair#*=}', "
done
# /Brepro, as the product has it: no time of day in the program, so two
# builds of the same code are the same file.
paths=(--config "target.$triple.rustflags=[$remap'-Clink-arg=/Brepro']")
std=(-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size)
python="$(command -v python || command -v python3)"

# The folder of aws-lc-sys as cargo unpacked it, from the lock file's version.
crate() {
    local version
    version="$(awk '/^name = "aws-lc-sys"$/ { getline; gsub(/[^0-9.]/, ""); print; exit }' "$here/harness/Cargo.lock")"
    ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/aws-lc-sys-"$version" | head -1
}

# Of the objects just linked, how many are the crate's ready-made ones,
# byte for byte. (One assembled here differs from its ready-made twin at
# least in the time in its header, whatever its code: objects.py compares
# the code.)
linked() {
    local same=0 other=0 missing=0 found ready
    for ready in "$(crate)"/builder/prebuilt-nasm/*.obj; do
        # The newest, should an older build's folder still be there.
        found="$(find "$CARGO_TARGET_DIR/$triple/release/build" -path '*aws-lc-sys*' -name "$(basename "$ready")" -printf '%T@ %p\n' | sort -rn | head -1 | cut -d' ' -f2-)"
        if [ -z "$found" ]; then
            missing=$((missing + 1))
        elif cmp -s "$ready" "$found"; then
            same=$((same + 1))
        else
            other=$((other + 1))
        fi
    done
    echo "assembly linked: $same ready-made from the crate, $other assembled here, $missing not found"
}

build() (
    variant="$1"
    features=()
    case "$variant" in
    prebuilt)
        if command -v nasm >/dev/null 2>&1; then
            echo "build.sh: nasm is on PATH, so this would not be the ready-made build" >&2
            exit 1
        fi
        unset AWS_LC_SYS_PREBUILT_NASM
        ;;
    nasm | nasm-ech)
        PATH="$("$repo/scripts/fetch-nasm.sh"):$PATH"
        # No NASM, no build: never the ready-made objects by accident.
        export AWS_LC_SYS_PREBUILT_NASM=0
        [ "$variant" = nasm ] || features=(--features ech)
        ;;
    esac
    cd "$here/harness"
    cargo build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple "${features[@]}"
    mkdir -p "$here/built/$variant"
    cp "$CARGO_TARGET_DIR/$triple/release/echlab.exe" "$here/built/$variant/"
    echo "$variant: $(linked)"
)

sizes() {
    for exe in "$here"/built/*/echlab.exe; do
        printf '%10s  %s\n' "$(stat -c %s "$exe")" "${exe#"$here"/}"
    done
}

case "${1:-}" in
fetch)
    cd "$here/harness"
    cargo fetch "${std[@]}" --locked --target $triple
    ;;
deny)
    cd "$here/harness"
    cargo deny check bans licenses sources
    cargo deny --all-features check bans licenses sources
    ;;
objects)
    "$python" -I -B "$here/objects.py" "$(crate)" "$("$repo/scripts/fetch-nasm.sh")/nasm.exe"
    ;;
run)
    host="${2:-api.nordvpn.com}"
    status=0
    "$here/built/nasm/echlab.exe" "$host" plain || status=1
    echo
    "$here/built/nasm-ech/echlab.exe" "$host" plain || status=1
    echo
    "$here/built/nasm-ech/echlab.exe" "$host" ech || status=1
    echo
    "$here/built/nasm-ech/echlab.exe" "$host" ech-broken || status=1
    exit $status
    ;;
prebuilt | nasm | nasm-ech)
    build "$1"
    sizes
    ;;
"")
    build prebuilt
    build nasm
    build nasm-ech
    sizes
    ;;
*)
    echo "unknown: $1" >&2
    exit 2
    ;;
esac
