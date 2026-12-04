#!/usr/bin/env bash
# Experiment 026, the DoQ lab: experiment 023's resolver with its `doq`
# feature (resolvers asked by DNS over QUIC as well), under this folder's
# own manifest, lock file and policy. One cryptography library per build,
# for DNSSEC, TLS and QUIC alike: ring, or aws-lc (the owner, 2026-12-04).
#
#   ./build.sh               both builds, built/ring and built/aws-lc,
#                            and their sizes beside 023's
#   ./build.sh ring          the ring build only
#   ./build.sh aws-lc        the aws-lc build only
#   ./build.sh ring-h3       ring, with hickory's own DoH over HTTP/3 too
#                            (resolver words ending in -h3)
#   ./build.sh test [aws-lc] 023's tests with the doq feature, on ring
#                            (or aws-lc); arguments after go to cargo test
#   ./build.sh bloat [aws-lc] where the bytes are, by crate
#   ./build.sh deny          each build against its own policy
#   ./build.sh fetch         download the crates in the lock file
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
# hickory-net with experiment 023's rules (scripts/vendor.py, at the root
# of the repository), before cargo looks at anything.
python -I -B "$repo/scripts/vendor.py" "$here/../023-own-resolver/rules.toml"
export CARGO_TARGET_DIR="$repo/target"
# aws-lc-sys links an aws-lc it finds installed (OPENSSL_DIR, pkg-config)
# unless told not to: always built from its own sources here.
export AWS_LC_SYS_USE_SYSTEM=0
triple=x86_64-pc-windows-msvc
remap=""
for pair in "$repo=smuga" "${CARGO_HOME:-$HOME/.cargo}=cargo" "${RUSTUP_HOME:-$HOME/.rustup}=rustup"; do
    remap="$remap'--remap-path-prefix=$(cygpath -w "${pair%%=*}")=${pair#*=}', "
done
paths=(--config "target.$triple.rustflags=[$remap]")
std=(-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size)
features() {
    case "$1" in
    ring-h3) echo --no-default-features --features "doq,doh3,crypto-ring" ;;
    *) echo --no-default-features --features "doq,crypto-$1" ;;
    esac
}
build() {
    # shellcheck disable=SC2046
    cargo build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple $(features "$1")
    mkdir -p "$here/built/$1"
    cp "$CARGO_TARGET_DIR/$triple/release/resolvelab.exe" "$here/built/$1/"
}
sizes() {
    ls -l "$here"/../023-own-resolver/built/validate/resolvelab.exe "$here"/built/*/resolvelab.exe
}
cd "$here/harness"
case "${1:-}" in
fetch)
    cargo fetch "${std[@]}" --locked --target $triple
    ;;
test)
    # shellcheck disable=SC2046
    cargo test --locked --offline --target $triple $(features "${2:-ring}") -- "${@:3}"
    ;;
bloat)
    # shellcheck disable=SC2046
    cargo bloat "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple $(features "${2:-ring}") --crates -n "${3:-40}"
    ;;
deny)
    cargo deny check bans licenses sources
    cargo deny --config deny-aws-lc.toml check bans licenses sources
    ;;
ring | aws-lc | ring-h3)
    build "$1"
    sizes
    ;;
"")
    build ring
    build aws-lc
    sizes
    ;;
*)
    echo "unknown: $1" >&2
    exit 2
    ;;
esac
