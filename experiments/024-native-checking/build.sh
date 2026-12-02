#!/usr/bin/env bash
# Experiment 024: experiment 023's resolver with Windows' own
# cryptography under hickory's validator (ring-by-windows, in ring's
# place by a [patch]).
#
#   ./build.sh          build built/native/resolvelab.exe as the product
#                       is built, and say its size beside 023's two
#   ./build.sh test     the stand-in against the real ring, then 023's
#                       own tests with the stand-in underneath
#                       (arguments after "test" go to the second)
#   ./build.sh bloat    where the bytes are, by crate
#   ./build.sh fetch    download the crates in the two lock files
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
# hickory-net with experiment 023's rules (scripts/vendor.py, at the root
# of the repository), before cargo looks at anything.
python -I -B "$repo/scripts/vendor.py" "$here/../023-own-resolver/rules.toml"
export CARGO_TARGET_DIR="$repo/target"
triple=x86_64-pc-windows-msvc
remap=""
for pair in "$repo=smuga" "${CARGO_HOME:-$HOME/.cargo}=cargo" "${RUSTUP_HOME:-$HOME/.rustup}=rustup"; do
    remap="$remap'--remap-path-prefix=$(cygpath -w "${pair%%=*}")=${pair#*=}', "
done
paths=(--config "target.$triple.rustflags=[$remap]")
std=(-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size)
case "${1:-}" in
fetch)
    (cd "$here/ring-by-windows" && cargo fetch --locked --target $triple)
    (cd "$here/harness" && cargo fetch "${std[@]}" --locked --target $triple)
    ;;
test)
    (cd "$here/ring-by-windows" && cargo test --locked --offline --target $triple -- --nocapture)
    (cd "$here/harness" && cargo test --locked --offline --target $triple -- "${@:2}")
    ;;
bloat)
    cd "$here/harness"
    cargo bloat "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple --crates -n "${2:-40}"
    ;;
"")
    cd "$here/harness"
    cargo build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple
    mkdir -p "$here/built/native"
    cp "$CARGO_TARGET_DIR/$triple/release/resolvelab.exe" "$here/built/native/"
    ls -l "$here"/../023-own-resolver/built/*/resolvelab.exe "$here/built/native/resolvelab.exe"
    ;;
*)
    echo "unknown: $1" >&2
    exit 2
    ;;
esac
