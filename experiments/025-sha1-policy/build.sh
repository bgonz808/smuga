#!/usr/bin/env bash
# Experiment 025: experiment 023's resolver as experiment 024 builds it,
# with hickory-proto unpacked from its crate and rules.toml applied.
#
#   ./build.sh          unpack and patch, build built/sha1/resolvelab.exe,
#                       and say its size beside the others
#   ./build.sh test     unpack and patch, then 023's tests over it
#                       (arguments after "test" go to cargo's test run)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
export CARGO_TARGET_DIR="$repo/target"
triple=x86_64-pc-windows-msvc
remap=""
for pair in "$repo=smuga" "${CARGO_HOME:-$HOME/.cargo}=cargo" "${RUSTUP_HOME:-$HOME/.rustup}=rustup"; do
    remap="$remap'--remap-path-prefix=$(cygpath -w "${pair%%=*}")=${pair#*=}', "
done
paths=(--config "target.$triple.rustflags=[$remap]")
std=(-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size)
# hickory-proto with this experiment's rules, and hickory-net with
# experiment 023's (scripts/vendor.py, at the root of the repository).
python -I -B "$repo/scripts/vendor.py" "$here/rules.toml"
python -I -B "$repo/scripts/vendor.py" "$here/../023-own-resolver/rules.toml"
cd "$here/harness"
case "${1:-}" in
test) cargo test --locked --offline --target $triple -- "${@:2}" ;;
"")
    cargo build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple
    mkdir -p "$here/built/sha1"
    cp "$CARGO_TARGET_DIR/$triple/release/resolvelab.exe" "$here/built/sha1/"
    ls -l "$here"/../023-own-resolver/built/*/resolvelab.exe "$here"/../024-native-checking/built/native/resolvelab.exe "$here/built/sha1/resolvelab.exe" 2>/dev/null
    ;;
*)
    echo "unknown: $1" >&2
    exit 2
    ;;
esac
