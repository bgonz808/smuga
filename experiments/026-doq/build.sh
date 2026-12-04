#!/usr/bin/env bash
# Experiment 026, the DoQ lab: experiment 023's resolver with its `doq`
# feature (resolvers asked by DNS over QUIC as well), under this folder's
# own manifest, lock file and policy.
#
#   ./build.sh          build built/doq/resolvelab.exe as the product is
#                       built, and say its size beside 023's
#   ./build.sh test     023's tests with the doq feature on
#                       (arguments after "test" go to cargo test)
#   ./build.sh bloat    where the bytes are, by crate
#   ./build.sh deny     the policy (deny.toml)
#   ./build.sh fetch    download the crates in the lock file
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
cd "$here/harness"
case "${1:-}" in
fetch)
    cargo fetch "${std[@]}" --locked --target $triple
    ;;
test)
    cargo test --locked --offline --target $triple -- "${@:2}"
    ;;
bloat)
    cargo bloat "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple --crates -n "${2:-40}"
    ;;
deny)
    cargo deny check bans licenses sources
    ;;
"")
    cargo build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple
    mkdir -p "$here/built/doq"
    cp "$CARGO_TARGET_DIR/$triple/release/resolvelab.exe" "$here/built/doq/"
    ls -l "$here"/../023-own-resolver/built/validate/resolvelab.exe "$here/built/doq/resolvelab.exe"
    ;;
*)
    echo "unknown: $1" >&2
    exit 2
    ;;
esac
