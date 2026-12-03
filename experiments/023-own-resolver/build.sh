#!/usr/bin/env bash
# Build experiment 023's program twice, as the product is built (the
# standard library compiled in and told to prefer small; see experiment
# 021's build.sh), so that sizes compare:
#
#   built/plain/resolvelab.exe      the pass-through alone
#   built/validate/resolvelab.exe   with hickory's validator and ring
#
#   ./build.sh          both, and their sizes
#   ./build.sh test     the tests, with the validator compiled in and without
#                       (a test named after "test": with it only)
#   ./build.sh bloat    where the bytes of the second are, by crate
#   ./build.sh fetch    download the crates in the lock file
#   ./build.sh count    for measuring: every allocation counted
#   ./build.sh segment-heap   the same, with Windows' segment heap asked for
#   ./build.sh hostile  the test of a hostile resolver only (scripts/vm-hostile-lab.ps1)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
# hickory-net with the rules of rules.toml (see there), before cargo
# looks at anything: the manifest names it by its folder.
python -I -B "$repo/scripts/vendor.py" "$here/rules.toml"
cd "$here/harness"
export CARGO_TARGET_DIR="$repo/target"
triple=x86_64-pc-windows-msvc
remap=""
for pair in "$repo=smuga" "${CARGO_HOME:-$HOME/.cargo}=cargo" "${RUSTUP_HOME:-$HOME/.rustup}=rustup"; do
    remap="$remap'--remap-path-prefix=$(cygpath -w "${pair%%=*}")=${pair#*=}', "
done
paths=(--config "target.$triple.rustflags=[$remap]")
std=(-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size)
case "${1:-}" in
fetch) cargo fetch "${std[@]}" --locked --target $triple ;;
test)
    # With the validator compiled in, which is where most of the tests
    # are; and, when no test is named, without it too, since that is a
    # program of its own with code the other does not have.
    cargo test --locked --offline --target $triple --features validate -- "${@:2}"
    if [ $# -lt 2 ]; then
        echo "--- and built without the validator:"
        cargo test --locked --offline --target $triple
    fi
    ;;
bloat) cargo bloat "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple --features validate --crates -n "${2:-40}" ;;
"")
    for kind in plain validate; do
        features=()
        [ "$kind" = validate ] && features=(--features validate)
        cargo build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple "${features[@]}"
        mkdir -p "$here/built/$kind"
        cp "$CARGO_TARGET_DIR/$triple/release/resolvelab.exe" "$here/built/$kind/"
    done
    ls -l "$here"/built/*/resolvelab.exe
    ;;
segment-heap)
    # For measuring only: as `count`, and with Windows' segment heap
    # asked for by a manifest in the program (harness/segment-heap.manifest,
    # given to the linker; no crate and no resource compiler), to set
    # against `count` (README, 2026-12-02).
    manifest="$(cygpath -w "$here/harness/segment-heap.manifest")"
    cargo build "${paths[@]}" "${std[@]}" --config "target.$triple.rustflags=['-Clink-arg=/MANIFEST:EMBED', '-Clink-arg=/MANIFESTINPUT:$manifest']" --locked --offline --release --target $triple --features validate,count
    mkdir -p "$here/built/segment-heap"
    cp "$CARGO_TARGET_DIR/$triple/release/resolvelab.exe" "$here/built/segment-heap/"
    ls -l "$here/built/segment-heap/resolvelab.exe"
    ;;
hostile)
    # For the test of a hostile resolver in the virtual machine only
    # (scripts/vm-hostile-lab.ps1): the validator's build, with the
    # resolver `hostile` and the test authority's chain let through
    # (feature `hostile-lab`). The authority's key is given here, never
    # written into the repository: RESOLVELAB_HOSTILE_KEY, 64 hex digits.
    if ! [[ "${RESOLVELAB_HOSTILE_KEY:-}" =~ ^[0-9a-f]{64}$ ]]; then
        echo "RESOLVELAB_HOSTILE_KEY: the test authority's key, 64 hex digits" >&2
        exit 2
    fi
    cargo build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple --features validate,hostile-lab
    mkdir -p "$here/built/hostile"
    cp "$CARGO_TARGET_DIR/$triple/release/resolvelab.exe" "$here/built/hostile/"
    ls -l "$here/built/hostile/resolvelab.exe"
    ;;
count)
    # For measuring only: the validator's build with every allocation
    # counted (feature `count`), for scripts/audit.py.
    cargo build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple --features validate,count
    mkdir -p "$here/built/count"
    cp "$CARGO_TARGET_DIR/$triple/release/resolvelab.exe" "$here/built/count/"
    ls -l "$here/built/count/resolvelab.exe"
    ;;
*)
    echo "unknown: $1" >&2
    exit 2
    ;;
esac
