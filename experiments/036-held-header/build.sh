#!/usr/bin/env bash
# Experiment 036: the test program.
#
#   ./build.sh        built/heldlab.exe
#   ./build.sh lock   write harness/Cargo.lock from the crates already on
#                     this computer (nothing is downloaded)
#
# One crate, Microsoft's bindings, at the version the product is locked
# to: the lock file here is compared with crates/Cargo.lock before
# anything is built. Nothing is downloaded: the crates are those the
# product's own build has already fetched.
#
# The program runs as an ordinary user and changes nothing: it listens
# on 127.0.0.1 for its own requests, and makes six requests to Nord's
# API for the country list, as the tray does.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
cd "$here/harness"
export CARGO_TARGET_DIR="$repo/target"
triple=x86_64-pc-windows-msvc

if [ "${1:-}" = lock ]; then
    cargo generate-lockfile --offline
    # Where cargo chose a newer version than the product is locked to,
    # go back to the product's.
    python -I -B "$repo/experiments/034-fetch-account/lock_as_product.py" "$repo/crates/Cargo.lock" Cargo.lock | while read -r name ours theirs; do
        cargo update --offline -p "$name@$ours" --precise "$theirs"
    done
fi

# Every crate in this lock file must be in the product's, same version,
# same checksum.
python -I -B - "$repo/crates/Cargo.lock" Cargo.lock <<'EOF'
import sys
def packages(path):
    found, entry = set(), {}
    for line in open(path, encoding="utf-8").read().splitlines() + ["[[package]]"]:
        if line == "[[package]]":
            if "checksum" in entry:
                found.add((entry["name"], entry["version"], entry["checksum"]))
            entry = {}
        elif " = " in line:
            key, value = line.split(" = ", 1)
            entry[key] = value.strip('"')
    return found
product, ours = packages(sys.argv[1]), packages(sys.argv[2])
strange = sorted(ours - product)
if not ours or strange:
    sys.exit(f"build.sh: crates here that the product is not locked to: {strange or 'none found in the lock file'}")
print("crates, each as the product has it:", ", ".join(f"{name} {version}" for name, version, _ in sorted(ours)))
EOF

remap=""
for pair in "$repo=smuga" "${CARGO_HOME:-$HOME/.cargo}=cargo" "${RUSTUP_HOME:-$HOME/.rustup}=rustup"; do
    remap="$remap'--remap-path-prefix=$(cygpath -w "${pair%%=*}")=${pair#*=}', "
done
# The C runtime inside (a clean Windows has none to offer); libraries
# from System32 only; no time of building in the file.
cargo build --config "target.$triple.rustflags=[$remap'-Ctarget-feature=+crt-static', '-Clink-arg=/DEPENDENTLOADFLAG:0x800', '-Clink-arg=-Brepro']" --locked --offline --release --target $triple
mkdir -p "$here/built"
cp "$CARGO_TARGET_DIR/$triple/release/heldlab.exe" "$here/built/"
printf '%9d  %s  heldlab.exe\n' "$(stat -c %s "$here/built/heldlab.exe")" "$(sha256sum "$here/built/heldlab.exe" | cut -c1-64)"
