#!/usr/bin/env bash
# Build smuga (crates/) on libtelio v8.1.1 (third_party/libtelio-v8.1.1),
# with the few changes listed in crates/rules.toml.
#
#   scripts/build.sh winhttp     the service on Windows' HTTP client, the set-up
#                          program and the tray
#   scripts/build.sh             the service on its own HTTP and TLS, and the tray
#   scripts/build.sh test [name] the tests of all four programs
#   scripts/build.sh test-one <program> [name]
#                          the tests of one (not the service)
#   scripts/build.sh test-own-tls [name]
#                          the service's tests on its own HTTP and TLS
#   scripts/build.sh fetch       download the crates in the lock file
#   scripts/build.sh bloat [fn]  where the service's bytes are
#
# Where things go:
#
#   <repo>/target/                 cargo's working files, shared by every
#                                  experiment that builds this way. Safe
#                                  to delete; the next build remakes it.
#   <repo>/built/<variant>/        the finished programs and wireguard.dll.
#                                  The installer is run from here. Nothing
#                                  but this script writes to it, so a stray
#                                  cargo command cannot replace what is
#                                  waiting to be installed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
# The changes in rules.toml go onto libtelio for the build and come off
# again after it, whether or not the build succeeds.
python -I "$here/slim.py" apply
trap 'python -I "$here/slim.py" revert' EXIT
cd "$repo/crates"
export BYPASS_LLT_SECRETS=1
export LIBCLANG_PATH='C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin'
export PATH="$repo/.tools/protoc/bin:$repo/.tools/go/bin:$PATH"
# The programs carry the commit they were built from. Named from
# outside, it lets two builds of different commits that should be the
# same (a move of files, say) be compared byte for byte.
export SMUGA_COMMIT="${SMUGA_COMMIT:-$(git -C "$repo" rev-parse --short HEAD)}"
# Also set in crates/.cargo/config.toml, for cargo run by hand.
# SMUGA_TARGET_DIR points a build at another folder, to build a second
# time from nothing and compare the results.
export CARGO_TARGET_DIR="${SMUGA_TARGET_DIR:-$repo/target}"
triple=x86_64-pc-windows-msvc
# The compiler writes the full path of every source file into the
# program (for panic messages). Those paths name this computer's user
# folder, so they are shortened: the repository to "smuga", cargo's and
# rustup's folders to "cargo" and "rustup". Added to the flags in
# crates/.cargo/config.toml, not in place of them.
remap=""
for pair in "$repo=smuga" "${CARGO_HOME:-$HOME/.cargo}=cargo" "${RUSTUP_HOME:-$HOME/.rustup}=rustup"; do
    remap="$remap'--remap-path-prefix=$(cygpath -w "${pair%%=*}")=${pair#*=}', "
done
paths=(--config "target.$triple.rustflags=[$remap]")
made="$CARGO_TARGET_DIR/$triple/release"
# The standard library is compiled with the programs, from the source
# that comes with the compiler (rust-toolchain.toml asks for it), and
# told to prefer small over fast. The one that comes ready-made is built
# for speed. Compiled here it also gets our own flags. This is why the
# compiler is a pinned nightly: the stable one does not offer it.
# Release builds only; the tests use the ready-made library.
std=(-Z build-std=std,panic_abort -Z build-std-features=optimize_for_size)

# Copy the named programs out of cargo's folder, with wireguard.dll (as
# shipped by Nord; the service loads it from beside itself).
keep() {
    local to="$repo/built/$1"
    shift
    mkdir -p "$to"
    for program in "$@"; do
        cp "$made/$program" "$to/"
    done
    cp "$dll" "$to/"
    # What is known about known vulnerabilities, for this build. Dated
    # by the commit, so that building twice gives the same file.
    python -I "$here/vex.py" "$to/smuga.openvex.json" "$SMUGA_COMMIT" "$(git -C "$repo" log -1 --format=%ct)" "${vex_features[@]}"
    ls -l "$to"
}

# wireguard.dll must be the file the service is built to accept (the
# hash in crates/service/src/verify.rs), and must carry a valid
# signature by WireGuard LLC. The service checks the hash again itself;
# the signature is checked here, where PowerShell is at hand.
#
# WireGuard-NT 1.1 since 2026-11-29: taken out of WireGuard's own
# archive (scripts/fetch-wireguard.sh puts the archive in third_party).
# WG_NT=0.10.1 builds with the library of October 2021 instead, for
# comparison: the copy from Nord's installer, accepted by the programs
# through a cargo feature, and kept in a folder of its own
# (built/winhttp-wgnt-0.10.1) so that it cannot be installed by mistake.
wg_feature=""
wg_suffix=""
case "${WG_NT:-1.1}" in
1.1)
    dll="$repo/third_party/wireguard-nt-upstream/1.1/wireguard.dll"
    wg_name=WIREGUARD_DLL_1_1
    mkdir -p "$(dirname "$dll")"
    python -I -c 'import sys, zipfile; open(sys.argv[2], "wb").write(zipfile.ZipFile(sys.argv[1]).read("wireguard-nt/bin/amd64/wireguard.dll"))' \
        "$(cygpath -w "$repo/third_party/wireguard-nt-upstream/wireguard-nt-1.1.zip")" "$(cygpath -w "$dll")"
    ;;
0.10.1)
    dll="$repo/third_party/nord-bins/wireguard.dll"
    wg_name=WIREGUARD_DLL_0_10_1
    wg_feature=",wireguard-nt-0-10-1"
    wg_suffix="-wgnt-0.10.1"
    ;;
*)
    echo "WG_NT: 1.1 (the default) or 0.10.1" >&2
    exit 2
    ;;
esac
want="$(grep -o "const $wg_name: &str = \"[0-9a-f]*\"" "$repo/crates/service/src/verify.rs" | grep -o '[0-9a-f]\{64\}')"
have="$(sha256sum "$dll" | cut -d' ' -f1)"
[ -n "$want" ] && [ "$want" = "$have" ] || { echo "wireguard.dll: SHA-256 $have is not the $want in verify.rs" >&2; exit 1; }
signed="$(DLL="$(cygpath -w "$dll")" pwsh -NoProfile -Command '$s = Get-AuthenticodeSignature $env:DLL; "{0}|{1}" -f $s.Status, $s.SignerCertificate.Subject')"
case "$signed" in
"Valid|CN=WireGuard LLC, O=WireGuard LLC,"*) ;;
*) echo "wireguard.dll: signature is not a valid one by WireGuard LLC ($signed)" >&2; exit 1 ;;
esac

case "${1:-}" in
bloat)
    # Where the service's bytes are: by crate, or with "fn" by function.
    # Under the rules, into cargo's folder only: built/ is not touched.
    if [ "${2:-}" = "fn" ]; then how=(-n "${3:-40}"); else how=(--crates -n "${3:-30}"); fi
    cargo bloat "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple -p smuga-service --no-default-features --features winhttp,small "${how[@]}"
    ;;
fetch)
    # Download the crates in the lock file, for a computer that has none
    # (the builds below are offline). Under the rules, like everything
    # else: the lock file describes libtelio as patched.
    # With the standard library's own dependencies ("std=" above): they
    # are listed in a lock file that comes with the compiler's source.
    cargo fetch "${std[@]}" --locked --target $triple
    # Once more without our compiler flags. One of them keeps the curve
    # library to its plain version, which needs one crate fewer
    # (curve25519-dalek-derive), and the fetch above therefore leaves
    # that crate out. But cargo asks for it before a test build all the
    # same (seen on GitHub's runner, where nothing was cached).
    RUSTFLAGS= cargo fetch --locked --target $triple
    ;;
test)
    cargo test "${paths[@]}" --locked --offline --target $triple -p smuga-service --no-default-features --features winhttp,small -- --nocapture "${@:2}"
    # The set-up program's own (it shares files with the service, whose
    # tests in those files run above).
    cargo test "${paths[@]}" --locked --offline --target $triple -p smuga-setup -- --nocapture "${@:2}"
    cargo test "${paths[@]}" --locked --offline --target $triple -p smuga-cli -- --nocapture "${@:2}"
    cargo test "${paths[@]}" --locked --offline --target $triple -p smuga-tray -- --nocapture "${@:2}"
    ;;
test-own-tls)
    # The service's tests once more, on its own HTTP and TLS (the default
    # features). `test` runs them on Windows' HTTP client, which is what
    # is installed; this is for a change to a crate only the other build
    # has (reqwest, rustls and what they bring).
    cargo test "${paths[@]}" --locked --offline --target $triple -p smuga-service --features small -- --nocapture "${@:2}"
    ;;
test-one)
    # One program's tests: for the long live ones in the files several
    # programs share, which `test` would run once for each. Not the
    # service, whose tests need its features named.
    cargo test "${paths[@]}" --locked --offline --target $triple -p "$2" -- --nocapture "${@:3}"
    ;;
winhttp)
    cargo auditable build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple -p smuga-tray
    cargo auditable build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple -p smuga-cli
    cargo auditable build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple -p smuga-setup ${wg_feature:+--features "${wg_feature#,}"}
    cargo auditable build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple -p smuga-service --no-default-features --features "winhttp,small$wg_feature"
    vex_features=(-p smuga-service --no-default-features --features winhttp,small)
    keep "winhttp$wg_suffix" smuga-service.exe smuga-setup.exe smuga-tray.exe smuga.exe
    ;;
"")
    cargo auditable build "${paths[@]}" "${std[@]}" --locked --offline --release --target $triple
    vex_features=(-p smuga-service)
    keep own-tls smuga-service.exe smuga-setup.exe smuga-tray.exe smuga.exe
    ;;
*)
    echo "unknown: $1" >&2
    exit 2
    ;;
esac
