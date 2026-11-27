#!/usr/bin/env bash
# Build experiment 021 on libtelio v8.1.1 (third_party/libtelio-v8.1.1),
# with the few changes listed in rules.toml.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
# The changes in rules.toml go onto libtelio for the build and come off
# again after it, whether or not the build succeeds.
python -I "$here/slim.py" apply
trap 'python -I "$here/slim.py" revert' EXIT
cd "$here/harness"
export BYPASS_LLT_SECRETS=1
export LIBCLANG_PATH='C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin'
export PATH="$repo/.tools/protoc/bin:$repo/.tools/go/bin:$PATH"
export SMUGA_COMMIT="$(git -C "$repo" rev-parse --short HEAD)"
# "./build.sh test [name]" runs the service's tests (the random tests of
# the pipe among them), built as the winhttp service is.
if [ "${1:-}" = "test" ]; then
    export CARGO_TARGET_DIR="$here/harness/target/winhttp"
    cargo test --locked --offline --target x86_64-pc-windows-msvc -p smuga-service --no-default-features --features winhttp,small -- --nocapture "${@:2}"
    exit 0
fi
# "./build.sh small-std" is a trial, not what is installed: the winhttp
# service with Rust's standard library itself rebuilt for size. That
# needs a nightly compiler (pinned here) and its rust-src component.
if [ "${1:-}" = "small-std" ]; then
    export CARGO_TARGET_DIR="$here/harness/target/small-std"
    cargo +nightly-2026-10-09 build --locked --offline --release --target x86_64-pc-windows-msvc -p smuga-service --no-default-features --features winhttp,small \
        -Z build-std=std,panic_abort -Z build-std-features="${STD_FEATURES:-optimize_for_size}"
    ls -l "$CARGO_TARGET_DIR/x86_64-pc-windows-msvc/release/smuga-service.exe"
    exit 0
fi
# "./build.sh winhttp" builds the service with Windows' HTTP client in
# place of its own HTTP and TLS, into target/winhttp so the two builds
# can sit side by side.
if [ "${1:-}" = "winhttp" ]; then
    export CARGO_TARGET_DIR="$here/harness/target/winhttp"
    cargo auditable build --locked --offline --release --target x86_64-pc-windows-msvc -p smuga-tray
    cargo auditable build --locked --offline --release --target x86_64-pc-windows-msvc -p smuga-service --no-default-features --features winhttp,small
    cd "$CARGO_TARGET_DIR/.."
    cp x86_64-pc-windows-msvc/release/wireguard.dll winhttp/x86_64-pc-windows-msvc/release/ 2>/dev/null || true
    ls -l winhttp/x86_64-pc-windows-msvc/release/smuga-service.exe winhttp/x86_64-pc-windows-msvc/release/smuga-tray.exe
    exit 0
fi
cargo auditable build --locked --offline --release --target x86_64-pc-windows-msvc
ls -l target/x86_64-pc-windows-msvc/release/smuga-service.exe target/x86_64-pc-windows-msvc/release/smuga-tray.exe
