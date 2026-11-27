#!/usr/bin/env bash
# Build experiment 021. libtelio v8.1.1 is used as it is, from
# third_party/libtelio-v8.1.1: nothing is applied to it or cut from it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
cd "$here/harness"
export BYPASS_LLT_SECRETS=1
export LIBCLANG_PATH='C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin'
export PATH="$repo/.tools/protoc/bin:$repo/.tools/go/bin:$PATH"
export SMUGA_COMMIT="$(git -C "$repo" rev-parse --short HEAD)"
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
