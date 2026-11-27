#!/usr/bin/env bash
# Build experiment 020: apply the cuts of experiment 019 to the vendored
# libtelio, build both programs, and put libtelio back whatever happens.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
slim="$repo/experiments/019-slim-rules/slim.py"

python "$slim" apply
trap 'python "$slim" revert' EXIT

cd "$here/harness"
export BYPASS_LLT_SECRETS=1
export LIBCLANG_PATH='C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin'
export PATH="$repo/.tools/protoc/bin:$repo/.tools/go/bin:$PATH"
export SMUGA_COMMIT="$(git -C "$repo" rev-parse --short HEAD)"
cargo auditable build --locked --offline --release --target x86_64-pc-windows-msvc
ls -l target/x86_64-pc-windows-msvc/release/smuga-service.exe target/x86_64-pc-windows-msvc/release/smuga-tray.exe
