#!/usr/bin/env bash
# zopfli on the payload, cut as Windows' MSZIP reads it. For Linux (WSL
# will do).
#
#   ./zopfli.sh                 the knee: the most iterations that pack
#                               in 120 s here, then the fewest that
#                               come within 0.1% of that
#   ./zopfli.sh knee 60 0.05    the same, for 60 s and 0.05%
#   ./zopfli.sh at 1 15 60      those iteration counts
#   ./zopfli.sh at 15 nosplit   with no cutting inside a block
#   ./zopfli.sh write 15        write built/payload.zopfli-mszip at 15
#                               iterations, for `pack.py read`
#
# The payload is built/payload.bin (`pack.py measure` leaves it there).
#
# zopfli's library is Ubuntu 24.04's own package, fetched by apt (which
# checks it against Ubuntu's signed lists), checked again against the
# SHA-256 below, and unpacked into a folder of ours. Nothing is
# installed and no sudo is asked.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="${XDG_CACHE_HOME:-$HOME/.cache}/smuga-zopfli"
deb=libzopfli1_1.0.3-2_amd64.deb
deb_sha=cca5a02eb4b7b489856a081320017de4bea44e64d74abd0d3c7037b851ead1c0
payload="$here/built/payload.bin"
[ -f "$payload" ] || { echo "zopfli.sh: $payload is not there (pack.py measure)" >&2; exit 1; }

mkdir -p "$work/state/lists/partial" "$work/cache/archives/partial" "$work/root" "$work/debs"
own() { "$1" -o Dir::State="$work/state" -o Dir::Cache="$work/cache" -o Debug::NoLocking=true "${@:2}"; }
if [ ! -f "$work/debs/$deb" ]; then
    own apt-get update >"$work/update.log" 2>&1 || { awk 'NR <= 20' "$work/update.log" >&2; exit 1; }
    (cd "$work/debs" && own apt-get download libzopfli1 >"$work/download.log" 2>&1) || { awk 'NR <= 20' "$work/download.log" >&2; exit 1; }
fi
[ "$(sha256sum "$work/debs/$deb" | cut -d' ' -f1)" = "$deb_sha" ] || { echo "zopfli.sh: $deb is not the file expected" >&2; exit 1; }
dpkg -x "$work/debs/$deb" "$work/root"
so="$(find "$work/root" -name 'libzopfli.so.1.*' -type f | awk 'NR <= 1')"
# Read from Linux's own disk: a Windows folder seen from WSL is slow.
cp "$payload" "$work/payload.bin"
echo "zopfli 1.0.3 (Ubuntu's $deb)"

run() { python3 -I -B "$here/zopfli_blocks.py" "$so" "$work/payload.bin" "$@"; }
case "${1:-knee}" in
knee) run knee "${2:-120}" "${3:-0.1}" ;;
at) run at "${@:2}" ;;
write) run write "$here/built/payload.zopfli-mszip" "${2:?iterations}" ;;
*) echo "unknown: $1" >&2; exit 2 ;;
esac
