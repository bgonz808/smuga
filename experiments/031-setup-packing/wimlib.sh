#!/usr/bin/env bash
# LZMS by wimlib's encoder on the payload, for Windows' decoder to
# read. For Linux (WSL will do).
#
#   ./wimlib.sh                  levels 50 100 100: bytes, seconds and
#                                SHA-256 (the level twice, to see the
#                                same bytes twice); the last block is
#                                left in built/payload.lzms-wimlib for
#                                `pack.py lzms`
#   ./wimlib.sh pack 100         that level only
#   ./wimlib.sh unpack           wimlib's decoder on Windows' own block,
#                                built/payload.lzms-windows
#                                (`pack.py lzms` leaves it there)
#   ./wimlib.sh orders           the four files in every order: which
#                                packs smallest
#
# The payload is built/payload.bin (`pack.py measure` leaves it there).
#
# wimlib's library is Ubuntu 24.04's own package, fetched by apt (which
# checks it against Ubuntu's signed lists), checked again against the
# SHA-256 below, and unpacked into a folder of ours. Nothing is
# installed and no sudo is asked. It needs NTFS-3G's library in turn
# (for parts of wimlib not used here), taken from the system if there
# and fetched the same way if not.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="${XDG_CACHE_HOME:-$HOME/.cache}/smuga-wimlib"
pins="
8fafe7cd0e700ded482a49428ce7d2748b3c4e452a7bf4003e481c1ed8f52a3a  libwim15t64_1.14.4-1.1build2_amd64.deb
4ae668265884cbccb44d01a389cee7909343916627d21b04a7f202719d916071  libntfs-3g89t64_1%3a2022.10.3-1.2ubuntu3.2_amd64.deb
"
payload="$here/built/payload.bin"
[ -f "$payload" ] || { echo "wimlib.sh: $payload is not there (pack.py measure)" >&2; exit 1; }

# Unpacked afresh each run, so that nothing is used that was not
# checked in this run.
rm -rf "$work/root"
mkdir -p "$work/state/lists/partial" "$work/cache/archives/partial" "$work/root" "$work/debs"
own() { "$1" -o Dir::State="$work/state" -o Dir::Cache="$work/cache" -o Debug::NoLocking=true "${@:2}"; }
# Fetch a package unless it is already here, and unpack it only if it
# is, by SHA-256, one of the files named above.
take() {
    local deb
    deb="$(find "$work/debs" -name "$1_*.deb" | awk 'NR <= 1')"
    if [ -z "$deb" ]; then
        [ -n "$(find "$work/state/lists" -maxdepth 1 -name '*_Packages*' | awk 'NR <= 1')" ] ||
            own apt-get update >"$work/update.log" 2>&1 || { awk 'NR <= 20' "$work/update.log" >&2; exit 1; }
        (cd "$work/debs" && own apt-get download "$1" >"$work/download.log" 2>&1) || { awk 'NR <= 20' "$work/download.log" >&2; exit 1; }
        deb="$(find "$work/debs" -name "$1_*.deb" | awk 'NR <= 1')"
    fi
    printf '%s\n' "$pins" | grep -qxF "$(sha256sum "$deb" | cut -d' ' -f1)  $(basename "$deb")" ||
        { echo "wimlib.sh: $(basename "$deb") is not a file expected ($(sha256sum "$deb" | cut -d' ' -f1))" >&2; exit 1; }
    dpkg -x "$deb" "$work/root"
    echo "$(basename "$deb")"
}
take libwim15t64
so="$(find "$work/root" -name 'libwim.so.*' -type f | awk 'NR <= 1')"
libs="$(dirname "$so"):$work/root/lib/x86_64-linux-gnu:$work/root/usr/lib/x86_64-linux-gnu"
# What the library needs and this system lacks.
for name in $(LD_LIBRARY_PATH="$libs" ldd "$so" | awk '/not found/ { print $1 }'); do
    case "$name" in
    libntfs-3g.so.*) take libntfs-3g89t64 ;;
    *) echo "wimlib.sh: $name is needed and not known here" >&2; exit 1 ;;
    esac
done
# Read from Linux's own disk: a Windows folder seen from WSL is slow.
cp "$payload" "$work/payload.bin"

run() { LD_LIBRARY_PATH="$libs" python3 -I -B "$here/wimlib_lzms.py" "$so" "$@"; }
case "${1:-pack}" in
pack)
    shift || true
    # shellcheck disable=SC2068  # each level a word of its own
    run pack "$work/payload.bin" "$here/built/payload.lzms-wimlib" ${@:-50 100 100}
    ;;
unpack) run unpack "$here/built/payload.lzms-windows" "$work/payload.bin" ;;
orders)
    # The payload's own order (pack.py's CARRIED), each with its length.
    parts=()
    for name in smuga-service.exe smuga-tray.exe smuga.exe wireguard.dll; do
        parts+=("$name=$(stat -c %s "$here/../../built/winhttp/$name")")
    done
    run orders "$work/payload.bin" "${parts[@]}"
    ;;
*) echo "unknown: $1" >&2; exit 2 ;;
esac
