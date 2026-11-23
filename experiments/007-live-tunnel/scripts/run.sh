#!/usr/bin/env bash
# Run the live-tunnel harness twice: classic, then post-quantum.
# Must be run from an elevated (administrator) Git Bash.
#
# The Nord access token is taken from NORD_TOKEN if set; otherwise it is
# prompted for without echo. It is never written to disk.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
exe="$here/harness/target/x86_64-pc-windows-msvc/release/smuga-exp-007.exe"
idle="${IDLE_SECS:-120}"

[ -x "$exe" ] || { echo "build the harness first (see README.md)"; exit 1; }
[ -f "$(dirname "$exe")/wireguard.dll" ] || {
  echo "copy wireguard.dll beside the harness exe (see README.md)"; exit 1; }

if [ -z "${NORD_TOKEN:-}" ]; then
  read -rs -p "Nord access token: " NORD_TOKEN; echo
fi
export NORD_TOKEN

mkdir -p "$here/out/raw"
status=0
NORD_TOKEN="$NORD_TOKEN" "$exe" --idle "$idle" \
  --out "$here/out/result-classic.txt" --log "$here/out/raw/telio-classic.log" || status=1
echo
NORD_TOKEN="$NORD_TOKEN" "$exe" --pq --idle "$idle" \
  --out "$here/out/result-pq.txt" --log "$here/out/raw/telio-pq.log" || status=1
unset NORD_TOKEN
exit $status
