#!/usr/bin/env bash
# Run the kill-switch harness. Must be run from an elevated Git Bash.
#
# While it runs, ALL other outbound connections on this machine are blocked
# for a few seconds at a time (about 15 s in total). The rules remove
# themselves when the harness exits, however it exits.
#
#   run.sh              tunnel and kill switch (needs the key cached by 007)
#   run.sh --no-tunnel  kill switch only
#   NAME=x run.sh ARGS  any harness variant, written to out/result-x.txt
#
# With --hold SECS the block lasts that long. See followup.sh.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
exe="$here/harness/target/x86_64-pc-windows-msvc/release/smuga-exp-008.exe"

[ -x "$exe" ] || { echo "build the harness first (see README.md)"; exit 1; }
[ -f "$(dirname "$exe")/wireguard.dll" ] || {
  echo "copy wireguard.dll beside the harness exe (see README.md)"; exit 1; }

# Appended to the result file so a result can be tied to the exact binary,
# source and moment that produced it.
provenance() {
  local repo; repo="$(cd "$here/../.." && pwd)"
  echo "--- provenance"
  echo "run finished (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "harness sha256: $(sha256sum "$exe" | cut -c1-64)"
  echo "wireguard.dll sha256: $(sha256sum "$(dirname "$exe")/wireguard.dll" | cut -c1-64)"
  echo "smuga commit: $(git -C "$repo" rev-parse HEAD)"
  if [ -n "$(git -C "$repo" status --porcelain -- experiments/008-kill-switch/harness)" ]; then
    echo "harness source: MODIFIED since that commit"
  else
    echo "harness source: clean at that commit"
  fi
  echo "libtelio commit: $(git -C "$repo/third_party/libtelio" rev-parse HEAD)"
  echo "windows: $(cmd //c ver | tr -d '\r' | grep -v '^$')"
}

mkdir -p "$here/out/raw"
name="result-tunnel"; [ "${1:-}" = "--no-tunnel" ] && name="result-no-tunnel"
[ -n "${NAME:-}" ] && name="result-$NAME"
status=0
"$exe" "$@" --out "$here/out/$name.txt" --log "$here/out/raw/telio-$name.log" || status=1
provenance >> "$here/out/$name.txt"
exit $status
