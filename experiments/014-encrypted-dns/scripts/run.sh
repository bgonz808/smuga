#!/usr/bin/env bash
# Experiment 014: encrypted DNS on the tunnel adapter. Run from an elevated Git Bash.
#
# For about 60 s per run, ALL of this machine's traffic goes through the
# VPN. Open connections are reset when it switches, and for a few seconds
# near the end of each run nothing can leave at all. The firewall rules
# remove themselves when the harness exits, however it exits.
#
#   PEER=100.x.y.z:22 run.sh    both variants, one after the other
#
# PEER (optional) is a tailnet device that answers; it is not written to
# the result files.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
exe="$here/harness/target/x86_64-pc-windows-msvc/release/smuga-exp-014.exe"
hold="${HOLD_SECS:-30}"

[ -x "$exe" ] || { echo "build the harness first (see README.md)"; exit 1; }
[ -f "$(dirname "$exe")/wireguard.dll" ] || {
  echo "copy wireguard.dll beside the harness exe (see README.md)"; exit 1; }

provenance() {
  local repo; repo="$(cd "$here/../.." && pwd)"
  echo "--- provenance"
  echo "run finished (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "harness sha256: $(sha256sum "$exe" | cut -c1-64)"
  echo "wireguard.dll sha256: $(sha256sum "$(dirname "$exe")/wireguard.dll" | cut -c1-64)"
  echo "smuga commit: $(git -C "$repo" rev-parse HEAD)"
  if [ -n "$(git -C "$repo" status --porcelain -- experiments/014-encrypted-dns/harness)" ]; then
    echo "harness source: MODIFIED since that commit"
  else
    echo "harness source: clean at that commit"
  fi
  echo "libtelio commit: $(git -C "$repo/third_party/libtelio" rev-parse HEAD)"
  echo "windows: $(cmd //c ver | tr -d '\r' | grep -v '^$')"
}

mkdir -p "$here/out/raw"
one() {
  local name="$1"; shift
  local peer=(); [ -n "${PEER:-}" ] && peer=(--peer "$PEER")
  "$exe" --hold "$hold" "${peer[@]}" "$@" \
    --out "$here/out/result-$name.txt" --log "$here/out/raw/telio-$name.log"
  provenance >> "$here/out/result-$name.txt"
}

# 1. Control first: the resolver as plain DNS. Names should NOT resolve
#    once port 53 is blocked. A FAIL would mean the test cannot tell the
#    two apart.
one plain --resolver plain
# 2. Resolver set with a DNS-over-HTTPS template: names should resolve
#    although port 53 is blocked.
one doh --resolver doh
echo "experiment 014 block finished"
