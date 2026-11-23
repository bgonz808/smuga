#!/usr/bin/env bash
# Run the live-tunnel harness twice: classic, then post-quantum.
# Must be run from an elevated (administrator) Git Bash.
#
# The Nord access token is needed once. It is taken from NORD_TOKEN if set,
# otherwise prompted for without echo, and is never written to disk.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
exe="$here/harness/target/x86_64-pc-windows-msvc/release/smuga-exp-007.exe"
idle="${IDLE_SECS:-120}"

[ -x "$exe" ] || { echo "build the harness first (see README.md)"; exit 1; }
[ -f "$(dirname "$exe")/wireguard.dll" ] || {
  echo "copy wireguard.dll beside the harness exe (see README.md)"; exit 1; }

# The harness caches the NordLynx key with DPAPI after the first run, so the
# token is only asked for when no cached key exists.
keyfile="$(cygpath -u "$LOCALAPPDATA")/smuga/dev/nordlynx-key.dpapi"
if [ ! -f "$keyfile" ] && [ -z "${NORD_TOKEN:-}" ]; then
  read -rs -p "Nord access token: " NORD_TOKEN; echo
fi
export NORD_TOKEN="${NORD_TOKEN:-}"

# Appended to each result file so a result can be tied to the exact binary,
# source and moment that produced it.
provenance() {
  local repo; repo="$(cd "$here/../.." && pwd)"
  echo "--- provenance"
  echo "run finished (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "harness sha256: $(sha256sum "$exe" | cut -c1-64)"
  echo "wireguard.dll sha256: $(sha256sum "$(dirname "$exe")/wireguard.dll" | cut -c1-64)"
  echo "smuga commit: $(git -C "$repo" rev-parse HEAD)"
  if [ -n "$(git -C "$repo" status --porcelain -- experiments/007-live-tunnel/harness)" ]; then
    echo "harness source: MODIFIED since that commit"
  else
    echo "harness source: clean at that commit"
  fi
  echo "libtelio commit: $(git -C "$repo/third_party/libtelio" rev-parse HEAD)"
  echo "windows: $(cmd //c ver | tr -d '\r' | grep -v '^$')"
}

mkdir -p "$here/out/raw"
status=0
NORD_TOKEN="$NORD_TOKEN" "$exe" --idle "$idle" \
  --out "$here/out/result-classic.txt" --log "$here/out/raw/telio-classic.log" || status=1
provenance >> "$here/out/result-classic.txt"
echo
NORD_TOKEN="$NORD_TOKEN" "$exe" --pq --idle "$idle" \
  --out "$here/out/result-pq.txt" --log "$here/out/raw/telio-pq.log" || status=1
provenance >> "$here/out/result-pq.txt"
unset NORD_TOKEN
exit $status
