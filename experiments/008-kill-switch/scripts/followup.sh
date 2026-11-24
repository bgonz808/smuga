#!/usr/bin/env bash
# Follow-up runs for experiment 008, as one block from one elevated shell.
#
# PEER must be the address and port of a tailnet device that answers, for
# example PEER=100.x.y.z:22. It is not written to the result files.
#
#   followup.sh quick   two short runs, about 1 minute blocked
#   followup.sh long    two hold runs (200 s and 300 s), about 9 minutes blocked
#   followup.sh         both
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
: "${PEER:?set PEER=IP:PORT of a tailnet device}"
hold="${HOLD_SECS:-200}"

part="${1:-all}"   # quick | long | all

if [ "$part" != long ]; then
  # Quick part, about 1 minute blocked in total.
  # Can the tunnel CONNECT with the kill switch already on? A full
  # handshake under the kill switch; a rekey is the same exchange.
  NAME=engage-first "$here/run.sh" --engage-first --peer "$PEER"
  # The same without the server permit: is that permit needed?
  # A FAIL here means "yes, it is needed".
  NAME=engage-first-no-endpoint "$here/run.sh" --engage-first --no-endpoint-permit
fi
if [ "$part" != quick ]; then
  # Long part, about 9 minutes blocked in total.
  # Does it hold past 180 s, when WireGuard must have rekeyed, with a
  # tailnet device reachable?
  NAME=hold "$here/run.sh" --hold "$hold" --peer "$PEER" --renew-dhcp
  # Does Tailscale need its program permit, or is the adapter permit enough?
  # A FAIL here means "yes, it is needed".
  NAME=no-tailscale-app "$here/run.sh" --hold "${TS_HOLD_SECS:-300}" --peer "$PEER" --no-tailscale-app-permit
fi
echo "follow-up block finished"
