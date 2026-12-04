#!/usr/bin/env bash
# Delay and loss for the DoQ lab's loss test, inside WSL, as root, on
# packets to and from ONE address only (the resolver the relays reach).
# WSL here mirrors Windows' interfaces: this changes queueing in WSL's
# own Linux stack, never a Windows adapter. Other traffic leaving WSL is
# queued without delay or loss.
#
#   wsl_netem.sh set <address> <delay ms each way> <loss % each way>
#   wsl_netem.sh show
#   wsl_netem.sh clear
set -euo pipefail
state=/run/smuga-netem-dev
ifb=ifb-smuga
case "${1:-}" in
set)
    address=$2 delay=$3 loss=$4
    dev=$(ip -o route get "$address" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
    [ -n "$dev" ] || { echo "no route to $address" >&2; exit 1; }
    echo "$dev" > "$state"
    modprobe sch_netem; modprobe ifb; modprobe cls_u32; modprobe act_mirred
    tc qdisc del dev "$dev" root 2>/dev/null || true
    tc qdisc del dev "$dev" ingress 2>/dev/null || true
    ip link add "$ifb" type ifb 2>/dev/null || true
    ip link set "$ifb" up
    tc qdisc del dev "$ifb" root 2>/dev/null || true
    # Out: a fourth band, which the default priority map never uses, so
    # that only the filtered packets reach netem.
    tc qdisc add dev "$dev" root handle 1: prio bands 4
    tc qdisc add dev "$dev" parent 1:4 handle 40: netem delay "${delay}ms" loss "${loss}%"
    tc filter add dev "$dev" parent 1: protocol ip prio 1 u32 match ip dst "$address/32" flowid 1:4
    # In: packets from the address sent through the ifb device's netem.
    tc qdisc add dev "$dev" handle ffff: ingress
    tc filter add dev "$dev" parent ffff: protocol ip prio 1 u32 match ip src "$address/32" action mirred egress redirect dev "$ifb"
    tc qdisc add dev "$ifb" root netem delay "${delay}ms" loss "${loss}%"
    echo "netem on $dev for $address: ${delay} ms and ${loss}% each way"
    ;;
show)
    dev=$(cat "$state" 2>/dev/null || true)
    [ -n "$dev" ] && tc -s qdisc show dev "$dev" | grep -A2 netem
    tc -s qdisc show dev "$ifb" 2>/dev/null | grep -A2 netem || true
    ;;
clear)
    dev=$(cat "$state" 2>/dev/null || true)
    if [ -n "$dev" ]; then
        tc qdisc del dev "$dev" root 2>/dev/null || true
        tc qdisc del dev "$dev" ingress 2>/dev/null || true
    fi
    ip link del "$ifb" 2>/dev/null || true
    rm -f "$state"
    echo "netem cleared"
    ;;
*)
    echo "usage: $0 set <address> <delay ms> <loss %> | show | clear" >&2
    exit 2
    ;;
esac
