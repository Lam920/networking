#!/usr/bin/env bash
# Topology 1: one "client" namespace sending traffic to the host over a veth pair.
#
#   [netns ft-client]  veth-c ======== veth-h  [host]
#      10.10.0.2/24                     10.10.0.1/24
#
# Usage:
#   sudo ./topo1.sh up            # create topology
#   sudo ./topo1.sh up nooffload  # create + disable TSO/GSO/GRO (see real MTU-sized frames)
#   sudo ./topo1.sh down          # tear everything down
#   sudo ./topo1.sh status        # show what exists

set -euo pipefail

NS=ft-client
VETH_H=veth-h
VETH_C=veth-c
IP_H=10.10.0.1
IP_C=10.10.0.2
PREFIX=24
NFT_TABLE=flowtest

need_root() {
    [[ $EUID -eq 0 ]] || { echo "Run as root (sudo)"; exit 1; }
}

up() {
    if ip netns list | grep -qw "$NS"; then
        echo "Namespace $NS already exists, run '$0 down' first"; exit 1
    fi

    ip netns add "$NS"
    ip link add "$VETH_H" type veth peer name "$VETH_C"
    ip link set "$VETH_C" netns "$NS"

    ip addr add "$IP_H/$PREFIX" dev "$VETH_H"
    ip link set "$VETH_H" up

    ip -n "$NS" addr add "$IP_C/$PREFIX" dev "$VETH_C"
    ip -n "$NS" link set "$VETH_C" up
    ip -n "$NS" link set lo up
    ip -n "$NS" route add default via "$IP_H"

    if [[ "${1:-}" == "nooffload" ]]; then
        ethtool -K "$VETH_H" tso off gso off gro off >/dev/null
        ip netns exec "$NS" ethtool -K "$VETH_C" tso off gso off gro off >/dev/null
        echo "Offloads disabled on both veth ends"
    fi

    # Make sure the kernel actually tracks connections in the host namespace,
    # so 'conntrack -L' can be used as the reference answer.
    # (Conntrack hooks are only registered when some rule uses them.)
    if command -v nft >/dev/null; then
        nft "add table inet $NFT_TABLE"
        nft "add chain inet $NFT_TABLE input { type filter hook input priority 0; policy accept; }"
        nft "add rule inet $NFT_TABLE input ct state established,related counter accept"
    fi

    echo "Topology up:"
    echo "  host   $VETH_H  $IP_H"
    echo "  netns  $NS  $VETH_C  $IP_C"
    echo "Sniff on: $VETH_H"
}

down() {
    nft "delete table inet $NFT_TABLE" 2>/dev/null || true
    ip link del "$VETH_H" 2>/dev/null || true   # deleting one end removes the peer
    ip netns del "$NS" 2>/dev/null || true
    echo "Topology removed"
}

status() {
    echo "== host side =="
    ip -br addr show "$VETH_H" 2>/dev/null || echo "$VETH_H not present"
    echo "== namespace $NS =="
    ip -n "$NS" -br addr 2>/dev/null || echo "$NS not present"
}

need_root
case "${1:-}" in
    up)     up "${2:-}" ;;
    down)   down ;;
    status) status ;;
    *)      echo "Usage: $0 {up [nooffload]|down|status}"; exit 1 ;;
esac