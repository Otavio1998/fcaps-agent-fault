#!/usr/bin/env bash
set -euo pipefail

ROUTER_CONTAINER="${1:-r1}"
PRIMARY_IP_MATCH="${2:-10.0.12.}"
TARGET_PREFIX="${3:-10.0.20.0/24}"
PRIMARY_NEXT_HOP="${4:-10.0.12.2}"
STATE_FILE="${5:-/tmp/fcaps_fault.ts}"

IFACE="$(docker exec "$ROUTER_CONTAINER" sh -c "ip -o -4 addr show | awk -v pfx='$PRIMARY_IP_MATCH' '\$4 ~ pfx {print \$2; exit}'")"

if [ -n "$IFACE" ]; then
  docker exec "$ROUTER_CONTAINER" tc qdisc del dev "$IFACE" root 2>/dev/null || true
  docker exec "$ROUTER_CONTAINER" ip route replace "$TARGET_PREFIX" via "$PRIMARY_NEXT_HOP" dev "$IFACE" 2>/dev/null || true
fi

rm -f "$STATE_FILE"
echo "Falha removida, rota primária restaurada e estado limpo ($STATE_FILE)."