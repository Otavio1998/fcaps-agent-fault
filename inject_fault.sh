#!/usr/bin/env bash
set -euo pipefail

ROUTER_CONTAINER="${1:-r1}"
PRIMARY_IP_MATCH="${2:-10.0.12.}"
LOSS_PCT="${3:-80%}"
STATE_FILE="${4:-/tmp/fcaps_fault.ts}"

IFACE="$(docker exec "$ROUTER_CONTAINER" sh -c "ip -o -4 addr show | awk -v pfx='$PRIMARY_IP_MATCH' '\$4 ~ pfx {print \$2; exit}'")"

if [ -z "$IFACE" ]; then
  echo "Erro: interface com IP contendo '$PRIMARY_IP_MATCH' não encontrada em $ROUTER_CONTAINER." >&2
  exit 1
fi

if docker exec "$ROUTER_CONTAINER" tc qdisc show dev "$IFACE" | grep -q "netem"; then
  docker exec "$ROUTER_CONTAINER" tc qdisc change dev "$IFACE" root netem loss "$LOSS_PCT"
else
  docker exec "$ROUTER_CONTAINER" tc qdisc add dev "$IFACE" root netem loss "$LOSS_PCT"
fi

FAULT_TS="$(date +%s.%N)"
printf '%s\n' "$FAULT_TS" > "$STATE_FILE"

echo "Falha injetada em $ROUTER_CONTAINER ($IFACE): loss=$LOSS_PCT | ts=$FAULT_TS | arquivo=$STATE_FILE"