#!/bin/sh
# Prepares the resolver's network stack for the DNS-collector, then idles (main.py execs tcpreplay).
#
#  1. Creates the dummy interface replay0 the pcaps are replayed on.
#  2. Finds the interface that holds the resolver's client-network address and writes the collector
#     configuration with it. Docker picks the names (eth0, eth1, ...), so it is looked up, not assumed;
#     the collector image has no shell to do this itself.
#
# The container is healthy once $READY exists; the collector starts after that (docker-compose.yml).
set -eu
CLIENT_IP="${CLIENT_IP:-172.16.0.2}"
TEMPLATE="${TEMPLATE:-/collector/config.yml}"
RENDERED="${RENDERED:-/collector/config.generated.yml}"
READY="${READY:-/tmp/tunframe-ready}"

rm -f "$READY"
ip link show replay0 >/dev/null 2>&1 || ip link add replay0 type dummy
ip link set replay0 up

device=$(ip -o -4 addr show | awk -v ip="$CLIENT_IP" '{ split($4, a, "/"); if (a[1] == ip) { print $2; exit } }')
if [ -z "$device" ]; then
    echo "no interface with $CLIENT_IP" >&2
    exit 1
fi
grep -q '{CLIENT_INTERFACE}' "$TEMPLATE" || { echo "$TEMPLATE has no {CLIENT_INTERFACE}" >&2; exit 1; }
sed "s/{CLIENT_INTERFACE}/$device/" "$TEMPLATE" > "$RENDERED"
touch "$READY"
echo "replay0 ready, client network on $device"
exec "$@"
