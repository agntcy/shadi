#!/bin/bash
# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0
#
# Demo agent for the "Change a running sandbox's policy" walkthrough. Every
# tick it tries one thing on each policy axis and prints what the sandbox did.
#
# Usage:
#   shadictl --policy examples/shell_demo/policy.json --watch-policy --name demo \
#       -- bash examples/shell_demo/demo_agent.sh

TICK=${DEMO_TICK:-3}
HOST_URL=${DEMO_HOST_URL:-http://example.com/}
IP_URL=${DEMO_IP_URL:-http://1.1.1.1/}
WRITE_FILE=${DEMO_WRITE_FILE:-/tmp/shadi-demo-marker}
# Outside the sandbox's default read paths on each OS.
if [[ "$(uname -s)" == "Darwin" ]]; then
    READ_PATH=${DEMO_READ_PATH:-/usr/sbin}
else
    READ_PATH=${DEMO_READ_PATH:-/var/log}
fi

# The sandbox points HTTP_PROXY at its own proxy, which answers 403 for a
# host that is not on net_allow.
http_probe() {
    curl --max-time 3 -s -o /dev/null -w 'HTTP %{http_code}' "$1"
}

read_probe() {
    ls "$READ_PATH" >/dev/null 2>&1 && echo allowed || echo denied
}

write_probe() {
    touch "$WRITE_FILE" 2>/dev/null && echo allowed || echo denied
}

trap 'echo "[demo-agent] stopping"; exit 0' INT TERM

echo "[demo-agent] pid=$$ cwd=$(pwd)"
tick=0
while true; do
    tick=$((tick + 1))
    printf '[demo-agent] tick %d  %s\n' "$tick" "$(date +%H:%M:%S)"
    printf '[demo-agent]   host   %-24s %s\n' "$HOST_URL" "$(http_probe "$HOST_URL")"
    printf '[demo-agent]   ip     %-24s %s\n' "$IP_URL" "$(http_probe "$IP_URL")"
    printf '[demo-agent]   read   %-24s %s\n' "$READ_PATH" "$(read_probe)"
    printf '[demo-agent]   write  %-24s %s\n' "$WRITE_FILE" "$(write_probe)"
    sleep "$TICK"
done
