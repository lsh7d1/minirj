#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$SCRIPT_DIR/../minirj"
SERVER="$SCRIPT_DIR/mock_server"

if [[ $(ip -o link show | cut -d: -f2) != ' lo' ]]; then
    echo 'Run this test in a fresh network namespace via make test' >&2
    exit 1
fi

run_client() {
    local status=0
    timeout -k 2 4 "$BIN" "$@" || status=$?
    if (( status != 124 )); then
        echo "Unexpected client status $status (expected timeout 124)" >&2
        return 1
    fi
}

echo "[*] Running E2E 802.1X Handshake Test..."

# Test 1: Direct CLI credentials
"$SERVER" veth_srv &
SRV_PID=$!
sleep 0.2

run_client -i veth_cli -u student_cli -p pass_cli --dhcp-mode none --no-health
wait $SRV_PID
echo "[+] Test 1 (CLI args) Passed!"

# Test 2: Single Configuration File (--config)
TMP_CONF=$(mktemp)
trap 'rm -f "$TMP_CONF"' EXIT
cat << 'EOF' > "$TMP_CONF"
INTERFACE=veth_cli
USERNAME=student_conf
PASSWORD=pass_conf
DHCP_MODE=none
HEALTH_CHECK=0
EOF

"$SERVER" veth_srv &
SRV_PID=$!
sleep 0.2

run_client -c "$TMP_CONF"
wait $SRV_PID
rm -f "$TMP_CONF"
trap - EXIT
echo "[+] Test 2 (Single Config File) Passed!"

# Test 3: Environment Variables
"$SERVER" veth_srv &
SRV_PID=$!
sleep 0.2

MINIRJ_INTERFACE=veth_cli \
MINIRJ_USERNAME=student_env \
MINIRJ_PASSWORD=pass_env \
MINIRJ_DHCP_MODE=none \
run_client --no-health
wait $SRV_PID
echo "[+] Test 3 (Environment Variables) Passed!"

# Test 4: Link carrier detection and hotplug re-authentication (RTMGRP_LINK)
echo "[*] Testing link carrier detection & hotplug re-auth..."
CLI_LOG=$(mktemp)
trap 'rm -f "$CLI_LOG"; if [[ -n ${CLI_PID:-} ]]; then kill -TERM "$CLI_PID"; fi' EXIT
CLI_PID=
"$SERVER" veth_srv &
SRV_PID=$!
sleep 0.2

"$BIN" -i veth_cli -u student_link -p pass_link --dhcp-mode none --no-health > "$CLI_LOG" 2>&1 &
CLI_PID=$!
wait $SRV_PID

# Simulate cable unplug: link down
"$SERVER" --link-down veth_cli
sleep 0.3

# Start second server instance for re-authentication
"$SERVER" veth_srv &
SRV_PID=$!
sleep 0.2

# Simulate cable plug back in: link up
"$SERVER" --link-up veth_cli
wait $SRV_PID

kill -TERM "$CLI_PID"
wait "$CLI_PID"
CLI_PID=

grep -q "link status changed: DOWN" "$CLI_LOG"
grep -q "link status changed: UP" "$CLI_LOG"
grep -q "carrier restored; restarting authentication" "$CLI_LOG"
echo "[+] Test 4 (Link Hotplug / RTMGRP_LINK) Passed!"

# Test 5: External health command on a ready IPv4 path
echo "[*] Testing external health probe command execution..."
ip -4 addr add 192.0.2.2/24 dev veth_cli
ip -4 route add default via 192.0.2.1 dev veth_cli
"$SERVER" veth_srv &
SRV_PID=$!
sleep 0.2

run_client -i veth_cli -u student_hc -p pass_hc --dhcp-mode none \
    --health-cmd 'echo "probe $MINIRJ_HEALTH_INTERFACE $MINIRJ_HEALTH_SOURCE"' > "$CLI_LOG" 2>&1
wait $SRV_PID

if grep -F 'health check failed' "$CLI_LOG"; then
    exit 1
fi
grep -Fxq 'probe veth_cli 192.0.2.2' "$CLI_LOG"
echo "[+] Test 5 (Health command execution) Passed!"

echo "[+] ALL E2E TESTS PASSED SUCCESSFULLY!"
