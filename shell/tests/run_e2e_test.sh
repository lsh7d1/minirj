#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$SCRIPT_DIR/../minirj"
SERVER="$SCRIPT_DIR/mock_server"

echo "[*] Running E2E 802.1X Handshake Test..."

# Test 1: Direct CLI credentials
"$SERVER" veth_srv &
SRV_PID=$!
sleep 0.2

timeout 4 "$BIN" -i veth_cli -u student_cli -p pass_cli --dhcp-mode none --no-health || true
wait $SRV_PID
echo "[+] Test 1 (CLI args) Passed!"

# Test 2: Single Configuration File (--config)
TMP_CONF=$(mktemp)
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

timeout 4 "$BIN" -c "$TMP_CONF" || true
wait $SRV_PID
rm -f "$TMP_CONF"
echo "[+] Test 2 (Single Config File) Passed!"

# Test 3: Environment Variables
"$SERVER" veth_srv &
SRV_PID=$!
sleep 0.2

MINIRJ_INTERFACE=veth_cli \
MINIRJ_USERNAME=student_env \
MINIRJ_PASSWORD=pass_env \
MINIRJ_DHCP_MODE=none \
MINIRJ_HEALTH_CHECK=0 \
timeout 4 "$BIN" || true
wait $SRV_PID
echo "[+] Test 3 (Environment Variables) Passed!"

# Test 4: Link carrier detection and hotplug re-authentication (RTMGRP_LINK)
echo "[*] Testing link carrier detection & hotplug re-auth..."
CLI_LOG=$(mktemp)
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

kill -TERM $CLI_PID 2>/dev/null || true
wait $CLI_PID 2>/dev/null || true

grep -q "link status changed: DOWN" "$CLI_LOG"
grep -q "link status changed: UP" "$CLI_LOG"
grep -q "carrier restored; restarting authentication" "$CLI_LOG"
rm -f "$CLI_LOG"
echo "[+] Test 4 (Link Hotplug / RTMGRP_LINK) Passed!"

# Test 5: External health command execution (system() without SIGCHLD interference)
echo "[*] Testing external health probe command execution..."
"$SERVER" veth_srv &
SRV_PID=$!
sleep 0.2

CLI_LOG=$(mktemp)
timeout 3 "$BIN" -i veth_cli -u student_hc -p pass_hc --dhcp-mode none --health-cmd "true" > "$CLI_LOG" 2>&1 || true
wait $SRV_PID

! grep -q "health check failed" "$CLI_LOG"
rm -f "$CLI_LOG"
echo "[+] Test 5 (Health command execution) Passed!"

echo "[+] ALL E2E TESTS PASSED SUCCESSFULLY!"
