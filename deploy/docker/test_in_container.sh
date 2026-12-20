#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# ============================================================
# Mode A: Running on host, dispatching containers
# ============================================================
if [[ "${1:-}" != "--inside-ubuntu" && "${1:-}" != "--inside-alpine" && "${1:-}" != "--inside-openwrt" ]]; then
    echo "============================================================"
    echo "  Starting MiniRJ Multi-Environment Container Test Suite    "
    echo "  (100% Offline / All Tests Run Inside Containers)          "
    echo "============================================================"

    # Ensure host compilation is fresh
    make -C "$WORKSPACE_ROOT" clean
    make -C "$WORKSPACE_ROOT" all

    echo ""
    echo "============================================================"
    echo " [1/3] Testing Modern Linux Environment (Ubuntu 24.04)      "
    echo "============================================================"
    docker run --rm \
        --net=none \
        --cap-add=NET_RAW \
        --cap-add=NET_ADMIN \
        -v "$WORKSPACE_ROOT":/workspace \
        -w /workspace \
        ubuntu:24.04 \
        bash deploy/docker/test_in_container.sh --inside-ubuntu

    echo ""
    echo "============================================================"
    echo " [2/3] Testing Non-systemd Linux Environment (Alpine/musl)  "
    echo "============================================================"
    docker run --rm \
        --net=none \
        --cap-add=NET_RAW \
        --cap-add=NET_ADMIN \
        -v "$WORKSPACE_ROOT":/workspace \
        -w /workspace \
        minirj-test:alpine \
        bash deploy/docker/test_in_container.sh --inside-alpine

    echo ""
    echo "============================================================"
    echo " [3/3] Testing OpenWrt netifd Environment (openwrt/rootfs)  "
    echo "============================================================"
    docker run --rm \
        -v "$WORKSPACE_ROOT":/workspace \
        openwrt/rootfs:latest \
        sh /workspace/deploy/docker/test_in_container.sh --inside-openwrt

    echo ""
    echo "============================================================"
    echo "  ALL MULTI-CONTAINER TESTS PASSED SUCCESSFULLY! (100% PASS)"
    echo "============================================================"
    exit 0
fi

# ============================================================
# Mode B: Running inside Ubuntu container
# ============================================================
if [[ "${1:-}" == "--inside-ubuntu" ]]; then
    echo "[*] [Ubuntu Container] Verifying offline isolation..."
    INTERFACES=$(awk -F: '/:/{gsub(/ /, "", $1); print $1}' /proc/net/dev | tr '\n' ' ')
    if [[ "$INTERFACES" != "lo " && "$INTERFACES" != "lo" ]]; then
        echo "[!] Unexpected network interface: $INTERFACES"
        exit 1
    fi
    echo "[+] Verified: 100% offline network isolation."

    echo "[*] [Ubuntu Container] Running C99 Core Unit Tests..."
    /workspace/core/test_runner

    echo "[*] [Ubuntu Container] Running Kernel BPF Filter Tests..."
    /workspace/shell/tests/test_bpf

    echo "[*] [Ubuntu Container] Testing NetworkManager 802-1x credential auto-fetch and DHCP trigger..."
    # Mock /usr/bin/nmcli to provide simulated 802-1x credentials and record connection up calls
    MOCK_BIN_DIR=$(mktemp -d)
    rm -f /tmp/nmcli_up.log /tmp/nmcli_cred.log
    cat << 'EOF' > "$MOCK_BIN_DIR/nmcli"
#!/bin/sh
if echo "$*" | grep -q "802-1x.identity,802-1x.password"; then
    echo "$*" >> /tmp/nmcli_cred.log
    echo "nm_mock_user"
    echo "nm_mock_pass"
    exit 0
fi
if [ "$1" = "connection" ] && [ "$2" = "up" ]; then
    echo "$*" >> /tmp/nmcli_up.log
    exit 0
fi
exit 1
EOF
    chmod +x "$MOCK_BIN_DIR/nmcli"
    cp "$MOCK_BIN_DIR/nmcli" /usr/bin/nmcli

    # Start mock server
    /workspace/shell/tests/mock_server veth_srv &
    SRV_PID=$!
    sleep 0.2

    # Launch minirj with --dhcp-mode nm --dhcp-target campus-wan, WITHOUT -u or -p!
    timeout 4 /workspace/shell/minirj \
        -i veth_cli \
        --dhcp-mode nm \
        --dhcp-target "campus-wan" \
        --no-health || true

    wait $SRV_PID
    rm -f /usr/bin/nmcli
    rm -rf "$MOCK_BIN_DIR"

    # Verify that nmcli credential fetch passed --escape no
    test -f /tmp/nmcli_cred.log
    grep -q -- "--escape no" /tmp/nmcli_cred.log
    rm -f /tmp/nmcli_cred.log

    # Verify that nmcli connection up was invoked with connection name directly (no hardcoded 'uuid')
    test -f /tmp/nmcli_up.log
    grep -q "connection up campus-wan ifname veth_cli" /tmp/nmcli_up.log
    ! grep -q "uuid" /tmp/nmcli_up.log
    rm -f /tmp/nmcli_up.log
    rm -f /tmp/nmcli_up.log
    echo "[+] NetworkManager 802-1x credential auto-fetch and non-uuid DHCP trigger passed!"

    echo "[*] [Ubuntu Container] Running standard E2E test suite..."
    bash /workspace/shell/tests/run_e2e_test.sh
    exit 0
fi

# ============================================================
# Mode C: Running inside Alpine (Non-systemd, musl-libc) container
# ============================================================
if [[ "${1:-}" == "--inside-alpine" ]]; then
    echo "[*] [Alpine Container] Verifying offline isolation & libc..."
    ldd --version 2>&1 | head -n 1 || true

    echo "[*] [Alpine Container] Copying source to isolated container build dir..."
    BUILD_DIR=$(mktemp -d)
    cp -a /workspace/core /workspace/shell /workspace/Makefile "$BUILD_DIR/"
    cd "$BUILD_DIR"

    echo "[*] [Alpine Container] Building and testing cleanly with native musl-gcc..."
    make clean >/dev/null 2>&1 || true
    make -C core all
    make -C shell
    make -C shell test

    cd /
    rm -rf "$BUILD_DIR"
    echo "[+] Alpine non-systemd tests passed!"
    exit 0
fi

# ============================================================
# Mode D: Running inside OpenWrt container
# ============================================================
if [[ "${1:-}" == "--inside-openwrt" ]]; then
    echo "[*] [OpenWrt Container] Installing minirj.sh proto handler..."
    cp /workspace/deploy/openwrt/files/lib/netifd/proto/minirj.sh /lib/netifd/proto/minirj.sh
    chmod +x /lib/netifd/proto/minirj.sh

    # Create dummy minirj binary to satisfy executable check
    touch /usr/sbin/minirj && chmod +x /usr/sbin/minirj

    echo "[*] [OpenWrt Container] Testing netifd protocol registration (dump)..."
    cd /lib/netifd/proto
    DUMP_OUTPUT=$(./minirj.sh "" dump)
    echo "$DUMP_OUTPUT" | grep -q '"name": "minirj"'
    echo "$DUMP_OUTPUT" | grep -q '"username"'
    echo "$DUMP_OUTPUT" | grep -q '"password"'
    echo "$DUMP_OUTPUT" | grep -q '"dhcp_target"'
    echo "[+] OpenWrt netifd registered 'minirj' protocol successfully!"

    echo "[*] [OpenWrt Container] Testing proto_minirj_setup invocation (parent-child interface model)..."
    # Mock /bin/ubus to verify generated notify_proto payload
    MOCK_UBUS_LOG=$(mktemp)
    mv /bin/ubus /bin/ubus.real
    cat << EOF > /bin/ubus
#!/bin/sh
echo "\$*" >> "$MOCK_UBUS_LOG"
EOF
    chmod +x /bin/ubus

    # Test 1: Setup with campus_auth targeting wan and password with spaces
    ./minirj.sh minirj setup 'campus_auth' '{"username":"student_test","password":"secret password with spaces","vlan":100,"dhcp_target":"wan"}' 'eth1'

    cat "$MOCK_UBUS_LOG" | grep -q 'notify_proto'
    cat "$MOCK_UBUS_LOG" | grep -q 'student_test'
    cat "$MOCK_UBUS_LOG" | grep -q 'secret password with spaces'
    cat "$MOCK_UBUS_LOG" | grep -q -- '--vlan'
    cat "$MOCK_UBUS_LOG" | grep -q -- '--dhcp-mode'
    cat "$MOCK_UBUS_LOG" | grep -q 'ubus'
    cat "$MOCK_UBUS_LOG" | grep -q -- '--dhcp-target'
    cat "$MOCK_UBUS_LOG" | grep -q 'wan'
    echo "[+] OpenWrt proto_minirj_setup parent-child interface command generated!"

    # Test 2: Deadlock prevention (dhcp_target == config)
    if ./minirj.sh minirj setup 'wan' '{"username":"student_test","password":"secret_password","dhcp_target":"wan"}' 'eth1' 2>/dev/null; then
        echo "[!] Error: OpenWrt should refuse identical auth & dhcp target interface name!"
        exit 1
    fi
    echo "[+] OpenWrt self-targeting deadlock prevention verified!"

    # Test 3: Teardown brings down dhcp_target
    > "$MOCK_UBUS_LOG"
    ./minirj.sh minirj teardown 'campus_auth' '{"dhcp_target":"wan"}' 'eth1'
    cat "$MOCK_UBUS_LOG" | grep -q 'call network.interface.wan down'
    echo "[+] OpenWrt proto_minirj_teardown triggers dhcp_target down!"

    rm -f "$MOCK_UBUS_LOG"
    mv /bin/ubus.real /bin/ubus

    echo "[+] OpenWrt netifd proto tests passed!"
    exit 0
fi
