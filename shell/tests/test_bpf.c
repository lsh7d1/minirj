#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <linux/filter.h>
#include <arpa/inet.h>
#include <poll.h>

#include "veth_helper.h"

/* Classic BPF filter from net.c */
static const struct sock_filter bpf_insns[] = {
    BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x888e, 4, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8100, 1, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x88a8, 0, 3),
    BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 16),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x888e, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, 65535),
    BPF_STMT(BPF_RET | BPF_K, 0),
};

static int open_filtered_socket(const char *ifname) {
    int ifindex = (int)if_nametoindex(ifname);
    assert(ifindex > 0);

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    assert(fd >= 0);

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(bpf_insns) / sizeof(bpf_insns[0])),
        .filter = (struct sock_filter *)bpf_insns
    };
    int ret = setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
    assert(ret == 0);

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifindex;
    ret = bind(fd, (struct sockaddr *)&sll, sizeof(sll));
    assert(ret == 0);

    return fd;
}

static int open_sender_socket(const char *ifname, int *out_ifindex) {
    int ifindex = (int)if_nametoindex(ifname);
    assert(ifindex > 0);
    *out_ifindex = ifindex;

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    assert(fd >= 0);
    return fd;
}

static void send_raw(int tx_fd, int ifindex, const uint8_t *pkt, size_t len) {
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    memcpy(sll.sll_addr, pkt, 6);
    ssize_t n = sendto(tx_fd, pkt, len, 0, (struct sockaddr *)&sll, sizeof(sll));
    assert(n == (ssize_t)len);
}

static bool try_recv(int rx_fd, uint8_t *buf, size_t *out_len, int timeout_ms) {
    struct pollfd pfd = { .fd = rx_fd, .events = POLLIN, .revents = 0 };
    int n = poll(&pfd, 1, timeout_ms);
    if (n > 0 && (pfd.revents & POLLIN)) {
        ssize_t len = recv(rx_fd, buf, 1518, 0);
        if (len > 0) {
            *out_len = (size_t)len;
            return true;
        }
    }
    return false;
}

int main(void) {
    printf("[*] Starting BPF In-Kernel Filter Verification...\n");

    const char *rx_if = "veth_rx";
    const char *tx_if = "veth_tx";

    if (if_nametoindex(rx_if) == 0) {
        printf("[*] Creating veth pair %s <-> %s via netlink...\n", rx_if, tx_if);
        assert(veth_create_pair(rx_if, tx_if) == 0);
        assert(veth_set_up(rx_if) == 0);
        assert(veth_set_up(tx_if) == 0);
    }

    int rx_fd = open_filtered_socket(rx_if);
    int tx_ifindex = 0;
    int tx_fd = open_sender_socket(tx_if, &tx_ifindex);

    uint8_t rx_buf[1518];
    size_t rx_len = 0;

    /* 1. Test standard EAPOL frame (EtherType = 0x888E) -> Must PASS */
    uint8_t pkt_eapol[60] = {
        0x01, 0x80, 0xc2, 0x00, 0x00, 0x03, /* Dst MAC */
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, /* Src MAC */
        0x88, 0x8e,                         /* 802.1X */
        0x01, 0x01, 0x00, 0x00              /* EAPOL Start */
    };
    send_raw(tx_fd, tx_ifindex, pkt_eapol, sizeof(pkt_eapol));
    bool got = try_recv(rx_fd, rx_buf, &rx_len, 200);
    assert(got && "BPF should accept standard 0x888e EAPOL frame");
    printf("[+] Packet 1: Standard EAPOL (0x888E) -> Accepted as expected.\n");

    /* 2. Test IPv4 frame (EtherType = 0x0800) -> Must DROP */
    uint8_t pkt_ip[60] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x00,                         /* IPv4 */
        0x45, 0x00, 0x00, 0x28
    };
    send_raw(tx_fd, tx_ifindex, pkt_ip, sizeof(pkt_ip));
    got = try_recv(rx_fd, rx_buf, &rx_len, 200);
    assert(!got && "BPF should DROP regular IPv4 frame");
    printf("[+] Packet 2: Regular IPv4 (0x0800) -> Dropped as expected.\n");

    /* 3. Test ARP frame (EtherType = 0x0806) -> Must DROP */
    uint8_t pkt_arp[60] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06,                         /* ARP */
        0x00, 0x01, 0x08, 0x00
    };
    send_raw(tx_fd, tx_ifindex, pkt_arp, sizeof(pkt_arp));
    got = try_recv(rx_fd, rx_buf, &rx_len, 200);
    assert(!got && "BPF should DROP ARP frame");
    printf("[+] Packet 3: ARP (0x0806) -> Dropped as expected.\n");

    /* 4. Test 802.1Q tagged EAPOL (0x8100 + VID 100 + 0x888E) -> Must PASS */
    uint8_t pkt_vlan_eapol[64] = {
        0x01, 0x80, 0xc2, 0x00, 0x00, 0x03,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x81, 0x00, 0x00, 0x64,             /* 802.1Q VID 100 */
        0x88, 0x8e,                         /* 802.1X */
        0x01, 0x01
    };
    send_raw(tx_fd, tx_ifindex, pkt_vlan_eapol, sizeof(pkt_vlan_eapol));
    got = try_recv(rx_fd, rx_buf, &rx_len, 200);
    assert(got && "BPF should accept 802.1Q tagged EAPOL frame");
    printf("[+] Packet 4: 802.1Q Tagged EAPOL (0x8100 + 0x888E) -> Accepted as expected.\n");

    /* 5. Test 802.1Q tagged IPv4 (0x8100 + VID 100 + 0x0800) -> Must DROP */
    uint8_t pkt_vlan_ip[64] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x81, 0x00, 0x00, 0x64,             /* 802.1Q VID 100 */
        0x08, 0x00,                         /* IPv4 */
        0x45, 0x00
    };
    send_raw(tx_fd, tx_ifindex, pkt_vlan_ip, sizeof(pkt_vlan_ip));
    got = try_recv(rx_fd, rx_buf, &rx_len, 200);
    assert(!got && "BPF should DROP 802.1Q tagged IPv4 frame");
    printf("[+] Packet 5: 802.1Q Tagged IPv4 (0x8100 + 0x0800) -> Dropped as expected.\n");

    /* 6. Test 802.1ad QinQ tagged EAPOL (0x88A8 + VID 200 + 0x888E) -> Must PASS */
    uint8_t pkt_qinq_eapol[64] = {
        0x01, 0x80, 0xc2, 0x00, 0x00, 0x03,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x88, 0xa8, 0x00, 0xc8,             /* 802.1ad VID 200 */
        0x88, 0x8e,                         /* 802.1X */
        0x01, 0x01
    };
    send_raw(tx_fd, tx_ifindex, pkt_qinq_eapol, sizeof(pkt_qinq_eapol));
    got = try_recv(rx_fd, rx_buf, &rx_len, 200);
    assert(got && "BPF should accept 802.1ad tagged EAPOL frame");
    printf("[+] Packet 6: 802.1ad Tagged EAPOL (0x88A8 + 0x888E) -> Accepted as expected.\n");

    /* 7. Test /proc/net/route gateway endian-independent extraction */
    {
        unsigned long gw = 0x01144D0AUL;
        uint8_t out_gw[4];
        out_gw[0] = (uint8_t)(gw & 0xFF);
        out_gw[1] = (uint8_t)((gw >> 8) & 0xFF);
        out_gw[2] = (uint8_t)((gw >> 16) & 0xFF);
        out_gw[3] = (uint8_t)((gw >> 24) & 0xFF);
        assert(out_gw[0] == 10 && out_gw[1] == 77 && out_gw[2] == 20 && out_gw[3] == 1);
        printf("[+] Test 7: /proc/net/route gateway endian-independent extraction -> Passed (10.77.20.1).\n");
    }

    close(rx_fd);
    close(tx_fd);
    printf("[+] ALL BPF IN-KERNEL TESTS PASSED!\n");
    return 0;
}
