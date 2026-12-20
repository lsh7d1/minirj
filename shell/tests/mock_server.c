#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <arpa/inet.h>
#include <poll.h>

#include "minirj/protocol.h"
#include "veth_helper.h"

static const uint8_t SERVER_MAC[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t FIXED_CHALLENGE[16] = {
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01
};

static int open_server_raw_socket(const char *ifname, int *out_ifindex) {
    int ifindex = (int)if_nametoindex(ifname);
    if (ifindex <= 0) {
        perror("if_nametoindex");
        return -1;
    }
    *out_ifindex = ifindex;

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    return fd;
}

static void send_eap_frame(int fd, int ifindex, const uint8_t dst_mac[6],
                           uint8_t eap_code, uint8_t eap_id, uint8_t eap_type,
                           const uint8_t *payload, size_t payload_len) {
    uint8_t buf[1518];
    memset(buf, 0, sizeof(buf));

    /* Ethernet Header (14 bytes) */
    memcpy(buf, dst_mac, 6);
    memcpy(buf + 6, SERVER_MAC, 6);
    buf[12] = 0x88;
    buf[13] = 0x8e;

    /* EAP Header: Code (1), ID (1), Length (2), Type (1, if not success/failure) */
    size_t eap_len = 4 + (eap_type != 0 ? (1 + payload_len) : 0);
    size_t eapol_len = eap_len;

    /* EAPOL Header: Version (1), Type (0 = EAP-Packet), Length (2) */
    buf[14] = 0x01;
    buf[15] = 0x00;
    buf[16] = (uint8_t)(eapol_len >> 8);
    buf[17] = (uint8_t)(eapol_len & 0xff);

    buf[18] = eap_code;
    buf[19] = eap_id;
    buf[20] = (uint8_t)(eap_len >> 8);
    buf[21] = (uint8_t)(eap_len & 0xff);

    size_t total_len = 22;
    if (eap_type != 0) {
        buf[22] = eap_type;
        total_len = 23;
        if (payload && payload_len > 0) {
            memcpy(buf + 23, payload, payload_len);
            total_len += payload_len;
        }
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    memcpy(sll.sll_addr, dst_mac, 6);
    sll.sll_protocol = htons(0x888e);

    (void)sendto(fd, buf, total_len, 0, (struct sockaddr *)&sll, sizeof(sll));
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--link-down") == 0) {
        return (veth_set_down(argv[2]) == 0) ? 0 : 1;
    }
    if (argc >= 3 && strcmp(argv[1], "--link-up") == 0) {
        return (veth_set_up(argv[2]) == 0) ? 0 : 1;
    }

    const char *ifname = (argc > 1) ? argv[1] : "veth_srv";
    printf("[mock_server] Binding to interface %s...\n", ifname);

    if (if_nametoindex(ifname) == 0) {
        printf("[mock_server] Creating veth pair veth_srv <-> veth_cli via netlink...\n");
        assert(veth_create_pair("veth_srv", "veth_cli") == 0);
        assert(veth_set_up("veth_srv") == 0);
        assert(veth_set_up("veth_cli") == 0);
    }

    int ifindex = 0;
    int fd = open_server_raw_socket(ifname, &ifindex);
    if (fd < 0) {
        return 1;
    }

    uint8_t client_mac[6];
    bool client_known = false;
    int state = 0; /* 0: wait start, 1: wait id resp, 2: wait md5 resp, 3: success sent */
    bool done = false;

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };

    while (!done) {
        int ret = poll(&pfd, 1, 5000);
        if (ret <= 0) {
            printf("[mock_server] timeout waiting for packet (state=%d)\n", state);
            break;
        }

        uint8_t rx_buf[1518];
        ssize_t n = recv(fd, rx_buf, sizeof(rx_buf), 0);
        if (n < 14) {
            continue;
        }

        MRParsedFrame frame;
        if (!mr_parse_frame(rx_buf, (size_t)n, &frame)) {
            continue;
        }

        /* 1. Receive EAPOL-Start */
        if (frame.eapol_type == MR_EAPOL_START && state == 0) {
            memcpy(client_mac, frame.src_mac, 6);
            client_known = true;
            printf("[mock_server] Received EAPOL-Start from client "
                   "%02x:%02x:%02x:%02x:%02x:%02x\n",
                   client_mac[0], client_mac[1], client_mac[2],
                   client_mac[3], client_mac[4], client_mac[5]);

            /* Send EAP-Request/Identity (ID=1) */
            send_eap_frame(fd, ifindex, client_mac, MR_EAP_CODE_REQUEST, 1, MR_EAP_TYPE_IDENTITY, NULL, 0);
            printf("[mock_server] Sent EAP-Request/Identity (ID=1)\n");
            state = 1;
            continue;
        }

        /* 2. Receive EAP-Response/Identity */
        if (client_known && frame.is_eap && frame.eap_code == MR_EAP_CODE_RESPONSE &&
            frame.eap_type == MR_EAP_TYPE_IDENTITY && state == 1) {
            printf("[mock_server] Received EAP-Response/Identity\n");

            /* Send EAP-Request/MD5 (ID=2) with 16-byte challenge */
            uint8_t challenge_payload[17];
            challenge_payload[0] = 16; /* Value-Size */
            memcpy(challenge_payload + 1, FIXED_CHALLENGE, 16);
            send_eap_frame(fd, ifindex, client_mac, MR_EAP_CODE_REQUEST, 2, MR_EAP_TYPE_MD5,
                           challenge_payload, sizeof(challenge_payload));
            printf("[mock_server] Sent EAP-Request/MD5-Challenge (ID=2)\n");
            state = 2;
            continue;
        }

        /* 3. Receive EAP-Response/MD5 */
        if (client_known && frame.is_eap && frame.eap_code == MR_EAP_CODE_RESPONSE &&
            frame.eap_type == MR_EAP_TYPE_MD5 && state == 2) {
            printf("[mock_server] Received EAP-Response/MD5!\n");

            /* Send EAP-Success (Code=3, ID=2, Type=0) */
            send_eap_frame(fd, ifindex, client_mac, MR_EAP_CODE_SUCCESS, 2, 0, NULL, 0);
            printf("[mock_server] Sent EAP-Success! Authentication completed successfully.\n");
            state = 3;
            done = true;
            break;
        }
    }

    close(fd);
    printf("[mock_server] Mock server finished (final state=%d, success=%d)\n", state, done);
    return done ? 0 : 1;
}
