#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <linux/filter.h>
#include <arpa/inet.h>

#include "shell.h"

/* Classic BPF filter: Accept only 802.1X (0x888E) untagged or 802.1Q/802.1ad tagged */
static const struct sock_filter bpf_insns[] = {
    /* 0: A = load_half(offset 12) [EtherType] */
    BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
    /* 1: if (A == 0x888e) goto accept, else next */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x888e, 4, 0),
    /* 2: if (A == 0x8100) goto check_vlan_inner, else next */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8100, 1, 0),
    /* 3: if (A == 0x88a8) goto check_vlan_inner, else drop */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x88a8, 0, 3),
    /* 4 (check_vlan_inner): A = load_half(offset 16) [Inner EtherType] */
    BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 16),
    /* 5: if (A == 0x888e) goto accept, else drop */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x888e, 0, 1),
    /* 6 (accept): return 65535 */
    BPF_STMT(BPF_RET | BPF_K, 65535),
    /* 7 (drop): return 0 */
    BPF_STMT(BPF_RET | BPF_K, 0),
};

int mr_net_open_raw(const char *ifname, int *out_ifindex, uint8_t out_mac[6]) {
    int ifindex = (int)if_nametoindex(ifname);
    if (ifindex == 0) {
        (void)fprintf(stderr, "error: interface %s does not exist\n", ifname);
        return -1;
    }
    if (out_ifindex) {
        *out_ifindex = ifindex;
    }

    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) {
        perror("socket(AF_PACKET)");
        return -1;
    }

    /* Enable PACKET_AUXDATA to reconstruct hardware-stripped 802.1Q tags */
    int val = 1;
    if (setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, &val, sizeof(val)) < 0) {
        perror("setsockopt(PACKET_AUXDATA)");
        close(fd);
        return -1;
    }

    /* Attach BPF packet filter to drop non-802.1X traffic in kernel space */
    struct sock_fprog prog;
    prog.len = (unsigned short)(sizeof(bpf_insns) / sizeof(bpf_insns[0]));
    prog.filter = (struct sock_filter *)bpf_insns;
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0) {
        perror("setsockopt(SO_ATTACH_FILTER)");
        close(fd);
        return -1;
    }

    /* Bind to specific interface */
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind(AF_PACKET)");
        close(fd);
        return -1;
    }

    /* Query interface hardware MAC address */
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        perror("ioctl(SIOCGIFHWADDR)");
        close(fd);
        return -1;
    }
    memcpy(out_mac, ifr.ifr_hwaddr.sa_data, 6);

    return fd;
}

ssize_t mr_net_recv(int fd, uint8_t *buf, size_t buf_len) {
    if (buf_len < MR_FRAME_MAX_SIZE) {
        return -1;
    }

    /* Allocate buffer for frame data and auxiliary control message */
    uint8_t cmsg_buf[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
    struct iovec iov = {
        .iov_base = buf,
        .iov_len = buf_len
    };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);

    ssize_t n = recvmsg(fd, &msg, 0);
    if (n < 14) {
        return -1;
    }
    if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) {
        return -1;
    }

    /* Check for kernel-stripped VLAN auxdata */
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_PACKET && cmsg->cmsg_type == PACKET_AUXDATA) {
            const struct tpacket_auxdata *aux = (const struct tpacket_auxdata *)CMSG_DATA(cmsg);
            if (aux->tp_status & TP_STATUS_VLAN_VALID) {
                /* Disallow re-tagging if frame already has in-band tag */
                uint16_t ethertype = (uint16_t)((buf[12] << 8) | buf[13]);
                if (ethertype == 0x8100 || ethertype == 0x88a8) {
                    return -1; /* Conflicting/stacked tag */
                }
                if ((size_t)n + 4 > buf_len) {
                    return -1; /* Exceeds max frame buffer */
                }

                uint16_t tpid = 0x8100;
#ifdef TP_STATUS_VLAN_TPID_VALID
                if (aux->tp_status & TP_STATUS_VLAN_TPID_VALID) {
                    tpid = aux->tp_vlan_tpid;
                }
#endif
                uint16_t tci = (uint16_t)aux->tp_vlan_tci;

                /* Shift payload to make room for 4-byte 802.1Q header */
                memmove(buf + 16, buf + 12, (size_t)n - 12);
                buf[12] = (uint8_t)(tpid >> 8);
                buf[13] = (uint8_t)(tpid & 0xff);
                buf[14] = (uint8_t)(tci >> 8);
                buf[15] = (uint8_t)(tci & 0xff);
                n += 4;
                break;
            }
        }
    }

    return n;
}

ssize_t mr_net_send(int fd, int ifindex, const uint8_t *buf, size_t buf_len) {
    if (buf_len < 14 || buf_len > MR_FRAME_MAX_SIZE) {
        return -1;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    memcpy(sll.sll_addr, buf, 6); /* Destination MAC */

    uint16_t proto = (uint16_t)((buf[12] << 8) | buf[13]);
    sll.sll_protocol = htons(proto);

    return sendto(fd, buf, buf_len, 0, (struct sockaddr *)&sll, sizeof(sll));
}
