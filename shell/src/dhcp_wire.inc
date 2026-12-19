#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

enum dhcp_wire_mode {
    DHCP_WIRE_DISCOVER,
    DHCP_WIRE_SELECTING,
    DHCP_WIRE_REBIND,
};

enum {
    DHCP_WIRE_OFFER = 2,
    DHCP_WIRE_ACK = 5,
    DHCP_WIRE_NAK = 6,
    DHCP_WIRE_IP = 20,
    DHCP_WIRE_UDP = 8,
    DHCP_WIRE_BOOT = 236,
    DHCP_WIRE_OPTIONS = 240,
    DHCP_WIRE_MIN_SEND = 300,
    DHCP_WIRE_MAX_RECEIVE = 1500,
    DHCP_WIRE_COOKIE = 0x63825363,
    DHCP_WIRE_SERVER_PORT = 67,
    DHCP_WIRE_CLIENT_PORT = 68,
};

struct dhcp_wire_reply {
    uint8_t type;
    uint32_t address, subnet, gateway, server, source;
    uint32_t lease, rebind;
    uint32_t dns[8];
    size_t dns_count;
};

static uint16_t dhcp_wire_get16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static void dhcp_wire_put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static uint16_t dhcp_wire_checksum(const uint8_t *p, size_t len, uint32_t sum)
{
    for (; len >= 2; p += 2, len -= 2)
        sum += dhcp_wire_get16(p);
    if (len)
        sum += (uint32_t)p[0] << 8;
    while (sum >> 16)
        sum = (sum & 0xffffU) + (sum >> 16);
    return (uint16_t)~sum;
}

static int dhcp_wire_open(struct dhcp_wire *wire, const char *ifname)
{
    wire->fd = -1;
    const unsigned int index = if_nametoindex(ifname);
    if (!index)
        return -1;

    const int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;

    /* Cooked IPv4 starts at offset zero. The platform supplies the VLAN netdev
     * and its physical link; this socket neither adds nor interprets VLAN tags. */
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PKTTYPE)),
        BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, PACKET_BROADCAST, 14, 0),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x45, 0, 12),
        BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 0x4f, 11, 0),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, 0, 9),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 6),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0xbfff, 7, 0),
        BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_IND, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                 (DHCP_WIRE_SERVER_PORT << 16) | DHCP_WIRE_CLIENT_PORT, 0, 4),
        BPF_STMT(BPF_LD | BPF_H | BPF_IND, DHCP_WIRE_UDP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (2 << 8) | ARPHRD_ETHER, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_IND, DHCP_WIRE_UDP + DHCP_WIRE_BOOT),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, DHCP_WIRE_COOKIE, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),
        BPF_STMT(BPF_RET | BPF_K, UINT16_MAX),
    };
    const struct sock_fprog filter = { .len = sizeof code / sizeof code[0], .filter = code };
    const int auxdata = 1;
    const struct sockaddr_ll addr = {
        .sll_family = AF_PACKET,
        .sll_protocol = htons(ETH_P_IP),
        .sll_ifindex = (int)index,
    };
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof filter) < 0 ||
        setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, &auxdata, sizeof auxdata) < 0 ||
        bind(fd, (const struct sockaddr *)&addr, sizeof addr) < 0)
        goto fail;

    struct sockaddr_ll bound = {0};
    socklen_t len = sizeof bound;
    if (getsockname(fd, (struct sockaddr *)&bound, &len) < 0)
        goto fail;
    if (bound.sll_hatype != ARPHRD_ETHER || bound.sll_halen != sizeof wire->mac ||
        len < offsetof(struct sockaddr_ll, sll_addr) + sizeof wire->mac) {
        errno = EAFNOSUPPORT;
        goto fail;
    }

    memcpy(wire->mac, bound.sll_addr, sizeof wire->mac);
    wire->broadcast = addr;
    wire->broadcast.sll_halen = sizeof wire->mac;
    memset(wire->broadcast.sll_addr, 0xff, sizeof wire->mac);
    wire->fd = fd;
    return 0;

fail: {
        const int error = errno;
        if (close(fd) == 0)
            errno = error;
        return -1;
    }
}

/* XID is in host order; IPv4 addresses are in network order. */
static int dhcp_wire_send(const struct dhcp_wire *wire, enum dhcp_wire_mode mode,
                          uint32_t xid, uint16_t elapsed, uint32_t address, uint32_t server)
{
    assert((mode == DHCP_WIRE_DISCOVER && !address && !server) ||
           (mode == DHCP_WIRE_SELECTING && address && server) ||
           (mode == DHCP_WIRE_REBIND && address && !server));

    uint8_t packet[DHCP_WIRE_IP + DHCP_WIRE_UDP + DHCP_WIRE_MIN_SEND] = {0};
    uint8_t *udp = packet + DHCP_WIRE_IP;
    uint8_t *boot = udp + DHCP_WIRE_UDP;
    uint8_t *opt = boot + DHCP_WIRE_OPTIONS;
    const uint32_t txid = htonl(xid);
    const uint32_t cookie = htonl(DHCP_WIRE_COOKIE);

    packet[0] = 0x45;
    dhcp_wire_put16(packet + 2, sizeof packet);
    packet[6] = 0x40; /* DF; this datagram has no meaningful fragment ID. */
    packet[8] = 64;
    packet[9] = IPPROTO_UDP;
    if (mode == DHCP_WIRE_REBIND)
        memcpy(packet + 12, &address, sizeof address);
    memset(packet + 16, 0xff, sizeof address);
    dhcp_wire_put16(packet + 10, dhcp_wire_checksum(packet, DHCP_WIRE_IP, 0));

    dhcp_wire_put16(udp, DHCP_WIRE_CLIENT_PORT);
    dhcp_wire_put16(udp + 2, DHCP_WIRE_SERVER_PORT);
    dhcp_wire_put16(udp + 4, sizeof packet - DHCP_WIRE_IP);

    boot[0] = 1; /* BOOTREQUEST */
    boot[1] = ARPHRD_ETHER;
    boot[2] = sizeof wire->mac;
    memcpy(boot + 4, &txid, sizeof txid);
    dhcp_wire_put16(boot + 8, elapsed);
    /* Leave the BOOTP BROADCAST bit clear: AF_PACKET can receive unicast
     * before address configuration (RFC 2131, section 4.1). */
    if (mode == DHCP_WIRE_REBIND)
        memcpy(boot + 12, &address, sizeof address);
    memcpy(boot + 28, wire->mac, sizeof wire->mac);
    memcpy(boot + DHCP_WIRE_BOOT, &cookie, sizeof cookie);

    *opt++ = 53;
    *opt++ = 1;
    *opt++ = mode == DHCP_WIRE_DISCOVER ? 1 : 3;
    if (mode == DHCP_WIRE_SELECTING) {
        *opt++ = 50;
        *opt++ = sizeof address;
        memcpy(opt, &address, sizeof address);
        opt += sizeof address;
        *opt++ = 54;
        *opt++ = sizeof server;
        memcpy(opt, &server, sizeof server);
        opt += sizeof server;
    }
    *opt++ = 61;
    *opt++ = 1 + sizeof wire->mac;
    *opt++ = ARPHRD_ETHER;
    memcpy(opt, wire->mac, sizeof wire->mac);
    opt += sizeof wire->mac;
    const uint8_t request[] = {55, 6, 1, 121, 3, 6, 51, 59, 255};
    memcpy(opt, request, sizeof request);

    const ssize_t sent = sendto(wire->fd, packet, sizeof packet, 0,
                                (const struct sockaddr *)&wire->broadcast,
                                sizeof wire->broadcast);
    if (sent < 0)
        return -1;
    if ((size_t)sent != sizeof packet) {
        errno = EIO;
        return -1;
    }
    return 0;
}

/* 1: decoded reply; 0: no packet or ignored packet; -1: receive error. */
static int dhcp_wire_recv(const struct dhcp_wire *wire, uint32_t xid,
                          struct dhcp_wire_reply *reply)
{
    uint8_t packet[DHCP_WIRE_MAX_RECEIVE];
    struct sockaddr_ll from;
    struct iovec iov = { .iov_base = packet, .iov_len = sizeof packet };
    union {
        struct cmsghdr align;
        uint8_t bytes[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
    } control;
    struct msghdr msg = {
        .msg_name = &from, .msg_namelen = sizeof from,
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof control.bytes,
    };
    const ssize_t received = recvmsg(wire->fd, &msg, 0);
    if (received < 0)
        return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        msg.msg_namelen < offsetof(struct sockaddr_ll, sll_addr) ||
        from.sll_family != AF_PACKET || from.sll_ifindex != wire->broadcast.sll_ifindex ||
        from.sll_protocol != htons(ETH_P_IP) ||
        (from.sll_pkttype != PACKET_HOST && from.sll_pkttype != PACKET_BROADCAST) ||
        received < DHCP_WIRE_IP || packet[0] >> 4 != 4 || packet[9] != IPPROTO_UDP)
        return 0;

    const size_t ihl = (packet[0] & 0x0f) * 4U;
    const size_t ip_len = dhcp_wire_get16(packet + 2);
    if (ihl < DHCP_WIRE_IP || ip_len < ihl + DHCP_WIRE_UDP + DHCP_WIRE_OPTIONS + 1 ||
        ip_len > (size_t)received || (dhcp_wire_get16(packet + 6) & 0xbfff) ||
        dhcp_wire_checksum(packet, ihl, 0))
        return 0;

    struct dhcp_wire_reply parsed = {0};
    uint32_t dest;
    memcpy(&parsed.source, packet + 12, sizeof parsed.source);
    memcpy(&dest, packet + 16, sizeof dest);
    if (!parsed.source || parsed.source == INADDR_BROADCAST ||
        IN_MULTICAST(ntohl(parsed.source)) || !dest || IN_MULTICAST(ntohl(dest)))
        return 0;

    const uint8_t *udp = packet + ihl;
    const size_t udp_len = dhcp_wire_get16(udp + 4);
    if (dhcp_wire_get16(udp) != DHCP_WIRE_SERVER_PORT ||
        dhcp_wire_get16(udp + 2) != DHCP_WIRE_CLIENT_PORT || udp_len != ip_len - ihl)
        return 0;
    if (dhcp_wire_get16(udp + 6)) {
        bool check = true;
        for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (cmsg->cmsg_level == SOL_PACKET && cmsg->cmsg_type == PACKET_AUXDATA &&
                cmsg->cmsg_len >= CMSG_LEN(sizeof(struct tpacket_auxdata))) {
                struct tpacket_auxdata aux;
                memcpy(&aux, CMSG_DATA(cmsg), sizeof aux);
                check = !(aux.tp_status & (TP_STATUS_CSUMNOTREADY | TP_STATUS_CSUM_VALID));
                break;
            }
        }
        const uint32_t pseudo = (uint16_t)~dhcp_wire_checksum(packet + 12, 8, 0) +
                                IPPROTO_UDP + (uint32_t)udp_len;
        if (check && dhcp_wire_checksum(udp, udp_len, pseudo))
            return 0;
    }

    const uint8_t *boot = udp + DHCP_WIRE_UDP;
    const uint32_t txid = htonl(xid);
    const uint32_t cookie = htonl(DHCP_WIRE_COOKIE);
    if (boot[0] != 2 || boot[1] != ARPHRD_ETHER || boot[2] != sizeof wire->mac ||
        memcmp(boot + 4, &txid, sizeof txid) ||
        memcmp(boot + 28, wire->mac, sizeof wire->mac) ||
        memcmp(boot + DHCP_WIRE_BOOT, &cookie, sizeof cookie))
        return 0;
    memcpy(&parsed.address, boot + 16, sizeof parsed.address);

    size_t lengths[256] = {0};
    bool seen[256] = {0};
    unsigned int overload = 0;
    uint8_t route[9];
    size_t route_used = 0, route_len = 0;
    uint32_t classless_gateway = 0;
    bool default_found = false;
    /* RFC 3396 concatenates in options, file, sname order, including split routes. */
    for (unsigned int area = 0; area < 3; ++area) {
        if (area && !(overload & area))
            continue;
        const uint8_t *opt = area == 1 ? boot + 108 : area == 2 ? boot + 44 : boot + DHCP_WIRE_OPTIONS;
        const uint8_t *end = area == 1 ? boot + DHCP_WIRE_BOOT : area == 2 ? boot + 108 : udp + udp_len;
        bool ended = false;
        while (opt < end) {
            const uint8_t code = *opt++;
            if (!code)
                continue;
            if (code == 255) {
                ended = true;
                break;
            }
            if (opt == end)
                return 0;
            const size_t n = *opt++;
            if (n > (size_t)(end - opt))
                return 0;
            const uint8_t *value = opt;
            opt += n;
            const size_t used = lengths[code];
            lengths[code] += n;
            seen[code] = true;
            uint8_t *out;
            size_t capacity;
            switch (code) {
            case 1: out = (uint8_t *)&parsed.subnet; capacity = sizeof parsed.subnet; break;
            case 3: out = (uint8_t *)&parsed.gateway; capacity = sizeof parsed.gateway; break;
            case 6: out = (uint8_t *)parsed.dns; capacity = sizeof parsed.dns; break;
            case 51: out = (uint8_t *)&parsed.lease; capacity = sizeof parsed.lease; break;
            case 52:
                if (area || used || n != 1 || !value[0] || value[0] > 3)
                    return 0;
                overload = value[0];
                continue;
            case 53: out = &parsed.type; capacity = sizeof parsed.type; break;
            case 54: out = (uint8_t *)&parsed.server; capacity = sizeof parsed.server; break;
            case 59: out = (uint8_t *)&parsed.rebind; capacity = sizeof parsed.rebind; break;
            case 121:
                for (size_t i = 0; i < n;) {
                    if (!route_used) {
                        if (value[i] > 32)
                            return 0;
                        route_len = 5 + (value[i] + 7U) / 8U;
                    }
                    const size_t pending = route_len - route_used;
                    const size_t take = pending < n - i ? pending : n - i;
                    memcpy(route + route_used, value + i, take);
                    route_used += take;
                    i += take;
                    if (route_used == route_len) {
                        if (!route[0] && !default_found) {
                            memcpy(&classless_gateway, route + 1, sizeof classless_gateway);
                            default_found = true;
                        }
                        route_used = 0;
                    }
                }
                continue;
            default:
                continue;
            }
            if (used < capacity) {
                const size_t room = capacity - used;
                memcpy(out + used, value, n < room ? n : room);
            }
        }
        if (!ended)
            return 0;
    }

    if (lengths[53] != 1 || lengths[54] != 4 || !parsed.server ||
        parsed.server == INADDR_BROADCAST || IN_MULTICAST(ntohl(parsed.server)) ||
        (parsed.type != DHCP_WIRE_OFFER && parsed.type != DHCP_WIRE_ACK && parsed.type != DHCP_WIRE_NAK) ||
        (parsed.type == DHCP_WIRE_OFFER && !parsed.address) ||
        (seen[1] && lengths[1] != 4) || (seen[51] && lengths[51] != 4) ||
        (seen[59] && lengths[59] != 4) || (seen[6] && (!lengths[6] || lengths[6] % 4)))
        return 0;

    if (seen[121]) {
        if (lengths[121] < 5 || route_used)
            return 0;
        parsed.gateway = classless_gateway;
    } else if (seen[3] && (!lengths[3] || lengths[3] % 4)) {
        return 0;
    }
    const uint32_t host_bits = ~ntohl(parsed.subnet);
    if ((host_bits & (host_bits + 1U)) || parsed.gateway == INADDR_BROADCAST ||
        IN_MULTICAST(ntohl(parsed.gateway)))
        return 0;
    parsed.lease = ntohl(parsed.lease);
    parsed.rebind = ntohl(parsed.rebind);
    parsed.dns_count = lengths[6] / sizeof parsed.dns[0];
    if (parsed.dns_count > sizeof parsed.dns / sizeof parsed.dns[0])
        parsed.dns_count = sizeof parsed.dns / sizeof parsed.dns[0];
    *reply = parsed;
    return 1;
}
