#ifndef VETH_HELPER_H
#define VETH_HELPER_H

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>

static inline int veth_create_pair(const char *name1, const char *name2) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        perror("socket(AF_NETLINK)");
        return -1;
    }

    struct {
        struct nlmsghdr n;
        struct ifinfomsg ifi;
        char buf[512];
    } req;

    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
    req.n.nlmsg_type = RTM_NEWLINK;
    req.ifi.ifi_family = AF_UNSPEC;

    /* Add IFLA_IFNAME (name1) */
    size_t name1_len = strlen(name1) + 1;
    struct rtattr *rta = (struct rtattr *)(((char *)&req) + NLMSG_ALIGN(req.n.nlmsg_len));
    rta->rta_type = IFLA_IFNAME;
    rta->rta_len = (unsigned short)RTA_LENGTH(name1_len);
    memcpy(RTA_DATA(rta), name1, name1_len);
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    /* Add IFLA_LINKINFO */
    struct rtattr *linkinfo = (struct rtattr *)(((char *)&req) + NLMSG_ALIGN(req.n.nlmsg_len));
    linkinfo->rta_type = IFLA_LINKINFO;
    linkinfo->rta_len = RTA_LENGTH(0);

    /* Nested IFLA_INFO_KIND: "veth" */
    const char *kind = "veth";
    size_t kind_len = strlen(kind) + 1;
    struct rtattr *info_kind = (struct rtattr *)(((char *)linkinfo) + RTA_ALIGN(linkinfo->rta_len));
    info_kind->rta_type = IFLA_INFO_KIND;
    info_kind->rta_len = (unsigned short)RTA_LENGTH(kind_len);
    memcpy(RTA_DATA(info_kind), kind, kind_len);
    linkinfo->rta_len = (unsigned short)(RTA_ALIGN(linkinfo->rta_len) + RTA_ALIGN(info_kind->rta_len));

    /* Nested IFLA_INFO_DATA */
    struct rtattr *info_data = (struct rtattr *)(((char *)linkinfo) + RTA_ALIGN(linkinfo->rta_len));
    info_data->rta_type = IFLA_INFO_DATA;
    info_data->rta_len = RTA_LENGTH(0);

    /* Inside INFO_DATA: VETH_INFO_PEER */
    struct rtattr *peer = (struct rtattr *)(((char *)info_data) + RTA_ALIGN(info_data->rta_len));
    peer->rta_type = VETH_INFO_PEER;
    peer->rta_len = (unsigned short)RTA_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *peer_ifi = (struct ifinfomsg *)RTA_DATA(peer);
    memset(peer_ifi, 0, sizeof(*peer_ifi));
    peer_ifi->ifi_family = AF_UNSPEC;

    /* Peer IFLA_IFNAME (name2) */
    size_t name2_len = strlen(name2) + 1;
    struct rtattr *peer_name = (struct rtattr *)(((char *)peer) + RTA_ALIGN(peer->rta_len));
    peer_name->rta_type = IFLA_IFNAME;
    peer_name->rta_len = (unsigned short)RTA_LENGTH(name2_len);
    memcpy(RTA_DATA(peer_name), name2, name2_len);
    peer->rta_len = (unsigned short)(RTA_ALIGN(peer->rta_len) + RTA_ALIGN(peer_name->rta_len));

    info_data->rta_len = (unsigned short)(RTA_ALIGN(info_data->rta_len) + RTA_ALIGN(peer->rta_len));
    linkinfo->rta_len = (unsigned short)(RTA_ALIGN(linkinfo->rta_len) + RTA_ALIGN(info_data->rta_len));
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + RTA_ALIGN(linkinfo->rta_len);

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;

    if (sendto(fd, &req, req.n.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("sendto(RTM_NEWLINK)");
        close(fd);
        return -1;
    }

    /* Read ACK */
    struct {
        struct nlmsghdr n;
        struct nlmsgerr err;
        char payload[512];
    } ack;
    ssize_t ack_len = recv(fd, &ack, sizeof(ack), MSG_TRUNC);
    if (ack_len < 0) {
        perror("recv(RTM_NEWLINK ACK)");
        close(fd);
        return -1;
    }
    close(fd);
    if ((size_t)ack_len < NLMSG_LENGTH(sizeof(ack.err)) || (size_t)ack_len > sizeof(ack) ||
        ack.n.nlmsg_len != (size_t)ack_len || ack.n.nlmsg_type != NLMSG_ERROR ||
        ack.n.nlmsg_seq != req.n.nlmsg_seq || ack.err.msg.nlmsg_type != RTM_NEWLINK ||
        ack.err.error > 0 || ack.err.error == INT_MIN) {
        fprintf(stderr, "Invalid RTM_NEWLINK ACK (%zd bytes)\n", ack_len);
        return -1;
    }
    if (ack.err.error != 0) {
        fprintf(stderr, "RTM_NEWLINK %s <-> %s: %s\n", name1, name2, strerror(-ack.err.error));
        return -1;
    }

    return 0;
}

static inline int veth_set_up(const char *name) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, sizeof(ifr.ifr_name) - 1);
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
        close(s);
        return -1;
    }
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    int ret = ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
    return ret;
}

static inline int veth_set_down(const char *name) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, sizeof(ifr.ifr_name) - 1);
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
        close(s);
        return -1;
    }
    ifr.ifr_flags &= (short)~(IFF_UP | IFF_RUNNING);
    int ret = ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
    return ret;
}

#endif /* VETH_HELPER_H */
