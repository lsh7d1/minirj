#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/rtnetlink.h>

#include "shell.h"

int mr_netlink_open(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        perror("socket(AF_NETLINK)");
        return -1;
    }

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE;

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind(AF_NETLINK)");
        close(fd);
        return -1;
    }

    return fd;
}

bool mr_netlink_is_link_up(const char *ifname) {
    if (!ifname || ifname[0] == '\0') {
        return false;
    }
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        return false;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
    bool up = false;
    if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0) {
        /* IFF_UP (administrative up) and IFF_RUNNING (carrier/operational link up) */
        up = ((ifr.ifr_flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING));
    }
    (void)close(sock);
    return up;
}

bool mr_netlink_poll_events(int fd, int target_ifindex, const char *ifname,
                            bool *out_link_up, bool *out_link_changed, bool *out_addr_changed) {
    if (out_link_changed) {
        *out_link_changed = false;
    }
    if (out_addr_changed) {
        *out_addr_changed = false;
    }

    uint8_t buf[8192];
    ssize_t len;
    bool event_received = false;

    while ((len = recv(fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {
        event_received = true;
        struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
        for (; NLMSG_OK(nlh, (size_t)len); nlh = NLMSG_NEXT(nlh, len)) {
            if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR) {
                break;
            }
            if (nlh->nlmsg_type == RTM_NEWLINK || nlh->nlmsg_type == RTM_DELLINK) {
                if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg))) {
                    continue;
                }
                const struct ifinfomsg *ifi = (const struct ifinfomsg *)NLMSG_DATA(nlh);
                if (ifi->ifi_index != target_ifindex) {
                    continue;
                }
                if (nlh->nlmsg_type == RTM_DELLINK) {
                    if (out_link_up) {
                        *out_link_up = false;
                    }
                    if (out_link_changed) {
                        *out_link_changed = true;
                    }
                } else {
                    bool up = ((ifi->ifi_flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING));
                    const struct rtattr *rta = IFLA_RTA(ifi);
                    int rta_len = IFLA_PAYLOAD(nlh);
                    while (RTA_OK(rta, rta_len)) {
                        if (rta->rta_type == IFLA_CARRIER && *(const uint8_t *)RTA_DATA(rta) == 0) {
                            up = false;
                        }
                        rta = RTA_NEXT(rta, rta_len);
                    }
                    if (out_link_up) {
                        *out_link_up = up;
                    }
                    if (out_link_changed) {
                        *out_link_changed = true;
                    }
                }
            } else if (nlh->nlmsg_type == RTM_NEWADDR || nlh->nlmsg_type == RTM_DELADDR ||
                       nlh->nlmsg_type == RTM_NEWROUTE || nlh->nlmsg_type == RTM_DELROUTE) {
                if (out_addr_changed) {
                    *out_addr_changed = true;
                }
            }
        }
    }

    if (event_received && ifname && out_link_changed && !(*out_link_changed)) {
        bool current = mr_netlink_is_link_up(ifname);
        if (out_link_up && *out_link_up != current) {
            *out_link_up = current;
            *out_link_changed = true;
        }
    }

    return event_received;
}

void mr_netlink_drain(int fd) {
    uint8_t buf[4096];
    while (recv(fd, buf, sizeof(buf), MSG_DONTWAIT) > 0) {
        /* Discard queued netlink messages */
    }
}

static bool parse_resolv_conf(uint8_t out_dns[4], uint8_t *alt_dns, size_t *alt_len) {
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (!fp) {
        return false;
    }

    char line[256];
    bool primary_found = false;
    size_t alt_offset = 0;

    while (fgets(line, sizeof(line), fp)) {
        char keyword[32], ip_str[64];
        if (sscanf(line, "%31s %63s", keyword, ip_str) == 2 && strcmp(keyword, "nameserver") == 0) {
            struct in_addr addr;
            if (inet_pton(AF_INET, ip_str, &addr) == 1) {
                if (!primary_found) {
                    memcpy(out_dns, &addr.s_addr, 4);
                    primary_found = true;
                } else if (alt_offset + 4 <= 32) {
                    memcpy(alt_dns + alt_offset, &addr.s_addr, 4);
                    alt_offset += 4;
                }
            }
        }
    }
    (void)fclose(fp);
    *alt_len = alt_offset;
    return primary_found;
}

static bool parse_proc_route(const char *ifname, uint32_t wanted, uint8_t out_gateway[4]) {
    FILE *fp = fopen("/proc/net/route", "r");
    if (!fp) {
        return false;
    }

    char line[256];
    /* Skip header line */
    if (!fgets(line, sizeof(line), fp)) {
        (void)fclose(fp);
        return false;
    }

    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        char dev[32];
        unsigned long dest = 0, gw = 0;
        unsigned int flags = 0;
        int refcnt = 0, use = 0, metric = 0;
        unsigned long mask = 0, mtu = 0, window = 0, irtt = 0;

        if (sscanf(line, "%31s %lx %lx %x %d %d %d %lx %lu %lu %lu",
                   dev, &dest, &gw, &flags, &refcnt, &use, &metric, &mask, &mtu, &window, &irtt) >= 4 &&
            strcmp(dev, ifname) == 0 && dest == 0 && mask == 0 && (flags & 0x1) != 0 &&
            gw != 0 && gw <= UINT32_MAX && (wanted == 0 || gw == wanted)) {
            uint32_t address = (uint32_t)gw;
            memcpy(out_gateway, &address, sizeof(address));
            found = true;
            break;
        }
    }
    (void)fclose(fp);
    return found;
}

bool mr_netlink_read_snapshot(const char *ifname, const struct MRPublicDhcp *public_dhcp, MRNetworkSnapshot *out_snap) {
    memset(out_snap, 0, sizeof(*out_snap));
    if (public_dhcp) {
        if (!public_dhcp->applied) {
            return true;
        }
        const struct MRDhcpLease *lease = &public_dhcp->lease;
        const char *label = public_dhcp->linux_lease.address_owned ? public_dhcp->linux_lease.label : ifname;
        struct ifaddrs *addresses;
        if (getifaddrs(&addresses) < 0) {
            return false;
        }
        uint32_t mask = htonl(UINT32_MAX << (32 - lease->prefix));
        for (const struct ifaddrs *p = addresses; p; p = p->ifa_next) {
            if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET && p->ifa_netmask &&
                (strcmp(p->ifa_name, ifname) == 0 || strcmp(p->ifa_name, label) == 0) &&
                ((const struct sockaddr_in *)p->ifa_addr)->sin_addr.s_addr == lease->address &&
                ((const struct sockaddr_in *)p->ifa_netmask)->sin_addr.s_addr == mask) {
                memcpy(out_snap->ip, &lease->address, sizeof(lease->address));
                memcpy(out_snap->netmask, &mask, sizeof(mask));
                break;
            }
        }
        freeifaddrs(addresses);
        bool has_gateway = parse_proc_route(ifname, lease->gateway, out_snap->gateway);
        out_snap->is_ready = has_gateway && out_snap->ip[0] != 0;
        if (lease->dns_count > 0) {
            memcpy(out_snap->dns, lease->dns, sizeof(out_snap->dns));
            out_snap->alternate_dns_len = (lease->dns_count - 1) * sizeof(lease->dns[0]);
            memcpy(out_snap->alternate_dns, lease->dns + 1, out_snap->alternate_dns_len);
        }
        return true;
    }

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        return false;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);

    /* Get IP Address */
    if (ioctl(sock, SIOCGIFADDR, &ifr) == 0) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
        memcpy(out_snap->ip, &sin->sin_addr.s_addr, 4);
    }

    /* Get Subnet Netmask */
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
    if (ioctl(sock, SIOCGIFNETMASK, &ifr) == 0) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_netmask;
        memcpy(out_snap->netmask, &sin->sin_addr.s_addr, 4);
    }
    (void)close(sock);

    /* Get Default Gateway */
    bool has_gw = parse_proc_route(ifname, 0, out_snap->gateway);

    /* Get DNS */
    (void)parse_resolv_conf(out_snap->dns, out_snap->alternate_dns, &out_snap->alternate_dns_len);

    /* Check if snapshot is ready for Phase 2:
     * - IP is non-zero and not 169.254.x.x (link-local)
     * - Gateway is non-zero
     */
    bool ip_valid = (out_snap->ip[0] != 0 && (out_snap->ip[0] != 169 || out_snap->ip[1] != 254));
    out_snap->is_ready = ip_valid && has_gw;

    return true;
}
