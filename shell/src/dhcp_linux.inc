#include <errno.h>
#include <inttypes.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

struct MRDhcpRtnlRequest {
    struct nlmsghdr header;
    union {
        struct ifaddrmsg address;
        struct rtmsg route;
    } body;
    uint8_t attrs[64];
};

static void mr_dhcp_rtnl_attr(struct MRDhcpRtnlRequest *request, uint16_t type,
                              const void *value, size_t size) {
    struct rtattr attr = { .rta_len = RTA_LENGTH(size), .rta_type = type };
    size_t offset = NLMSG_ALIGN(request->header.nlmsg_len);
    uint8_t *dest = (uint8_t *)request + offset;
    memcpy(dest, &attr, sizeof(attr));
    memcpy(dest + RTA_LENGTH(0), value, size);
    request->header.nlmsg_len = offset + RTA_ALIGN(attr.rta_len);
}

static bool mr_dhcp_rtnl_matches_address(const struct MRDhcpLinux *state,
                                         const uint8_t *data, size_t size) {
    struct ifaddrmsg addr;
    if (size < NLMSG_ALIGN(sizeof(addr))) {
        return false;
    }
    memcpy(&addr, data, sizeof(addr));
    if (addr.ifa_family != AF_INET || addr.ifa_index != state->ifindex ||
        (state->address_owned && addr.ifa_prefixlen != state->prefix)) {
        return false;
    }
    bool local = false, label = false;
    for (size_t offset = NLMSG_ALIGN(sizeof(addr)); size - offset >= sizeof(struct rtattr);) {
        struct rtattr attr;
        memcpy(&attr, data + offset, sizeof(attr));
        if (attr.rta_len < RTA_LENGTH(0) || (size_t)RTA_ALIGN(attr.rta_len) > size - offset) {
            return false;
        }
        const uint8_t *value = data + offset + RTA_LENGTH(0);
        if (attr.rta_type == IFA_LOCAL && attr.rta_len == RTA_LENGTH(sizeof(state->address))) {
            local = memcmp(value, &state->address, sizeof(state->address)) == 0;
        } else if (attr.rta_type == IFA_LABEL && attr.rta_len == RTA_LENGTH(sizeof(state->label))) {
            label = memcmp(value, state->label, sizeof(state->label)) == 0;
        }
        offset += RTA_ALIGN(attr.rta_len);
    }
    return local && (!state->address_owned || label);
}

static int mr_dhcp_rtnl_talk(struct MRDhcpRtnlRequest *request,
                             const struct MRDhcpLinux *state) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        return -1;
    }
    const struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    const struct timeval timeout = { .tv_sec = 2 };
    const bool dump = request->header.nlmsg_type == RTM_GETADDR;
    int error;
    if (connect(fd, (const struct sockaddr *)&kernel, sizeof(kernel)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) {
        error = errno;
        goto out;
    }

    request->header.nlmsg_seq = 1;
    ssize_t n;
    do {
        n = send(fd, request, request->header.nlmsg_len, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0 || (size_t)n != request->header.nlmsg_len) {
        error = n < 0 ? errno : EIO;
        goto out;
    }

    bool matched = false;
    for (;;) {
        uint8_t buf[8192];
        struct sockaddr_nl source;
        socklen_t source_size = sizeof(source);
        do {
            n = recvfrom(fd, buf, sizeof(buf), MSG_TRUNC, (struct sockaddr *)&source, &source_size);
        } while (n < 0 && errno == EINTR);
        if (n <= 0 || (size_t)n > sizeof(buf)) {
            error = n < 0 ? errno : n == 0 ? EIO : EMSGSIZE;
            goto out;
        }
        if (source_size != sizeof(source) || source.nl_family != AF_NETLINK || source.nl_pid != 0) {
            error = EPROTO;
            goto out;
        }
        for (size_t offset = 0; offset < (size_t)n;) {
            size_t remaining = (size_t)n - offset;
            struct nlmsghdr reply;
            error = EPROTO;
            if (remaining < sizeof(reply)) {
                goto out;
            }
            memcpy(&reply, buf + offset, sizeof(reply));
            if (reply.nlmsg_len < NLMSG_HDRLEN || reply.nlmsg_len > remaining ||
                NLMSG_ALIGN(reply.nlmsg_len) > remaining) {
                goto out;
            }
            const uint8_t *data = buf + offset + NLMSG_HDRLEN;
            size_t size = reply.nlmsg_len - NLMSG_HDRLEN;
            offset += NLMSG_ALIGN(reply.nlmsg_len);
            if (reply.nlmsg_seq != request->header.nlmsg_seq) {
                continue;
            }
            if (reply.nlmsg_flags & NLM_F_DUMP_INTR) {
                error = EAGAIN;
                goto out;
            }
            if (reply.nlmsg_type == NLMSG_ERROR || (dump && reply.nlmsg_type == NLMSG_DONE)) {
                int status;
                if (size < (reply.nlmsg_type == NLMSG_ERROR ? sizeof(struct nlmsgerr) : sizeof(status))) {
                    goto out;
                }
                memcpy(&status, data, sizeof(status));
                if (status > 0 || status < -4095) {
                    goto out;
                }
                error = status ? -status : 0;
                if (dump && error == 0 && matched != state->address_owned) {
                    error = matched ? EEXIST : EADDRNOTAVAIL;
                }
                goto out;
            }
            if (dump && reply.nlmsg_type == RTM_NEWADDR && mr_dhcp_rtnl_matches_address(state, data, size)) {
                matched = true;
            }
        }
    }
out:
    if (close(fd) < 0) {
        perror("close DHCP rtnetlink");
    }
    errno = error;
    return error ? -1 : 0;
}

static int mr_dhcp_linux_address(const struct MRDhcpLinux *state, uint16_t type,
                                 uint16_t flags, uint32_t lifetime) {
    struct MRDhcpRtnlRequest request = {
        .header = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg)),
                    .nlmsg_type = type, .nlmsg_flags = NLM_F_REQUEST | flags },
        .body.address = { .ifa_family = AF_INET, .ifa_index = state->ifindex },
    };
    if (type != RTM_GETADDR) {
        request.body.address.ifa_prefixlen = state->prefix;
        request.header.nlmsg_flags |= NLM_F_ACK;
        mr_dhcp_rtnl_attr(&request, IFA_LOCAL, &state->address, sizeof(state->address));
        mr_dhcp_rtnl_attr(&request, IFA_ADDRESS, &state->address, sizeof(state->address));
        mr_dhcp_rtnl_attr(&request, IFA_LABEL, state->label, sizeof(state->label));
        if (type == RTM_NEWADDR) {
            const struct ifa_cacheinfo cache = { .ifa_prefered = lifetime, .ifa_valid = lifetime };
            mr_dhcp_rtnl_attr(&request, IFA_CACHEINFO, &cache, sizeof(cache));
        }
    }
    return mr_dhcp_rtnl_talk(&request, state);
}

static int mr_dhcp_linux_route(const struct MRDhcpLinux *state, bool install) {
    struct MRDhcpRtnlRequest request = {
        .header = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)),
                    .nlmsg_type = install ? RTM_NEWROUTE : RTM_DELROUTE,
                    .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK },
        .body.route = { .rtm_family = AF_INET, .rtm_table = RT_TABLE_MAIN,
                        .rtm_protocol = RTPROT_DHCP, .rtm_type = RTN_UNICAST },
    };
    if (install) {
        request.header.nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
        request.body.route.rtm_flags = RTNH_F_ONLINK;
    }
    const uint32_t metric = 1024;
    mr_dhcp_rtnl_attr(&request, RTA_OIF, &state->ifindex, sizeof(state->ifindex));
    mr_dhcp_rtnl_attr(&request, RTA_GATEWAY, &state->gateway, sizeof(state->gateway));
    mr_dhcp_rtnl_attr(&request, RTA_PRIORITY, &metric, sizeof(metric));
    /* Linux removes the route when its preferred source disappears. */
    mr_dhcp_rtnl_attr(&request, RTA_PREFSRC, &state->address, sizeof(state->address));
    return mr_dhcp_rtnl_talk(&request, state);
}

static int mr_dhcp_linux_remove(struct MRDhcpLinux *state) {
    int error = 0;
    if (state->route_owned) {
        if (mr_dhcp_linux_route(state, false) == 0 || errno == ESRCH || errno == ENODEV) {
            state->route_owned = false;
        } else {
            error = errno;
        }
    }
    if (state->address_owned) {
        if (mr_dhcp_linux_address(state, RTM_DELADDR, 0, 0) == 0 ||
            errno == EADDRNOTAVAIL || errno == ENODEV) {
            state->address_owned = false;
        } else if (error == 0) {
            error = errno;
        }
    }
    if (!state->address_owned && !state->route_owned) {
        *state = (struct MRDhcpLinux){0};
    }
    errno = error;
    return error ? -1 : 0;
}

static int mr_dhcp_linux_apply(struct MRDhcpLinux *state, unsigned int ifindex,
                               const struct MRDhcpLease *lease) {
    if (state->address_owned || state->route_owned) {
        errno = EBUSY;
        return -1;
    }
    if (ifindex == 0 || lease->address == 0 || lease->prefix > 32 || lease->lease_s == 0) {
        errno = EINVAL;
        return -1;
    }
    struct MRDhcpLinux next = { .ifindex = ifindex, .address = lease->address,
                                .gateway = lease->gateway, .prefix = lease->prefix };
    uint64_t token;
    ssize_t n = getrandom(&token, sizeof(token), 0);
    if (n < 0 || (size_t)n != sizeof(token)) {
        if (n >= 0) {
            errno = EIO;
        }
        return -1;
    }
    /* The label is part of the kernel's IPv4 delete selector. */
    int len = snprintf(next.label, sizeof(next.label), "m%014" PRIx64,
                       token & UINT64_C(0x00ffffffffffffff));
    if (len < 0 || (size_t)len >= sizeof(next.label)) {
        errno = EINVAL;
        return -1;
    }
    /* EXCL alone permits duplicate local addresses with a different prefix. */
    if (mr_dhcp_linux_address(&next, RTM_GETADDR, NLM_F_DUMP, 0) < 0 ||
        mr_dhcp_linux_address(&next, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, lease->lease_s) < 0) {
        return -1;
    }
    next.address_owned = true;
    *state = next;
    if (state->gateway != 0) {
        if (mr_dhcp_linux_route(state, true) < 0) {
            int error = errno;
            if (mr_dhcp_linux_remove(state) < 0) {
                perror("rollback DHCP address");
            }
            errno = error;
            return -1;
        }
        state->route_owned = true;
    }
    return 0;
}

static int mr_dhcp_linux_refresh(struct MRDhcpLinux *state, const struct MRDhcpLease *lease) {
    if (!state->address_owned) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    if (lease->address != state->address || lease->gateway != state->gateway ||
        lease->prefix != state->prefix || lease->lease_s == 0) {
        errno = EINVAL;
        return -1;
    }
    /* IPv4 REPLACE does not match IFA_LABEL; check ownership before updating. */
    if (mr_dhcp_linux_address(state, RTM_GETADDR, NLM_F_DUMP, 0) < 0) {
        if (errno == ENODEV) {
            errno = EADDRNOTAVAIL;
        }
        return -1;
    }
    return mr_dhcp_linux_address(state, RTM_NEWADDR, NLM_F_REPLACE, lease->lease_s);
}
