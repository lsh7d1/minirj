#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/random.h>

#include "shell.h"

#include "dhcp_wire.inc"
#include "dhcp_linux.inc"
#include "dhcp_netifd.inc"

pid_t mr_dhcp_trigger(const MRDaemon *app) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork(dhcp)");
        return -1;
    }

    if (pid == 0) {
        sigset_t mask;
        if (sigemptyset(&mask) < 0 ||
            sigaddset(&mask, SIGTERM) < 0 ||
            sigaddset(&mask, SIGINT) < 0 ||
            sigaddset(&mask, SIGHUP) < 0 ||
            sigaddset(&mask, SIGCHLD) < 0 ||
            sigprocmask(SIG_UNBLOCK, &mask, NULL) < 0) {
            perror("unblock DHCP signals");
            _exit(1);
        }

        /* Keep the output of a foreground lease client in the supervisor log. */
        int devnull = open("/dev/null", O_RDWR);
        if (devnull < 0 || dup2(devnull, STDIN_FILENO) < 0 ||
            (app->dhcp_backend != MR_DHCP_BACKEND_SCRIPT &&
             (dup2(devnull, STDOUT_FILENO) < 0 || dup2(devnull, STDERR_FILENO) < 0))) {
            perror("redirect DHCP command");
            _exit(1);
        }
        if (devnull > STDERR_FILENO && close(devnull) < 0) {
            perror("close DHCP stdin");
            _exit(1);
        }

        if (app->dhcp_backend == MR_DHCP_BACKEND_NM) {
            /* nmcli connection up <target> ifname <IF> (supports both name and uuid) */
            char *argv[] = {
                "nmcli",
                "connection",
                "up",
                (char *)app->dhcp_target,
                "ifname",
                (char *)app->l3_ifname,
                NULL
            };
            execvp(argv[0], argv);
            argv[0] = "/usr/bin/nmcli";
            execv(argv[0], argv);
        } else if (app->dhcp_backend == MR_DHCP_BACKEND_UBUS) {
            /* ubus call network.interface.<target> up */
            char iface_path[sizeof(app->dhcp_target) + 32];
            (void)snprintf(iface_path, sizeof(iface_path), "network.interface.%s", app->dhcp_target);
            char *argv[] = {
                "ubus",
                "call",
                iface_path,
                "up",
                NULL
            };
            execvp(argv[0], argv);
            argv[0] = "/bin/ubus";
            execv(argv[0], argv);
        } else if (app->dhcp_backend == MR_DHCP_BACKEND_SCRIPT) {
            /* <script> up <ifname> */
            char *argv[] = {
                (char *)app->dhcp_target,
                "up",
                (char *)app->l3_ifname,
                NULL
            };
            execvp(argv[0], argv);
            execv(argv[0], argv);
        }

        _exit(127);
    }

    return pid;
}

static bool dhcp_new_xid(struct MRPublicDhcp *dhcp) {
    ssize_t n = getrandom(&dhcp->xid, sizeof(dhcp->xid), GRND_NONBLOCK);
    if (n == (ssize_t)sizeof(dhcp->xid)) {
        return true;
    }
    if (n >= 0) {
        errno = EIO;
    }
    return false;
}

static bool dhcp_discover(struct MRPublicDhcp *dhcp, uint64_t when_ms) {
    if (!dhcp_new_xid(dhcp)) {
        return false;
    }
    dhcp->state = MR_DHCP_DISCOVER;
    dhcp->request_ms = 0;
    dhcp->transaction_ms = when_ms;
    dhcp->next_ms = when_ms;
    dhcp->attempts = 0;
    return true;
}

static bool dhcp_withdraw(MRDaemon *app, bool notify_netifd) {
    struct MRPublicDhcp *dhcp = &app->public_dhcp;
    int result;
    if (app->dhcp_target[0] != '\0') {
        result = dhcp->applied && notify_netifd ? mr_dhcp_netifd_update(app->dhcp_target, NULL) : 0;
    } else {
        result = mr_dhcp_linux_remove(&dhcp->linux_lease);
    }
    if (result < 0) {
        return false;
    }
    dhcp->applied = false;
    dhcp->expires_ms = 0;
    memset(&dhcp->lease, 0, sizeof(dhcp->lease));
    return true;
}

bool mr_public_dhcp_start(MRDaemon *app, uint64_t now_ms) {
    struct MRPublicDhcp *dhcp = &app->public_dhcp;
    if (!dhcp_discover(dhcp, now_ms) || dhcp_wire_open(&dhcp->wire, app->l3_ifname) < 0) {
        dhcp->state = MR_DHCP_OFF;
        return false;
    }
    return true;
}

bool mr_public_dhcp_stop(MRDaemon *app, bool notify_netifd) {
    struct MRPublicDhcp *dhcp = &app->public_dhcp;
    dhcp->state = MR_DHCP_OFF;
    dhcp->next_ms = 0;
    bool ok = dhcp_withdraw(app, notify_netifd);
    int error = errno;
    if (dhcp->wire.fd >= 0) {
        int fd = dhcp->wire.fd;
        dhcp->wire.fd = -1;
        if (close(fd) < 0 && ok) {
            return false;
        }
    }
    errno = error;
    return ok;
}

static bool dhcp_unicast_address(uint32_t address) {
    uint32_t a = ntohl(address);
    return (a >> 24) > 0 && (a >> 24) < 224 && (a >> 24) != 127 && (a >> 16) != 0xa9fe;
}

int mr_public_dhcp_step(MRDaemon *app, uint64_t now_ms, bool readable) {
    struct MRPublicDhcp *dhcp = &app->public_dhcp;
    if (dhcp->state == MR_DHCP_OFF) {
        return 0;
    }

    if (dhcp->expires_ms != 0 && now_ms >= dhcp->expires_ms) {
        if (!dhcp_withdraw(app, true) || !dhcp_discover(dhcp, now_ms)) {
            return -1;
        }
        printf("[minirj] public IPv4 lease expired on %s; acquiring again\n", app->l3_ifname);
        return 1;
    }

    if (readable) {
        struct dhcp_wire_reply reply;
        int received = dhcp_wire_recv(&dhcp->wire, dhcp->xid, &reply);
        if (received < 0 && errno != EINTR) {
            return -1;
        }
        if (received > 0 && dhcp_unicast_address(reply.server)) {
            if (dhcp->state == MR_DHCP_DISCOVER && reply.type == DHCP_WIRE_OFFER &&
                dhcp_unicast_address(reply.address)) {
                dhcp->server = reply.server;
                dhcp->offered_address = reply.address;
                dhcp->state = MR_DHCP_REQUEST;
                dhcp->attempts = 0;
                dhcp->next_ms = now_ms;
            } else if (dhcp->request_ms != 0 &&
                       ((dhcp->state == MR_DHCP_REQUEST && reply.server == dhcp->server) ||
                        dhcp->state == MR_DHCP_REBIND)) {
                if (reply.type == DHCP_WIRE_NAK) {
                    bool had_lease = dhcp->applied;
                    uint64_t retry_ms = now_ms + 1000 + dhcp->xid % 2000;
                    if (!dhcp_withdraw(app, true) || !dhcp_discover(dhcp, retry_ms)) {
                        return -1;
                    }
                    printf("[minirj] public IPv4 lease denied on %s; acquiring again\n", app->l3_ifname);
                    return had_lease ? 1 : 0;
                }

                uint32_t address = reply.address;
                if (address == 0 && dhcp->state == MR_DHCP_REBIND) {
                    address = dhcp->lease.address;
                }
                uint32_t mask = ntohl(reply.subnet);
                uint32_t inverse = ~mask;
                if (reply.type == DHCP_WIRE_ACK && dhcp_unicast_address(address) &&
                    (dhcp->state == MR_DHCP_REBIND || address == dhcp->offered_address) &&
                    reply.lease != 0 && mask != 0 && (inverse & (inverse + 1U)) == 0 &&
                    dhcp_unicast_address(reply.gateway)) {
                    uint64_t expires_ms = 0, rebind_ms = 0;
                    uint32_t valid_s = reply.lease;
                    if (reply.lease != UINT32_MAX) {
                        uint64_t duration_ms = (uint64_t)reply.lease * 1000;
                        uint64_t t2_ms = reply.rebind != 0 && reply.rebind < reply.lease
                            ? (uint64_t)reply.rebind * 1000 : duration_ms * 7 / 8;
                        expires_ms = dhcp->request_ms + duration_ms;
                        rebind_ms = dhcp->request_ms + t2_ms;
                        if (expires_ms <= now_ms) {
                            return 0;
                        }
                        valid_s = (uint32_t)((expires_ms - now_ms + 999) / 1000);
                    }
                    struct MRDhcpLease lease = {
                        .address = address, .gateway = reply.gateway, .lease_s = valid_s,
                        .dns_count = reply.dns_count
                    };
                    for (; mask != 0; mask <<= 1) {
                        lease.prefix++;
                    }
                    memcpy(lease.dns, reply.dns, lease.dns_count * sizeof(lease.dns[0]));
                    bool same_path = dhcp->applied && dhcp->lease.address == lease.address &&
                        dhcp->lease.gateway == lease.gateway && dhcp->lease.prefix == lease.prefix;
                    if (app->dhcp_target[0] != '\0') {
                        if ((!same_path || dhcp->lease.dns_count != lease.dns_count ||
                             memcmp(dhcp->lease.dns, lease.dns, sizeof(lease.dns)) != 0) &&
                            mr_dhcp_netifd_update(app->dhcp_target, &lease) < 0) {
                            return -1;
                        }
                    } else if (same_path) {
                        if (mr_dhcp_linux_refresh(&dhcp->linux_lease, &lease) < 0) {
                            return -1;
                        }
                    } else if (!dhcp_withdraw(app, true) ||
                               mr_dhcp_linux_apply(&dhcp->linux_lease, dhcp->wire.broadcast.sll_ifindex, &lease) < 0) {
                        return -1;
                    }
                    dhcp->lease = lease;
                    dhcp->applied = true;
                    dhcp->state = MR_DHCP_BOUND;
                    dhcp->next_ms = rebind_ms;
                    dhcp->expires_ms = expires_ms;
                    printf("[minirj] public IPv4 lease %s on %s\n", same_path ? "refreshed" : "installed", app->l3_ifname);
                    return 1;
                }
            }
        }
    }

    if (dhcp->next_ms == 0 || now_ms < dhcp->next_ms) {
        return 0;
    }
    if (dhcp->state == MR_DHCP_BOUND) {
        if (!dhcp_new_xid(dhcp)) {
            return -1;
        }
        printf("[minirj] public IPv4 T2 broadcast on %s\n", app->l3_ifname);
        dhcp->state = MR_DHCP_REBIND;
        dhcp->request_ms = 0;
        dhcp->transaction_ms = now_ms;
    } else if (dhcp->state == MR_DHCP_REQUEST && dhcp->attempts == 3 && !dhcp_discover(dhcp, now_ms)) {
        return -1;
    }

    uint64_t elapsed_s = (now_ms - dhcp->transaction_ms) / 1000;
    uint16_t elapsed = elapsed_s > UINT16_MAX ? UINT16_MAX : (uint16_t)elapsed_s;
    int sent;
    if (dhcp->state == MR_DHCP_REBIND) {
        sent = dhcp_wire_send(&dhcp->wire, DHCP_WIRE_REBIND, dhcp->xid, elapsed, dhcp->lease.address, 0);
        uint64_t delay = (dhcp->expires_ms - now_ms) / 2;
        dhcp->next_ms = now_ms + (delay < 60000 ? 60000 : delay);
    } else {
        bool selecting = dhcp->state == MR_DHCP_REQUEST;
        sent = dhcp_wire_send(&dhcp->wire, selecting ? DHCP_WIRE_SELECTING : DHCP_WIRE_DISCOVER, dhcp->xid, elapsed,
                              selecting ? dhcp->offered_address : 0, selecting ? dhcp->server : 0);
        uint64_t delay = (selecting ? 2000ULL : 4000ULL) << dhcp->attempts;
        dhcp->next_ms = now_ms + delay + dhcp->xid % 1000;
        if (selecting || dhcp->attempts < 3) {
            dhcp->attempts++;
        }
    }
    if (sent < 0 && errno != ENETDOWN && errno != ENETUNREACH && errno != ENOBUFS && errno != EINTR) {
        return -1;
    }
    if (sent == 0 && dhcp->request_ms == 0 && dhcp->state != MR_DHCP_DISCOVER) {
        dhcp->request_ms = now_ms;
    }
    return 0;
}
