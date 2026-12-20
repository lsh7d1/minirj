#ifndef SHELL_H
#define SHELL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <linux/if_packet.h>
#include "minirj/types.h"
#include "minirj/state_machine.h"

typedef enum {
    MR_DHCP_BACKEND_NONE = 0,
    MR_DHCP_BACKEND_SCRIPT,
    MR_DHCP_BACKEND_NM,
    MR_DHCP_BACKEND_UBUS,
    MR_DHCP_BACKEND_PUBLIC
} MRDhcpBackend;

struct dhcp_wire {
    int fd;
    uint8_t mac[6];
    struct sockaddr_ll broadcast;
};

struct MRDhcpLinux {
    unsigned int ifindex;
    uint32_t address;
    uint32_t gateway;
    uint8_t prefix;
    bool address_owned;
    bool route_owned;
    char label[16];
};

struct MRDhcpLease {
    uint32_t address;
    uint32_t gateway;
    uint32_t dns[8];
    size_t dns_count;
    uint32_t lease_s;
    uint8_t prefix;
};

struct MRPublicDhcp {
    struct dhcp_wire wire;
    struct MRDhcpLinux linux_lease;
    struct MRDhcpLease lease;
    enum { MR_DHCP_OFF, MR_DHCP_DISCOVER, MR_DHCP_REQUEST, MR_DHCP_BOUND, MR_DHCP_REBIND } state;
    uint32_t xid;
    uint32_t offered_address;
    uint32_t server;
    uint64_t transaction_ms;
    uint64_t request_ms;
    uint64_t next_ms;
    uint64_t expires_ms;
    unsigned int attempts;
    bool applied;
};

typedef struct {
    char           ifname[16];
    char           l3_ifname[16];
    int            ifindex;
    MRDhcpBackend  dhcp_backend;
    char           dhcp_target[128]; /* NM UUID, ubus iface name, or script path */
    pid_t          dhcp_pid;
    struct MRPublicDhcp public_dhcp;

    /* Health check configuration */
    bool           health_enabled;
    bool           health_mark;
    char           health_host[128];
    uint16_t       health_port;
    uint32_t       health_interval_ms;
    uint32_t       health_fail_limit;
    uint32_t       health_recovery_ms;
    char           health_cmd[256];

    /* systemd watchdog */
    uint32_t       watchdog_interval_ms;
    uint64_t       next_watchdog_ms;

    /* Runtime state */
    bool           running;
    bool           authenticated;
    uint32_t       health_fail_count;
    uint64_t       health_recovery_deadline_ms;
    uint64_t       next_health_ms;
    uint64_t       l3_deadline_ms;
    bool           l3_recovering;
    pid_t          health_pid;
    uint64_t       health_deadline_ms;
    bool           health_stale;

    /* Sockets */
    int            raw_fd;
    int            nl_fd;
    int            sig_fd;

    /* Core instance & config */
    MRCore         core;
    MRConfig       config;
} MRDaemon;

/* Network Layer (AF_PACKET, BPF, VLAN Auxdata) */
int mr_net_open_raw(const char *ifname, int *out_ifindex, uint8_t out_mac[6]);
ssize_t mr_net_recv(int fd, uint8_t *buf, size_t buf_len);
ssize_t mr_net_send(int fd, int ifindex, const uint8_t *buf, size_t buf_len);

/* Netlink Route, Address, and Link Observation */
int mr_netlink_open(void);
bool mr_netlink_is_link_up(const char *ifname);
bool mr_netlink_poll_events(int fd, int target_ifindex, const char *ifname,
                            bool *out_link_up, bool *out_link_changed, bool *out_addr_changed);
bool mr_netlink_read_snapshot(const char *ifname, const struct MRPublicDhcp *public_dhcp, MRNetworkSnapshot *out_snap);
void mr_netlink_drain(int fd);

/* DHCP Execution Dispatcher */
pid_t mr_dhcp_trigger(const MRDaemon *app);
bool mr_public_dhcp_start(MRDaemon *app, uint64_t now_ms);
int mr_public_dhcp_step(MRDaemon *app, uint64_t now_ms, bool readable);
bool mr_public_dhcp_stop(MRDaemon *app, bool notify_netifd);

/* System Supervision (Signals, sd_notify, watchdog) */
int mr_supervise_open_signals(void);
void mr_supervise_init(MRDaemon *app);
void mr_supervise_notify_ready(void);
void mr_supervise_tick(MRDaemon *app, uint64_t now_ms);

/* L3 Health Check */
pid_t mr_health_start(const MRDaemon *app);

/* Config & CLI Parsing */
bool mr_config_parse(MRDaemon *app, int argc, char **argv);

/* Monotonic time helper in ms */
uint64_t mr_time_monotonic_ms(void);

#endif /* SHELL_H */
