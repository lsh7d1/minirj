#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <poll.h>
#include <sys/signalfd.h>
#include <sys/wait.h>
#include <errno.h>
#include <signal.h>

#include "shell.h"

uint64_t mr_time_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) < 0) {
        perror("clock_gettime");
        abort();
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static void mr_daemon_emit(void *user_ctx, const MRAction *act) {
    MRDaemon *app = (MRDaemon *)user_ctx;
    if (!app || !act) {
        return;
    }

    switch (act->type) {
        case MR_ACT_TX_FRAME:
            mr_net_send(app->raw_fd, app->ifindex, act->as.tx_frame.data, act->as.tx_frame.len);
            break;

        case MR_ACT_START_DHCP:
            if (app->dhcp_backend == MR_DHCP_BACKEND_PUBLIC) {
                if (!mr_public_dhcp_start(app, mr_time_monotonic_ms())) {
                    perror("start public DHCP");
                    app->running = false;
                }
            } else if (app->dhcp_pid == 0) {
                printf("[minirj] starting DHCP acquisition (backend=%d)\n", (int)app->dhcp_backend);
                pid_t child = mr_dhcp_trigger(app);
                if (child < 0) {
                    app->running = false;
                } else {
                    app->dhcp_pid = child;
                }
            }
            break;

        case MR_ACT_STATE_CHANGED:
            (void)printf("[minirj] state changed: %d -> %d\n",
                         act->as.state_change.old_state, act->as.state_change.new_state);
            app->authenticated = (act->as.state_change.new_state == MR_STATE_ONLINE);
            if (!app->authenticated) {
                app->health_fail_count = 0;
                app->health_recovery_deadline_ms = 0;
                app->health_stale = true;
                app->l3_deadline_ms = 0;
                app->l3_recovering = false;
            }
            if (app->authenticated) {
                uint64_t now_ms = mr_time_monotonic_ms();
                app->next_health_ms = now_ms;
                if (!app->health_enabled) {
                    mr_supervise_notify_ready();
                }
                if (app->health_enabled && !app->core.snapshot.is_ready) {
                    app->l3_deadline_ms = now_ms + app->config.address_timeout_ms;
                    app->l3_recovering = true;
                }
            } else if (act->as.state_change.new_state == MR_STATE_FAILED) {
                (void)fprintf(stderr, "[minirj] authentication failed; exiting for supervisor recovery\n");
                app->running = false;
            }
            break;

        case MR_ACT_LOG:
            (void)printf("[minirj] %s\n", act->as.log.msg);
            break;
    }
}

static void update_snapshot(MRDaemon *app, uint64_t now_ms) {
    if (app->core.state == MR_STATE_WAIT_ADDRESS && app->dhcp_pid > 0 &&
        (app->dhcp_backend == MR_DHCP_BACKEND_NM || app->dhcp_backend == MR_DHCP_BACKEND_UBUS)) {
        return;
    }
    MREvent event = { .type = MR_EV_SNAPSHOT_UPDATE };
    MRNetworkSnapshot *snap = &event.as.snapshot;
    const struct MRPublicDhcp *dhcp = &app->public_dhcp;
    if ((app->dhcp_backend != MR_DHCP_BACKEND_PUBLIC || dhcp->expires_ms == 0 || now_ms < dhcp->expires_ms) &&
        !mr_netlink_read_snapshot(app->l3_ifname,
            app->dhcp_backend == MR_DHCP_BACKEND_PUBLIC ? dhcp : NULL, snap)) {
        perror("read IPv4 snapshot");
        app->running = false;
        return;
    }

    const MRNetworkSnapshot *old = &app->core.snapshot;
    if (app->authenticated && app->health_enabled &&
        (snap->is_ready != old->is_ready || memcmp(snap->ip, old->ip, sizeof(snap->ip)) != 0 ||
         memcmp(snap->netmask, old->netmask, sizeof(snap->netmask)) != 0 ||
         memcmp(snap->gateway, old->gateway, sizeof(snap->gateway)) != 0)) {
        app->health_stale = true;
        if (!app->l3_recovering) {
            app->l3_deadline_ms = now_ms + app->config.address_timeout_ms;
            app->l3_recovering = true;
        }
        if (snap->is_ready) {
            app->next_health_ms = now_ms;
        } else if (old->is_ready) {
            printf("[minirj] IPv4 address or gateway lost on %s; waiting for replacement\n", app->l3_ifname);
        }
    }

    mr_core_step(&app->core, &event, now_ms, mr_daemon_emit, app);
}

static int calculate_poll_timeout(const MRDaemon *app, uint64_t now_ms) {
    uint64_t next_ms = mr_core_get_next_timeout(&app->core);

    if (app->watchdog_interval_ms > 0 && (next_ms == 0 || app->next_watchdog_ms < next_ms)) {
        next_ms = app->next_watchdog_ms;
    }

    if (app->authenticated && app->health_enabled && app->core.snapshot.is_ready && app->health_pid == 0 &&
        (next_ms == 0 || app->next_health_ms < next_ms)) {
        next_ms = app->next_health_ms;
    }
    if (app->l3_deadline_ms != 0 && (next_ms == 0 || app->l3_deadline_ms < next_ms)) {
        next_ms = app->l3_deadline_ms;
    }
    if (app->health_deadline_ms != 0 && (next_ms == 0 || app->health_deadline_ms < next_ms)) {
        next_ms = app->health_deadline_ms;
    }
    if (app->health_recovery_deadline_ms != 0 && (next_ms == 0 || app->health_recovery_deadline_ms < next_ms)) {
        next_ms = app->health_recovery_deadline_ms;
    }
    if (app->public_dhcp.next_ms != 0 && app->public_dhcp.next_ms < next_ms) {
        next_ms = app->public_dhcp.next_ms;
    }
    if (app->public_dhcp.expires_ms != 0 && app->public_dhcp.expires_ms < next_ms) {
        next_ms = app->public_dhcp.expires_ms;
    }

    if (next_ms == 0) {
        return 1000; /* Fallback tick */
    }
    if (next_ms <= now_ms) {
        return 0;
    }

    uint64_t diff = next_ms - now_ms;
    return (diff > 10000) ? 10000 : (int)diff;
}

int main(int argc, char **argv) {
    MRDaemon app;
    if (!mr_config_parse(&app, argc, argv)) {
        return 1;
    }

    /* Open Raw AF_PACKET socket */
    app.raw_fd = mr_net_open_raw(app.ifname, &app.ifindex, app.config.mac_addr);
    if (app.raw_fd < 0) {
        return 1;
    }

    /* Open Netlink routing/address socket */
    app.nl_fd = mr_netlink_open();
    if (app.nl_fd < 0) {
        close(app.raw_fd);
        return 1;
    }

    /* Open signalfd for termination signals */
    app.sig_fd = mr_supervise_open_signals();
    if (app.sig_fd < 0) {
        close(app.raw_fd);
        close(app.nl_fd);
        return 1;
    }

    mr_supervise_init(&app);

    uint64_t now_ms = mr_time_monotonic_ms();
    mr_core_init(&app.core, &app.config, now_ms);

    app.running = true;
    app.public_dhcp.wire.fd = -1;

    bool link_up = mr_netlink_is_link_up(app.ifname);
    app.core.link_up = link_up;

    if (!link_up) {
        printf("[minirj] interface %s link is DOWN; waiting for carrier...\n", app.ifname);
    } else {
        update_snapshot(&app, now_ms);
        if (app.running) {
            MREvent ev_start = { .type = MR_EV_START };
            mr_core_step(&app.core, &ev_start, now_ms, mr_daemon_emit, &app);
        }
    }

    struct pollfd pfd[4];
    pfd[0].fd = app.raw_fd;  pfd[0].events = POLLIN;
    pfd[1].fd = app.nl_fd;   pfd[1].events = POLLIN;
    pfd[2].fd = app.sig_fd;  pfd[2].events = POLLIN;
    pfd[3].events = POLLIN;

    int exit_code = 1;
    bool health_ready = false;
    while (app.running) {
        now_ms = mr_time_monotonic_ms();
        int timeout_ms = calculate_poll_timeout(&app, now_ms);

        pfd[3].fd = app.public_dhcp.wire.fd;
        int n = poll(pfd, sizeof(pfd) / sizeof(pfd[0]), timeout_ms);
        now_ms = mr_time_monotonic_ms();

        if (n < 0 && errno != EINTR) {
            perror("poll");
            break;
        }

        if (n > 0) {
            /* 1. Raw L2 EAPOL frame received */
            if (pfd[0].revents & POLLIN) {
                uint8_t frame_buf[MR_FRAME_MAX_SIZE];
                ssize_t len = mr_net_recv(app.raw_fd, frame_buf, sizeof(frame_buf));
                if (len > 0) {
                    MREvent ev_rx;
                    memset(&ev_rx, 0, sizeof(ev_rx));
                    ev_rx.type = MR_EV_RX_FRAME;
                    ev_rx.as.rx_frame.data = frame_buf;
                    ev_rx.as.rx_frame.len = (size_t)len;
                    MRState previous = app.core.state;
                    bool dhcp_in_progress = app.dhcp_pid > 0;
                    mr_core_step(&app.core, &ev_rx, now_ms, mr_daemon_emit, &app);
                    if (dhcp_in_progress && previous != MR_STATE_WAIT_ADDRESS &&
                        app.core.state == MR_STATE_WAIT_ADDRESS) {
                        update_snapshot(&app, now_ms);
                    }
                }
            }

            /* 2. Netlink address/route/link update */
            if (pfd[1].revents & POLLIN) {
                bool new_link_up = link_up;
                bool link_changed = false;
                bool addr_changed = false;

                mr_netlink_poll_events(app.nl_fd, app.ifindex, app.ifname,
                                       &new_link_up, &link_changed, &addr_changed);

                bool carrier_restored = link_changed && new_link_up && !link_up;
                if (link_changed && new_link_up != link_up) {
                    link_up = new_link_up;
                    if (!link_up && app.public_dhcp.wire.fd >= 0 && !mr_public_dhcp_stop(&app, true)) {
                        perror("withdraw public DHCP on link loss");
                        app.running = false;
                    }
                    printf("[minirj] link status changed: %s\n", link_up ? "UP" : "DOWN");
                    MREvent ev_link;
                    memset(&ev_link, 0, sizeof(ev_link));
                    ev_link.type = MR_EV_LINK_STATUS;
                    ev_link.as.link_up = link_up;
                    mr_core_step(&app.core, &ev_link, now_ms, mr_daemon_emit, &app);
                }

                if (app.running && link_up) {
                    update_snapshot(&app, now_ms);
                    if (app.running && carrier_restored) {
                        printf("[minirj] carrier restored; restarting authentication\n");
                        MREvent ev_start = { .type = MR_EV_START };
                        mr_core_step(&app.core, &ev_start, now_ms, mr_daemon_emit, &app);
                    }
                }
            }

            /* 3. Termination signal received */
            if (pfd[2].revents & POLLIN) {
                struct signalfd_siginfo ssi;
                if (read(app.sig_fd, &ssi, sizeof(ssi)) == sizeof(ssi) && ssi.ssi_signo != SIGCHLD) {
                    printf("\n[minirj] caught signal %u; shutting down\n", ssi.ssi_signo);
                    if (app.running) {
                        exit_code = 0;
                    }
                    app.running = false;
                    break;
                }
            }
        }

        if (!app.running) {
            break;
        }
        if (app.public_dhcp.wire.fd >= 0) {
            if (n > 0 && (pfd[3].revents & (POLLERR | POLLHUP | POLLNVAL))) {
                fprintf(stderr, "[minirj] public DHCP socket error on %s\n", app.l3_ifname);
                break;
            }
            now_ms = mr_time_monotonic_ms();
            int lease_change = mr_public_dhcp_step(&app, now_ms, n > 0 && (pfd[3].revents & POLLIN));
            if (lease_change < 0) {
                perror("public DHCP");
                break;
            }
            now_ms = mr_time_monotonic_ms();
            if (lease_change > 0) {
                update_snapshot(&app, now_ms);
            }
        }

        /* Periodic clock tick for core timers */
        MREvent ev_tick;
        memset(&ev_tick, 0, sizeof(ev_tick));
        ev_tick.type = MR_EV_TICK;
        mr_core_step(&app.core, &ev_tick, now_ms, mr_daemon_emit, &app);

        /* Systemd watchdog tick */
        mr_supervise_tick(&app, now_ms);

        if (app.health_deadline_ms != 0 && (app.health_stale || now_ms >= app.health_deadline_ms)) {
            if (!app.health_stale) {
                fprintf(stderr, "[minirj] health probe timed out on %s\n", app.l3_ifname);
            }
            if (kill(-app.health_pid, SIGKILL) < 0 && errno != ESRCH) {
                perror("kill(health)");
                app.running = false;
            }
            app.health_deadline_ms = 0;
        }

        int health_result = -1;
        int status;
        pid_t child;
        while ((child = waitpid(-1, &status, WNOHANG)) > 0) {
            if (child == app.dhcp_pid) {
                app.dhcp_pid = 0;
                if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                    fprintf(stderr, "[minirj] DHCP start command failed (wait status=%d)\n", status);
                    app.running = false;
                } else if (app.running && link_up && app.core.state == MR_STATE_WAIT_ADDRESS) {
                    update_snapshot(&app, now_ms);
                }
                continue;
            }
            if (child != app.health_pid) {
                continue;
            }
            app.health_pid = 0;
            app.health_deadline_ms = 0;
            if (app.running && app.authenticated && !app.health_stale) {
                update_snapshot(&app, now_ms);
                if (app.running && !app.health_stale) {
                    health_result = WIFEXITED(status) && WEXITSTATUS(status) == 0;
                }
            }
        }

        if (app.running && app.authenticated && app.health_enabled && app.core.snapshot.is_ready &&
            app.health_pid == 0 && now_ms >= app.next_health_ms &&
            (!app.health_recovery_deadline_ms || now_ms < app.health_recovery_deadline_ms)) {
            app.next_health_ms = now_ms + app.health_interval_ms;
            app.health_stale = false;
            pid_t probe = mr_health_start(&app);
            if (probe > 0) {
                app.health_pid = probe;
                app.health_deadline_ms = now_ms + 8000;
            } else {
                health_result = 0;
            }
        }
        if (health_result == 1) {
            if (app.health_fail_count >= app.health_fail_limit) {
                printf("[minirj] health ONLINE on %s; EAP session retained\n", app.l3_ifname);
            }
            app.health_fail_count = 0;
            app.health_recovery_deadline_ms = 0;
            app.l3_deadline_ms = 0;
            if (!health_ready) {
                mr_supervise_notify_ready();
                health_ready = true;
            }
            if (app.l3_recovering) {
                printf("[minirj] IPv4 connectivity recovered on %s; EAP session retained\n", app.l3_ifname);
                app.l3_recovering = false;
            }
        } else if (health_result == 0) {
            if (app.l3_recovering) {
                app.next_health_ms = now_ms + 5000;
                fprintf(stderr, "[minirj] replacement IPv4 path failed health check on %s; keeping EAP session\n",
                        app.l3_ifname);
            } else {
                app.health_fail_count++;
                if (app.health_fail_count == 1) {
                    app.health_recovery_deadline_ms = now_ms + app.health_recovery_ms;
                }
                if (app.health_fail_count == app.health_fail_limit) {
                    fprintf(stderr, "[minirj] health DEGRADED on %s; retaining EAP session\n", app.l3_ifname);
                } else if (app.health_fail_count == app.health_recovery_ms / app.health_interval_ms) {
                    fprintf(stderr, "[minirj] health RECOVERY_PENDING on %s; awaiting final probe\n", app.l3_ifname);
                    app.next_health_ms = now_ms + 5000;
                } else {
                    fprintf(stderr, "[minirj] health check failed on %s (%u consecutive)\n",
                            app.l3_ifname, app.health_fail_count);
                }
            }
        }
        if (app.health_recovery_deadline_ms != 0 && now_ms >= app.health_recovery_deadline_ms) {
            fprintf(stderr, "[minirj] health recovery window exceeded; exiting for recovery\n");
            app.running = false;
        }
        if (app.l3_deadline_ms != 0 && now_ms >= app.l3_deadline_ms) {
            fprintf(stderr, "[minirj] IPv4 recovery timed out on %s; exiting for recovery\n", app.l3_ifname);
            app.running = false;
        }
    }

    if (app.health_pid > 0 && kill(-app.health_pid, SIGKILL) < 0 && errno != ESRCH) {
        perror("kill(health)");
        exit_code = 1;
    }

    /* Graceful cleanup: send logoff frame if authenticated or connected */
    now_ms = mr_time_monotonic_ms();
    MREvent ev_stop;
    memset(&ev_stop, 0, sizeof(ev_stop));
    ev_stop.type = MR_EV_STOP;
    mr_core_step(&app.core, &ev_stop, now_ms, mr_daemon_emit, &app);

    if (app.dhcp_backend == MR_DHCP_BACKEND_PUBLIC && !mr_public_dhcp_stop(&app, false)) {
        perror("withdraw public DHCP");
        exit_code = 1;
    }
    if (app.dhcp_pid > 0 && kill(app.dhcp_pid, SIGTERM) < 0 && errno != ESRCH) {
        perror("kill(dhcp)");
        exit_code = 1;
    }
    (void)close(app.raw_fd);
    (void)close(app.nl_fd);
    (void)close(app.sig_fd);

    return exit_code;
}
