#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "shell.h"

int mr_supervise_open_signals(void) {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGHUP);
    sigaddset(&mask, SIGCHLD);

    /* Block signals so they are delivered through signalfd rather than handlers */
    if (sigprocmask(SIG_BLOCK, &mask, NULL) < 0) {
        perror("sigprocmask");
        return -1;
    }

    int fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) {
        perror("signalfd");
        return -1;
    }

    return fd;
}

static void send_sd_notify(const char *msg) {
    const char *sock_path = getenv("NOTIFY_SOCKET");
    if (!sock_path || !*sock_path) {
        return;
    }

    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return;
    }

    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    size_t path_len = strlen(sock_path);

    if (sock_path[0] == '@') {
        /* Abstract socket namespace */
        un.sun_path[0] = '\0';
        strncpy(&un.sun_path[1], &sock_path[1], sizeof(un.sun_path) - 2);
    } else {
        strncpy(un.sun_path, sock_path, sizeof(un.sun_path) - 1);
    }

    (void)sendto(fd, msg, strlen(msg), 0, (struct sockaddr *)&un, sizeof(un.sun_family) + path_len);
    (void)close(fd);
}

void mr_supervise_init(MRDaemon *app) {
    if (!app) {
        return;
    }

    const char *wd_str = getenv("WATCHDOG_USEC");
    if (wd_str && *wd_str) {
        long usec = strtol(wd_str, NULL, 10);
        if (usec > 0) {
            /* Pet watchdog at half the requested timeout */
            app->watchdog_interval_ms = (uint32_t)(usec / 1000 / 2);
            if (app->watchdog_interval_ms < 100) {
                app->watchdog_interval_ms = 100;
            }
            app->next_watchdog_ms = mr_time_monotonic_ms() + app->watchdog_interval_ms;
        }
    }
}

void mr_supervise_notify_ready(void) {
    send_sd_notify("READY=1\nSTATUS=Online; authenticated\n");
}

void mr_supervise_tick(MRDaemon *app, uint64_t now_ms) {
    if (!app || app->watchdog_interval_ms == 0) {
        return;
    }

    if (now_ms >= app->next_watchdog_ms) {
        send_sd_notify("WATCHDOG=1\n");
        app->next_watchdog_ms = now_ms + app->watchdog_interval_ms;
    }
}
