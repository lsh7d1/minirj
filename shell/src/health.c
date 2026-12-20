#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <signal.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#include "shell.h"

pid_t mr_health_start(const MRDaemon *app) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork(health)");
        return -1;
    }
    if (pid > 0) {
        if (setpgid(pid, pid) < 0 && errno != EACCES && errno != ESRCH) {
            perror("setpgid(health)");
            if (kill(pid, SIGKILL) < 0 && errno != ESRCH) {
                perror("kill(health)");
            }
        }
        return pid;
    }

    sigset_t mask;
    if (setpgid(0, 0) < 0 || sigemptyset(&mask) < 0 ||
        sigprocmask(SIG_SETMASK, &mask, NULL) < 0) {
        perror("initialize health worker");
        _exit(1);
    }

    struct sockaddr_in source = { .sin_family = AF_INET };
    memcpy(&source.sin_addr, app->core.snapshot.ip, sizeof(source.sin_addr));
    if (app->health_cmd[0] != '\0') {
        char ip[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &source.sin_addr, ip, sizeof(ip)) ||
            setenv("MINIRJ_HEALTH_SOURCE", ip, 1) < 0 ||
            setenv("MINIRJ_HEALTH_INTERFACE", app->l3_ifname, 1) < 0) {
            perror("initialize external health probe");
            _exit(1);
        }
        execl("/bin/sh", "sh", "-c", app->health_cmd, (char *)NULL);
        perror("exec(health)");
        _exit(1);
    }

    /* Built-in TCP connect probe */
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[16];
    (void)snprintf(port_str, sizeof(port_str), "%u", app->health_port ? app->health_port : 80);

    const char *host = app->health_host[0] ? app->health_host : "223.5.5.5";
    int error = getaddrinfo(host, port_str, &hints, &res);
    if (error != 0) {
        fprintf(stderr, "health getaddrinfo: %s\n", gai_strerror(error));
        _exit(1);
    }

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    const uint32_t mark = 0x4d520000;
    if (fd < 0 ||
        (app->health_mark && setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0) ||
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, app->l3_ifname, strlen(app->l3_ifname) + 1) < 0 ||
        bind(fd, (const struct sockaddr *)&source, sizeof(source)) < 0) {
        perror("open/mark/bind health socket");
        _exit(1);
    }

    bool success = false;
    int ret = connect(fd, res->ai_addr, res->ai_addrlen);
    if (ret == 0) {
        success = true;
    } else if (errno == EINPROGRESS) {
        struct pollfd pfd = {
            .fd = fd,
            .events = POLLOUT,
            .revents = 0
        };
        /* 3-second connect timeout */
        int poll_ret = poll(&pfd, 1, 3000);
        if (poll_ret > 0) {
            int sock_err = 0;
            socklen_t len = sizeof(sock_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &sock_err, &len) == 0) {
                success = sock_err == 0 && (pfd.revents & POLLOUT);
                if (!success) {
                    errno = sock_err ? sock_err : EIO;
                }
            }
        } else if (poll_ret == 0) {
            errno = ETIMEDOUT;
        }
    }

    if (!success) {
        perror("TCP health probe");
    }
    _exit(success ? 0 : 1);
}
