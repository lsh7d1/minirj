#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int mr_dhcp_netifd_update(const char *target, const struct MRDhcpLease *lease) {
    char json[640];
    int n;

    if (!target || !target[0] ||
        target[strspn(target, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")] ||
        (lease && (!lease->address || lease->prefix > 32 ||
                   lease->dns_count > sizeof(lease->dns) / sizeof(lease->dns[0])))) {
        errno = EINVAL;
        return -1;
    }

    if (lease) {
        char address[INET_ADDRSTRLEN];
        char routes[192] = "";
        char dns[(sizeof(lease->dns) / sizeof(lease->dns[0])) * (INET_ADDRSTRLEN + 2)] = "";
        size_t used = 0;

        if (!inet_ntop(AF_INET, &lease->address, address, sizeof(address)))
            return -1;

        if (lease->gateway) {
            char gateway[INET_ADDRSTRLEN];
            size_t route_len = 0;
            if (!inet_ntop(AF_INET, &lease->gateway, gateway, sizeof(gateway)))
                return -1;

            /* Install the link-scope gateway route before the default route. */
            uint32_t different = ntohl(lease->address ^ lease->gateway);
            if (lease->prefix && (different >> (32 - lease->prefix))) {
                n = snprintf(routes, sizeof(routes),
                             "{\"target\":\"%s\",\"netmask\":\"32\",\"source\":\"%s\"},",
                             gateway, address);
                if (n < 0 || (size_t)n >= sizeof(routes))
                    goto format_error;
                route_len = (size_t)n;
            }
            n = snprintf(routes + route_len, sizeof(routes) - route_len,
                         "{\"target\":\"0.0.0.0\",\"netmask\":\"0\",\"gateway\":\"%s\",\"source\":\"%s\"}",
                         gateway, address);
            if (n < 0 || (size_t)n >= sizeof(routes) - route_len)
                goto format_error;
        }

        for (size_t i = 0; i < lease->dns_count; i++) {
            char server[INET_ADDRSTRLEN];
            if (!inet_ntop(AF_INET, &lease->dns[i], server, sizeof(server)))
                return -1;
            n = snprintf(dns + used, sizeof(dns) - used, "%s\"%s\"", i ? "," : "", server);
            if (n < 0 || (size_t)n >= sizeof(dns) - used)
                goto format_error;
            used += (size_t)n;
        }

        n = snprintf(json, sizeof(json),
                     "{\"interface\":\"%s\",\"action\":0,\"link-up\":true,\"keep\":false,"
                     "\"ipaddr\":[{\"ipaddr\":\"%s\",\"mask\":\"%u\"}],\"routes\":[%s],\"dns\":[%s]}",
                     target, address, (unsigned)lease->prefix, routes, dns);
    } else {
        n = snprintf(json, sizeof(json),
                     "{\"interface\":\"%s\",\"action\":0,\"link-up\":false,\"keep\":false}", target);
    }
    if (n < 0 || (size_t)n >= sizeof(json))
        goto format_error;

    char *argv[] = { "ubus", "-t", "2", "call", "network.interface", "notify_proto", json, NULL };
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        execv("/bin/ubus", argv);
        _exit(errno == ENOENT ? 127 : 126);
    }

    int status;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0)
        return -1;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return 0;
    errno = WIFEXITED(status) && WEXITSTATUS(status) == 127 ? ENOENT : EIO;
    return -1;

format_error:
    if (n >= 0)
        errno = EOVERFLOW;
    return -1;
}
