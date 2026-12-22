#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "shell.h"

static void print_usage(const char *prog) {
    printf("Usage: %s [options]\n\n"
           "Options:\n"
           "  -i, --interface <ifname>     Network interface for 802.1X (or env MINIRJ_INTERFACE)\n"
           "  --l3-interface <ifname>      Network interface for IPv4/DHCP (default: 802.1X interface)\n"
           "  -u, --username <user>        GB18030/ASCII username (or env MINIRJ_USERNAME)\n"
           "  -p, --password <pass>        GB18030/ASCII password (or env MINIRJ_PASSWORD)\n"
           "  -c, --config <file>          Read this file instead of MINIRJ_CONFIG or system defaults\n"
           "  --service-name <name>        Service name in ASCII/GB18030\n"
           "  --service-hex <hex>          Service name in hex-encoded GB18030\n"
           "  --vlan <id>                  VLAN ID (0-4095, default untagged)\n"
           "  --dhcp-mode <nm|ubus|script|public|none>  DHCP backend (default: none)\n"
           "  --dhcp-target <target>       NM/ubus/script target, or netifd interface in public mode\n"
           "  --health-host <host>         L3 health probe host (default: 223.5.5.5)\n"
           "  --health-port <port>         L3 health probe TCP port (default: 80)\n"
           "  --health-mark                Mark built-in TCP probes with 0x4d520000\n"
           "  --health-cmd <cmd>           External probe command (e.g. curl)\n"
           "  --no-health                  Disable L3 health check probe\n"
           "  -h, --help                   Display this help message\n",
           prog);
}

static bool read_credential_file(const char *dir, const char *name, uint8_t *out_buf, size_t *out_len, size_t max_len) {
    char path[256];
    int written = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (written < 0 || (size_t)written >= sizeof(path)) {
        return false;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }

    char line[128];
    if (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n')) {
            line[--len] = '\0';
        }
        if (len > 0 && len <= max_len) {
            for (size_t i = 0; i < len; i++) {
                out_buf[i] = (uint8_t)line[i];
            }
            *out_len = len;
            (void)fclose(fp);
            return true;
        }
    }
    (void)fclose(fp);
    return false;
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t max_len) {
    size_t len = strlen(hex);
    if (len % 2 != 0 || len / 2 > max_len) {
        return 0;
    }
    for (size_t i = 0; i < len / 2; i++) {
        char byte_hex[3] = { hex[2 * i], hex[2 * i + 1], '\0' };
        char *endptr = NULL;
        unsigned long val = strtoul(byte_hex, &endptr, 16);
        if (!endptr || *endptr != '\0') {
            return 0;
        }
        out[i] = (uint8_t)val;
    }
    return len / 2;
}

static bool set_l3_interface(MRDaemon *app, const char *name) {
    size_t len = strlen(name);
    if (len == 0 || len >= sizeof(app->l3_ifname) || strpbrk(name, "/: \t\r\n")) {
        fprintf(stderr, "error: invalid IPv4/DHCP interface name\n");
        return false;
    }
    memcpy(app->l3_ifname, name, len + 1);
    return true;
}

static bool parse_dhcp_mode(const char *mode, MRDhcpBackend *backend) {
    if (strcmp(mode, "nm") == 0) {
        *backend = MR_DHCP_BACKEND_NM;
    } else if (strcmp(mode, "ubus") == 0) {
        *backend = MR_DHCP_BACKEND_UBUS;
    } else if (strcmp(mode, "script") == 0) {
        *backend = MR_DHCP_BACKEND_SCRIPT;
    } else if (strcmp(mode, "public") == 0) {
        *backend = MR_DHCP_BACKEND_PUBLIC;
    } else if (strcmp(mode, "none") == 0 || strcmp(mode, "0") == 0) {
        *backend = MR_DHCP_BACKEND_NONE;
    } else {
        fprintf(stderr, "error: invalid DHCP mode: %s\n", mode);
        return false;
    }
    return true;
}

static bool parse_config_file(const char *path, MRDaemon *app, bool *have_dhcp_mode, bool *have_dhcp_target) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return true;
    }
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '#' || *p == '\r' || *p == '\n' || *p == '\0') {
            continue;
        }
        char *eq = strchr(p, '=');
        if (!eq || eq == p) {
            continue;
        }
        char *end = eq;
        while (end > p && (end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        *end = '\0';
        char *key = p;
        enum {
            CONFIG_INTERFACE, CONFIG_L3_INTERFACE, CONFIG_USERNAME, CONFIG_PASSWORD,
            CONFIG_SERVICE_NAME, CONFIG_SERVICE_HEX, CONFIG_DHCP_MODE,
            CONFIG_DHCP_TARGET, CONFIG_VLAN, CONFIG_HEALTH_CHECK,
            CONFIG_HEALTH_HOST, CONFIG_HEALTH_PORT
        } field;
        if (strcmp(key, "INTERFACE") == 0 || strcmp(key, "MINIRJ_INTERFACE") == 0) {
            field = CONFIG_INTERFACE;
        } else if (strcmp(key, "L3_INTERFACE") == 0 || strcmp(key, "MINIRJ_L3_INTERFACE") == 0) {
            field = CONFIG_L3_INTERFACE;
        } else if (strcmp(key, "USERNAME") == 0 || strcmp(key, "MINIRJ_USERNAME") == 0) {
            field = CONFIG_USERNAME;
        } else if (strcmp(key, "PASSWORD") == 0 || strcmp(key, "MINIRJ_PASSWORD") == 0) {
            field = CONFIG_PASSWORD;
        } else if (strcmp(key, "SERVICE_NAME") == 0 || strcmp(key, "MINIRJ_SERVICE_NAME") == 0) {
            field = CONFIG_SERVICE_NAME;
        } else if (strcmp(key, "SERVICE_HEX") == 0 || strcmp(key, "MINIRJ_SERVICE_HEX") == 0) {
            field = CONFIG_SERVICE_HEX;
        } else if (strcmp(key, "DHCP_MODE") == 0 || strcmp(key, "MINIRJ_DHCP_MODE") == 0) {
            field = CONFIG_DHCP_MODE;
        } else if (strcmp(key, "DHCP_TARGET") == 0 || strcmp(key, "MINIRJ_DHCP_TARGET") == 0 || strcmp(key, "MINIRJ_NM_UUID") == 0) {
            field = CONFIG_DHCP_TARGET;
        } else if (strcmp(key, "VLAN") == 0 || strcmp(key, "MINIRJ_VLAN") == 0) {
            field = CONFIG_VLAN;
        } else if (strcmp(key, "HEALTH_CHECK") == 0 || strcmp(key, "MINIRJ_HEALTH_CHECK") == 0) {
            field = CONFIG_HEALTH_CHECK;
        } else if (strcmp(key, "HEALTH_HOST") == 0 || strcmp(key, "MINIRJ_HEALTH_HOST") == 0) {
            field = CONFIG_HEALTH_HOST;
        } else if (strcmp(key, "HEALTH_PORT") == 0 || strcmp(key, "MINIRJ_HEALTH_PORT") == 0) {
            field = CONFIG_HEALTH_PORT;
        } else {
            continue;
        }

        char *val = eq + 1;
        /* Trim val leading whitespace and quotes */
        while (*val == ' ' || *val == '\t') {
            val++;
        }
        char quote = '\0';
        if (*val == '"' || *val == '\'') {
            quote = *val++;
        }
        /* Trim val trailing whitespace, quotes, and newlines */
        end = val + strlen(val);
        while (end > val && (end[-1] == '\r' || end[-1] == '\n' || end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        if (quote != '\0' && end > val && end[-1] == quote) {
            end--;
        }
        *end = '\0';

        /* Match keys and fill if not already set by CLI */
        if (field == CONFIG_INTERFACE && app->ifname[0] == '\0') {
            strncpy(app->ifname, val, sizeof(app->ifname) - 1);
        } else if (field == CONFIG_L3_INTERFACE && app->l3_ifname[0] == '\0') {
            if (!set_l3_interface(app, val)) {
                (void)fclose(fp);
                return false;
            }
        } else if (field == CONFIG_USERNAME && app->config.username_gb_len == 0) {
            size_t val_len = strlen(val);
            if (val_len <= sizeof(app->config.username_gb)) {
                for (size_t i = 0; i < val_len; i++) {
                    app->config.username_gb[i] = (uint8_t)val[i];
                }
                app->config.username_gb_len = val_len;
            }
        } else if (field == CONFIG_PASSWORD && app->config.password_gb_len == 0) {
            size_t val_len = strlen(val);
            if (val_len <= sizeof(app->config.password_gb)) {
                for (size_t i = 0; i < val_len; i++) {
                    app->config.password_gb[i] = (uint8_t)val[i];
                }
                app->config.password_gb_len = val_len;
            }
        } else if (field == CONFIG_SERVICE_NAME && app->config.service_name_gb_len == 0) {
            size_t val_len = strlen(val);
            if (val_len <= sizeof(app->config.service_name_gb)) {
                for (size_t i = 0; i < val_len; i++) {
                    app->config.service_name_gb[i] = (uint8_t)val[i];
                }
                app->config.service_name_gb_len = val_len;
            }
        } else if (field == CONFIG_SERVICE_HEX && app->config.service_name_gb_len == 0) {
            app->config.service_name_gb_len = hex_to_bytes(val, app->config.service_name_gb, sizeof(app->config.service_name_gb));
        } else if (field == CONFIG_DHCP_MODE && !*have_dhcp_mode) {
            if (!parse_dhcp_mode(val, &app->dhcp_backend)) {
                (void)fclose(fp);
                return false;
            }
            *have_dhcp_mode = true;
        } else if (field == CONFIG_DHCP_TARGET && !*have_dhcp_target) {
            if (strlen(val) >= sizeof(app->dhcp_target)) {
                fprintf(stderr, "error: DHCP target is too long\n");
                (void)fclose(fp);
                return false;
            }
            strcpy(app->dhcp_target, val);
            *have_dhcp_target = true;
        } else if (field == CONFIG_VLAN && app->config.vlan_tci == -1) {
            app->config.vlan_tci = (int32_t)strtol(val, NULL, 10);
        } else if (field == CONFIG_HEALTH_CHECK) {
            if (strcmp(val, "0") == 0 || strcmp(val, "no") == 0 || strcmp(val, "false") == 0) {
                app->health_enabled = false;
            }
        } else if (field == CONFIG_HEALTH_HOST) {
            strncpy(app->health_host, val, sizeof(app->health_host) - 1);
        } else if (field == CONFIG_HEALTH_PORT) {
            app->health_port = (uint16_t)strtol(val, NULL, 10);
        }
    }
    (void)fclose(fp);
    return true;
}

static void fetch_nm_credentials(const char *target, MRDaemon *app) {
    if (!target || target[0] == '\0') {
        return;
    }
    int pfd[2];
    if (pipe(pfd) < 0) {
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        (void)close(pfd[0]);
        (void)close(pfd[1]);
        return;
    }
    if (pid == 0) {
        (void)close(pfd[0]);
        if (dup2(pfd[1], STDOUT_FILENO) < 0) {
            _exit(1);
        }
        (void)close(pfd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            (void)close(devnull);
        }
        char *argv[] = {
            "nmcli",
            "--escape",
            "no",
            "-s",
            "-g",
            "802-1x.identity,802-1x.password",
            "connection",
            "show",
            (char *)target,
            NULL
        };
        execvp(argv[0], argv);
        argv[0] = "/usr/bin/nmcli";
        execv(argv[0], argv);
        _exit(127);
    }
    (void)close(pfd[1]);

    FILE *fp = fdopen(pfd[0], "r");
    if (fp) {
        char line[256];
        int line_idx = 0;
        while (line_idx < 2 && fgets(line, sizeof(line), fp)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n')) {
                line[--len] = '\0';
            }
            if (line_idx == 0 && app->config.username_gb_len == 0 && len > 0 && len <= sizeof(app->config.username_gb)) {
                for (size_t i = 0; i < len; i++) {
                    app->config.username_gb[i] = (uint8_t)line[i];
                }
                app->config.username_gb_len = len;
            } else if (line_idx == 1 && app->config.password_gb_len == 0 && len > 0 && len <= sizeof(app->config.password_gb)) {
                for (size_t i = 0; i < len; i++) {
                    app->config.password_gb[i] = (uint8_t)line[i];
                }
                app->config.password_gb_len = len;
            }
            line_idx++;
        }
        (void)fclose(fp);
    } else {
        (void)close(pfd[0]);
    }
    int status = 0;
    (void)waitpid(pid, &status, 0);
}

bool mr_config_parse(MRDaemon *app, int argc, char **argv) {
    /* Set defaults */
    memset(app, 0, sizeof(*app));
    app->config.vlan_tci = -1;
    app->config.vlan_ethertype = 0x8100;
    app->config.dhcp_mode = 0;
    app->config.max_retries = 3;
    app->config.start_retry_ms = 1500;
    app->config.request_timeout_ms = 10000;
    app->config.address_timeout_ms = 44000;
    memcpy(app->config.start_dest, "\x01\xd0\xf8\x00\x00\x03", 6);
    strncpy(app->config.client_ver, "RG_SU_For_Windows 6.84", sizeof(app->config.client_ver) - 1);
    app->config.client_version[0] = 6;
    app->config.client_version[1] = 84;

    app->health_enabled = true;
    strncpy(app->health_host, "223.5.5.5", sizeof(app->health_host) - 1);
    app->health_port = 80;
    app->health_interval_ms = 30000;
    app->health_fail_limit = 2;
    app->health_recovery_ms = 180000;

    char config_file[256] = {0};
    const char *cli_health_host = NULL;
    const char *cli_health_port = NULL;
    bool have_dhcp_mode = false;
    bool have_dhcp_target = false;

    static const struct option long_options[] = {
        {"interface",     required_argument, 0, 'i'},
        {"username",      required_argument, 0, 'u'},
        {"password",      required_argument, 0, 'p'},
        {"config",        required_argument, 0, 'c'},
        {"service-name",  required_argument, 0, 1001},
        {"service-hex",   required_argument, 0, 1002},
        {"vlan",          required_argument, 0, 1003},
        {"dhcp-mode",     required_argument, 0, 1004},
        {"dhcp-target",   required_argument, 0, 1005},
        {"health-host",   required_argument, 0, 1006},
        {"health-port",   required_argument, 0, 1007},
        {"health-cmd",    required_argument, 0, 1008},
        {"no-health",     no_argument,       0, 1009},
        {"l3-interface",  required_argument, 0, 1010},
        {"health-mark",   no_argument,       0, 1011},
        {"help",          no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt, option_index = 0;
    while ((opt = getopt_long(argc, argv, "i:u:p:c:h", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'i':
                strncpy(app->ifname, optarg, sizeof(app->ifname) - 1);
                break;
            case 'u': {
                size_t len = strlen(optarg);
                if (len <= sizeof(app->config.username_gb)) {
                    memcpy(app->config.username_gb, optarg, len);
                    app->config.username_gb_len = len;
                }
                break;
            }
            case 'p': {
                size_t len = strlen(optarg);
                if (len <= sizeof(app->config.password_gb)) {
                    memcpy(app->config.password_gb, optarg, len);
                    app->config.password_gb_len = len;
                }
                break;
            }
            case 'c':
                strncpy(config_file, optarg, sizeof(config_file) - 1);
                break;
            case 1001: {
                size_t len = strlen(optarg);
                if (len <= sizeof(app->config.service_name_gb)) {
                    memcpy(app->config.service_name_gb, optarg, len);
                    app->config.service_name_gb_len = len;
                }
                break;
            }
            case 1002: {
                app->config.service_name_gb_len = hex_to_bytes(optarg,
                    app->config.service_name_gb, sizeof(app->config.service_name_gb));
                break;
            }
            case 1003:
                app->config.vlan_tci = (int32_t)strtol(optarg, NULL, 10);
                break;
            case 1004:
                if (!parse_dhcp_mode(optarg, &app->dhcp_backend)) {
                    return false;
                }
                have_dhcp_mode = true;
                break;
            case 1005:
                if (strlen(optarg) >= sizeof(app->dhcp_target)) {
                    fprintf(stderr, "error: DHCP target is too long\n");
                    return false;
                }
                strcpy(app->dhcp_target, optarg);
                have_dhcp_target = true;
                break;
            case 1006:
                cli_health_host = optarg;
                break;
            case 1007:
                cli_health_port = optarg;
                break;
            case 1008:
                strncpy(app->health_cmd, optarg, sizeof(app->health_cmd) - 1);
                break;
            case 1009:
                app->health_enabled = false;
                break;
            case 1010:
                if (!set_l3_interface(app, optarg)) {
                    return false;
                }
                break;
            case 1011:
                app->health_mark = true;
                break;
            case 'h':
                print_usage(argv[0]);
                exit(0);
            default:
                print_usage(argv[0]);
                return false;
        }
    }

    /* 1. Parse Single Configuration File if provided or default exists */
    const char *path = config_file;
    if (!*path) {
        path = getenv("MINIRJ_CONFIG");
        if (!path || !*path) {
            path = access("/etc/default/minirj", R_OK) == 0
                ? "/etc/default/minirj" : "/etc/minirj.conf";
        }
    }
    if (have_dhcp_mode && app->dhcp_backend == MR_DHCP_BACKEND_PUBLIC) {
        /* Only an explicit CLI target selects netifd when overriding the mode. */
        have_dhcp_target = true;
    }
    if (!parse_config_file(path, app, &have_dhcp_mode, &have_dhcp_target)) {
        return false;
    }
    if (cli_health_host) {
        strncpy(app->health_host, cli_health_host, sizeof(app->health_host) - 1);
    }
    if (cli_health_port) {
        app->health_port = (uint16_t)strtol(cli_health_port, NULL, 10);
    }

    /* 2. Check environment variables if not provided via CLI or config file */
    if (app->ifname[0] == '\0') {
        const char *env_if = getenv("MINIRJ_INTERFACE");
        if (env_if && *env_if) {
            strncpy(app->ifname, env_if, sizeof(app->ifname) - 1);
        }
    }

    if (!have_dhcp_mode) {
        const char *env_dhcp = getenv("MINIRJ_DHCP_MODE");
        if (env_dhcp && *env_dhcp && !parse_dhcp_mode(env_dhcp, &app->dhcp_backend)) {
            return false;
        }
    }

    /* Synchronize core dhcp_mode with shell dhcp_backend */
    app->config.dhcp_mode = (app->dhcp_backend != MR_DHCP_BACKEND_NONE) ? 1 : 0;

    if (!have_dhcp_target) {
        const char *env_target = getenv("MINIRJ_DHCP_TARGET");
        if (env_target && *env_target) {
            if (strlen(env_target) >= sizeof(app->dhcp_target)) {
                fprintf(stderr, "error: DHCP target is too long\n");
                return false;
            }
            strcpy(app->dhcp_target, env_target);
        } else if (app->dhcp_backend == MR_DHCP_BACKEND_NM) {
            const char *env_uuid = getenv("MINIRJ_NM_UUID");
            if (env_uuid && *env_uuid) {
                strncpy(app->dhcp_target, env_uuid, sizeof(app->dhcp_target) - 1);
            }
        }
    }

    if (app->config.username_gb_len == 0) {
        const char *env_user = getenv("MINIRJ_USERNAME");
        if (env_user && *env_user) {
            size_t len = strlen(env_user);
            if (len <= sizeof(app->config.username_gb)) {
                memcpy(app->config.username_gb, env_user, len);
                app->config.username_gb_len = len;
            }
        }
    }

    if (app->config.password_gb_len == 0) {
        const char *env_pass = getenv("MINIRJ_PASSWORD");
        if (env_pass && *env_pass) {
            size_t len = strlen(env_pass);
            if (len <= sizeof(app->config.password_gb)) {
                memcpy(app->config.password_gb, env_pass, len);
                app->config.password_gb_len = len;
            }
        }
    }

    /* 3. Automatic NetworkManager 802-1x credentials fetch */
    if (app->dhcp_backend == MR_DHCP_BACKEND_NM &&
        (app->config.username_gb_len == 0 || app->config.password_gb_len == 0) &&
        app->dhcp_target[0] != '\0') {
        fetch_nm_credentials(app->dhcp_target, app);
    }

    /* 4. Backward-compatible systemd LoadCredential directory */
    const char *cred_dir = getenv("CREDENTIALS_DIRECTORY");
    if (cred_dir && *cred_dir) {
        if (app->config.username_gb_len == 0) {
            (void)read_credential_file(cred_dir, "username", app->config.username_gb,
                                       &app->config.username_gb_len, sizeof(app->config.username_gb));
        }
        if (app->config.password_gb_len == 0) {
            (void)read_credential_file(cred_dir, "password", app->config.password_gb,
                                       &app->config.password_gb_len, sizeof(app->config.password_gb));
        }
    }

    /* Fail-Fast Validation */
    if (app->ifname[0] == '\0') {
        (void)fprintf(stderr, "error: missing interface (use -i or MINIRJ_INTERFACE)\n");
        return false;
    }
    if (app->l3_ifname[0] == '\0') {
        const char *l3 = getenv("MINIRJ_L3_INTERFACE");
        if (!set_l3_interface(app, l3 ? l3 : app->ifname)) {
            return false;
        }
    }
    if ((app->dhcp_backend == MR_DHCP_BACKEND_NM || app->dhcp_backend == MR_DHCP_BACKEND_UBUS ||
         app->dhcp_backend == MR_DHCP_BACKEND_SCRIPT) && !app->dhcp_target[0]) {
        fprintf(stderr, "error: missing DHCP target for selected backend\n");
        return false;
    }
    if (app->dhcp_backend == MR_DHCP_BACKEND_PUBLIC &&
        app->dhcp_target[strspn(app->dhcp_target, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")] != '\0') {
        fprintf(stderr, "error: public DHCP target must be a netifd logical interface name\n");
        return false;
    }
    if (app->config.username_gb_len == 0) {
        (void)fprintf(stderr, "error: missing username (use -u, config file, or NM 802-1x profile)\n");
        return false;
    }
    if (app->config.password_gb_len == 0) {
        (void)fprintf(stderr, "error: missing password (use -p, config file, or NM 802-1x profile)\n");
        return false;
    }

    return true;
}
