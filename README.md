# MiniRJ

MiniRJ 是用 C99 编写的锐捷 802.1X/EAP 校园网认证客户端，适用于 OpenWrt、ImmortalWrt 和普通 Linux 主机。

客户端以单个可执行文件部署，不需要 Python 运行时。可分别指定二层认证接口和三层 IPv4 接口，使用系统 DHCP 客户端、内置公网 DHCPv4 后端或静态地址。

---

## 特性

- **协议核心**：`core/` 的协议处理和状态机使用调用方提供的缓冲区和栈空间，不直接分配堆内存。Linux 外壳调用的系统库不受此限制。
- **报文过滤**：通过 `SO_ATTACH_FILTER` 在认证套接字上挂载 classic BPF，仅接收无标签或带单层 802.1Q / 802.1ad 标签的 EAPOL 帧。过滤不影响路由器转发其他流量。
- **VLAN 卸载**：当网卡剥离 VLAN 标签时，根据 `PACKET_AUXDATA` 提供的元数据还原标签。
- **网络状态监听**：通过 `NETLINK_ROUTE` 监听链路、IPv4 地址和路由变化，地址就绪后触发第二阶段认证。
- **部署方式**：
  - **OpenWrt / ImmortalWrt**：支持独立的 procd 服务和 LuCI 控制页，也可选用 netifd 的 `proto 'minirj'`。仅支持小端目标。
  - **现代 Linux (Ubuntu / Debian / Arch / RHEL)**：支持结合 NetworkManager (`--dhcp-mode nm`)，也可使用内置公网 DHCPv4 (`--dhcp-mode public`)；原生支持 `sd_notify` 协议（`READY=1` 与 `WATCHDOG=1` 喂狗，无需 `libsystemd` 链接依赖）。
  - **其他 Linux 环境**：可通过脚本触发 DHCP (`--dhcp-mode script`)，或使用已有静态地址 (`--dhcp-mode none`)。
- **TCP 连接探活**：子进程执行域名解析并用非阻塞 `connect()` 检查 TCP 连接，认证主循环无需等待。内置检查不进行 TLS 握手，也可指定外部探活命令。

---

## 目录结构

```text
.
├── core/                      # 纯 C99 核心引擎 (零 Malloc、零 OS 依赖、802.1X FSM、锐捷 V3 算法)
│   ├── include/minirj/        # 核心公共头文件 (types.h, crypto.h, protocol.h, state_machine.h)
│   ├── src/                   # 密码学算法与状态机实现
│   └── tests/                 # 核心单元测试套件
├── shell/                     # 统一 Linux 原生外壳 (单线程 poll 循环、BPF、Netlink、探活)
│   ├── include/               # 外壳头文件
│   ├── src/                   # AF_PACKET、Netlink、DHCP 分发、systemd 监控
│   └── tests/                 # 隔离 veth 链路下的内核 BPF 行为测试与 Mock Server
├── deploy/                    # 部署与系统配置集成
│   ├── common/                # 公网 DHCP 单播续租策略与 nftables 规则
│   ├── openwrt/               # 客户端与 LuCI 包、procd 服务、netifd 插件、凭据和状态脚本
│   └── systemd/               # systemd unit、Polkit 规则与配置文件示例
└── Makefile                   # 统一顶级工程构建入口
```

---

## 编译与测试

### 依赖
- 支持 C99 的 C 编译器（`gcc` 或 `clang`）
- 标准 POSIX / Linux 环境（`make`）

### 构建
```bash
# 编译核心静态库与外壳二进制 (产出 shell/minirj)
make
```

安装 Bear 后，`make` 会记录本次编译命令。需要完整的 `compile_commands.json` 时，运行 `make compdb` 清理并重新构建。

### 运行测试
```bash
# 只运行核心单元测试，不需要网络权限
make -C core test

# 运行核心单元测试、veth 上的 BPF 过滤测试和模拟认证测试
make test

# 运行代码规范与静态分析检查 (clang-tidy)
make lint
```

网络测试需要 `unshare`（util-linux）、`ip`（iproute2）、Bash、`timeout` 和内核 veth 支持。BPF 和模拟认证测试各自在独立的网络命名空间中运行，普通用户还需系统允许创建用户命名空间。无法创建命名空间时，测试会失败，不会在宿主网络中继续运行。

---

## 快速上手与 CLI 参数

```text
Usage: minirj [options]

Options:
  -i, --interface <ifname>     认证网卡接口名 (或环境变量 MINIRJ_INTERFACE)
  --l3-interface <ifname>      IPv4/DHCP 设备名 (MINIRJ_L3_INTERFACE，默认同认证网卡)
  -u, --username <user>        账号 (GB18030/ASCII，或环境变量 MINIRJ_USERNAME)
  -p, --password <pass>        密码 (GB18030/ASCII，或环境变量 MINIRJ_PASSWORD)
  -c, --config <file>          指定配置文件，替代自动选择的路径
  --service-name <name>        服务套餐名 (ASCII/GB18030，如 "校外")
  --service-hex <hex>          十六进制编码的服务套餐名 (GB18030)
  --vlan <id>                  VLAN ID (0-4095，默认 -1 不打标)
  --dhcp-mode <mode>           DHCP 模式: nm | ubus | script | public | none (默认: none)
  --dhcp-target <target>       NM 连接 UUID/名称、ubus 接口名、脚本路径，或 public 模式的 netifd 逻辑接口名
  --health-host <host>         三层健康探测目标 IP/域名 (默认: 223.5.5.5)
  --health-port <port>         三层健康探测 TCP 端口 (默认: 80)
  --health-mark                仅为内置 IPv4 TCP 探活设置 SO_MARK 0x4d520000
  --health-cmd <cmd>           自定义外部探测命令 (如 curl -s -m 5 ...)
  --no-health                  禁用三层健康探测
  -h, --help                   查看帮助信息
```

### 配置文件与优先级

每次只读取一个配置文件。优先使用 `-c` 指定的路径，其次是环境变量 `MINIRJ_CONFIG`。两者都未指定时，若 `/etc/default/minirj` 可读则使用它，否则尝试 `/etc/minirj.conf`。建议将含凭据的文件权限设为 `0600`，避免通过命令行传递密码。

配置文件每行一个 `KEY=value`，以下键也接受 `MINIRJ_` 前缀：

| 用途 | 配置键 |
| --- | --- |
| 接口 | `INTERFACE`、`L3_INTERFACE`、`VLAN` |
| 认证 | `USERNAME`、`PASSWORD`、`SERVICE_NAME` 或 `SERVICE_HEX` |
| DHCP | `DHCP_MODE`、`DHCP_TARGET`（别名 `MINIRJ_NM_UUID`） |
| 探活 | `HEALTH_HOST`、`HEALTH_PORT`、`HEALTH_CHECK`（`0`、`no` 或 `false` 关闭） |

命令行优先于配置文件。未设置的接口、凭据和 DHCP 参数可从环境变量 `MINIRJ_INTERFACE`、`MINIRJ_L3_INTERFACE`、`MINIRJ_USERNAME`、`MINIRJ_PASSWORD`、`MINIRJ_DHCP_MODE`、`MINIRJ_DHCP_TARGET` 补齐。`nm` 模式还会尝试 `MINIRJ_NM_UUID`。显式传入 `--dhcp-mode public` 时，只接受命令行指定的 `--dhcp-target`，避免沿用其他后端的目标。

如果仍缺少账号或密码，`nm` 模式会先通过 `nmcli` 从指定连接的 802.1X 配置读取缺项。之后，所有模式都可从 systemd `LoadCredential=` 提供的 `CREDENTIALS_DIRECTORY` 目录读取缺少的 `username` 或 `password`。

---

## 部署说明

### 1. OpenWrt / ImmortalWrt 路由器部署

#### 推荐：独立服务 + 可选 LuCI

在 Linux 上解压与目标固件匹配的**小端** SDK，安装其构建依赖（包括 `rsync`），在本仓库根目录执行：

```bash
make openwrt SDK=/absolute/path/to/sdk
```

使用独立 SDK 工作目录：目标会链接两个包目录、运行 `defconfig`、清理并重建这两个包。已存在的同名目录不会被覆盖。SDK 决定输出 IPK 或 OpenWrt APK；两个包复制到 `dist/<架构>/`。不要跨固件版本混装。若自定义 SDK 未选中它们，在 SDK 的 `make menuconfig` 中将 `minirj`、`luci-app-minirj` 选为模块。

把匹配的一组包复制到路由器的 `/tmp`，按固件选择一种方式安装（仅在该目录没有其他同名版本时使用通配符）：

```sh
# opkg 固件
opkg install /tmp/minirj_*.ipk /tmp/luci-app-minirj_*.ipk
# apk 固件：仅对已自行核验来源及校验值的本地 SDK 产物使用
apk add --allow-untrusted /tmp/minirj-*.apk /tmp/luci-app-minirj-*.apk
```

已有 LuCI 的设备重新登录后进入 **服务 → MiniRJ**。无 Web 管理需求时只安装核心包。首次安装默认关闭，不重写 WAN 或防火墙。仅将该页面及 `minirj` UCI 读权限授予可信管理员：密码掩码不阻止有配置读取权限的用户查看明文。

1. 选择已有逻辑网络（默认 `wan`），填写账号、密码和可选套餐，启用后保存并应用。`ubus` 模式要求目标使用系统 DHCP；静态地址或仅认证选 `none`。不要同时在同一链路使用独立服务、旧测试实例和 `proto minirj`。
2. 默认从网络状态解析三层设备，二层认证默认同三层。启动时设备尚未解析或需要 VLAN 分离时，在高级设置明确指定 `auth_device` 和 `l3_device`。公网单播续租策略按[共享策略](deploy/common/README.md)另行配置，卸载前先移除自行添加的 fw4 引用。
3. 状态页每 10 秒更新，显示独立实例 PID、所选网络的 IPv4、当前 PID 最近的认证状态变更及最多 40 条日志。日志轮转后可能显示暂无记录，认证事件不等于实时外网探测结果。按钮操作使用已应用的配置。

命令行用户以 root 编辑 `/etc/config/minirj`（保持 0600），设置 `main` 节的 `username`、`password`、`enabled '1'`，然后执行 `/etc/init.d/minirj enable` 和 `/etc/init.d/minirj restart`。账号和密码各限单行 64 字节，启动时生成仅 root 可读的临时凭据，不在程序参数中传递。停止服务使用 `/etc/init.d/minirj stop`，永久停用同时将 `enabled` 设为 `0`。

#### 备选：原生 netifd 协议插件（保持独立服务关闭）

无需任何独立的守护进程脚本，MiniRJ 直接作为标准网络协议插件集成到 OpenWrt 网络体系中：

1. **编译并安装**：在对应 SDK 根目录中执行 `ln -s /绝对路径/minirj/deploy/openwrt/package package/minirj`，保留整个仓库。选择 `CONFIG_PACKAGE_minirj=m` 后运行 `make package/minirj/compile V=s`，安装生成的目标架构包。包会安装 netifd 插件和共享规则文件，但不会自动修改防火墙。
2. **在 `/etc/config/network` 或 LuCI 网页后台配置**：
   推荐内外网共用系统 DHCP。若公网租约禁止单播续约，另按[共享策略](deploy/common/README.md)配置一次专用出口。
   ```uci
   # 1. 底层认证接口 (负责 802.1X 握手)
   config interface 'campus_auth'
       option proto 'minirj'
       option device 'eth1'
       option username 'your_username'
       option password 'your_password'
       option service_hex 'd0a3cde2'  # 校外，按实际套餐修改
       option dhcp_target 'wan'      # 认证成功后拉起三层 wan (默认为 wan)

   # 2. 三层 DHCP 接口 (负责向校园网申请 IP)
   config interface 'wan'
       option proto 'dhcp'
       option device 'eth1'
       option auto '0'               # 关键: 开机不自启，由 minirj Phase 1 成功后通过 ubus 拉起
   ```
3. **重启网络即可自动管理**：
   ```bash
   service network restart
   ```
   netifd 负责启动认证和联动 DHCP。若 `wan` 使用不同设备，在 `campus_auth` 加 `option l3_device 'eth1.100'`，并让 `wan` 的 `device` 和共享策略使用同一三层设备。

默认 `ubus` 模式下，`dhcp_target` 不能指向认证接口本身；设为 `none` 或 `0` 可禁用 DHCP 联动。套餐可用 `service_name` 或 `service_hex` 指定，`vlan` 指定认证帧的 VLAN ID。用 `health_host` 和 `health_port` 调整探活目标，或用 `option health_check '0'` 关闭探活。

**可选：固定公网 VLAN 的独占后端。** 用下面这一个 `wan` 替换上面的 `campus_auth` 和 `wan`，不要同时启用系统 DHCP 或共享规则。

```uci
config interface 'wan'
    option proto 'minirj'
    option device 'eth1.100'
    option auth_device 'eth1'
    option dhcp_mode 'public'
    option username 'your_username'
    option password 'your_password'
```

`device` 是 netifd 管理的三层设备（物理口或 VLAN）；`auth_device` 仅指定 802.1X 认证所用的设备，省略时同 `device`。公网模式由同一个 MiniRJ 进程在第一阶段认证成功后请求租约，再经 ubus 将主 IPv4、默认路由和 DNS 交给 netifd，不另起 `proto 'dhcp'` 接口。`dhcp_target` 和 `l3_device` 只用于上述双接口配置，公网模式不配置它们。

### 2. 现代 Linux Server (systemd + NetworkManager) 部署

按 [systemd 部署说明](deploy/systemd/README.md)创建专用用户和仅负责 DHCP 的 NM profile。认证由 MiniRJ 完成；若校园网公网地址禁止单播续约，按[共享策略](deploy/common/README.md)配置同一个三层设备即可，无需切换 DHCP 后端。

### 3. 无 systemd/netifd 的 Linux 环境

先创建并启用三层设备（例如 `eth1.100`），停用该设备上其他 DHCP 客户端。将认证凭据写入权限为 `0600` 的 `/etc/default/minirj` 后，可以直接以 root 前台运行（现有 supervisor 也可用 `CAP_NET_RAW` 和 `CAP_NET_ADMIN` 启动同一进程）：

```bash
sudo ./shell/minirj --interface eth1 --l3-interface eth1.100 --dhcp-mode public
```

普通 Linux 公网模式不设置 `--dhcp-target`。MiniRJ 用原生 rtnetlink 配置主 IPv4 和默认路由；租约提供的 DNS 用于认证快照，不覆写系统解析器。无需额外的 DHCP 客户端、hook 或第三方程序。

### 公网租约与换址

仅内置 `public` 后端自行调度 T2 广播，收到 NAK 或租约到期后先撤销旧配置，再重新获取。若服务器下发 option 121，以其中的默认路由为准。系统 DHCP 模式的重绑定时间由 NM 或 udhcpc 决定。

开启探活时，首次探活成功才报告 READY。换址期间保留 EAP 和 Hello，废弃旧探测结果，新路径就绪后立即绑定三层设备和新源 IPv4 发起 TCP 检查。换址窗口从首次变化起算（44 秒），反复换址不延长。探测在子进程中执行（总时限 8 秒）；`--health-cmd` 自行使用 `MINIRJ_HEALTH_INTERFACE` 和 `MINIRJ_HEALTH_SOURCE` 绑定。

普通探活每 30 秒一次，首次失败开始计时，连续两次失败进入 DEGRADED，六次失败进入 RECOVERY_PENDING，5 秒后提前复查。成功即清零；Hello 发送不重置计时。180 秒内始终没有成功则退出交给进程管理器恢复。换址和探活窗口同时存在时，先到期的生效。认证失败和物理断链仍由原认证流程处理。单个目标持续故障也会触发恢复，请选用校园网稳定可达的数字 IPv4 和端口。

### OpenClash 本机代理（fw4）

OpenWrt 的 procd 和 netifd 入口为内置 TCP 探活启用 `--health-mark`，其他部署默认关闭。请预留 `0x4d520000`，确认本机策略路由没有匹配或改写该标记。标记本身不会阻止 REDIRECT。使用 OpenClash 0.47.156 时，在 `/etc/openclash/custom/openclash_custom_firewall_rules.sh` 的 `exit 0` 之前加入：

```sh
/etc/init.d/minirj probe_bypass || { logger -t minirj -p err 'OpenClash probe bypass failed'; exit 1; }
```

OpenClash 已运行时先手动执行一次 `/etc/init.d/minirj probe_bypass`。钩子在现有 `openclash_output` 和 `openclash_mangle_output` 链首插入带 `minirj-probe` 注释的 TCP `return`，重建链后由 OpenClash 重新调用。检查 `nft list chain inet fw4 openclash_output`（TUN 查看 `openclash_mangle_output`）的计数器。规则只认报文标记，不验证进程，其他程序不要复用。外部探活命令和域名解析不打标。卸载前移除钩子并重载 OpenClash。
