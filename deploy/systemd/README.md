# systemd 部署说明

本目录包含原生 C 二进制 `minirj` 的 `minirj.service` unit 和单文件配置示例。

## 服务特性

- 原生 C 编写，无 Python 运行时依赖，单一二进制可执行文件 `/usr/local/bin/minirj`。
- 使用 systemd 247+ 的 `LoadCredential` 传入 `/etc/default/minirj`，文件包含明文凭据，保留 root:root 0600，不导出为环境变量。
- 原生支持 `sd_notify` 协议（`READY=1` 与 `WATCHDOG=1` 喂狗，无 `libsystemd` 动态库依赖）。
- 认证失败、连续探活失败或换址恢复超时后由 systemd 拉起。开启探活时首次成功才发 READY。

## 快速安装与配置

### 1. 编译并安装二进制
```bash
make
getent passwd minirj || sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin minirj
sudo install -m 0755 shell/minirj /usr/local/bin/minirj
sudo install -m 0644 deploy/systemd/minirj.service /etc/systemd/system/minirj.service
sudo install -d /etc/default
sudo test -e /etc/default/minirj || sudo install -m 0600 deploy/systemd/minirj.default.example /etc/default/minirj
sudoedit /etc/default/minirj
```

### 2. 选择配置模式

#### 模式 A：NetworkManager 仅管理 DHCP（推荐）

首次部署创建专用连接，确保同一网卡没有其他自动连接或 802.1X 客户端。安装的 polkit 规则授予 `minirj` 用户 NM 的 `network-control` 权限，该权限不限于单个 UUID；已有等效授权时无需重复安装。
```bash
sudo install -Dm644 deploy/systemd/minirj-nm.rules /etc/polkit-1/rules.d/50-minirj.rules
sudo nmcli connection add type ethernet ifname eth1 con-name campus-wan \
    autoconnect no ipv4.method auto ipv4.may-fail no
```

在 `/etc/default/minirj` 中配置（套餐示例是 GB18030 的「校外」）：

```ini
MINIRJ_INTERFACE=eth1
MINIRJ_DHCP_MODE=nm
MINIRJ_DHCP_TARGET=campus-wan
MINIRJ_USERNAME=your_username
MINIRJ_PASSWORD=your_password
MINIRJ_SERVICE_HEX=d0a3cde2
```
如 DHCP 在 VLAN 子接口上，指定 `MINIRJ_L3_INTERFACE` 并使用对应 NM 连接。对于禁止公网单播续约的校园网，按[共享规则](../common/README.md)配置该三层设备；内网照常续约。旧版带 802.1X 的 profile 不应复用为 DHCP 连接。

#### 模式 B：单一配置文件（通用 / 极简环境）
已有静态配置或外部管理地址，且只需单阶段认证时使用：
```ini
MINIRJ_INTERFACE=eth1
MINIRJ_USERNAME=your_username
MINIRJ_PASSWORD=your_password
MINIRJ_DHCP_MODE=none
```

#### 模式 C：公网 VLAN（内置 DHCPv4）

同一个 `minirj` 守护进程处理认证和公网租约。第一阶段认证成功后请求租约；跳过 T1 单播续租，在 T2 广播重绑定。无需独立 DHCP 客户端、脚本或服务。

1. **准备公网三层接口并移交 DHCP 所有权。** 以下用 `eth1` 认证、`eth1.100` 获取公网 IPv4 为例。MiniRJ 不创建 VLAN；用网络配置持久创建并拉起它。若 NetworkManager 原先管理这个 VLAN，先停用旧 VLAN profile 的自动连接并断开它，再用以下配置排除该**确切接口**。断开旧 profile 可能同时删除 VLAN 接口，要由其他配置重新创建。不要排除其他接口或关闭全局 DHCP。

    ```ini
    # /etc/NetworkManager/conf.d/90-minirj-public-dhcp.conf
    [device-minirj-public-vlan]
    match-device=interface-name:eth1.100
    managed=0
    ```

    保存后执行 `sudo nmcli general reload conf`。如果还没有其它配置创建这个 VLAN，以下命令可在当前开机周期创建它；开机自动启动服务前应改用持久配置。

    ```bash
    sudo ip link set dev eth1 up
    sudo ip link add link eth1 name eth1.100 type vlan id 100
    sudo ip link set dev eth1.100 up
    ```

    用 `nmcli device status` 确认 `eth1.100` 为 `unmanaged`。无 NetworkManager 时，只需让实际网络管理器把同一接口留给 MiniRJ。确保这个接口上没有其他 DHCP 客户端或旧的静态公网地址／路由。

2. **在 `/etc/default/minirj` 配置公网模式和凭据**，保留 `0600` 权限。普通 Linux 公网模式不设置 `MINIRJ_DHCP_TARGET`；如果从 A/B 切换，移除旧值。

    ```ini
    MINIRJ_INTERFACE=eth1
    MINIRJ_L3_INTERFACE=eth1.100
    MINIRJ_USERNAME=your_username
    MINIRJ_PASSWORD=your_password
    MINIRJ_DHCP_MODE=public
    ```

    命令行等价选项为 `--interface eth1 --l3-interface eth1.100 --dhcp-mode public`。EAPOL 帧是否携带 VLAN 标签仍按实际认证链路配置，与 `MINIRJ_L3_INTERFACE` 分开。

3. **为原服务启用公网模式所需的权限。** 执行 `sudo systemctl edit minirj.service`，添加以下 drop-in；普通 DHCP 模式仍使用原 unit，无需增加权限。

    ```ini
    [Service]
    AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
    CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
    ```

    切回模式 A/B 时，移除这段 drop-in 并重新加载 systemd。旧独立后端的部署应先停止旧服务并移除其集成，以免和内置 DHCP 争抢设备。

在普通 Linux 上，MiniRJ 经原生 rtnetlink 应用主 IPv4 和默认路由。存在 DHCP option 121 时，默认路由以该选项为准，不再使用 option 3；不承诺安装其他非默认路由。租约 DNS 写入认证快照，不覆写系统解析器。排查时使用 `journalctl -u minirj.service`。

### 3. 启用并启动服务
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now minirj.service
```

服务若已在运行，更新配置后执行 `sudo systemctl restart minirj.service`。
