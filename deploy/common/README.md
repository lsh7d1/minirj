# 校园网系统 DHCP：按实际源地址选择续约策略

适用：专用校园网三层设备，内网正常续约，公网禁止单播续约。只在该条件成立时启用。一次安装后无需随 IP、服务器或接入区域更新；不要用于混合其他公网业务的网口、内置 `public` 后端或全局出口。不要同时保留旧版 dispatcher。

下面的 `eth1` 是实际运行 DHCP 的 Linux 设备名，可能是 `eth1.100` 或 `br-wan`，不是 NM profile 名或 netifd 的 `wan`。策略不读凭据、不要求 MiniRJ 有 NET_ADMIN。只匹配本机 IPv4 OUTPUT；内网、CGNAT、链路本地等按原版排除表放行，其余源地址按校园公网处理。这不是通用公网归属判断。

## Linux / NetworkManager internal DHCP

从仓库根目录安装：

```sh
sudo install -Dm644 deploy/common/minirj-dhcp.nft /usr/share/minirj/minirj-dhcp.nft
```

在系统现有的持久 nftables 配置中加入以下独立表（不要放在其他表内）。由原防火墙管理器负责启动时加载和重载，不要在已有防火墙上另开会清空全局规则的服务。

```nft
define minirj_l3 = "eth1"
table inet minirj {
    include "/usr/share/minirj/minirj-dhcp.nft"
}
```

使用 `nftables.service` 的主机可先 `sudo nft -c -f /etc/nftables.conf`，检查通过后按系统方式重载一次。查看 `sudo nft list chain inet minirj minirj_dhcp_request`。回滚时移除上述配置并仅删除专用表 `sudo nft delete table inet minirj`。

## OpenWrt / ImmortalWrt firewall4

SDK 包已安装共享文件。确认 `ubus call network.interface.wan status` 中的 `l3_device` 与配置一致。将下面两行保存为 `/etc/nftables.d/90-minirj.nft`（fw4 已在 `table inet fw4` 内包含它）：

```nft
define minirj_l3 = "eth1"
include "/usr/share/minirj/minirj-dhcp.nft"
```

执行 `fw4 check && service firewall reload`，检查 `nft list chain inet fw4 minirj_dhcp_request`。回滚时移走此片段并重新检查、重载 fw4。卸载包前先回滚，避免留下失效的 include。需要内核支持 nft FIB 和相应 nftables 表达式；不适用于 firewall3。

## 现场验收

- 内网租约：单播续租正常，丢弃计数不增加。公网租约：进入单播续约时计数增加，广播重绑定、重新获取和 RELEASE 不被这条规则丢弃。计数会在防火墙重载后重置。
- 只处理标准 UDP 68→67、非零 ciaddr、首选项为 53 的单播 DHCPREQUEST，不解析任意选项顺序，亦不跟踪 server-id。原始二层发送可能绕过 OUTPUT；本地丢包可能令客户端提前广播，不保证严格等到 T2。应核对目标 NM/BusyBox 版本的计数、租约日志和实际广播时序。
- 检查跨租期后新 IP、默认路由、源地址绑定探测与 Hello 是否正常。验证时应选择可从该校园网访问的 TCP 目标；若旧规则未卸载或计数异常，不要扩大过滤范围。
