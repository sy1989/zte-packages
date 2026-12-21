# zte-packages

ZTE SG350H（ZX279133）安全引擎（ZXSEC）相关的 OpenWrt 软件包，按 feed 的方式组织，四个包都在仓库根目录：

| 目录 | 包 | 说明 |
|---|---|---|
| `openssl/` | `libopenssl`（core 包） | OpenSSL 3.5.7，额外带两个 TLS 密钥回调钩子（弱符号，不影响未链接回调的程序）：160 号暴露 TLS1.2/DTLS1.2 密钥，170 号暴露 TLS1.3 application traffic key + 12B static IV。 |
| `openconnect/` | `openconnect` | OpenConnect 9.12，DTLS 与 CSTP(TCP) 数据面可选由自管记录层接管，通过 `/dev/zx279133-sec` 的 `SUBMIT_BATCH` 批量加解密（≤16 条/次），线上格式不变。CSTP 同时支持 TLS1.2 与 TLS1.3（AES-GCM），DTLS 走 DTLS1.2。 |
| `gnutls/` | `libgnutls` | GnuTLS 3.8.10，带 `_gnutls_set_keys()`（TLS1.2/DTLS1.2）与 `_tls13_set_keys()`（TLS1.3）两个密钥钩子和记录序号导出补丁；openconnect 的 GnuTLS 后端靠它把 DTLS/CSTP 记录交给 ZXSEC。 |
| `luci-app-openconnect/` | `luci-app-openconnect` | LuCI 状态页：连接状态、ZXSEC 遥测、日志，以及每接口多服务器切换；安装后不自动创建接口，用法见该目录 `README.md`。 |
| `easycwmp/` | `easycwmp` | TR-069 (CWMP) 客户端 1.8.6，默认 TR-098 数据模型、Connection Request 默认端口 58000（对齐中兴原厂）；源码从官方 tarball 下载。init 脚本经 `files/` 覆盖，让 easycwmpd 以专用 UID 3000 运行，供进程级网络隔离。 |
| `luci-app-easycwmp/` | `luci-app-easycwmp` | LuCI 页面「服务 → EasyCwmp (TR-069)」：ACS 地址/账号、周期上报、设备信息、服务状态与启停；依赖 `easycwmp`。 |
| `libmicroxml/` | `libmicroxml` | easycwmp 依赖的小型 XML 库（pivasoftware/microxml，锁 2015-03-18 commit）。官方 `libmicroxml.tar.gz` feed 已下线，本包从 GitHub 定点拉取补上。 |
| `luci-app-zte-tr069/` | `luci-app-zte-tr069` | TR069 专用管理通道（进程级隔离）：建 VLAN 子接口 + 独立路由表，`ip rule uidrange` 把 easycwmpd 的全部流量锁进 VLAN；ACS 域名用 TR069 DNS 解析成 IP 后写回，零 DNS 查询、不碰 dnsmasq。内置含原厂默认账号密码的运营商/省份预设表。LuCI「网络 → TR069 管理通道」。 |

> openconnect 的 `DEPENDS` 里有 `+vpnc-scripts`（提供 `/lib/netifd/vpnc-script`），这个包来自官方 packages feed，本仓库不收录。

> 版本是**故意钉死**的：补丁都针对 openssl 3.5.7 / openconnect 9.12 / gnutls 3.8.10 生成；OpenSSL 与 GnuTLS 两条路径都已完成交叉编译和实机 A/B 验证。升级版本需要重新生成补丁（见文末）。
>
> 仓库历史按两段组织：**第一个 commit 是三个上游包的原始文件**（openssl 3.5.9 / openconnect 9.21 / gnutls 3.8.10），**第二个 commit 才是本项目的改动**（版本钉到 3.5.7 / 9.12、openconnect 的 ZXSEC 补丁与新增源码、后端选择）。看 `git diff HEAD~1` 就是全部 delta。

## 目录结构

```
openssl/
├── Makefile
├── Config.in
├── files/                 # openssl.cnf 片段、init 脚本（上游）
└── patches/
    ├── 010..510           # 上游 OpenWrt 补丁（未改动）
    └── 160-zxsec-tls12-keyhook.patch   # 本项目新增

openconnect/
├── Makefile
├── Config.in              # TLS 后端选择（两个后端都带 ZXSEC 记录层）
├── files/                 # netifd proto 脚本、wrapper（上游）
├── patches/
│   ├── 100-add-zxsec-dtls-flag.patch     # openconnect-internal.h: zxsec_dtls_active
│   ├── 110-dtls-batch-mainloop.patch     # dtls.c: glue 初始化 + RX/TX 批量分支
│   ├── 120-openssl-dtls-gate.patch       # openssl-dtls.c: 握手后 gate 检查
│   ├── 130-build-add-zxsec-sources.patch # Makefile.in: 对象与 .lo 规则
│   ├── 140-gnutls-record-layer.patch    # gnutls.c/gnutls-dtls.c: GnuTLS 后端接入
│   └── 150-openssl-cstp-hook.patch       # openssl.c: 接管点 + ssl_* 接入记录层
└── src/                   # 新增源文件（tarball 里没有，Build/Prepare 时拷入）
    ├── zxsec-record.c/.h
    ├── zxsec-glue.c/.h
    └── zxsec_uapi.h

gnutls/
├── Makefile
├── Config.in
└── patches/
    ├── 010..030            # 上游 OpenWrt 补丁（未改动）
    ├── 100-zxsec-key-hook.patch  # 本项目新增：导出 TLS1.2 密钥与记录序号
    └── 110-zxsec-tls13-keyhook.patch  # 本项目新增：导出 TLS1.3 application key + 12B IV
```

七个包目录各自带 `Makefile`，仓库根目录不需要额外 Makefile（OpenWrt feed 只要求包目录里有 Makefile，扫描深度 5 层）。

`easycwmp/` 结构（基于官方 `easycwmp-openwrt-1.8.6-1.tar.gz`）：
```
easycwmp/
├── Makefile              # PKG_SOURCE_URL 指向仍可用的 easycwmp-1.8.6.tar.gz + MD5；默认 TR-098
│                         #   + preinst 建 UID 3000 专用用户；files/ 存在时覆盖 init 脚本
├── Config.in             # 数据模型默认 TR-098（可切 TR-181）
├── files/easycwmpd       # 覆盖官方 init：procd_set_param user easycwmp（进程级隔离的关键）
├── files/easycwmp-wrapper # 包住 /usr/sbin/easycwmp-real：把 ACS 下发的 JSON 命令保存到
│                          #   /var/run/zte-tr069/acs_commands.jsonl 供页面展示；auto_apply=1 时
│                          #   仅把白名单内的 TR069 参数交给 helper 自动应用
├── files/zte-tr069-apply.c # 受限 setuid helper（04755）：仅 UID 3000 可调用、仅固定白名单
│                          #   参数、仅写 easycwmp 包；默认不启用
├── patches/
│   ├── 100-fix-automake-duplicate-init.patch   # 修 automake 重复 AM_INIT_AUTOMAKE
│   ├── 200-isolation-bind-local-ip.patch       # 允许非 root(UID 3000) 运行；Connection Request
│   │                                           #   监听只绑定 netlink 动态获取的 DHCP IP，
│   │                                           #   IP 变化时自动重绑（不再监听 0.0.0.0）
│   └── 300-default-connection-request-port-58000.patch  # 默认 CR 端口 7547→58000（对齐 G7615 原厂）
```

> 官方 Makefile 里的 `http://easycwmp.org/download/` 已失效（返回官网 HTML），
> 现改为 `http://easycwmp.org/downloads/easycwmp/`（实测可用，已核 MD5）。
> `libmicroxml` 官方 feed 包同样下线，见本仓库 `libmicroxml/`。

`luci-app-easycwmp/` 结构：
```
luci-app-easycwmp/
├── Makefile
├── root/usr/share/luci/menu.d/luci-app-easycwmp.json
├── root/usr/share/rpcd/acl.d/luci-app-easycwmp.json
└── htdocs/luci-static/resources/view/easycwmp/overview.js
```

`luci-app-zte-tr069/` 结构（进程级隔离的 TR069 专用管理通道）：
```
luci-app-zte-tr069/
├── Makefile
├── root/etc/config/tr069                          # VLAN ID / 路由表 / UID / ACS 域名
├── root/etc/init.d/zte-tr069                      # 开机 apply
├── root/etc/udhcpc.user.d/50-zte-tr069            # DHCP hook：uidrange 规则 + 独立表默认路由 + ACS 域名解析成 IP + Option 43
├── root/etc/hotplug.d/iface/96-zte-tr069          # iface up/down 兜底（guard 路由 + rp_filter）
├── root/usr/sbin/zte-tr069-ctl                    # 建 VLAN 子接口 + DHCP 接口 + 防火墙 + uidrange + probe 探测
├── root/usr/sbin/zte-tr069-port-sync              # helper 改端口后调用：重跑 apply 更新防火墙 + 重启 easycwmpd 重绑
├── root/usr/share/zte-tr069/presets.json          # 原厂预设（电信默认 + 31 个移动省份，含 ACS/CR 默认账号密码）
└── htdocs/luci-static/resources/view/zte-tr069/main.js  # 探测结果展示 + 一键套用 + 预设选择（含凭据展示）
```

**隔离原理**（三层，全都不依赖 netfilter/防火墙规则匹配进程）：
1. **进程级**：easycwmpd 以 UID 3000 运行，`ip rule add uidrange 3000-3000 lookup 109` 把它发出的**每一个包**拽进独立路由表；该表默认路由指向 TR069 网关，并有 `unreachable default` 防泄漏兜底。主 WAN 物理上碰不到。内核只需 `CONFIG_FIB_RULES=y`（已验证），不需要 `iptables owner match` / `nft meta skuid`（这套内核没编译）。
2. **网络级**：TR069 接口 `defaultroute=0` + `peerdns=0` + `ip4table=109`，DHCP 拿到的 IP/DNS 不进主路由表、不进系统 resolv.conf；独立防火墙 zone `input=DROP` / `forward=REJECT`，仅以一条窄规则放行 `tr069_wan` → 本机 `<easycwmp.@local[0].port>/tcp`（ACS 的 Connection Request，用于主动触发 Inform）。默认端口 **58000**（与 G7615/HX5 原厂 `MgtServer.ConnectionRequestURL` 一致，由 300 号补丁设置），防火墙规则自动跟随该 UCI 值。`DROP` 避免对未知入站回 RST/ICMP 时从主 WAN 泄漏；放行连接后 easycwmpd 的 200 OK / Inform 由 UID 3000 发出，自动走 109 表回 VLAN。
3. **监听级**：`200-isolation-bind-local-ip.patch` 去掉源码的 `getuid() != 0` 硬性退出，并把 `http_server_init()` 从 `0.0.0.0` 改为只绑定 netlink 从 `easycwmp.@local[0].interface` 动态获取的 DHCP IP；DHCP 换 IP 时 netlink 回调先 `config_load()` 重读 hook 写回的新 ACS URL，再 close + rebind 监听 socket，并触发 `EVENT_VALUE_CHANGE` Inform。LAN/普通 WAN 的 IP 上不存在这个监听端口。
4. **DNS**：hook 用 `nslookup` 直接查 TR069 下发的 DNS，把 ACS 域名解析成 IP 写回 ACS URL，easycwmpd 零 DNS 查询——**dnsmasq 和系统 DNS 完全不动**。
5. **ACS 下发：默认只记录，可选自动应用 TR069 自身配置**：`/usr/sbin/easycwmp` 是捕获 wrapper，把 ACS 发来的每条 CWMP 命令写入 `/var/run/zte-tr069/acs_commands.jsonl`（上限 128 KiB）后原样转给 `/usr/sbin/easycwmp-real`。因为 easycwmpd 是 UID 3000，无法写 `/etc/config/*`。
   - **`tr069.main.auto_apply=0`（默认）**：所有下发内容只展示、绝不改动设备配置。
   - **`auto_apply=1`（可选）**：仅 `ManagementServer.*` 的 TR069 自身参数（ACS URL/账号密码、周期上报、`ConnectionRequestUsername/Password`）**以及 Connection Request 端口**经受限 setuid helper `/usr/sbin/zte-tr069-apply`（04755）自动写入 `easycwmp` 包。这是全设计**唯一**的提权点，且被三重约束：helper 校验 `getuid()==3000`、参数名必须在硬编码白名单、只写 `easycwmp` 一个包——网络/防火墙/无线/宽带等业务配置即使 ACS 下发也**永远只记录展示**。未下发但被业务参数使用的同名路径不在白名单内。不需要时不开启即可回到纯只读。
   - **Connection Request 端口自动配置**：标准 TR-098 的 `ConnectionRequestURL` 是只读参数，ACS 无法直接改端口，因此 wrapper 从两种非标准下发里提取端口——烽火 `X_FH_ConnectionRequestPort`（纯数字）或 `ConnectionRequestURL`（从 URL 里解析 `:port`），规范化后交给 helper 写入 `easycwmp.@local[0].port`（严格校验 1–65535）。helper 写完后调用无参数的 `/usr/sbin/zte-tr069-port-sync`，后者重跑 `zte-tr069-ctl apply` 更新防火墙放行规则并重启 easycwmpd 重新绑定监听。探测页会显示 ACS 建议端口供核对；端口变更不碰 VLAN/上网/宽带。
6. **厂商私有参数（发送 / 接收）**：从 G7615/HX5 与 HG5382A 原厂固件逆向出 74 个私有参数（中兴 `X_CT-COM_*`、烽火 `X_FH_*`，含路径/类型/说明），目录存于 `/usr/share/zte-tr069/vendor-params.json`。LuCI「厂商私有参数」页按厂商筛选，逐项勾选**发送**（加入 Inform + 允许 ACS `GetParameterValues` 读取，值由你填写）与**接收**（允许 ACS `SetParameterValues` 写入该行的值）。默认全部关闭，不启用时数据模型里根本不出现这些参数。
   - 实现：easycwmp 的 TR-098 模块 `files/zte-vendor` 读取 `tr069.@vendor_param[]` 逐项注册——`send=1` 标 forcedinform、`recv=1` 标可写并挂 setcmd；getcmd 从该段 `value` 读，故**上报值是你填的字符串，不会读取光猫真实运行数据**。
   - 接收走同一受限 helper 的 `--vendor <路径> <值>` 模式：helper 二次校验该路径已作为 `vendor_param` 段存在且 `recv=1`，只写该段的 `value`，不创建/删除段、不接任意 UCI 路径、不碰 shell。wrapper 仅对 `X_FH_* / X_CT-COM_* / X_CMCC_* / X_CU_*` 前缀尝试转发，且受每段 `recv` 开关约束，与全局 `auto_apply` 相互独立。
   - 这是**参数层的私有字段兼容**，不是 ITMS 业务纳管：不会下发宽带/VLAN/IPTV/语音配置，也不实现 LOID 注册状态机。

**VLAN 与 DHCP 变更链路**：与中兴原厂 `zte-iptv` 一致，`find_pon_netdev()` 从 `zx279133-pon` 驱动找到 PON 物理口，`8021q` 子接口建在 PON 上（`pon.<vlan_id>`，默认 `pon.46`）。`/etc/udhcpc.user.d/50-zte-tr069` 在 netifd 的**每个** DHCP 事件（bound / renew / deconfig / leasefail）都会触发：先 flush 109 表旧租约路由、装 `unreachable default` 兜底，再按新的 `$ip` / `$router` / `$interface` 写路由，用 TR069 DNS 重解析 ACS 并写回 URL；租约失效时 109 表只留兜底路由，不回落到主表。

> 注意：进程级隔离依赖 easycwmpd 以非 root 的 UID 3000 运行。init 脚本会 `touch/chown` PID 文件、授权备份目录；若系统没有该用户（`preinst` 创建失败），会退回 root 运行（隔离降级，但功能不受影响）。

## 用法

### 1. 一键接入（推荐，防拉错包）

在 **SDK 根目录**执行仓库自带的脚本：

```sh
sh /path/to/zte-packages/setup-feed.sh
# 或显式指定仓库路径
sh /path/to/zte-packages/setup-feed.sh /path/to/zte-packages
```

脚本做四件事，可重复执行（幂等）：

1. 在 `feeds.conf` **顶部**写 `src-link zte <仓库路径>`（已存在则改写，不重复追加）。
2. 清掉已装的 `openconnect` / `gnutls` / `easycwmp` 符号链接——这步很关键：`scripts/feeds` 的
   `install_src()` 见到包已安装（`installed` 标志）会**直接跳过**，不解掉旧链就会
   继续使用官方 feed 的包。
3. `./scripts/feeds update zte` + `./scripts/feeds install -p zte openconnect libgnutls easycwmp luci-app-easycwmp libmicroxml luci-app-zte-tr069`，
   用 `-p zte` 强制从本仓库选包（官方 `packages` feed 里也有同名的
   `openconnect` / `gnutls` / `easycwmp`，不指定就会抢先被选中）。
4. 整目录替换 core 包 `package/libs/openssl`（feed 的同名包覆盖不了 core 包）。

脚本末尾会打印 36 项 PASS/FAIL：验证 `package/feeds/zte/` 下的链接确实指向本仓库、
没有官方同名链接残留、七个包的版本钉死、三个关键补丁都在、双后端选项存在、
easycwmp 默认 TR-098 与 58000 端口、进程隔离用户与脚本、含原厂默认凭据的省份预设表、受限 setuid helper（含可选的 CR 端口自动配置）、厂商私有参数发送/接收目录就位。
**有任何 FAIL 就不要继续编译**，按提示检查 `feeds.conf` 和链接指向。

### 2. 手动接入（等价步骤）

如果不想用脚本，按同样顺序手做：

```sh
# feeds.conf 顶部（不是追加到末尾）：
#   src-link zte /path/to/zte-packages
./scripts/feeds uninstall openconnect libgnutls easycwmp luci-app-easycwmp libmicroxml luci-app-zte-tr069 # 先解掉已装的官方包
rm -f package/feeds/*/openconnect package/feeds/*/gnutls package/feeds/*/libgnutls package/feeds/*/easycwmp package/feeds/*/luci-app-easycwmp package/feeds/*/libmicroxml package/feeds/*/luci-app-zte-tr069
./scripts/feeds update zte
./scripts/feeds install -p zte openconnect
./scripts/feeds install -p zte libgnutls
./scripts/feeds install -p zte easycwmp
./scripts/feeds install -p zte luci-app-easycwmp
./scripts/feeds install -p zte libmicroxml
./scripts/feeds install -p zte luci-app-zte-tr069
```

注意不能用 `./scripts/feeds install -a` 之后再来装我们的——那样官方同名包已安装，
`-p zte` 也会被 `installed` 标志挡掉。要么先 `uninstall`，要么一开始就只 `-p zte` 装这几个。

easycwmp 菜单：`Network` → `Utilities` → `easycwmp`（包定义里 `CATEGORY:=Utilities`）。默认数据模型
TR-098，与之前 PonWrt 上的 apk 一致；要换 TR-181 在 `Configuration → Selected Data Model` 里切。
LuCI 配置页：`LuCI` → `3. Applications` → `luci-app-easycwmp`，安装后出现在「服务 → EasyCwmp (TR-069)」。

**TR069 专用通道（进程级隔离）**：`luci-app-zte-tr069` 装好后出现在「网络 → TR069 管理通道」。典型用法：
0. 可选：页面顶部「配置探测与一键套用」会显示 PON 出厂 MAC、OLT 下发 VLAN（`zte-ponctl datapath`）、当前租约与 DHCP Option 43 下发的 ACS；点「一键套用探测配置」直接带入并应用，或直接在「运营商 / 省份预设」下拉框选择中国电信默认或 31 个中国移动省份（源自 G7615 原厂默认配置，下拉项与确认框会显示账号密码）后点「套用预设」——VLAN、ACS URL、ACS 认证账号密码与 Connection Request 认证账号密码一并写入（原厂默认值，运营商注册后可能改写）；
1. 填 `TR069 VLAN ID`（电信常见 46，按当地实际），`上游物理接口` 保持 auto（自动检测 PON）；
2. `ACS 域名` 留空自动从 easycwmp 的 URL 提取，hook 会用 TR069 DNS 解析成 IP 写回；
3. 点「保存并应用」——脚本建 VLAN 子接口 + 独立路由表 + uidrange 规则，并重启 easycwmpd 以 UID 3000 运行。
上机验证：
```sh
ip rule | grep uidrange          # 应看到 uid 3000 -> lookup 109
ip route show table 109          # 应有 default via <TR069网关> dev <vlan子接口>
logread | grep zte-tr069         # 应看到 PROCESS ISOLATION active、ACS -> IP
ps | grep easycwmpd              # 进程用户应为 easycwmp（UID 3000）
```
预设凭据字段映射：`acs_username` / `acs_password` → `easycwmp.@acs[0].username/password`（CPE 向 ACS 发起 Inform 的 HTTP Digest 认证）；`cr_username` / `cr_password` → `easycwmp.@local[0].username/password`（ACS 向 CPE 发起 Connection Request 时的本机 HTTP 认证）。这些是 G7615 原厂 `db_default_*.xml` 中的默认值（电信 `hgw/hgw` + `itms/itms`；移动大多 `cpe/cpe` + `RMS/RMS`，广东 `hgu/hgu`、陕西 `cmcchgw/cmcchgw` 等），设备完成 ITMS 注册后运营商可能改写，届时以实际下发值为准。

**可选：自动应用 ACS 下发配置**。页面「ACS 与 DNS」区的「自动应用 ACS 下发的 TR069 配置」开关对应 `tr069.main.auto_apply`，默认关闭。开启后 ACS 的 `SetParameterValues` 若命中 TR069 自身白名单（ACS URL/账号密码、周期上报、`ConnectionRequestUsername/Password`）或 Connection Request 端口（`X_FH_ConnectionRequestPort` / `ConnectionRequestURL` 中的端口），由受限 helper 自动写入 `easycwmp` 包；端口变更会自动同步防火墙规则并重启 easycwmpd 重新绑定（短暂断连）。其余下发内容（包括 LAN/WAN/宽带/VLAN 等业务参数）始终只在页面「ACS 下发记录」和 `acs_commands.jsonl` 中展示，不会改动设备。白名单与「一键套用」预设是两套独立入口：前者由 ACS 主动下发触发，后者由你在页面上手动确认。不需要运营商远程改配置时，保持默认关闭即可。

默认 `enabled=0`，不启用时对现有网络零影响。注意本包**不改 dnsmasq、不改 /etc/resolv.conf**——ACS 域名解析在 hook 里用 `nslookup` 直查 TR069 DNS 完成。

菜单里：`Network` → `VPN` → `openconnect`，再进 `Configuration` → `TLS backend` 选后端：

| 选项 | 说明 |
|---|---|
| `GnuTLS + ZXSEC record layer (default)`（默认） | DTLS 与 CSTP/TCP 都走批量记录层。依赖本仓库 `gnutls/`（带密钥钩子）和 `libtasn1`。运行时 `ZXSEC_DISABLE=1` 可回退到原生 GnuTLS 数据面。 |
| `OpenSSL + ZXSEC record layer` | 同样的批量记录层，密钥来自本仓库 `openssl/` 的 TLS1.2/TLS1.3 key hook（160/170 号补丁）。 |

两个后端默认都启用硬件加速；切换后端仍会触发重新编译（`PKG_CONFIG_DEPENDS`）。
两个后端是同一个包的两个构建分支，切后端会触发重新编译（`PKG_CONFIG_DEPENDS`），但**不会**自动清 build_dir，切换后建议 `make package/openconnect/clean` 一次。

### 3. openssl（core 包，必须替换而不是装 feed）

OpenSSL 是 OpenWrt 的 **core 包**，feed 里的同名包不会覆盖它。要带上密钥钩子，必须整目录替换构建树里的那份：

```sh
rm -rf package/libs/openssl
mkdir -p package/libs/openssl
cp -a /path/to/zte-packages/openssl/. package/libs/openssl/
```

注意结尾的 `/.`：写成 `cp -a .../openssl package/libs/openssl` 在目标目录已存在时会嵌套成 `package/libs/openssl/openssl`，补丁根本不生效。也别只复制单个 patch 了事——本仓库的 openssl 版本钉在 3.5.7，和官方 3.5.9 的补丁集不同。

替换后建议 `make package/libs/openssl/clean` 再编译，确保 libssl 真的重建。

### 4. 编译

```sh
make package/libs/openssl/compile V=s
make package/openconnect/compile V=s
make package/easycwmp/compile V=s
make package/luci-app-easycwmp/compile V=s
```

### 5. 确认没拉错包

接入后、编译前先看链接指向（脚本已经自动验过，手工接入时自己核对）：

```sh
readlink -f package/feeds/zte/openconnect   # 应指向 <仓库>/openconnect
readlink -f package/feeds/zte/gnutls        # 应指向 <仓库>/gnutls
readlink -f package/feeds/zte/easycwmp      # 应指向 <仓库>/easycwmp
readlink -f package/feeds/zte/luci-app-easycwmp  # 应指向 <仓库>/luci-app-easycwmp
ls  package/feeds/packages/openconnect      # 应不存在（报错才对）
ls  package/feeds/packages/easycwmp         # 应不存在（报错才对）
grep PKG_VERSION package/feeds/zte/openconnect/Makefile   # :=9.12
grep PKG_VERSION package/libs/openssl/Makefile            # :=3.5.7
grep PKG_VERSION package/feeds/zte/easycwmp/Makefile      # :=1.8.6
grep PKG_VERSION package/feeds/zte/luci-app-easycwmp/Makefile  # :=1.0.0
```

编译后从日志确认用的是我们的源码和补丁：

```sh
grep -E 'openconnect-9\.12|gnutls-3\.8\.10|openssl-3\.5\.7' build_dir/.../config.log
# 编译输出里应能看到 100-add-zxsec-dtls-flag / 140-gnutls-record-layer 等 patch 被应用
```

运行时看握手日志（任一后端启用即说明 keyhook + 记录层都生效）：

```
ZXSEC: CSTP batch record layer ENABLED (AES-128-GCM)
ZXSEC: DTLS batch record layer ENABLED (AES-128-GCM)
```

若只看到 `keys not captured by keyhook ... batching disabled`，说明库不是本仓库打了钩子的版本（混用了 stock `libssl`/`libgnutls`），此时会安全回退原生数据面——回到第 1 步用脚本重新接入。

### 6. UAPI 头来源（与 ZWRT 同步）

`openconnect/src/zx279133_sec.h` 是从 ZWRT 的
`package/zte/zx-sec-ctl/src/zx279133_sec.h` **原样复制**的正式 UAPI 头；
`openconnect/src/zxsec_uapi.h` 现在只是把历史名称映射到正式名称的兼容 shim，
不再自己定义 ioctl 号或结构体布局。

`setup-feed.sh` 末尾会做一次 **非阻断** 比对：SDK 里有 ZWRT 源码时若两份头
不一致会打印 `WARN`（不改变原有 PASS/FAIL 结果）；设备上若存在
`/dev/zx279133-sec` 且能找到 `zx-sec-ctl`，会顺手打印 `info` / `selftest`。
同步方法：从 ZWRT 重新复制 `zx279133_sec.h` 覆盖本仓库同名文件即可。

### 7. ARENA_OPS（免拷贝提交）

批量提交默认使用 ZWRT 内核的 `ZX_SEC_BATCH_F_ARENA_OPS`：**ops 数组直接放在
mmap 的 WC arena 尾部**，ioctl 传 arena 内字节偏移，省掉每次
`copy_from_user` + `copy_to_user`（16 × 64B × 2 ≈ 2 KiB/批）。
不改变 batch 上限（仍为 16）、槽数或 arena 大小，NPU 侧资源占用与普通路径完全相同。

布局：ops 贴 arena 末 1 KiB，与它重叠的那一个数据槽把 payload 上限让出这部分
（`cap`，实测 `65280 → 64368`），其余槽不受影响。这样即使 arena 被 16 个槽占满
（设备的 1 MiB / 64 KiB / 16 槽）也能启用——旧布局要求 `arena ≥ 数据区 + ops`
额外空间，在这类设备上会退化成 `ops_off=0`。真实 MTU 1500 远小于 cap，无实际影响；
ARENA_OPS 回退后该槽自动恢复满 payload。

- 若内核/固件不认该 flag（ioctl 返回 `EINVAL`/`EFAULT`），自动回退到普通用户
  指针路径，只回退一次，功能不受影响。
- `ZXREC_ARENA_OPS=0` 可强制关闭（对照测试用）；init 日志里的 `ops_off=...`
  表示已启用，`ops_off=0` 表示走普通路径；`cap=` 是该槽收紧后的 payload 上限。
- `ZXREC_SUBMIT_ONE=1` 的逐条模式与该 flag 互斥，自动走普通路径。

### 8. 收包批量与栈占用

- DTLS `recvmmsg` 一次收 16 个数据报（原为 6），与 16 条批量上限匹配；
  一批展开超过 16 条记录时，未解完的数据报留到下一轮，不会丢包。
- DTLS 批量封包的 27KB 输出缓冲从栈移到堆（`g_zx.tx_outbuf`，初始化时
  一次分配），降低主循环栈压力。
- 单 op 的 `max_data` 按驱动 `max_op_len`（65280）clamp，不再用仅按槽位
  算出的 65392，避免边界长度的报文被驱动拒绝。
- 单包写（DPD/keepalive）的 1700B 栈缓冲改为复用 `g_zx.tx_outbuf`；
  单包写与批量写都在主循环串行调用，不会重入。

### 9. NPU 忙退避与批量完整性

NPU 被其他用途占用时驱动返回 `EBUSY`（inflight 满 / slot 用尽 / reset 锁
竞争），这几种都发生在整批下发之前，没有部分提交。之前它和普通 ioctl 错误
一样直接触发断链重协商；现在做两级短退避：

- record 层 `rl_submit()`：8 × 500us（约 4ms），耗尽后返回 `-EBUSY`；
- glue 层（DTLS/CSTP 收发与封包路径）：再兜底 4 × 2ms。

退避期间输入缓冲保持有效；DTLS 收包会回退 `dgram_off`/`dgram_inner_off`
游标，避免已由 `recvmmsg` 收走的数据报在重试时静默丢失。全部重试失败后
仍按原逻辑处理（重连），不会无限阻塞主循环。

另外，`SUBMIT_BATCH` 成功后会校验 `sb.done == count`。驱动只在整体成功时
写 `done`，若出现部分完成，未处理项的 `status` 还是旧值，不能当成功。

## 补丁做了什么

### openssl：一个弱符号钩子

`ssl/t1_enc.c` 的 `tls1_change_cipher_state()` 末尾、`ssl_set_new_record_layer()` 之前插入：

```c
extern void oc_zxsec_on_keys(SSL *, int is_dtls, int is_write, uint16_t epoch,
                             const unsigned char *key, size_t key_len,
                             const unsigned char *iv, size_t iv_len)
        __attribute__((weak));
```

- 仅 TLS≤1.2 且 `EVP_CIPH_GCM_MODE` 时触发；TLS1.3 走 `tls13_change_cipher_state()`，由 170 号补丁另行挂钩。
- 没链接回调时行为与官方 OpenSSL 完全一致。

### openssl：TLS1.3 密钥钩子（170 号补丁）

`ssl/tls13_enc.c` 的 `tls13_change_cipher_state()` 末尾、`ssl_set_new_record_layer()`
之前插入，只在 **application 保护级别**（`(which & (SSL3_CC_EARLY|SSL3_CC_HANDSHAKE)) == 0`）
且 GCM 时触发，把 key + 12B static IV 交给弱符号回调：

```c
extern void oc_zxsec_on_keys13(SSL *, int is_write,
                               const unsigned char *key, size_t key_len,
                               const unsigned char *iv, size_t iv_len)
        __attribute__((weak));
```

- handshake/early traffic key 不经过回调（接管点在握手完成之后，用不到它们）；
- KeyUpdate 换 key 走 `tls13_update_key()`，同样不经过回调——记录层读方向遇到
  inner handshake 记录会断线重连，所以收不到 rekey 也不会错乱。

### openconnect：接管 DTLS 数据面

- `dtls_setup()` 里初始化 glue（打开 `/dev/zx279133-sec`、mmap arena、建会话）；
- `dtls_mainloop()` 的 RX 用 `recvmmsg` 收一批数据报、按记录头展开、一次 `SUBMIT_BATCH` 解密，再按 `AC_PKT_*` 分发；
- TX 一次榨干 `outgoing_queue`（≤16 包）→ 一次 `SUBMIT_BATCH` → `sendmmsg`；
- 只有协商出 `DTLS1.2 + AES-GCM` 且设备可用时才接管，其余情况原样走 libssl；压缩开启时自动回落逐包路径。

`Makefile.in` 补丁只增加两个对象和两条 `.lo` 规则。**不要**同时改 `Makefile.am`：那样 `Makefile.am` 会比 `Makefile.in` 新，make 会尝试调用 automake 重新生成（OpenWrt 构建环境没有 automake），直接 `Error 127`。

### openconnect：CSTP/TCP 通道（150 号补丁）

DTLS 之外，CSTP（TCP 443 上的 TLS）也接了同一套记录层，做法比 DTLS 简单：

- 接管点在 `openssl.c` 的 `openconnect_openssl_connect()` 尾部——TLS 握手刚完成、
  认证 POST 还没发。`zxsec_glue_tls_bind()` 在那里装 key、做 gate 检查
  （TLS1.2 或 TLS1.3 + AES-GCM，按密钥钩子送来的 key 形态自动区分）；`openconnect_close_https()` 里
  `zxsec_glue_tls_unbind()` 把状态清干净（否则下一个 `SSL *` 复用同一地址会被
  误判为已接管）；
- `openssl.c` 的 `ssl_read/write/gets` 与 `ssl_nonblock_read/write` 在 `dtls=0`
  且已激活时转到 `zxsec_cstp_*()`，所以认证 POST、HTTP CONNECT、CSTP 数据、BYE
  全走记录层；
- 读方向没有数据报边界：64KB 缓冲 + 按 5B 头切记录，**先攒批再解密**——拿到第一条
  完整记录后继续非阻塞读，把 socket 里已到达的记录全抽进缓冲，攒到 16 条或读到
  EAGAIN 才发一次 `SUBMIT_BATCH`（对端没数据时第一次 top-up 就 EAGAIN，不增加延迟）。
  实测 42425 条记录只用了 2884 次提交，平均 14.7 条/批，84% 的批次满载 16 条；
- 明文按记录排队，上层的 1 字节读（HTTP 响应头）直接从队列取，语义与 `SSL_read` 一致；
- 写方向 seq 在 **TLS1.2 从 1 起**（CCS 后 libssl 已用 seq 0 发过 Finished）；**TLS1.3
  两方向都从 0 起**（application traffic key 是全新密钥空间，client Finished 用的是
  handshake traffic key，另一把 key）。之后所有 application_data 都经过本层；一次给
  超过 16KB（HTTP POST 正文）会按 16K 明文切块封装，非阻塞没写完时保留记录、下次用
  同一块数据重试只续写不重封；
- 写方向同样做了攒批，但**不能合并记录**：`ssl_write` 一次只给一个隧道包，记录层
  在写首帧时顺手把 `outgoing_queue` 里已就绪的包一起取走（FIFO，取不下就 requeue），
  **每帧封一条记录、多条记录走同一次 `SUBMIT_BATCH`**。实测 30 Mbps 上行 1389 次提交
  封了 16865 条记录，平均 12.1 条/批，多数批次满载 16 条。

> 为什么不能把多帧并进一条 16K 记录：ocserv 的 `parse_cstp_data()` 有硬校验
> `buf_size == 8 + pktlen`（`tlslib.c` 一次 `gnutls_record_recv` 只返回一条记录），
> 一条记录里塞两个 CSTP 帧会直接 `unexpected CSTP length` → worker 退出 →
> 客户端收到 DISCONNECT。所以“记录 = 一个 CSTP 帧”是服务端强制的边界。

> 接管点为什么必须在握手完成处、而不是 CONNECT 之前：认证 POST 也是应用记录，
> 它们已经把 seq 用掉了。若等到 CONNECT 前才 bind、从 seq=1 重新计数，服务端会因为
> nonce/AAD 里的 seq 不匹配丢弃第一条记录——现象是 `Error fetching HTTPS response`
> 加一次自动重连（新连接上 CONNECT 恰好是第一条应用记录，所以又成功了）。

与 DTLS 的取舍：TCP 记录通常是 16KB，比 DTLS 的 1.4KB 大一个数量级；但实测
ocserv 下发的记录普遍只有 ~1KB，所以读方向的攒批是主要收益。写方向受“记录 = 一个
CSTP 帧”的限制只能攒 ioctl、不能攒记录，收益主要来自把每批的描述符提交次数从
“每包一次”降到“每 12~16 包一次”。

## GnuTLS 后端

GnuTLS 走的是与 OpenSSL **相同的自管记录层**，不是注册 AEAD 后端：

1. `gnutls/patches/100-zxsec-key-hook.patch` 在 `_gnutls_set_keys()` 末尾调用弱符号
   `oc_zxsec_gnutls_on_keys()`，把 TLS1.2/DTLS1.2 AES-GCM 的最终密钥、4 字节 salt、
   epoch 交给 openconnect；另外导出 `oc_zxsec_gnutls_get_seq()` 供握手后对齐写序号。
2. `gnutls/patches/110-zxsec-tls13-keyhook.patch` 在 `_tls13_set_keys()` 末尾调用
   弱符号 `oc_zxsec_gnutls13_on_keys()`，只在 `stage == STAGE_APP`（application
   traffic key）且 AES-GCM 时把 key + 12B static IV 交给 openconnect——TLS1.3 的
   CSTP 接管靠它。KeyUpdate（`STAGE_UPD_*`）走 `_tls13_update_keys()`，不会触发钩子。
3. `openconnect/patches/140-gnutls-record-layer.patch` 在 `gnutls.c` 的 HTTP/CSTP 与
   `gnutls-dtls.c` 的 DTLS 握手完成点接管，读写全部转给同一套 `zxsec-glue.c`。
4. `zxsec-glue.c` 用 `OPENCONNECT_OPENSSL` / `OPENCONNECT_GNUTLS` 条件编译区分
   会话对象和 gate 检查；`zxsec-record.c` 的 nonce/AAD/批量提交对两个后端完全一致。
   openconnect 链接时加 `-Wl,--export-dynamic`，让动态 `libgnutls.so` 能解析到
   可执行文件里的弱符号钩子。

关键点：GnuTLS 的握手记录数量不固定，`Finished` 之后的写序号不是固定的 1。
bind 时调用 `oc_zxsec_gnutls_get_seq()` 读取当前 `sequence_number`，避免第一条
application_data 记录因 nonce/AAD 里的 seq 不匹配被丢弃。

依赖由 `libgnutls` 自己拉起（nettle/gmp/libtasn1/p11-kit），包显式写 `+libgnutls
+libtasn1`。`gnutls/` 是上游 `libs/gnutls` 包（3.8.10）加一个本项目补丁。

**交叉编译验证**：GnuTLS 3.8.10（带 100 号补丁）与 openconnect 9.12（全部 6 个补丁）
用 SDK 的 aarch64/musl 工具链完整编译通过；`libgnutls.a` 中存在弱符号
`oc_zxsec_gnutls_on_keys` 与 `oc_zxsec_gnutls_get_seq`，产物 `openconnect` 中
`zxsec_*` 与两个钩子都是 `T` 全局符号，解释器为 `/lib/ld-musl-aarch64.so.1`。
`TARGET_LDFLAGS += -Wl,--export-dynamic` 保证动态 `libgnutls.so` 能解析到主程序的钩子。
同一套源码切到 OpenSSL 后端也重新编译通过，产物只含 `oc_zxsec_on_keys`，不含 GnuTLS 钩子。

**设备实测（SG350H / GnuTLS 3.8.10 / 30 Mbps 定速）**：同一个二进制用 `ZXSEC_DISABLE=1` 做基线。

| 场景 | 原生 GnuTLS（oc 核） | GnuTLS + ZXSEC（oc 核） | 降幅 | NPU `pd1_hw_fifo.enq` |
|---|---:|---:|---:|---:|
| CSTP/TCP 下行 | 0.297 | 0.145 | **-51%** | +68063（2723/s） |
| CSTP/TCP 上行 | 0.339 | 0.196 | **-42%** | +99302（3970/s） |
| DTLS 下行 | 0.293 | 0.150 | **-49%** | +70919（2836/s） |
| DTLS 上行 | 0.339 | 0.210 | **-38%** | +120100（4802/s） |

总 CPU（双核合计）也从 0.33–0.44 核降到 0.18–0.29 核；四组吞吐均稳定在 29.7–30.0 Mbps。DTLS 满速 `wget` 另测到 12.12 MB/s（加速）对 7.33 MB/s（原生）；FTP 式满速波动较大，以定速 A/B 为准。

## 验证

编译产物里应能看到钩子：

```sh
readelf -sW openconnect | grep -c zxsec_    # 约 46
```

设备上运行时：

```sh
grep -E "batch record layer ENABLED|Established DTLS" /tmp/oc.log
grep pd1_hw_fifo /sys/kernel/debug/zx279133-ipsec/stats   # enq 随流量增长
```

DTLS 与 CSTP 各有一行启用日志，跑 `--no-dtls` 时应只看到 CSTP 那行：

```
ZXSEC: DTLS batch record layer ENABLED (AES-128-GCM)
ZXSEC: CSTP batch record layer ENABLED (AES-128-GCM)
```

协商出 TLS1.3 时 CSTP 那行显示 `TLS1.3-AES-128-GCM` / `TLS1.3-AES-256-GCM`
（OpenSSL 后端为 `TLS_AES_128_GCM_SHA256` 等套件名）。

OpenSSL 后端括号里显示的是 `SSL_CIPHER_get_name()`（例如 `ECDHE-RSA-AES128-GCM-SHA256`），GnuTLS 后端显示 `AES-128-GCM` / `AES-256-GCM`。

回退到原生软件加密（同一个二进制）：

```sh
ZXSEC_DISABLE=1 openconnect ...
```

设置后 CSTP/DTLS 都不会打印 `batch record layer ENABLED`，`pd1_hw_fifo.enq` 不增长；这条已实机确认。

## 已知限制

- ZXSEC 批量记录层在 **OpenSSL 与 GnuTLS 两个后端**都生效；GnuTLS 分支依赖本仓库打了密钥钩子的 `libgnutls`。
- DTLS 只接管 **DTLS1.2 的 AES-GCM**；CSTP 接管 **TLS1.2 与 TLS1.3 的 AES-GCM**（TLS1.3 见下节）。AES-CBC 套件仍走原生 TLS 库。
- TLS1.3 特有限制：nonce 是 XOR 派生、AAD 只有记录头、真实类型在密文内部，这些已由记录层的 1.3 分支处理；但 **KeyUpdate / post-handshake auth 不支持**——读方向解出 inner handshake 记录（0x16）会按连接错误断线重连，ocserv 默认不会主动发 KeyUpdate，长连接下基本不触发。
- CSTP 写方向受服务端限制：一条 TLS 记录只能装一个 CSTP 帧，所以批量体现为“多条记录
  一次 `SUBMIT_BATCH`”，无法像 DTLS 那样把多包并成一条大记录；上行每帧仍是一条 ~1.4KB
  的记录，比 DOWN 方向的 ~1KB 记录条数更多，绝对 CPU 也略高。
- 不支持 TLS 重协商：`HelloRequest` 之类的握手记录进不了记录层，遇到会按连接错误处理并重连（ocserv 默认不主动 renegotiate）。
- 驱动 `max_batch=16`，单批上限固定；更大的记录（MTU）比更多批次更有效。
- 依赖固件自带 `zx279133` 驱动与 `/dev/zx279133-sec`；没有该设备的固件不要选这个包。

## 升级版本时

版本是钉死的（补丁针对具体源码生成），升级 = 换源码 + 重放补丁 + 重新验证：

1. 先分清两种「更新」：只改本项目逻辑 → 动对应包的 `PKG_RELEASE`，不动 `PKG_VERSION`；
   升级上游源码 → 走完整流程。
2. 换官方基线（openssl 取 `openwrt/openwrt` 的 `package/libs/openssl`，另两个取
   `openwrt/packages` 的 `net/openconnect`、`libs/gnutls`），整目录替换后先提交为
   「官方基线」commit；
3. 改 `PKG_VERSION` / `PKG_HASH`，同步 `setup-feed.sh` 里的版本检查和 README 的版本描述；
4. 按新源码重放 **10 个本项目补丁**（openssl 160/170，gnutls 100/110，openconnect
   100–150）：`patch -p1 --dry-run` 逐个试打，失败 hunk 手工对齐后重新 `diff -u`。
   重点锚点：`Makefile.in` 的 `am_libopenconnect_la_OBJECTS` 与
   `libopenconnect_la-dtls.lo: dtls.c`、150 号在 `openssl.c: openconnect_openssl_connect()`
   的接管点、160 号在 `ssl/t1_enc.c: tls1_change_cipher_state()` 末尾、
   170 号在 `ssl/tls13_enc.c: tls13_change_cipher_state()` 的
   `ssl_set_new_record_layer()` 前、100/110 号在 `lib/constate.c` 的
   `_gnutls_set_keys()` / `_tls13_set_keys()` 末尾；
5. 只改 `Makefile.in`，绝不能同时改 `Makefile.am`（会触发 automake，SDK 里没有）；
6. 双后端编译 + 符号验证（`readelf -sW openconnect | grep -c zxsec_`）+ 实机
   A/B（`ZXSEC_DISABLE=1` 基线、30Mbps 定速），全部通过后再提交「我们的改动」commit；
   由于重写历史，推送用 `git push --force-with-lease`。
