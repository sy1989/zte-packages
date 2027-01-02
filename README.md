# zte-packages

ZTE SG350H（ZX279133）安全引擎（ZXSEC）相关的 OpenWrt 软件包，按 feed 的方式组织，都在仓库根目录：

| 目录 | 包 | 说明 |
|---|---|---|
| `openconnect/` | `openconnect` | OpenConnect 9.12，DTLS 与 CSTP(TCP) 数据面可选由自管记录层接管，通过 `/dev/zx279133-sec` 的 `SUBMIT_BATCH` 批量加解密（上限 64 条/次，实际每批 n 由 socket 积压量决定），线上格式不变。多线程数据面（tun 写线程 + DTLS TX/RX 线程、4 核默认绑核与 IRQ 跟随）。CSTP 同时支持 TLS1.2 与 TLS1.3（AES-GCM），DTLS 走 DTLS1.2。 |
| `gnutls/` | `libgnutls` | GnuTLS 3.8.10，带 `_gnutls_set_keys()`（TLS1.2/DTLS1.2）与 `_tls13_set_keys()`（TLS1.3）两个密钥钩子和记录序号导出补丁；openconnect 的 GnuTLS 后端靠它把 DTLS/CSTP 记录交给 ZXSEC。 |
| `luci-app-openconnect/` | `luci-app-openconnect` | 可选 UI。提供状态页（连接状态、ZXSEC 硬件遥测、日志）和 `luci.openconnect` 这个 rpcd 后端（status / logs / action / 证书读写），以及每接口多服务器切换与端口/用户组等附加属性（存 `/etc/config/openconnect-ui`，安装后不自动创建接口，用法见该目录 `README.md`）。**netifd 协议配置界面来自官方 `luci-proto-openconnect`**，本包不再自带 `protocol/openconnect.js`——两者曾各带一份同名文件，apk 不允许两个包拥有同一路径，安装直接失败。 |
| `easycwmp/` | `easycwmp` | TR-069 (CWMP) 客户端 1.8.6，默认 TR-098 数据模型、Connection Request 默认端口 58000（对齐中兴原厂）；源码从官方 tarball 下载。init 脚本经 `files/` 覆盖，让 easycwmpd 以专用 UID 3000 运行，供进程级网络隔离。 |
| `luci-app-easycwmp/` | `luci-app-easycwmp` | LuCI 页面「服务 → EasyCwmp (TR-069)」：ACS 地址/账号、周期上报、设备信息、服务状态与启停；依赖 `easycwmp`。 |
| `libmicroxml/` | `libmicroxml` | easycwmp 依赖的小型 XML 库（pivasoftware/microxml，锁 2015-03-18 commit）。官方 `libmicroxml.tar.gz` feed 已下线，本包从 GitHub 定点拉取补上。 |
| `luci-app-zte-tr069/` | `luci-app-zte-tr069` | TR069 专用管理通道（进程级隔离）：建 VLAN 子接口 + 独立路由表，`ip rule uidrange` 把 easycwmpd 的全部流量锁进 VLAN；ACS 域名用 TR069 DNS 解析成 IP 后写回，零 DNS 查询、不碰 dnsmasq。内置含原厂默认账号密码的运营商/省份预设表。LuCI「网络 → TR069 管理通道」。 |
| `zte-iptv-epg-jiangsu/` | `zte-iptv-epg-jiangsu` | 江苏电信 IPTV 扩展：复用路由器现有的 ITV IPoE 会话（`br-iptv` / `pon.<vlan>`），在路由器上复现机顶盒 Portal 认证链（`CTCGetAuthInfo` + 3DES → `/uploadAuthInfo` → `getServiceList` → `frameset_builder` → `prevue_list`），生成官方频道 `playlist.m3u` 与 XMLTV 节目单（内置 GBK→UTF-8 解码），供 `zte-iptv-msd` 的 4022 端口分发及 mpegts.js 网页播放。与提供同名 `/usr/libexec/zte-iptv-playlist*` 路径的其它 IPTV EPG 扩展包互斥（`CONFLICTS`）。 |

> openconnect 的 `DEPENDS` 里有 `+vpnc-scripts`（提供 `/lib/netifd/vpnc-script`），这个包来自官方 packages feed，本仓库不收录。
>
> **本仓库不再收录 openssl。** 早期版本曾整目录替换 core 包 `package/libs/openssl`（3.5.7 + 160/170 号 key hook），代价是把整个固件的 `libopenssl` 钉在旧版本——`wpad-openssl` 强制依赖它，`curl` / `python3` / `libustream` 都跟着走。现在 `libopenssl` 回到主树，版本随 OpenWrt 上游走。带 key hook 的 OpenSSL 后端完整保留在 `snapshot/openssl-backend` 分支（含 tag `snapshot-openssl-backend`）。
>
> 版本是**故意钉死**的：补丁都针对 openconnect 9.12 / gnutls 3.8.10 生成；GnuTLS 路径已完成交叉编译和实机 A/B 验证。升级版本需要重新生成补丁（见文末）。
>
> 仓库历史按两段组织：**第一个 commit 是上游包的原始文件**（openconnect 9.21 / gnutls 3.8.10），**第二个 commit 才是本项目的改动**（版本钉到 9.12、openconnect 的 ZXSEC 补丁与新增源码、后端选择）。看 `git diff HEAD~1` 就是全部 delta。

## 目录结构

```
openconnect/
├── Makefile
├── Config.in              # TLS 后端选择（默认 GnuTLS；OpenSSL 分支需外部 key hook）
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

luci-app-openconnect/
├── Makefile               # DEPENDS 含 +luci-proto-openconnect（协议 UI 由它提供）
├── htdocs/luci-static/resources/view/openconnect/overview.js   # 状态页 + 快捷配置
└── root/
    ├── etc/config/openconnect-ui          # conffile
    ├── etc/uci-defaults/99-openconnect-defaults
    ├── usr/libexec/rpcd/luci.openconnect   # status / logs / action / 证书读写
    └── usr/share/{luci/menu.d,rpcd/acl.d}/luci-app-openconnect.json
```

八个包目录各自带 `Makefile`，仓库根目录不需要额外 Makefile（OpenWrt feed 只要求包目录里有 Makefile，扫描深度 5 层）。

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
6. **厂商私有参数（发送 / 接收 / 实时取值）**：按烽火 HG5582A 江苏电信 ITMS 原厂模板与离线解密的配置重建 99 个 `X_CT-COM_*` 私有参数（路径/类型/说明/默认值），目录存于 `/usr/share/zte-tr069/vendor-params.json`。LuCI「厂商私有参数」页按厂商/运营商筛选，逐项勾选**发送**（加入 Inform + 允许 ACS `GetParameterValues` 读取）与**接收**（允许 ACS `SetParameterValues` 写入该行的值），并**逐行选择取值来源**：`manual`（上报手填值）或 `live`（上报系统真实运行数据）。46 条运行态参数标 `live: 1` 并绑定白名单 `source` 键，53 条静态/凭据参数标 `manual` 且全部带默认值（凭据与未绑定项用 `UCI_NULL` 占位）。默认全部关闭，不启用时数据模型里根本不出现这些参数。
   - 实现：easycwmp 的 TR-098 模块 `files/zte-vendor` 读取 `tr069.@vendor_param[]` 逐项注册——`send=1` 标 forcedinform、`recv=1` 标可写并挂 setcmd；getcmd 为 `/usr/sbin/zte-vendor-get <section>`（UID 3000 运行）。
   - **缓存方案**：root 侧 `/usr/sbin/zte-vendor-collect`（由 `/etc/init.d/zte-tr069` 每 60 秒循环、接口 up/down、通道 apply 及 LuCI「刷新实时值」触发）按白名单解析 `source`（UCI 配置 / DHCP 租约 / `ip -6` / `resolv.conf` / PON sysfs 与 `zte-ponctl` / 原厂 `cfg_cmd` / `ethtool` / `ubus` / `/var/run/zte-tr069/{pon,voice,userinfo,iptv,wlan}.json` 运行缓存），写入 0644 的 `/var/run/zte-tr069/vendor-live.json`；取值脚本只读该缓存，缓存缺失或无数据时回退到该段 `value`，不引入二次提权。source 键来自固定 case 白名单，UCI 里不含任何可执行命令。
   - 接收走同一受限 helper 的 `--vendor <路径> <值>` 模式：helper 二次校验该路径已作为 `vendor_param` 段存在、`recv=1` 且 `mode != live`（实时行禁止 ACS 写入），只写该段的 `value`，不创建/删除段、不接任意 UCI 路径、不碰 shell。wrapper 仅对 `X_FH_* / X_CT-COM_* / X_CMCC_* / X_CU_*` 前缀尝试转发，且受每段 `recv` 开关约束，与全局 `auto_apply` 相互独立。
   - **运营商区分与私有参数模板**：每条目录参数标注 `isp`（`all` = 跨运营商通用，`telecom` / `mobile` / `unicom` = 运营商私有命名空间）与 `recommended`（1 = 有实时源、非敏感的推荐上报项）；`presets.json` 每条预设带 `isp_code`（当前 1 条中国电信 + 31 条中国移动省份）。套用预设时自动写 `tr069.main.isp_code` 并把私有参数切换为该运营商推荐模板（电信 27 条 / 移动 19 条 / 联通 19 条，均为 live 非敏感项，覆盖原勾选）；也可在私有参数页单独点「套用所选运营商模板」。数据模型 `files/zte-vendor` 与 helper `--vendor` 双重校验 `isp` 与 `isp_code`：不匹配的段既不注册进 Inform/GetParameterValues，也不接受 ACS 写入，因此切换运营商后不会把 `X_CT-COM_*` / `X_CMCC_UserInfo.*` / `X_CU_UserInfo.*` 发错对象。`isp_code` 留空表示自定义、不做运营商限制。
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

脚本做三件事，可重复执行（幂等）：

1. 在 `feeds.conf` **顶部**写 `src-link zte <仓库路径>`（已存在则改写，不重复追加）。
2. 清掉已装的 `openconnect` / `libgnutls` / `easycwmp` / `luci-app-easycwmp` / `libmicroxml` / `luci-app-zte-tr069` 符号链接及过时的 `tmp/info/.packageinfo-*` 元数据——这步很关键：`scripts/feeds` 的 `install_src()` 见到包已安装（`installed` 标志）会**直接跳过**，不解掉旧链就会继续使用官方 feed 的包。
3. `./scripts/feeds update zte` 后逐条 `./scripts/feeds install -p zte <包名>` 安装上述 6 个包，用 `-p zte` 强制从本仓库选包（官方 `packages` feed 里也有同名的 openconnect / gnutls / easycwmp，不指定就会抢先被选中）。

脚本末尾会打印 PASS/FAIL：验证 `package/feeds/zte/` 下的链接确实指向本仓库、
没有官方同名链接残留、各包的版本钉死、关键补丁都在、默认后端是 GnuTLS，
并附带一段非阻断 Advisory（UAPI 头与 ZWRT 比对、设备在线时的 `zx-sec-ctl` KAT、
OpenSSL 后端未带 key hook 的提示）。
**有任何 FAIL 就不要继续编译**，按提示检查 `feeds.conf` 和链接指向。

可选的 UI 包 `luci-app-openconnect` 不在这 6 个默认安装项里，需要时单独执行
`./scripts/feeds install -p zte luci-app-openconnect`（依赖官方 `luci-proto-openconnect`）。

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
# 可选 UI：
./scripts/feeds install -p zte luci-app-openconnect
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
| `OpenSSL + ZXSEC record layer` | 同样的批量记录层，但需要 libssl 里的 160/170 号 key hook。本仓库已不提供该 libssl，**选它仍能编译运行，只是记录层不激活**（`ZXSEC: keys not captured by keyhook`），CSTP/DTLS 走原生 OpenSSL。要真正启用见 `snapshot/openssl-backend` 分支。 |

后端选择仍是同一个包的两个构建分支，切换会触发重新编译（`PKG_CONFIG_DEPENDS`），但**不会**自动清 build_dir，切换后建议 `make package/openconnect/clean` 一次。

### 3. 编译

```sh
make package/openconnect/compile V=s
make package/easycwmp/compile V=s
make package/luci-app-easycwmp/compile V=s
```

`libgnutls` 会作为依赖自动编。`libopenssl` 用主树那份即可，不需要为本仓库单独处理。

### 4. 确认没拉错包

接入后、编译前先看链接指向（脚本已经自动验过，手工接入时自己核对）：

```sh
readlink -f package/feeds/zte/openconnect   # 应指向 <仓库>/openconnect
readlink -f package/feeds/zte/gnutls        # 应指向 <仓库>/gnutls
readlink -f package/feeds/zte/easycwmp      # 应指向 <仓库>/easycwmp
readlink -f package/feeds/zte/luci-app-easycwmp  # 应指向 <仓库>/luci-app-easycwmp
ls  package/feeds/packages/openconnect      # 应不存在（报错才对）
ls  package/feeds/packages/easycwmp         # 应不存在（报错才对）
grep PKG_VERSION package/feeds/zte/openconnect/Makefile   # :=9.12
grep PKG_VERSION package/feeds/zte/gnutls/Makefile        # :=3.8.10
grep PKG_VERSION package/libs/openssl/Makefile            # 应为主树版本，不再是 3.5.7
grep PKG_VERSION package/feeds/zte/luci-app-easycwmp/Makefile  # :=1.0.0
```

编译后从日志确认用的是我们的源码和补丁：

```sh
grep -E 'openconnect-9\.12|gnutls-3\.8\.10' build_dir/.../config.log
# 编译输出里应能看到 100-add-zxsec-dtls-flag / 140-gnutls-record-layer 等 patch 被应用
```

运行时看握手日志（任一后端启用即说明 keyhook + 记录层都生效）：

```
ZXSEC: CSTP batch record layer ENABLED (AES-128-GCM)
ZXSEC: DTLS batch record layer ENABLED (AES-128-GCM)
```

若只看到 `keys not captured by keyhook ... batching disabled`，说明库不是本仓库打了钩子的版本（混用了 stock `libssl`/`libgnutls`），此时会安全回退原生数据面——回到第 1 步用脚本重新接入。

### 5. UAPI 头来源（与 ZWRT 同步）

`openconnect/src/zx279133_sec.h` 是从 ZWRT 的
`package/zte/zx-sec-ctl/src/zx279133_sec.h` **原样复制**的正式 UAPI 头；
`openconnect/src/zxsec_uapi.h` 是把历史名称映射到正式名称的兼容 shim，
只补 `zx-sec-ctl` 头漏掉的 `SUBMIT_ONE`（0x06）、`QUERY_CAPS`（0x07，老内核
返回 `-ENOTTY` 的回退定义）与 `ARENA_OPS` 标志，不重新定义结构体布局。

`setup-feed.sh` 末尾会做一次 **非阻断** 比对：SDK 里有 ZWRT 源码时若两份头
不一致会打印 `WARN`（不改变原有 PASS/FAIL 结果）；设备上若存在
`/dev/zx279133-sec` 且能找到 `zx-sec-ctl`，会顺手打印 `info` / `selftest`。
同步方法：从 ZWRT 重新复制 `zx279133_sec.h` 覆盖本仓库同名文件即可。

### 6. ARENA_OPS（免拷贝提交）

批量提交默认使用 ZWRT 内核的 `ZX_SEC_BATCH_F_ARENA_OPS`：**ops 数组直接放在
mmap 的 arena 尾部**，ioctl 传 arena 内字节偏移，省掉每次
`copy_from_user` + `copy_to_user`（64 × 64B × 2 ≈ 8 KiB/批）。
不改变 batch 上限（仍为 64）、槽数或 arena 大小，NPU 侧资源占用与普通路径完全相同。
新版 ZWRT 258 的 `cached_arena` 默认 Y，内核在提交前按 payload 区间
`dma_sync_single_for_device`、完成后 `dma_sync_single_for_cpu`，并用
`memcpy(kops, arena_desc)` 从 CPU 映射读 ops，因此 ARENA_OPS 与 cached arena 兼容；
老内核退回 `dma_alloc_wc` 的 WC 映射，同样可用。

布局：ops 数组为 4 KiB（64 × `sizeof(struct zx_sec_op)`），贴 arena 末 4 KiB，
与它重叠的那一个数据槽把 payload 上限让出这部分。1 MiB arena / 64 槽 /
16 KiB 槽步长下，`cap` 为 `12144`（其余槽 `max_data=16240`），只有一批真有
64 条记录时才会用到第 63 槽；MTU 1500 远小于 cap，无实际影响。
ARENA_OPS 回退后该槽自动恢复 `max_data`。

- 若内核/固件不认该 flag（ioctl 返回 `EINVAL`/`EFAULT`），自动回退到普通用户
  指针路径，只回退一次，功能不受影响。
- `ZXREC_ARENA_OPS=0` 可强制关闭（对照测试用）；init 日志里的 `ops_off=...`
  表示已启用，`ops_off=0` 表示走普通路径；`cap=` 是该槽收紧后的 payload 上限。
- `ZXREC_SUBMIT_ONE=1` 的逐条模式与该 flag 互斥，自动走普通路径。

### 7. 收包批量、多线程与栈占用

- DTLS `recvmmsg` 单次数据报数按 arena 槽数 / 2 自动放大，上限 32
  （`ZX_RX_DGRAM` 可手动下调，默认起点 16；槽数不足 `2 × 16` 时退回普通
  `rxbuf` 拷贝路径）。一批展开超过批上限时，未解完的数据报留到下一轮，不会丢包。
- 重负载攒批：连续密集到达时，RX 最多再等 `ZX_RX_COALESCE_US`（默认 150 µs，
  0 关闭）把后续数据报并进同一批；DTLS TX 最多等 `ZX_TX_COALESCE_US`（默认
  150 µs）把稀疏上行 ACK 并入同一批，批内多条小记录进一步合并进单个 UDP
  数据报（RFC 6347 允许，`ZX_TX_DGRAM_MERGE=0` 可关），把逐 ACK 的
  `sendmmsg`/skb 开销压到一次发送。空闲/低负载不等待，不增加交互延迟。
- 多线程数据面（默认开启）：tun 写线程把每包约 15 µs 的内核注入开销与主循环的
  `recvmmsg`/解密/`sendmmsg` 并行；DTLS TX 线程与 RX 线程各用独立 `zxsec_rl`。
  RX 默认直投模式（`ZX_RX_DIRECT=1`）把解密明文装进 pkt 直接投给 tunwriter，
  省掉 RX 环拷贝与唤醒管道；pkt 池按尺寸分档复用，CSTP 也有收包高水位背压防 OOM。
  >2 核默认开启 TX/RX 线程，4 核默认绑核 main=0 / txcrypt=1 / rxcrypt=2 /
  tunwriter=3，SEC 完成中断跟随 rxcrypt、网卡 IRQ 跟随 txcrypt；2 核默认不绑核。
  可用 `ZX_AFFINITY=0`、`ZX_TUN_WRITER=0`、`ZX_TX_THREAD=0`、`ZX_RX_THREAD=0`、
  `ZX_SEC_IRQ_FOLLOW=0`、`ZX_NET_IRQ_FOLLOW=0` 及各 `*_CPU` 环境变量逐项 A/B。
- DTLS 批量封包的 27KB 输出缓冲从栈移到堆（`g_zx.tx_outbuf`，初始化时
  一次分配），降低主循环栈压力。
- 单 op 的 `max_data` 按驱动 `max_op_len`（65280）clamp，并在 64 槽布局下
  受槽步长约束为 16240，避免边界长度的报文被驱动拒绝。
- 单包写（DPD/keepalive）的 1700B 栈缓冲改为复用 `g_zx.tx_outbuf`；
  单包写与批量写都在主循环串行调用，不会重入。

### 8. NPU 忙退避与批量完整性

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

## 江苏电信 IPTV（zte-iptv-epg-jiangsu）

把江苏电信（实测盐城）ITV 机顶盒的 Portal 认证与 EPG 搬到路由器上，输出与 `zte-iptv-msd` 对接的播放列表和节目单：

```
zte-iptv-epg-jiangsu/
├── Makefile                             # 与其它 IPTV EPG 包互斥；装脚本、ucode、播放器、GBK 表
└── files/
    ├── zte-iptv-playlist                # 守护/刷新/清理脚本（flock；refresh|daemon|cleanup|status|last-error）
    ├── zte-iptv-playlist.uc             # Portal 认证 + 频道表 + EPG（curl + openssl-util，无 Python）
    ├── 90-zte-iptv-epg-jiangsu          # uci-defaults：设置默认认证服务器与 EPG 选项
    ├── gbk2uni.bin                      # GBK→Unicode 表（47.9 KB，musl iconv 没有 GBK）
    ├── extra-channels.txt               # 补充频道表（Portal 没下发的 4K SDR/HDR，见下）
    ├── channel-order.txt                # 频道排序与分组表（参照盐城电信ITV.m3u8，见下）
    ├── player.html / mpegts.min.js / mpegts.LICENSE
```

**它是「透传」而不自己拨号。** 这里说的 IPTV 透传是指：路由器不参与 IPTV 业务本身——光猫把 ITV VLAN（如 `pon.43`，组播 VLAN 40）透传给机顶盒（`lan2`），由机顶盒用自己的 MAC 发 IPoE、拿地址和组播权限，路由器只做二层桥接或由 `zte_iptv_wan` 旁路拿到 ITV 内网地址。本包只使用已存在的 ITV IPoE 内网地址（`--interface` 指定 `br-iptv` / `pon.<vlan>`）去访问 Portal，**不会**建立第二个 IPoE 会话，也不改动默认路由（主表默认路由仍走普通 WAN；ITV 侧由 `ip rule` + 独立路由表分流）。这与 `ipoe_route`（路由+NAT）、`omcproxy`、MSD 组播转单播、`bridge_router_ipoe=1` 等模式是不同层面的方案。

Portal 认证链（`zte-iptv-playlist.uc`）：

1. `GET http://itv.jsinfo.net:8298/auth?UserID=<账号>&Action=Login&Mode=MENU` 取 `CTCGetAuthInfo(...)`；
2. `Authenticator` = `3DES-EDE-ECB( RAND$AuthInfo$UserID$STBID$ITV_IP$MAC$$CTC )`（key = 密码右补 `0` 到 24 字节，输出大写 hex）；
3. `POST /uploadAuthInfo`（`AccessMethod=dhcp`）拿 `UserToken` / `EPGDomain` / `UserGroupNMB`；
4. `getServiceList` → EPG `index.jsp` → 负载均衡页（下发 `JSESSIONID` + `X-Frame-SessionID`）→ `funcportalauth.jsp` → `frameset_judger.jsp` → `frameset_builder.jsp`，解析 212 个频道（`ChannelID` / `ChannelName` / `ChannelURL=igmp://...` / `mixNo`）；
5. `prevue_list.jsp?channelcode=<ChannelID>&dateindex=<-1..8>` 拉节目单，响应是 **GBK**，用内置 `gbk2uni.bin` 解码后写 XMLTV `<tv>`（`dateindex` -1 为明天、0 为今天、1..8 为昨天到 8 天前；程序抓 `-1..(playlist_epg_days-1)`，默认 3 即明天 + 今天 + 昨天 + 前天，共 4 天；实测 `-1` 返回 `isFuture=1` 的明天节目，`-2` 及以下为空，服务器只提供明天 1 天未来节目单）。

M3U 里频道地址写的是 `http://<路由器 LAN IP>:<msd 端口>/rtp/<组播地址:端口>`，由 `zte-iptv-msd` 4022 转为 HTTP 流；EPG 写到 `/var/run/zte-iptv-msd/epg_jiangsu.xml`，`/www/epg_jiangsu.xml` 软链向它，M3U 头 `x-tvg-url` 指向该地址。守护进程只在 `zte_msd.main.playlist_enabled=1` 时被 `/etc/init.d/zte-iptv-msd` 拉起，EPG 只在从未成功、距上次成功超过 `playlist_epg_interval` 秒或文件丢失时重拉（1 天节目实测约 2~4 分钟；通道表与 M3U 本身约 2 秒）。

**4K 频道节目单借用**：2027-01-01 实测江苏 EPG 服务器对除江苏卫视外的 4K HDR/SDR 频道（东方/北京/浙江/四川/湖南/山东/广东/深圳，含 `北京卫视4K`）自身查询一律返回空，`prevue_list.jsp` 拿不到节目。ucode 里用 `EPG_BORROW_NAMES` 把这些频道映射到同台有节目单的 HD 频道（如 `东方卫视4KHDR` → `东方卫视HD`），`fetch_epg` 先查自身，0 条时改用 HD 频道的 `channelcode`/`mixNo` 再查，但节目仍写在 4K 频道自己的 XMLTV id 下。这样 Kodi 等播放器的 4K 频道就有节目单，回看菜单（依赖 EPG 节目）也能点出节目；江苏卫视4KHDR/4KSDR 自身有节目单，不走借用。修复后 EPG 从 147 频道/15595 条变为 163 频道/17536 条。

**补充频道（`extra-channels.txt`）**：盐城账号的 Portal 频道表（212 个）里 4K 专区只有 CCTV16 / 江苏 / 北京 / 广东 / 深圳 / 浙江 / 四川 / 湖南 / 东方 / 山东，缺天津、江西、贵州、辽宁、重庆这 5 个省的 4K SDR/HDR，以及 `4K跨年直播1`；这些组播频道在现网实测可正常播放。因此包内附带一份 `extra-channels.txt`（安装到 `/usr/share/zte-iptv-msd/`，格式 `频道号|频道名|组播地址:端口|EPG/回看来源`），生成 `playlist.m3u` 时追加到 Portal 频道之后（共 223 个频道），组播地址与 Portal 列表重复的自动跳过，不参与 Portal 认证与 EPG 拉取（没有 ChannelID）。第 4 列填 Portal 已有频道的 ID 或频道名（内置文件填的是 `天津卫视HD` 这类 HD 频道），生成 M3U 时把该频道的 `tvg-id` 和回看 ID 借给补充频道，从而显示同台 SDR/HD 版本的节目单、且回看可播（回看内容为 HD 版）；`4K跨年直播1` 留空，无节目单/回看。要增删频道：把 `extra-channels.txt` 复制到 `/etc/zte-iptv-msd/extra-channels.txt` 再改，该文件存在时以它为准（替代内置文件）；`playlist_extra_enabled=0` 可整体关闭补充。

**频道排序与分组（`channel-order.txt`）**：包内附带一份按盐城电信 ITV 参考列表（`盐城电信ITV.m3u8`）顺序和分组整理的 `channel-order.txt`（安装到 `/usr/share/zte-iptv-msd/`，每行 `组播地址:端口|分组名`，`#` 后是频道名注释）：央视 → 4K专区HDR（14 个 4KHDR 台）→ 4K专区SDR（`江苏IPTV4KSDR` + 各台与 4KHDR 同名的 14 个 4KSDR + `4K跨年直播1/2`，共 17 个，重复的 4KSDR 不再单独放在末尾）→ 卫视（20 个纯 HD 台）→ 江苏本地 → 盐城本地 → 无锡本地 → 上海频道 → 特色 → 限免 → 数字付费 → 广播电台 → 低版本HD（与 4K 专区同台的 14 个 HD 及备播源）。生成 `playlist.m3u` 时，表内列出的频道按该顺序排在前面（同地址多条目如 `开机直播专用` 与 CCTV1 共用码流时只排第一个，其余留到末尾），`group-title` 用表里的分组名（Kodi PVR 会据此显示多个频道组），未列出的 Portal 频道保持原顺序排在后面且 `group-title="IPTV"`；排序生效时 `tvg-chno` 会按新顺序从 1 重新连续编号，保证 Kodi 等按频道号排序的播放器也按参考列表顺序显示。要自定义：把 `channel-order.txt` 复制到 `/etc/zte-iptv-msd/channel-order.txt` 再改（分组名可留空，留空则该频道回落 `IPTV` 组），该文件存在时以它为准（替代内置文件）；`playlist_order_enabled=0` 可关闭排序与分组（恢复 Portal 原顺序、原频道号、统一 `IPTV` 组）。参考列表里但 Portal 未下发的 11 个频道（4 个低版本备播源 `CCTV-1 综合 #1`/`CCTV-5 体育 #2`/`CCTV-13 新闻 #1`/`江苏卫视 #1` + 7 个常州/无锡/金坛/第一财经本地台）不影响排序，等它们通过 `extra-channels.txt` 加进来后会自动落到对应位置。

**回看（catchup）**：`frameset_builder.jsp` 的每条 `Channel` 配置里带 `ChannelSDP`（`igmp://...|rtsp://180.100.72.210:554/<type>/<contentid>?AuthInfo=...` 时移地址），其中 32 位 `contentid` 同时是回看服务器 `180.96.165.41:6060` 的 ID。生成 M3U 时给每个有 `contentid` 的频道写 `catchup="default" catchup-days="3" catchup-source="http://180.96.165.41:6060/00000002/<contentid>/index.m3u8?Playtype=1&Playseek={utc:YmdHMS}-{utcend:YmdHMS}"`（与 ZWRT 自带 `kodi.m3u` 格式一致，适配 TiviMate/Kodi 等支持 catchup 的播放器；内置网页播放器仍是 mpegts.js 直播，不支持回看）。实测 212 个 Portal 频道里约 180 个有回看内容（广播、限免、多机位、购物等会 404，属回看服务器本身未收录）；没有任何回看的 2 个 contentid（广东/深圳 4KHDR，6060 全时段 404 且 RTSP 时移也 562 超时）写在 ucode 的 `NO_CATCHUP_IDS` 里不输出 `catchup-source`——Kodi 若开了「回放 → 把 EPG 节目当直播播放（时移）」，直播会全部改走回看地址，这些 404 频道就会一打开就退出，去掉后直播自动回落到组播直连。7 个 4KHDR 台（四川/东方/北京/山东/江苏/浙江/湖南）的 6060 回看同样 404，但它们的时移 RTSP 路径带 `Playseek` 可直接回看（见下）。LAN 客户端到 `180.96.x` / `180.100.x` 已有 `ip rule 150 to 180.96.0.0/12 lookup 108` 走 ITV 路由，可直接访问回看地址（源地址经路由 NAT 为 `zte_iptv_wan` 的 ITV 地址）。

**Kodi 拖动回看进度条崩溃（`inputstream.ffmpegdirect` 的 catchup seek）**：在商店版 Kodi 21.2 + `inputstream.ffmpegdirect` 21.3.8、官方桌面版 Kodi 21.3 + 同一 addon 上都复现：回看频道走 IPTV Simple 的 `catchup="default"` 时，IPTV Simple 把回看交给 ffmpegdirect 的 `stream_mode=catchup`，拖动进度条触发 `FFmpegCatchupStream::SeekCatchupStream` → `OpenWithFFmpeg` 重新打开流，进程在 `inputstream.ffmpegdirect.dll` 内以 `0xc0000005`（偏移 0xcf2b4d）崩溃退出（事件查看器 Application Error 1000，日志停在 `Seek to catchup` / `OpenWithFFmpeg - IO handled by FFmpeg's AVFormat` 之后）。网上同类反馈：`xbmc/inputstream.ffmpegdirect#367`（timeshift 后退崩溃）、`#385`（webOS 上 catchup seek 在 GetUpdatedCatchupUrl 之后 SIGABRT，Windows 正常）、论坛 tid=379027 / 366603（catchup seek 后冻结/跳回直播/卡死），未见 Windows 完全相同的崩溃，但都是 ffmpegdirect catchup seek 这条路径。**规避（2027-01-01，VOD 模式）**：HTTP 6060 回看本身就是带 `#EXT-X-ENDLIST` 的普通 VOD HLS，M3U 写 `catchup="vod"`，IPTV Simple 自己把 `catchup-source` 模板展开成完整 URL、不带任何 `stream_mode=catchup` 属性，再配 `#KODIPROP:inputstream=inputstream.ffmpegdirect` + `#KODIPROP:inputstream.ffmpegdirect.manifest_type=hls` 固定用 ffmpegdirect 的普通 `FFmpegStream`（不是 `FFmpegCatchupStream`）播放；拖动进度条走 `FFmpegStream::SeekTime` → `av_seek_frame`，不再经过会崩的 reopen 逻辑。7 个走 RTSP 回看的 4KHDR 频道没有 VOD 播放列表可 seek，保持 `catchup="default"` + `#KODIPROP:inputstream=inputstream.ffmpeg`（Kodi 内置 ffmpeg 直连 `rtsp://`）。Kodi 侧对应设置：`useInputstreamAdaptiveforHls=false`、`catchupPlayEpgAsLive=false`、`catchupCorrection=8`，并把 `catchupWatchEpgBeginBufferMins` / `catchupWatchEpgEndBufferMins` 设为 0（VOD 模式下这两个缓冲会用 `{utc}` 把 Playseek 起点提前、终点推后）。注意 6060 前置机每次请求新建会话并 302 到**随机存储节点**，浅归档节点（`180.100.58.x`）只保留最近数小时录制，取旧时段约一半概率 404（2027-01-02 实测：浙江 4KSDR 12-31 晚窗口落 `58.76/.77` 必 404、落 `43.134/.135` 必 200，会话本身跨节点通用，纯属落点差异）；拖动回看进度条会重新填充 `Playseek` 新建会话，最容易触发。**修复**：`CATCHUP_BASE` 直连深归档节点 `http://180.100.43.135:6610/00000002/`（该节点覆盖全部频道全时段、自建 `IASHttpSessionId` 会话），若该节点失效改回前置机 `http://180.96.165.41:6060/00000002/`。

**4K HDR 的 RTSP 回看**：上述 7 个 4KHDR 台写在 ucode 的 `RTSP_CATCHUP_IDS` 里，生成 M3U 时改写成 `catchup-source="rtsp://180.100.72.210:554/00000001/<videoid>?Playseek={utc:YmdHMS}-{utcend:YmdHMS}"`（`videoid` 即 `ChannelSDP` 里的 32 位 id，与 HTTP 回看同一个 id，只是路径类型为 `00000001`）。2027-01-01 实测：去掉 `AuthInfo`/`usercode`/`stbid` 等参数只留 `Playseek` 即可免鉴权回看，返回 HEVC 3840×2160，时间窗生效（30 分钟窗口 `duration=1800`，不同 `Playseek` 返回对应时段，未来时间 562 失败）；**RTSP 只通 UDP，TCP 不通**，播放器需能选 UDP 传输（如 ffmpeg/Kodi 的 `rtsp_transport=udp`），否则会连接超时。Kodi PVR IPTV Simple 的回放修正仍需设 `8.0` 小时（`{utc}` 为 UTC）。实测 `Playseek` 与 HTTP 6060 一样按 **UTC** 解释（`Playseek=20261231040000` 抽到的是北京时间 12:00 的节目，不是凌晨 4 点）。RTSP 回看是 **1x 实时推送**（不能像 HTTP HLS 那样多线程加速），同一账号同一时刻只容忍一个 TSTV 回看会话：同时开两路时后开的一路约 2 秒内就报 `Invalid data` 断开，所以不能用并发来加快导出。

**4K 频道回看情况（2027-01-01 实测）**：原生 4K 频道的回看是真 4K（CCTV4K / CCTV16 4KSDR / `4K` / 江苏卫视4KSDR 等回看片段为 HEVC 3840×2160）；9 个 4KHDR 台里 7 个（四川/东方/北京/山东/江苏/浙江/湖南）6060 HTTP 回看全时段 404，但可用 RTSP `Playseek` 回看并返回 4K HEVC（见上段）；广东/深圳 4KHDR 的 HTTP 与 RTSP 都无回看；浙江/湖南 4KSDR 等个别节目 404 属回看服务器漏收录，其余时段可回看；`4K跨年直播2` 的回看是标清（720×576）；补充的 5 省 4KHDR/4KSDR（天津/江西/贵州/辽宁/重庆）借的是对应 HD 频道的 `catchup-source`，回看实际为 1080p H.264 高清源，不是 4K 画面。

**OTT Navigator 专用播放列表（`playlist-ott.m3u`）**：6060 节点只接受 UTC `YmdHMS` 格式的 `Playseek`——unix epoch 返回 400、本地时间返回空/404 子列表（2027-01-01 实测）。OTT Navigator 不解析 IPTV Simple 的 `{utc:YmdHMS}` 格式说明、回落成 `{utc}` epoch，所以直接用 `playlist.m3u` 回看会报 400。因此生成时额外输出一份 OTT 变体：`catchup="default"`（OTT 的类型表里没有 `vod`，`default` = 按 `catchup-source` 原样填变量）+ OTT 1.7.4 的日期部件偏移模板 `${start-year:-8h}${start-mon:-8h}${start-day:-8h}${start-hour:-8h}${start-min:-8h}${start-sec:-8h}-${end-year:-8h}...`（设备时区 CST − 8h = UTC，需要 OTT ≥ 1.7.4），且不带 `#KODIPROP` 行。该文件经 `/www/playlist-ott.m3u` 软链接由 uhttpd 分发（msd 的 `/playlist.m3u` 是硬编码白名单，不服务其它文件名），播放器里填 `http://<路由器IP>/playlist-ott.m3u`，EPG 仍用 `http://<路由器IP>/epg_jiangsu.xml`。RTSP 回看的 7 个 4KHDR 台在 OTT 里需切 VLC 软解码器才有可能播通（UDP RTSP）。

**IPTVnator / TiviMate 专用播放列表（`playlist-tiv.m3u`）**：IPTVnator（Electron + hls.js，读其开源 `catchup.utils.ts` 验证）既不解析 IPTV Simple 的 `{utc:YmdHMS}` 格式说明（它按**设备本地时区**填充，会得到 CST 串，服务器只认 UTC）、也不认 OTT 的 `${start-year:-8h}`（连占位符模式都不匹配、原样透传）。但它实现了 TiviMate/OTT 风格的**括号模板带时区后缀**：`${(b)yyyyMMddHHmmss|UTC}-${(e)yyyyMMddHHmmss|UTC}` 恰好输出服务器要的 UTC `YmdHMS` 串。TiviMate 用同一套括号语法，此文件通用。RTSP 回看的 7 个 4KHDR 台在 IPTVnator 里无解（hls.js 不支持 rtsp://），TiviMate 可尝试。经 `/www/playlist-tiv.m3u` 软链接由 uhttpd 分发：`http://<路由器IP>/playlist-tiv.m3u`。

配置（`/etc/config/zte_msd` 的 `main` 段；也可在 LuCI「播放列表获取」页填写）：

| 选项 | 说明 |
|---|---|
| `playlist_userid` | IPTV 业务账号（UserID） |
| `playlist_password` | 业务密码（用于 3DES 生成 Authenticator） |
| `playlist_stbid`（或 `playlist_sn`） | 机顶盒 STBID / 序列号 |
| `playlist_mac` | 机顶盒 MAC（冒号分隔 12 位十六进制） |
| `playlist_auth_host` | 认证服务器，默认 `itv.jsinfo.net:8298`（未设置时由 uci-defaults 自动写入） |
| `playlist_itv_iface` | 可选，手动指定 ITV 接口；默认按 `network.zte_iptv_wan.device` → `br-iptv` → `pon.<vlan_id>` 探测有 IPv4 地址的接口 |
| `playlist_enabled` | 1 = 启用拉取守护 |
| `playlist_interval` | 频道表/M3U 刷新间隔秒，默认 3600（1 小时，0 = 仅手动，最小 60）；只做 Portal 认证+频道表，约 2 秒，EPG 另由 `playlist_epg_interval` 控制 |
| `playlist_epg_enabled` | 1 = 同时生成节目单（默认 1） |
| `playlist_extra_enabled` | 1 = 把 `extra-channels.txt` 的补充频道追加进 M3U（默认 1；0 = 只用 Portal 频道表） |
| `playlist_order_enabled` | 1 = 按 `channel-order.txt` 排序、按表内分组写 `group-title` 并重新连续编号（默认 1；0 = Portal 原顺序/原频道号/统一 `IPTV` 组） |
| `playlist_catchup_enabled` | 1 = 给 M3U 的频道写 `catchup-source` 回看地址（默认 1；0 = 不写） |
| `playlist_catchup_days` | `catchup-days` 天数（默认 3，1..30） |
| `playlist_catchup_base` | 可选，回看地址前缀，默认 `http://180.96.165.41:6060/00000002/` |
| `playlist_epg_days` | 节目单天数 1..9（默认 3）；另固定多抓 1 天明天，XMLTV 共 `days+1` 天 |
| `playlist_epg_interval` | 节目单刷新间隔秒（默认 21600 = 6 小时） |

前提：已有可用的 ITV IPoE 会话（`zte_iptv_wan` 在 `br-iptv`/`pon.<vlan>` 上拿到 `10.x` 内网地址）。手动验证：

```sh
/usr/libexec/zte-iptv-playlist refresh
/usr/libexec/zte-iptv-playlist status
head -3 /var/run/zte-iptv-msd/playlist.m3u
```

`playlist.status.json` 里有 `channel_count`、`epg_count`、`epg_program_count`、`last_error`、`last_epg_error` 等字段，LuCI 页直接显示。本包与提供相同文件路径的其它 IPTV EPG 扩展包不能同时安装。

**中兴机顶盒在 `ipoe_route` 下拿不到地址（只发 DISCOVER、不回 REQUEST）**：实测盐城中兴机顶盒会丢弃**不带 DHCP option 125** 的 OFFER。对比运营商回包可知其 `option 125` 固定为 `28:35:10:53:48:43:54:43:49:50:54:56:44:48:43:50:41:41:41:28:35:09:30:30:39:30:30:39:30:30:39`（`SHCTCIPTVDHCPAAA` + `009009009`）；dnsmasq 需给机顶盒的静态 host 条目强制下发该选项（`networkid` 必填，否则 OpenWrt 的 dnsmasq 初始化脚本不会生成 `dhcp-option-force`）：

```sh
uci set dhcp.@host[N].broadcast='1'
uci set dhcp.@host[N].networkid='zte_iptv_lan'
uci set dhcp.@host[N].force='1'
uci set dhcp.@host[N].dhcp_option='125,28:35:10:53:48:43:54:43:49:50:54:56:44:48:43:50:41:41:41:28:35:09:30:30:39:30:30:39:30:30:39'
uci commit dhcp && /etc/init.d/dnsmasq restart
```

改完无需重启机顶盒，翻转一下 `lan2` 链路（`ip link set lan2 down; sleep 2; ip link set lan2 up`）它就会重新 DISCOVER → REQUEST → ACK 拿到 `192.168.88.x`。

## 补丁做了什么

### OpenSSL 后端（已移出本仓库）

早先 `zte-packages/openssl` 是 core 包 `package/libs/openssl` 的整目录副本（3.5.7），
额外带两个弱符号钩子：

- `160-zxsec-tls12-keyhook.patch`：`ssl/t1_enc.c` 的 `tls1_change_cipher_state()`
  末尾、`ssl_set_new_record_layer()` 之前，仅在 TLS≤1.2 且 `EVP_CIPH_GCM_MODE` 时
  把 key/IV 交给 `oc_zxsec_on_keys()`；
- `170-zxsec-tls13-keyhook.patch`：`ssl/tls13_enc.c` 的 `tls13_change_cipher_state()`
  末尾，只在 application 保护级别且 GCM 时把 key + 12B static IV 交给
  `oc_zxsec_on_keys13()`。

两个钩子都是 `__attribute__((weak))` 声明，没链接回调时行为与官方 OpenSSL 一致。
**但代价是整目录分叉**：`libopenssl` 被 `wpad-openssl` 强制拉进固件，`curl` /
`python3` / `libustream` 全都跟着钉在 3.5.7，落后主树的安全修复；而且钩子点落在
`SSL_CONNECTION_GET_SSL`、`dtls1_get_epoch` 这些**内部宏**上，OpenSSL 每次小版本
变动都要重新 rebase。因此默认构建路径改为只走 GnuTLS。

需要 OpenSSL 后端时切到 `snapshot/openssl-backend` 分支（tag 同名），
`openconnect` 侧的 `120` / `150` 号补丁与 `zxsec-glue.c` 里的 `#ifdef
OPENCONNECT_OPENSSL` 分支在主分支仍然完整保留，恢复时只需把 `openssl/` 目录和
`setup-feed.sh` 的第 4 步带回来。

### openconnect：接管 DTLS 数据面

- `dtls_setup()` 里初始化 glue（打开 `/dev/zx279133-sec`、mmap arena、建会话）；
- `dtls_mainloop()` 的 RX 用 `recvmmsg` 收一批数据报、按记录头展开、一次 `SUBMIT_BATCH` 解密，再按 `AC_PKT_*` 分发（默认由 DTLS RX 线程承担并直投 tunwriter）；
- TX 一次榨干 `outgoing_queue`（批上限 `ZXREC_MAX_BATCH=64`，重负载攒批目标默认 16 条、`ZX_TX_TARGET` 可调）→ 一次 `SUBMIT_BATCH` seal → 小记录合并进单个 UDP 数据报后 `sendmmsg`（默认由 DTLS TX 线程承担）；
- 只有协商出 `DTLS1.2 + AES-GCM` 且设备可用时才接管，其余情况原样走原生 TLS 库；压缩开启时自动回落逐包路径。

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
  完整记录后继续非阻塞读，把 socket 里已到达的记录全抽进缓冲，攒到运行时上限
  `rl->max_batch`（默认 64，按驱动上报值 clamp）或读到 EAGAIN 才发一次 `SUBMIT_BATCH`
  （对端没数据时第一次 top-up 就 EAGAIN，不增加延迟）。`zxsec_rl_stream_parse()` 的解析
  上限跟随同一个 `rl->max_batch`，避免突发 >16 条时解析与校验不一致而断线。
  （旧 16 条上限时的实测：42425 条记录用 2884 次提交，平均 14.7 条/批；当前上限 64 后
  批分布随速率变化，不再以 16 为满载线。）
- 明文按记录排队，上层的 1 字节读（HTTP 响应头）直接从队列取，语义与 `SSL_read` 一致；
- 写方向 seq 在 **TLS1.2 从 1 起**（CCS 后 libssl 已用 seq 0 发过 Finished）；**TLS1.3
  两方向都从 0 起**（application traffic key 是全新密钥空间，client Finished 用的是
  handshake traffic key，另一把 key）。之后所有 application_data 都经过本层；一次给
  超过 16KB（HTTP POST 正文）会按 16K 明文切块封装，非阻塞没写完时保留记录、下次用
  同一块数据重试只续写不重封（1 MiB / 64 槽布局下满尺寸 16K 记录的单 op 上限见
  「已知限制」）；
- 写方向同样做了攒批，但**不能合并记录**：`ssl_write` 一次只给一个隧道包，记录层
  在写首帧时顺手把 `outgoing_queue` 里已就绪的包一起取走（FIFO，取不下就 requeue），
  **每帧封一条记录、多条记录走同一次 `SUBMIT_BATCH`**（旧 16 条上限时实测 30 Mbps 上行
  平均 12.1 条/批，仅供对比）。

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
“每包一次”降到“每 12~16 包一次”（旧 16 上限实测；现上限 64，高负载下批更大）。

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
+libtasn1`。`gnutls/` 是上游 `libs/gnutls` 包（3.8.10）加两个本项目补丁（100/110）。

**交叉编译验证**：GnuTLS 3.8.10（带 100 号补丁）与 openconnect 9.12（全部 6 个补丁）
用 SDK 的 aarch64/musl 工具链完整编译通过；`libgnutls.a` 中存在弱符号
`oc_zxsec_gnutls_on_keys` 与 `oc_zxsec_gnutls_get_seq`，产物 `openconnect` 中
`zxsec_*` 与两个钩子都是 `T` 全局符号，解释器为 `/lib/ld-musl-aarch64.so.1`。
`TARGET_LDFLAGS += -Wl,--export-dynamic` 保证动态 `libgnutls.so` 能解析到主程序的钩子。
（历史上同一套源码切到 OpenSSL 后端也编译通过过，产物只含 `oc_zxsec_on_keys`；
该路径现已移到 `snapshot/openssl-backend` 分支。）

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

### 先量化：zxsec-arena-bench

继续优化拷贝之前，先用 `openconnect/tests/zxsec-arena-bench.c` 把关键数测出来。
它不进包，只是源码，用 SDK 的交叉编译器单独构建：

```sh
$CC -O2 -Wall -Wextra -std=gnu99 -Iopenconnect/src \
    -o zxsec-arena-bench openconnect/tests/zxsec-arena-bench.c
scp zxsec-arena-bench root@<router>:/tmp/ && ssh root@<router> /tmp/zxsec-arena-bench
```

输出四段：

1. **拷贝代价**：同样长度、同样偏移，`memcpy` 从 arena 读 vs 从普通内存读，
   给出 ns、MB/s 和倍数。新版 ZWRT 258 已把 `cached_arena` 默认设为 Y
   （`alloc_pages_exact` + Normal-WB + 按 payload 区间 `dma_sync_*`），
   这里的差距应显著小于旧 WC arena；用 `cached_arena=0` 可退回 WC 映射做 A/B。
2. **单条记录加解密**：1400B AES-128-GCM，64 条一批，摊销到每条。
3. **每批固定开销**：同一批但 payload 只有 16B，几乎只剩 ioctl + 描述符。
4. **逐条提交**：`count=1` 的对照，用来看批处理到底省了多少。

决策规则：把 (2)+(3) 与 (1) 的 1400B 那一行比。若一条记录的解密 + 摊销
ioctl 已经是几微秒量级，而 arena 拷贝只有几百纳秒，那么剩余 CPU 根本不在拷贝上，
应转去调 `spin_us` / 批深 / 多线程绑核，而不是继续抠 `memcpy`。

## 与新版 ZWRT 的兼容与协同

上游 ZWRT 这轮更新后，openconnect 用户态**无需改动**，且直接解决了之前讨论的两处主要瓶颈：

| ZWRT 组件 | 现状 | 对 openconnect 的影响 |
|---|---|---|
| `257-crypto-zx279133-ipsec.patch` | ABI v1 未变：ioctl `0x01..0x06`、`ZX_SEC_MAX_BATCH=64`、`ARENA_OPS`；仍无 `USER_PTR` / `QUERY_CAPS` | 完全兼容；`zxsec_userptr_supported()` 收 `-ENOTTY` 自动关闭 `ZXSEC_USERPTR`，退回 arena |
| `258-crypto-zx279133-ipsec-ktls-opt.patch` | `cached_arena` 默认 Y；`spin_us` 15→150 µs；`ARENA_OPS` 通过 `memcpy(kops, arena_desc)` 兼容 cached arena | WC arena 读回与攒批窗口两项瓶颈由上游直接解决；`spin_us` 是内核侧「延迟换吞吐」窗口，可按需调 |
| `319-netfilter-flowtable-tunnel-offload.patch` | `nf_flow_table.tun_fastpath` 默认 N | 零代码可试的下行开关；开启前需 A/B 验 fwmark 策略路由、动态 peer MTU/MSS clamping 是否被绕过 |
| `package/kernel/nnp`（`kmod-nnp` v3.1.0） | 旧 406 与 320..380 in-kernel NPU 补丁退役，统一走 `/dev/nnp` 与 `NNP_IOC_TUN_CFG_V2`（0x0e），自带 `route_fwmark`；`nnp_ctl_cdev.c` 有 `ZTE_NPU_TUN_V2_S_IS_ZX279132` | 132 不再被旧 406 硬 gate；132 的 tun 卸载由「绝对不可行」翻转为「有状态位、待实测」 |
| `286-net-tun-npu-direct-fastpath.patch` | 增强 `tun_put_user_xdp_gso()`、硬件 csum 透传、`tx_queue_len=2048` | 面向 Fake-IP TUN 栈；`tun_xdp_xmit()` 是上游 `drivers/net/tun.c` 既有函数，286 是增强而非新增实现 |

> 旧结论作废：早期基于 406 的「132 tun 快路径不可行」、把 `IDM RX try_tun`（上行 LAN→tun 注入）当成下行加速、以及「286 缺 `tun_xdp_xmit()` 函数体」，均随源码更新与逐字核查更正。NPU/PPU 只做包分类、metadata 与转发，不能替用户态执行 `read()/write(/dev/net/tun)`；真正读写 tun 字符设备仍在 CPU 侧。

netifd 侧配套：`openconnect/files/openconnect.sh` 在 `proto_openconnect_setup()` 里等待旧进程与同名 tun 清理（硬超时 5 秒，超时打日志后继续启动），修掉接口 restart 时旧 disconnect 慢半拍把 tun down 掉导致的 `Failed to write incoming packet: I/O error`；`luci-app-openconnect` 已去掉与官方 `luci-proto-openconnect` 冲突的 `protocol/openconnect.js`，rpcd 证书写入改为空串=该项不动。

## 已知限制

- ZXSEC 批量记录层在 **OpenSSL 与 GnuTLS 两个后端**都有实现；默认构建走 GnuTLS，依赖本仓库打了密钥钩子的 `libgnutls`。OpenSSL 后端需要 `snapshot/openssl-backend` 分支里的带钩子 libssl。
- DTLS 只接管 **DTLS1.2 的 AES-GCM**；CSTP 接管 **TLS1.2 与 TLS1.3 的 AES-GCM**（TLS1.3 见下节）。AES-CBC 套件仍走原生 TLS 库。
- TLS1.3 特有限制：nonce 是 XOR 派生、AAD 只有记录头、真实类型在密文内部，这些已由记录层的 1.3 分支处理；但 **KeyUpdate / post-handshake auth 不支持**——读方向解出 inner handshake 记录（0x16）会按连接错误断线重连，ocserv 默认不会主动发 KeyUpdate，长连接下基本不触发。
- CSTP 写方向受服务端限制：一条 TLS 记录只能装一个 CSTP 帧，所以批量体现为“多条记录
  一次 `SUBMIT_BATCH`”，无法像 DTLS 那样把多包并成一条大记录；上行每帧仍是一条 ~1.4KB
  的记录，比 DOWN 方向的 ~1KB 记录条数更多，绝对 CPU 也略高。
- 不支持 TLS 重协商：`HelloRequest` 之类的握手记录进不了记录层，遇到会按连接错误处理并重连（ocserv 默认不主动 renegotiate）。
- 驱动 `max_batch=64`，用户态上限固定 64（老内核上报更小值会遵从 clamp）；实际每批 `n` 由积压量决定，内核侧 `spin_us` 默认 150 µs 做攒批窗口。1 MiB / 64 槽布局下槽步长 16 KiB、单 op 上限 16240：MTU 1500 的 CSTP 帧碰不到，但满尺寸 TLS 记录（16384 明文 + 1 类型 + 16 tag = 16401）会撞上限并断线重连；刻意不把 arena 抬到 1.25 MiB（order-9 分配失败率上升且失败会静默退回 WC）。
- 依赖固件自带 `zx279133` 驱动与 `/dev/zx279133-sec`；没有该设备的固件不要选这个包。

## 升级版本时

版本是钉死的（补丁针对具体源码生成），升级 = 换源码 + 重放补丁 + 重新验证：

1. 先分清两种「更新」：只改本项目逻辑 → 动对应包的 `PKG_RELEASE`，不动 `PKG_VERSION`；
   升级上游源码 → 走完整流程。
2. 换官方基线（openconnect 取 `openwrt/packages` 的 `net/openconnect`，gnutls 取
   `libs/gnutls`），整目录替换后先提交为「官方基线」commit；
3. 改 `PKG_VERSION` / `PKG_HASH`，同步 `setup-feed.sh` 里的版本检查和 README 的版本描述；
4. 按新源码重放 **8 个本项目补丁**（gnutls 100/110，openconnect 100–150）：
   `patch -p1 --dry-run` 逐个试打，失败 hunk 手工对齐后重新 `diff -u`。
   重点锚点：`Makefile.in` 的 `am_libopenconnect_la_OBJECTS` 与
   `libopenconnect_la-dtls.lo: dtls.c`、150 号在 `openssl.c: openconnect_openssl_connect()`
   的接管点、100/110 号在 `lib/constate.c` 的
   `_gnutls_set_keys()` / `_tls13_set_keys()` 末尾；
   （OpenSSL 后端的 160/170 号补丁在快照分支里，需要时按 `ssl/t1_enc.c:
   tls1_change_cipher_state()` 末尾、`ssl/tls13_enc.c: tls13_change_cipher_state()` 的
   `ssl_set_new_record_layer()` 前两个锚点重放。）
5. 只改 `Makefile.in`，绝不能同时改 `Makefile.am`（会触发 automake，SDK 里没有）；
6. 编译 + 符号验证（`readelf -sW openconnect | grep -c zxsec_`）+ 实机
   A/B（`ZXSEC_DISABLE=1` 基线、30Mbps 定速），全部通过后再提交「我们的改动」commit；
   由于重写历史，推送用 `git push --force-with-lease`。

## 减少用户态拷贝（实验路径）

`zxsec-record.c` / `zxsec-glue.c` 里新增了三条零拷贝路径，默认开启；任一项设成 `0`
即回到原来的拷贝路径，方便逐项 A/B：

| 环境变量 | 作用 | 关掉后的行为 |
|---|---|---|
| `ZXREC_TX_IOV` | DTLS `sendmmsg` / CSTP `writev` 直接引用 arena 里的线上记录，删掉 `tx_outbuf` / `tls_txbuf` 拷贝 | 写回连续输出缓冲再发 |
| `ZXREC_RX_SPLIT` | CSTP 写方向使用独立 arena，解密明文保留在 RX 槽，删掉 `tls_plbuf` 暂存拷贝 | 拷进 `tls_plbuf` |
| `ZXREC_RX_ARENA` | DTLS `recvmmsg` 直接收到 arena 槽，删掉 `rxbuf → arena` 拷贝 | 先收到 `rxbuf` 再拷入 arena |

线上记录头写在槽内 `[16..36]` 的前缀里（AAD 仍在 `[0..127]`），密文仍在
`slot + 128`；因此两个 iov 就能描述一条记录，不需要连续输出缓冲。

限制与注意：

- `ZXREC_RX_SPLIT=1` 会多开一个 `/dev/zx279133-sec` fd 与第二块 arena；
  建议 `ZXREC_TX_IOV=1` 时保持 `RX_SPLIT=1`，否则 CSTP 非阻塞续写期间 TX 槽
  可能被 RX 解密覆盖。
- 同一条 DTLS 数据报里含多条应用记录时，首条留在原槽、后续记录按显式
  `slot_ids[]` 分配到额外槽（只对额外记录拷贝一次），不会整批回退；
  `ZXREC_RX_ARENA` 需要 arena 至少有 `2 × 16 = 32` 个槽，不足会自动关闭；
  槽数充足时单次 `recvmmsg` 数据报上限按槽数 / 2 自动放大到最多 32
  （`ZX_RX_DGRAM` 可调）。
- `ZXSEC_DEBUG` / `ZXSEC_NO_TXAGG` / `ZXSEC_STATS` / `ZXREC_SW_TAG` 在初始化时
  缓存，热路径不再逐包 `getenv`；软件 tag 开关仍可用
  `zxsec_rl_set_sw_tag()` 在运行时切换。

### 批深度：上限固定 64，每批 n 由积压量决定

驱动侧 `max_batch` 上报就是 64，`ZX_SEC_MAX_BATCH` 也是 64，不需要改驱动。
用户态批深上限现在**固定 64**（`ZXREC_DEF_BATCH = ZXREC_MAX_BATCH`），只受
驱动上报的 `max_batch` clamp（老内核若报更小值会遵从，避免 `SUBMIT_BATCH`
被拒）。`ZXREC_BATCH` 保留为调试用的**下调**旋钮，不再是默认 16。

实际每批提交的条数 n 由 glue 层按 socket 积压量决定：`cstp_read()` 解析出
rxbuf 里已到达的记录后，若未满且未读空则继续 top-up 直到 EAGAIN 或 64 条。
空闲时只提交 1 条、不额外等待，忙时积压多少提交多少。
`zxsec_rl_stream_parse()` 的解析上限跟随运行时 `rl->max_batch`（经
`zxsec_rl_max_batch()` 取用），与 `open_tls` 的 `n <= max_batch` 校验一致——
旧代码 parse 到 64、校验却按 16，突发 >16 条会整批 `-EINVAL` 被当成解密
失败断线，现已消除。

槽步长按 `arena_size / max_batch` 收紧到 16 KiB，1 MiB arena 正好 64 槽。
槽步长只是用户态的布局约定，驱动只校验 `data_off + span <= arena_size`，
不看步长。

代价：单 op 上限从 65280 降到 **16240**（16 KiB − AAD 128 − tag 16）。CSTP
帧 ≤ MTU 碰不到，但满尺寸 TLS 记录是 16384 明文 + 1 类型 + 16 tag = 16401，
差 161 字节装不下，会以记录过长断线重连。要消除这个悬崖就得把槽抬到
20 KiB，arena 变成 1.25 MiB——**但新版 ZWRT 258 的 `cached_arena` 走
`alloc_pages_exact`，1 MiB 是 order-8，1.25 MiB 就是 order-9，分配失败率上升
且失败会静默退回 WC**，所以这里刻意停在 1 MiB。

另外 `ARENA_OPS` 会把 4 KiB 的 ops 数组贴在 arena 尾部，64 槽刚好占满时它
落在第 63 槽里，该槽 payload 上限降为 12144。只有一批真有 64 条记录时才
会用到第 63 槽，实际不会触发。

收益预期：批上限是「允许」不是「攒批」。30 Mbps 下 CSTP 大约每 400 µs 一条
记录，一次 `read()` 通常只有 1–3 条，稳态 n 远小于 64；top-up 只合并「已经
到达」的记录，不主动等待，所以不增加延迟。上限 64 的价值在于突发/高速率时
一次 SUBMIT_BATCH 吃掉整批，减少 ioctl 次数。要稳态吃满 64 必须主动 spin
等数据：内核侧 258 已把 `spin_us` 从 15 µs 提到 150 µs 做攒批窗口，这是
「延迟换吞吐」，可通过模块参数按需调整，用户态不额外主动等待。

- 三项都只减少用户态 `memcpy`，不改变线上格式，也不碰 `SUBMIT_BATCH` 的次数；
  验证方式仍是 30Mbps 定速 A/B + `pd1_hw_fifo.enq` + 双后端编译。
- 统计文件新增 `dtls_busy` / `cstp_busy`（驱动 EBUSY 与 glue 层重试总次数），
  同时修正 `RX_SPLIT` 下 CSTP 写方向 seal 统计未计入的问题。

## USER_PTR_DATA：接收方向零拷贝（实验路径，默认关）

`ZXSEC_USERPTR=1` 时，CSTP 接收缓冲区改用 hugetlb 分配，`read()` 直接读进
这块大页；解密时把密文地址交给驱动，驱动 `pin_user_pages` + `dma_map_single`
之后由硬件原地读写，删掉「用户缓冲 → arena」那次 `memcpy`。

需要内核侧配套 `ZX_SEC_OP_F_USER_PTR`（`zx_sec_op.reserved` 复用为 `user_ptr`）
与 `ZX_SEC_IOC_QUERY_CAPS`（0x07）。**上游 ZWRT 的 257 补丁没有这两个 UAPI**，
它们来自 SZWRT fork 的 4 个增量提交（`249c669ada` arena_cached、
`c614925aa4` USER_PTR_DATA、`28e812e239` spin 缩放、`47f14f1741` QUERY_CAPS），
未合入上游。上游 258 已用 `cached_arena` 默认 Y 与 `spin_us=150` 解决主要瓶颈，
因此 USER_PTR 仅作为可选实验路径保留，不建议为它维护分叉内核。

**内核没更新也能跑。** 初始化时用 `ZX_SEC_IOC_QUERY_CAPS`（0x07）探一次
能力，老驱动的 ioctl `default` 分支返回 `-ENOTTY`，程序据此把
`ZXSEC_USERPTR` 静默关掉，退回 arena 路径，连接和功能都不受影响。

这个探测是必要的，不能靠“提交一次试试”：老内核不认识
`ZX_SEC_OP_F_USER_PTR`，会忽略标志位、按 `data_off=0` 从 arena 偏移 0
解密，拿到的是垃圾，tag 校验失败返回 `-EBADMSG` 或 `-EINVAL`——不是
`-EOPNOTSUPP`，走不到现有的跨页降级分支，结果是**直接断线**。

前置条件：

```
echo 8 > /proc/sys/vm/nr_hugepages     # 8 × 2 MiB
```

没有预留大页时 `memfd_create(MFD_HUGETLB)` 会失败，程序自动退回
`malloc` + arena 路径，功能不受影响。

限制与注意：

- **必须物理连续。** 硬件描述符只有 `src_phys` / `src2_phys` / `dst_phys`
  三个地址，没有 SG 链表。驱动在 `pin` 之后逐页比对 PFN，不连续就返回
  `-EOPNOTSUPP`，glue 层收到后永久降级到 arena 路径（`userptr_fb` 加一）。
- 接收缓冲区尾部留 64 KiB，保证单条记录（≤16 KiB）不会跨 2 MiB 大页边界。
- 只作用于 **CSTP/TCP 接收**。DTLS 走 `recvmmsg` 直接收到 arena 槽，本来
  就没有这一跳；发送方向要改 OpenSSL 的 `wbio`，不在本路径范围内。
- 启用后自动打开 `ZXREC_RX_SPLIT`：否则明文还要 `memcpy` 到 `tls_plbuf`，
  等于把省下的拷贝又加回来。
- 原地解密时硬件会把重算的 GCM tag 写回 tag 所在位置，覆盖线上 tag，
  因此提交前先把线上 tag 备份到栈上，软件校验才有参照。
- 统计文件新增 `userptr_ok`（成功批次数）/ `userptr_fb`（降级次数）。
  `userptr_fb` 持续增长说明缓冲区跨页，检查大页预留与 `tls_rxbuf_cap`。
- 验证：`ZXSEC_USERPTR=1` 与默认路径做 30Mbps 定速 A/B，对比 oc 核、
  `userptr_ok` 增速、以及 `userptr_fb` 是否为 0。

## kTLS（实验路径，默认关）

`ZXSEC_KTLS=1` 时，CSTP 在握手完成后把 traffic key 装进内核
`TLS_TX` / `TLS_RX`（`setsockopt(TCP_ULP, "tls")`），之后 socket 上读写的
就是明文，用户态记录层（`zxsec-record.c` 的 CSTP 部分）整体让位给内核。
线上格式不变，DTLS 不走这条路径。

| 环境变量 | 作用 |
|---|---|
| `ZXSEC_KTLS=1` | 启用 kTLS（TLS1.2） |
| `ZXSEC_KTLS_TLS13=1` | 额外允许 TLS1.3（见下方风险） |

**它不是批量路径。** 内核 TLS 的软件实现是逐记录的：每次 `send()` 一条
记录、一次 `crypto_aead_encrypt`，RX 也是每条记录一次解密。ZX279133 的
SEC 驱动没有实现 `tls_dev_add`，`CONFIG_TLS_DEVICE` 也没开，所以没有
“一次 doorbell 处理多条记录”的硬件卸载入口。和现有上限 64 条一批的
`SUBMIT_BATCH` 相比，满载时 SEC 请求次数会多最多约 64 倍。它的定位是
**简化记录层**（去掉用户态 AAD/nonce/seq/批提交），不是省 CPU；且新版
ZWRT 258 已把 `cached_arena` 默认设为 Y，省下的 arena 读回代价进一步缩小，
不建议作为性能优化方向。

已知限制：

- **ocserv 要求一条 TLS 记录恰好一个 CSTP 帧**（`parse_cstp_data()` 校验
  `buf_size == 8 + pktlen`）。因此 `send()` 必须一次写完整个帧；非阻塞
  socket 上发生短写时，内核已经把前半段作为一条记录发出去了，剩余部分
  无法拼回同一记录，只能让连接失败重连（日志 `kTLS short write`）。
- **TLS1.3 默认不启用**：post-handshake 消息（NewSessionTicket、KeyUpdate）
  kTLS 无法交给用户态，收到会解密失败。需要 `ZXSEC_KTLS_TLS13=1` 显式开启，
  并接受这个风险。
- 安装顺序是 `TCP_ULP` → `TLS_TX` → `TLS_RX`。一旦 ULP 装上就无法回退到
  用户态记录层；任一 `setsockopt` 失败都意味着这条连接不能继续用。
- 只支持 AES-128-GCM / AES-256-GCM（与现有记录层的 gate 一致）。
- 启用后 `ZXREC_TX_IOV` / `ZXREC_RX_SPLIT` / `ZXREC_RX_ARENA` 都不再参与
  CSTP 路径（DTLS 仍按原开关走）。
- 验证：`ZXSEC_KTLS=1` 与默认路径做 30Mbps 定速 A/B，对比 oc 核、
  `pd1_hw_fifo.enq`；同时跑 `--no-dtls`、TLS1.2、大包 `wget`，确认没有
  `short write` 与重连。
