# luci-app-openconnect

OpenConnect VPN 的 LuCI 管理页面，包含：

- 每条 `proto=openconnect` 接口的连接状态、ZXSEC 硬件记录层遥测（DTLS/CSTP 加解密包数、批次数、速率）
- 连接/断开/重连/清零遥测按钮、运行日志
- 每接口的服务器列表与一键切换（表格里的「服务器」下拉框，列表存 `openconnect-ui`）
- 自包含的 `openconnect` proto 注册（不依赖 `luci-proto-openconnect`）

## 安装后不会自动创建接口

安装脚本**不会**写入 `network.vpn0` 之类的空骨架。需要你自己添加接口，两种方式任选：

### 在 LuCI 页面添加

进入「服务 → OpenConnect VPN」，在页面下方「VPN 接口」表格点「添加」，**先填接口名**（表格第一列的 Name，如 `vpn0`、`op-sg`，要符合 UCI section 命名规则），再在弹窗里填写服务器地址和账号。保存并应用后即可得到一条接口。

表格里只留四列——**接口名 / 自动连接 / 服务器 / 用户名**：服务器一列是下拉框，直接从已知列表里切换；密码、模拟客户端、端口、用户组、OTP、证书指纹、代理等都在每行的「编辑」弹窗里改（分「基本设置」「高级设置」两个页签），不占表格版面。

### 用命令行添加

```sh
uci set network.vpn0=interface
uci set network.vpn0.proto='openconnect'
uci set network.vpn0.uri='https://vpn.example.com:443'
uci set network.vpn0.username='user'
uci set network.vpn0.password='pass'
uci set network.vpn0.auto='0'
uci commit network
ifup vpn0
```

接口名可以自定义，但要符合 UCI section 命名规则（字母、数字、下划线）。常用字段：

| 字段 | 说明 |
|---|---|
| `uri` | 服务器地址 `https://host[:port]`（proto 认的写法）；不写协议头时按 `https://` 处理。本包生成的 uri 不带路径，用户组单独存 `openconnect-ui`，应用时写 `network.usergroup` |
| `auto` | 开机是否自动连接（缺省视为 1） |
| `username` / `password` / `password2` | 账号、密码、第二密码 |
| `vpn_protocol` | `anyconnect` / `nc` / `gp` / `pulse` / `f5` / `fortinet` / `array` |
| `no_dtls` | 1 = 只用 TCP(CSTP) 通道 |
| `serverhash` | 自签名服务器的 `--servercert` pin |
| `mtu` / `reconnect_timeout` | MTU 与重连超时 |
| `token_mode` / `token_secret` / `token_script` | OTP：hotp / totp / oidc / script |
| `authgroup` / `proxy` / `os` | 其他 openconnect 参数 |

证书 PEM 由页面的「证书」标签写入 `/etc/openconnect/{user-cert,user-key,ca}-vpn-<接口名>.pem`，与 proto 脚本读取路径一致。

## 服务器切换与每接口附加属性

配置保存在 `/etc/config/openconnect-ui`，每个 `vpn` section 的名字必须和 `network` 里的接口名一致。

应用它的是 `/etc/init.d/openconnect-ui`——**配置名与 init 脚本同名**（和 `network`/`network` 一样），`reload` 就是把配置同步进 `network`。之前这个脚本叫 `openconnect-servers`，升级时会自动改名并清掉旧的 `/etc/rc.d` 链接。
端口和用户组是**本包自己的参数**，也放在这里，不进 `network`（`network` 只由本包写入 proto 认的
`uri` / `usergroup` / `auto` / `server`+`port`）：

```sh
uci set openconnect-ui.vpn0=vpn
uci set openconnect-ui.vpn0.enable='1'
uci set openconnect-ui.vpn0.port='8443'          # 空 = 443
uci set openconnect-ui.vpn0.usergroup='staff'    # 空 = 无用户组
uci add_list openconnect-ui.vpn0.servernames='vpn.example.com'
uci add_list openconnect-ui.vpn0.servernames='https://backup.example.com:9443'
uci set openconnect-ui.vpn0.servername_selected='vpn.example.com'
uci commit openconnect-ui
/etc/init.d/openconnect-ui reload
```

| openconnect-ui 字段 | 说明 |
|---|---|
| `enable` | 1 = 启用该接口，0 = 关掉并 `ifdown` |
| `servernames` | 服务器列表；条目可以只写主机名，也可以写 `host:port` / 完整 URL（条目自带的端口/路径优先） |
| `servername_selected` | 当前选中的条目 |
| `port` | 非 443 端口。选项**存在**即以此为准（空值表示 443），没有该选项才沿用 `network` 现有 uri 的端口 |
| `usergroup` | 用户组。选项存在即以此为准（空值表示不用组），应用时写 `network.usergroup`，proto 用 `--usergroup` 传 |

页面上的写法和命令行等价：「VPN 接口」表格的「服务器」下拉框用来切服务器（旧服务器会留在列表里，方便切回去），端口和用户组在「编辑 → 高级设置」里改，服务器地址（完整 URL）在「编辑 → 基本设置」里改；三者都会同步进 `openconnect-ui`，保存并应用后由 init 脚本决定是否重启接口。

应用规则（由 `/usr/libexec/openconnect/switch` 执行）：

- 写 `network.<接口>.uri`：**只含 `scheme://host[:port]`，不带路径**。端口优先级：条目 > `openconnect-ui.port` > 现有 uri 的端口；端口必须留在 uri 里，因为 proto 在 uri 存在时会忽略 `port` 字段。
- 写 `network.<接口>.usergroup`：优先级：条目自带路径 > `openconnect-ui.usergroup` > 现有 `network.usergroup` > 现有 uri 的路径（兼容官方 proto 把组写在路径里的配置）。都为空则删掉该选项。
- 旧配置若用 `server`(+`port`) 而不是 `uri`，这两个字段会跟着一起更新（proto 里 `uri` 优先，但保持两者一致，免得 `uri` 被清掉后回落到旧主机）。
- 若在官方「网络 → 接口」页（`luci-proto-openconnect`）或命令行改过 `uri`，页面打开时会以接口实际连接的地址为准并并入服务器列表，不会被 `openconnect-ui` 里过期的 `servername_selected` 覆盖回去。
- `enable=1` 写 `auto=1`，`enable=0` 写 `auto=0`
- URL 或用户组变化 → `ifdown` + `ifup`；禁用 → `ifdown`；已启用、参数未变但接口掉线 → `ifup`；状态已一致 → 不动作
- 修改 `openconnect-ui` 后自动触发 `/etc/init.d/openconnect-ui reload`：由 init 脚本的 `service_triggers()`（`procd_add_reload_trigger openconnect-ui`）注册，前提是服务已启用（安装时 `uci-defaults` 会 `enable`）。不要用 `/etc/config/ucitrack`——LuCI 自 24.10 起已不读该文件，改为 `/usr/share/ucitrack/*.json`，且 `ucitrack` 会跳过 `USE_PROCD=1` 的脚本

### 从独立版 luci-app-myvpns 迁移

首次安装时若存在 `/etc/config/myvpns`，其中尚未迁移到 `openconnect-ui` 的 `vpn` section（含 `enable`、`servername_selected`、`servernames`）会被自动复制过去。迁移完成后建议卸载独立的 `luci-app-myvpns`，避免菜单重复。

## 编译与安装

```sh
# 在 SDK 根目录
./scripts/feeds update zte
./scripts/feeds install -p zte luci-app-openconnect
make menuconfig   # LuCI → Applications → luci-app-openconnect
make package/feeds/zte/luci-app-openconnect/compile
```

依赖：`luci-base`、`luci-mod-network`、`rpcd`、`openconnect`。

## 验证 helper 行为

```sh
sh tests/apply-helper.test.sh
```
