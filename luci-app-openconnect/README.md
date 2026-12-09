# luci-app-openconnect

OpenConnect VPN 的 LuCI 管理页面，包含：

- 每条 `proto=openconnect` 接口的连接状态、ZXSEC 硬件记录层遥测（DTLS/CSTP 加解密包数、批次数、速率）
- 连接/断开/重连/清零遥测按钮、运行日志
- 每接口的服务器列表与一键切换（移植自 `luci-app-myvpns`）
- 自包含的 `openconnect` proto 注册（不依赖 `luci-proto-openconnect`）

## 安装后不会自动创建接口

安装脚本**不会**写入 `network.vpn0` 之类的空骨架。需要你自己添加接口，两种方式任选：

### 在 LuCI 页面添加

进入「服务 → OpenConnect VPN」，在页面下方「VPN 接口」表格点「添加」，填写服务器地址和账号。保存并应用后即可得到一条接口。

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
| `uri` | 服务器完整 URL；不写协议头时脚本按 `https://` 处理 |
| `auto` | 开机是否自动连接（缺省视为 1） |
| `username` / `password` / `password2` | 账号、密码、第二密码 |
| `vpn_protocol` | `anyconnect` / `nc` / `gp` / `pulse` / `f5` / `fortinet` / `array` |
| `no_dtls` | 1 = 只用 TCP(CSTP) 通道 |
| `serverhash` | 自签名服务器的 `--servercert` pin |
| `mtu` / `reconnect_timeout` | MTU 与重连超时 |
| `token_mode` / `token_secret` / `token_script` | OTP：hotp / totp / oidc / script |
| `authgroup` / `usergroup` / `proxy` / `os` | 其他 openconnect 参数 |

证书 PEM 由页面的「证书」标签写入 `/etc/openconnect/{user-cert,user-key,ca}-vpn-<接口名>.pem`，与 proto 脚本读取路径一致。

## 服务器切换

配置保存在 `/etc/config/openconnect-ui`，每个 `vpn` section 的名字必须和 `network` 里的接口名一致：

```sh
uci set openconnect-ui.vpn0=vpn
uci set openconnect-ui.vpn0.enable='1'
uci add_list openconnect-ui.vpn0.servernames='vpn.example.com'
uci add_list openconnect-ui.vpn0.servernames='https://backup.example.com:9443'
uci set openconnect-ui.vpn0.servername_selected='vpn.example.com'
uci commit openconnect-ui
/etc/init.d/openconnect-servers reload
```

也可以在页面上方「服务器切换」表格里增删选服务器，然后点「保存并应用」。

应用规则（由 `/usr/libexec/openconnect/switch` 执行）：

- 把选中的服务器写入 `network.<接口>.uri`（无 `http://` / `https://` 前缀时自动补 `https://`）
- `enable=1` 写 `auto=1`，`enable=0` 写 `auto=0`
- URL 变化 → `ifdown` + `ifup`；禁用 → `ifdown`；已启用、URL 未变但接口掉线 → `ifup`；状态已一致 → 不动作
- 修改 `openconnect-ui` 后由 ucitrack 自动触发 `/etc/init.d/openconnect-servers reload`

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
