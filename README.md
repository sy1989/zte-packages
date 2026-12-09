# zte-packages

ZTE SG350H（ZX279133）安全引擎（ZXSEC）相关的 OpenWrt 软件包，按 feed 的方式组织，都在仓库根目录：

| 目录 | 包 | 说明 |
|---|---|---|
| `openconnect/` | `openconnect` | OpenConnect 9.12，DTLS 与 CSTP(TCP) 数据面可选由自管记录层接管，通过 `/dev/zx279133-sec` 的 `SUBMIT_BATCH` 批量加解密（≤16 条/次，可配到 64），线上格式不变。CSTP 同时支持 TLS1.2 与 TLS1.3（AES-GCM），DTLS 走 DTLS1.2。 |
| `gnutls/` | `libgnutls` | GnuTLS 3.8.10，带 `_gnutls_set_keys()`（TLS1.2/DTLS1.2）与 `_tls13_set_keys()`（TLS1.3）两个密钥钩子和记录序号导出补丁；openconnect 的 GnuTLS 后端靠它把 DTLS/CSTP 记录交给 ZXSEC。 |
| `luci-app-openconnect/` | `luci-app-openconnect` | 可选 UI。提供状态页（连接状态、ZXSEC 硬件遥测、日志）和 `luci.openconnect` 这个 rpcd 后端（status / logs / action / 证书读写），以及每接口多服务器切换与端口/用户组等附加属性（存 `/etc/config/openconnect-ui`，安装后不自动创建接口，用法见该目录 `README.md`）。**netifd 协议配置界面来自官方 `luci-proto-openconnect`**，本包不再自带 `protocol/openconnect.js`——两者曾各带一份同名文件，apk 不允许两个包拥有同一路径，安装直接失败。 |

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

各包目录自带 `Makefile`，仓库根目录不需要额外 Makefile（OpenWrt feed 只要求包目录里有 Makefile，扫描深度 5 层）。

> `luci-app-openconnect` 里**没有** `htdocs/luci-static/resources/protocol/openconnect.js`。这个文件曾经存在（从官方 LuCI 派生，加了中文标签和几个高级字段），但官方 `luci-proto-openconnect` 也提供同一路径，apk 拒绝两个包拥有同一文件，装到一半就报 `trying to overwrite ... owned by luci-app-openconnect`。现在协议页用官方那份，本包只保留它调用的 `luci.openconnect` rpcd 后端和状态页。

> `120` / `150` 号补丁是 OpenSSL 后端的接入点，默认后端为 GnuTLS 时它们仍会被应用（源码保持完整），只是 `configure --without-openssl` 不会编译 `openssl.c` / `openssl-dtls.c`，钩子入口自然不参与链接。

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
2. 清掉已装的 `openconnect` / `gnutls` 符号链接——这步很关键：`scripts/feeds` 的
   `install_src()` 见到包已安装（`installed` 标志）会**直接跳过**，不解掉旧链就会
   继续使用官方 feed 的包。
3. `./scripts/feeds update zte` + `./scripts/feeds install -p zte openconnect libgnutls`，
   用 `-p zte` 强制从本仓库选包（官方 `packages` feed 里也有同名的
   `openconnect` / `gnutls`，不指定就会抢先被选中）。

脚本末尾会打印 PASS/FAIL：验证 `package/feeds/zte/` 下的链接确实指向本仓库、
没有官方同名链接残留、两个包的版本钉死、关键补丁都在、默认后端是 GnuTLS。
**有任何 FAIL 就不要继续编译**，按提示检查 `feeds.conf` 和链接指向。

### 2. 手动接入（等价步骤）

如果不想用脚本，按同样顺序手做：

```sh
# feeds.conf 顶部（不是追加到末尾）：
#   src-link zte /path/to/zte-packages
./scripts/feeds uninstall openconnect libgnutls          # 先解掉已装的官方包
rm -f package/feeds/*/openconnect package/feeds/*/gnutls package/feeds/*/libgnutls
./scripts/feeds update zte
./scripts/feeds install -p zte openconnect
./scripts/feeds install -p zte libgnutls
```

注意不能用 `./scripts/feeds install -a` 之后再来装我们的——那样官方同名包已安装，
`-p zte` 也会被 `installed` 标志挡掉。要么先 `uninstall`，要么一开始就只 `-p zte` 装这几个。

菜单里：`Network` → `VPN` → `openconnect`，再进 `Configuration` → `TLS backend`：

| 选项 | 说明 |
|---|---|
| `GnuTLS + ZXSEC record layer (default)`（默认） | DTLS 与 CSTP/TCP 都走批量记录层。依赖本仓库 `gnutls/`（带密钥钩子）和 `libtasn1`。运行时 `ZXSEC_DISABLE=1` 可回退到原生 GnuTLS 数据面。 |
| `OpenSSL + ZXSEC record layer` | 同样的批量记录层，但需要 libssl 里的 160/170 号 key hook。本仓库已不提供该 libssl，**选它仍能编译运行，只是记录层不激活**（`ZXSEC: keys not captured by keyhook`），CSTP/DTLS 走原生 OpenSSL。要真正启用见 `snapshot/openssl-backend` 分支。 |

后端选择仍是同一个包的两个构建分支，切换会触发重新编译（`PKG_CONFIG_DEPENDS`），但**不会**自动清 build_dir，切换后建议 `make package/openconnect/clean` 一次。

### 3. 编译

```sh
make package/openconnect/compile V=s
```

`libgnutls` 会作为依赖自动编。`libopenssl` 用主树那份即可，不需要为本仓库单独处理。

### 4. 确认没拉错包

接入后、编译前先看链接指向（脚本已经自动验过，手工接入时自己核对）：

```sh
readlink -f package/feeds/zte/openconnect   # 应指向 <仓库>/openconnect
readlink -f package/feeds/zte/gnutls        # 应指向 <仓库>/gnutls
ls  package/feeds/packages/openconnect      # 应不存在（报错才对）
grep PKG_VERSION package/feeds/zte/openconnect/Makefile   # :=9.12
grep PKG_VERSION package/feeds/zte/gnutls/Makefile        # :=3.8.10
grep PKG_VERSION package/libs/openssl/Makefile            # 应为主树版本，不再是 3.5.7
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
`openconnect/src/zxsec_uapi.h` 现在只是把历史名称映射到正式名称的兼容 shim，
不再自己定义 ioctl 号或结构体布局。

`setup-feed.sh` 末尾会做一次 **非阻断** 比对：SDK 里有 ZWRT 源码时若两份头
不一致会打印 `WARN`（不改变原有 PASS/FAIL 结果）；设备上若存在
`/dev/zx279133-sec` 且能找到 `zx-sec-ctl`，会顺手打印 `info` / `selftest`。
同步方法：从 ZWRT 重新复制 `zx279133_sec.h` 覆盖本仓库同名文件即可。

### 6. ARENA_OPS（免拷贝提交）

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

### 7. 收包批量与栈占用

- DTLS `recvmmsg` 一次收 16 个数据报（原为 6），与 16 条批量上限匹配；
  一批展开超过 16 条记录时，未解完的数据报留到下一轮，不会丢包。
- DTLS 批量封包的 27KB 输出缓冲从栈移到堆（`g_zx.tx_outbuf`，初始化时
  一次分配），降低主循环栈压力。
- 单 op 的 `max_data` 按驱动 `max_op_len`（65280）clamp，不再用仅按槽位
  算出的 65392，避免边界长度的报文被驱动拒绝。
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

继续优化拷贝之前，先用 `openconnect/tests/zxsec-arena-bench.c` 把三个数测出来。
它不进包，只是源码，用 SDK 的交叉编译器单独构建：

```sh
$CC -O2 -Wall -Wextra -std=gnu99 -Iopenconnect/src \
    -o zxsec-arena-bench openconnect/tests/zxsec-arena-bench.c
scp zxsec-arena-bench root@<router>:/tmp/ && ssh root@<router> /tmp/zxsec-arena-bench
```

输出四段：

1. **拷贝代价**：同样长度、同样偏移，`memcpy` 从 arena（`dma_alloc_wc` 的
   Normal-NC 映射）读 vs 从普通内存读，给出 ns、MB/s 和倍数。**这一段的倍数
   是判断“要不要改驱动做 cached arena”的唯一依据**——如果 arena 只慢 10%~20%，
   后面所有拷贝相关的优化都不值得做。
2. **单条记录加解密**：1400B AES-128-GCM，16 条一批，摊销到每条。
3. **每批固定开销**：同一批但 payload 只有 16B，几乎只剩 ioctl + 描述符。
4. **逐条提交**：`count=1` 的对照，用来看批处理到底省了多少。

决策规则：把 (2)+(3) 与 (1) 的 1400B 那一行比。若一条记录的解密 + 摊销
ioctl 已经是几微秒量级，而 arena 拷贝只有几百纳秒，那么剩余 CPU 根本不在拷贝上，
应转去做 kTLS（CSTP）或抬 MTU，而不是继续抠 `memcpy`。

## 已知限制

- ZXSEC 批量记录层在 **OpenSSL 与 GnuTLS 两个后端**都有实现；默认构建走 GnuTLS，依赖本仓库打了密钥钩子的 `libgnutls`。OpenSSL 后端需要 `snapshot/openssl-backend` 分支里的带钩子 libssl。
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

`zxsec-record.c` / `zxsec-glue.c` 里新增了四条路径，默认开启；任一项设成 `0`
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
  `ZXREC_RX_ARENA` 需要 arena 至少有 `2 × 16 = 32` 个槽，不足会自动关闭。
- `ZXSEC_DEBUG` / `ZXSEC_NO_TXAGG` / `ZXSEC_STATS` / `ZXREC_SW_TAG` 在初始化时
  缓存，热路径不再逐包 `getenv`；软件 tag 开关仍可用
  `zxsec_rl_set_sw_tag()` 在运行时切换。

### 批深度：`ZXREC_BATCH`（默认 16，上限 64）

驱动侧 `max_batch` 上报就是 64，`ZX_SEC_MAX_BATCH` 也是 64，所以放大批深
不需要改驱动。用户态原来卡在两个地方：`ZXREC_MAX_BATCH` 写死 16，以及
`nslots = arena_size / slot_size = 1 MiB / 64 KiB = 16`。

`ZXREC_BATCH=64` 时槽步长按 `arena_size / max_batch` 收紧到 16 KiB，1 MiB
arena 正好 64 槽。槽步长只是用户态的布局约定，驱动只校验
`data_off + span <= arena_size`，不看步长。

代价：单 op 上限从 65280 降到 **16240**（16 KiB − AAD 128 − tag 16）。CSTP
帧 ≤ MTU 碰不到，但满尺寸 TLS 记录是 16384 明文 + 1 类型 + 16 tag = 16401，
差 161 字节装不下，会以记录过长断线重连。要消除这个悬崖就得把槽抬到
20 KiB，arena 变成 1.25 MiB——**但 `arena_cached` 走 `alloc_pages_exact`，
1 MiB 是 order-8，1.25 MiB 就是 order-9，分配失败率上升且失败会静默退回
WC**，所以这里刻意停在 1 MiB。

另外 `ARENA_OPS` 会把 4 KiB 的 ops 数组贴在 arena 尾部，64 槽刚好占满时它
落在第 63 槽里，该槽 payload 上限降为 12144。只有一批真有 64 条记录时才
会用到第 63 槽，实际不会触发。

收益预期：批上限是「允许」不是「攒批」。30 Mbps 下 CSTP 大约每 400 µs 一条
记录，一次 `read()` 通常只有 1–3 条，稳态批深远小于 16，放大到 64 只在突发
时减少 ioctl 次数。要真正吃满必须主动 top-up 等数据，那会增加延迟，不做。

- 四项都只减少用户态 `memcpy`，不改变线上格式，也不碰 `SUBMIT_BATCH` 的次数；
  验证方式仍是 30Mbps 定速 A/B + `pd1_hw_fifo.enq` + 双后端编译。
- 统计文件新增 `dtls_busy` / `cstp_busy`（驱动 EBUSY 与 glue 层重试总次数），
  同时修正 `RX_SPLIT` 下 CSTP 写方向 seal 统计未计入的问题。

## USER_PTR_DATA：接收方向零拷贝（实验路径，默认关）

`ZXSEC_USERPTR=1` 时，CSTP 接收缓冲区改用 hugetlb 分配，`read()` 直接读进
这块大页；解密时把密文地址交给驱动，驱动 `pin_user_pages` + `dma_map_single`
之后由硬件原地读写，删掉「用户缓冲 → arena」那次 `memcpy`。

需要内核侧配套：`target/linux/zte/patches-7.3/257-crypto-zx279133-ipsec.patch`
里的 `ZX_SEC_OP_F_USER_PTR`（`zx_sec_op.reserved` 复用为 `user_ptr`）。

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
“一次 doorbell 处理多条记录”的硬件卸载入口。和现有 16 条一批的
`SUBMIT_BATCH` 相比，SEC 请求次数会多约 16 倍。它的定位是**简化记录层**
（去掉用户态 AAD/nonce/seq/批提交），不是省 CPU；是否更快取决于单条 SEC
请求开销与省下的拷贝/uncached arena 读之间的对比，必须实测。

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
