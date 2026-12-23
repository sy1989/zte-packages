/*
 * zxsec-glue.h - openconnect 与 zxsec-record codec 的粘合层接口
 */
#ifndef __OPENCONNECT_ZXSEC_GLUE_H
#define __OPENCONNECT_ZXSEC_GLUE_H

#include <sys/uio.h>

struct openconnect_info;

/* GnuTLS 动态库通过弱符号调用它们；OpenSSL 构建里只是未使用的声明。 */
void oc_zxsec_gnutls_on_keys(void *session, int is_dtls, int epoch,
			     int is_write, const unsigned char *key,
			     size_t key_len, const unsigned char *iv,
			     size_t iv_len, int cipher_id, int version_id);
void oc_zxsec_gnutls13_on_keys(void *session, int is_write,
			       const unsigned char *key, unsigned key_len,
			       const unsigned char *iv, unsigned iv_len,
			       int cipher_id, int is_app);

int  zxsec_glue_available(void);
void zxsec_glue_dtls_init(struct openconnect_info *vpninfo);
void zxsec_glue_dtls_check(struct openconnect_info *vpninfo);
void zxsec_glue_dtls_activate(struct openconnect_info *vpninfo);
void zxsec_glue_dtls_disable(void);
void zxsec_rx_drain_wake(void);
int  zx_rxworker_direct(void);   /* 1=rxcrypt 直投 tunwriter 队列 */
int  zx_rxworker_error(void);    /* 非 0=rxcrypt 解密失败，需重连 */
int  zxsec_dtls_read(struct openconnect_info *vpninfo, unsigned char *buf,
		     int maxlen);
int  zxsec_dtls_write(struct openconnect_info *vpninfo, void *buf, int len);
int  zxsec_dtls_read_wait(struct openconnect_info *vpninfo, void *buf, int len,
			  unsigned ms);
int  zxsec_dtls_write_wait(struct openconnect_info *vpninfo, void *buf, int len);
int  zxsec_dtls_tx_batch(struct openconnect_info *vpninfo);

/*
 * CSTP/TCP 通道：TLS 握手一结束（openssl.c / gnutls.c 的 connect 尾部）
 * 就 bind。bind 把 TLS 库钩子在握手阶段暂存的 key/salt 装进独立的 TLS
 * 记录层，并做 gate 检查（TLS1.2 + AES-GCM）。通过后
 * ssl_read/ssl_write/ssl_gets 以及 nonblock 版本的调用全部转到这里，
 * 从认证 POST、HTTP CONNECT 直到隧道数据都由自管记录层加解密——关键是
 * write seq 必须按 TLS 库当前值对齐，晚绑定会漏掉前面已经用掉的 seq。
 * 连接关闭（openconnect_close_https）时调用 unbind 清状态。
 */
void zxsec_glue_tls_bind(struct openconnect_info *vpninfo);
void zxsec_glue_tls_unbind(struct openconnect_info *vpninfo);
int  zxsec_cstp_active(struct openconnect_info *vpninfo);
int  zxsec_cstp_read(struct openconnect_info *vpninfo, void *buf, int maxlen);
int  zxsec_cstp_write(struct openconnect_info *vpninfo, void *buf, int len);
int  zxsec_cstp_read_wait(struct openconnect_info *vpninfo, void *buf, int maxlen);
int  zxsec_cstp_write_wait(struct openconnect_info *vpninfo, void *buf, int len);

/*
 * tun 写线程（多线程化数据面，默认开启；ZX_TUN_WRITER=0 关闭）。
 * 主循环把 incoming_queue 里的解密后数据包交给独立线程 write(tun)，
 * 让每包 ~15us 的内核注入开销与主线程的 recvmmsg/解密/sendmmsg 并行。
 * 主线程在 tun_mainloop() 里 pump：移交待写包、把已写完的 pkt 回收到
 * free_queue、把 rx 统计累加回 vpninfo->stats。写线程本身不碰 vpninfo
 * 的队列和统计，避免与主循环竞争。
 * 可选绑核：ZX_MAIN_CPU（主线程）、ZX_TUN_WRITER_CPU（写线程）、
 * ZX_TX_THREAD_CPU（DTLS TX 线程）、ZX_RX_THREAD_CPU（DTLS RX 线程）、
 * ZX_CSTP_WORKER_CPU（CSTP 解密线程），
 * 形如 "2" 或 "2,3"；4 核默认自动绑核（ZX_AFFINITY=0 关闭默认值）：
 * 启用 RX 线程时 main=0 / tunwriter=3 / txcrypt=1 / rxcrypt=2，SEC
 * 完成中断跟随 RX 解密线程（未启用 RX 线程时 main=2 / tunwriter=3 /
 * txcrypt=1，跟随主线程 CPU）；2 核默认不绑核（固定绑核收益不稳定，
 * 可用环境变量手动指定）。
 * 各线程按自己的值独立设置（子线程不受主线程掩码限制）；掩码由内核按
 * 在线/允许 CPU 求交，全部无效时保持原亲和性。ZX_SEC_IRQ_FOLLOW=0 关闭
 * SEC 中断跟随。网卡中断（ethernet / idm-local）默认统一跟 TX 线程核
 * CPU1（TX 攒批后负载最轻、CSTP 下空闲），避免 NET_RX 软中断撞上
 * main/rxcrypt/tunwriter；ZX_NET_IRQ_FOLLOW=0 关闭，ZX_NET_IRQ_CPU 覆盖。
 */
int  zx_tunwriter_enabled(void);
int  zx_tunwriter_start(struct openconnect_info *vpninfo);
void zx_tunwriter_stop(struct openconnect_info *vpninfo);
void zx_tunwriter_pump(struct openconnect_info *vpninfo);
int  zx_tunwriter_active(void);

/* 数据面工作线程组（tun 写线程 + DTLS TX 线程 + DTLS RX 线程）的
 * 启动/停止，主循环调用。 */
void zx_dp_start(struct openconnect_info *vpninfo);
void zx_dp_stop(struct openconnect_info *vpninfo);

/*
 * DTLS RX 线程：recvmmsg + flatten + SUBMIT_BATCH + 从 WC arena 拷明文
 * 全部挪到独立线程（rxcrypt）。默认直投模式（ZX_RX_DIRECT=1）：解密后
 * 直接把明文装进 pkt 投到 tunwriter 队列，省掉 RX 环拷贝、唤醒管道和
 * 主循环 ring pop；主线程每轮只做 TX handoff 与错误检查。pkt 由 rxcrypt
 * 从 tunwriter 回收链独占复用，不跨线程访问 free_queue 池。队列满即背压，
 * 上限 ZX_RX_DIRECT_MAXQ（默认 512）。ZX_RX_DIRECT=0 回退旧环路径做 A/B，
 * ZX_TUN_WRITER=0 时自动回退。
 * 中断跟随（ZX_SEC_IRQ_FOLLOW）在启用该线程时改跟 RX 线程 CPU
 * （SUBMIT_BATCH 等待者）。
 * 默认与 TX 线程一致：>2 核开启，<=2 核关闭；ZX_RX_THREAD=1/0 强制，
 * ZX_RX_THREAD_CPU 指定绑核（4 核默认 "2"，main 随之改绑到 "0"）。握手/重连期间线程暂停，
 * 由 zxsec_glue_dtls_disable()/init() 暂停、activate() 恢复。
 */

/*
 * DTLS TX 线程：outgoing_queue 的 pack 的 seal+sendmmsg 挪到独立线程，
 * 使用独立 zxsec_rl（dtls_tx_rl），与主线程 RX 解密并行。控制包仍走
 * zxsec_dtls_write()，用 lock 保序。
 * 默认按系统允许 CPU 数自适应：>2 核开启（4 核 133），<=2 核关闭
 * （2 核上线程调度竞争抵消收益，只保留 tun 写线程）；可用
 * ZX_TX_THREAD=1/0 强制开启/关闭。重负载攒批：不足目标时最多再等
 * ZX_TX_COALESCE_US（默认 150us，0 关闭）把稀疏到达的上行 ACK 并入
 * 同一批 seal+sendmmsg（攒批目标默认 16 条，ZX_TX_TARGET 可覆盖）；
 * 批内多条小记录进一步按 MTU 合并进同一个 UDP 数据报（RFC 6347 允许，
 * 与 ocserv 下行做法对称），每批 16 条小 ACK 正好合成 1 个数据报，
 * 把逐 ACK 的 sendmmsg/skb 开销压到一次发送。ZX_TX_DGRAM_MERGE=0 关闭
 * 合并，ZX_TX_DGRAM_MAX 覆盖单报字节上限（默认 1472 = IPv4 MTU 1500 下
 * 的 UDP payload 上限）。
 * 可选绑核 ZX_TX_THREAD_CPU；4 核默认 main=0、txcrypt=1、rxcrypt=2、
 * tunwriter=3，SEC 跟随 rxcrypt(CPU2)，网卡 IRQ 跟随 txcrypt(CPU1)。
 */

/*
 * RX 解密批量：单次 recvmmsg 数据报上限按 arena 槽数放大（取 arena 槽数/2，
 * 最大 32；arena 不可用时 16），一次 SUBMIT_BATCH 解更多记录。重负载（连续密集到达）时若不足目标批大小，
 * 最多等待 ZX_RX_COALESCE_US（默认 150us，0 关闭）把后续数据报并进同一批，
 * 减少 IOCTL 与 SEC 中断；空闲/低负载不等待，不增加交互延迟。
 * 调试旋钮：ZX_RX_DGRAM（1..32）、ZX_RX_TARGET_DGRAM（默认 8）。
 */

/*
 * CSTP 解密线程（cstpcrypt）：把 main 的 SEC SUBMIT_BATCH 与 WC arena
 * 明文拷贝挪到独立核，与 main 的 read(ssl_fd) 构成两级流水线。
 * 双槽自包含 FIFO：main 把已解析的密文记录拷进槽后立即继续读下一批，
 * worker 解密并把明文拷到普通内存；main 按 FIFO 取回明文后仍按原语义
 * 做 CSTP 帧头解析、DPD/keepalive、背压与错误判断。
 * 默认 >2 核且启用 tunwriter 时开启，<=2 核关闭；ZX_CSTP_WORKER=1/0 强制，
 * ZX_CSTP_WORKER_CPU 指定绑核（4 核默认 "2"，与 DTLS rxcrypt 共用核）。
 * 实测 main 线程 CPU 降约 37%，总 CPU 增加约 7%（多一次密文拷贝与跨线程
 * 同步），吞吐持平；瓶颈从 main 转移到 tunwriter 的 write(tun) 内核路径。
 */

#endif
