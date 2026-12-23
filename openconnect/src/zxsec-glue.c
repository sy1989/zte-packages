/*
 * zxsec-glue.c - openconnect 与 zxsec-record codec 的粘合层
 *
 * 职责：
 *   1. 实现 TLS 库的密钥钩子（OpenSSL: oc_zxsec_on_keys()；GnuTLS:
 *      oc_zxsec_gnutls_on_keys()），按会话对象路由密钥到 DTLS/CSTP codec。
 *   2. 提供 zxsec_dtls_read/write 批量读写封装与 TX 批量发送，
 *      dtls_mainloop 只需要极小的改动点。
 *
 * 安全边界：
 *   - codec 只在握手协商出 DTLS1.2 + AES-GCM 时启用（zxsec_glue_dtls_check），
 *     其余情况行为与原版 openconnect 完全一致。
 *   - 所有失败路径都降级回原版逻辑（禁用 codec / 重连），不半途切换。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* kTLS（CSTP 可选路径）：需要内核 TLS UAPI 与 TCP_ULP。
 * 老工具链头文件可能没有，缺什么补什么，避免依赖内核头版本。 */
#if defined(__linux__)
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <linux/sockios.h>
#if defined(__has_include)
# if __has_include(<linux/tls.h>)
#  include <linux/tls.h>
# endif
#else
#include <linux/tls.h>
#endif
#endif

#ifndef TLS_TX
#define SOL_TLS			282
#define TLS_TX			1
#define TLS_RX			2
#define TLS_1_2_VERSION		0x0303
#define TLS_1_3_VERSION		0x0304
#define TLS_CIPHER_AES_GCM_128	51
#define TLS_CIPHER_AES_GCM_256	52
#define TLS_CIPHER_AES_GCM_128_IV_SIZE		8
#define TLS_CIPHER_AES_GCM_128_KEY_SIZE		16
#define TLS_CIPHER_AES_GCM_128_SALT_SIZE	4
#define TLS_CIPHER_AES_GCM_128_REC_SEQ_SIZE	8
#define TLS_CIPHER_AES_GCM_256_IV_SIZE		8
#define TLS_CIPHER_AES_GCM_256_KEY_SIZE		32
#define TLS_CIPHER_AES_GCM_256_SALT_SIZE	4
#define TLS_CIPHER_AES_GCM_256_REC_SEQ_SIZE	8
struct tls_crypto_info {
	unsigned short version;
	unsigned short cipher_type;
};
struct tls12_crypto_info_aes_gcm_128 {
	struct tls_crypto_info info;
	unsigned char iv[TLS_CIPHER_AES_GCM_128_IV_SIZE];
	unsigned char key[TLS_CIPHER_AES_GCM_128_KEY_SIZE];
	unsigned char salt[TLS_CIPHER_AES_GCM_128_SALT_SIZE];
	unsigned char rec_seq[TLS_CIPHER_AES_GCM_128_REC_SEQ_SIZE];
};
struct tls12_crypto_info_aes_gcm_256 {
	struct tls_crypto_info info;
	unsigned char iv[TLS_CIPHER_AES_GCM_256_IV_SIZE];
	unsigned char key[TLS_CIPHER_AES_GCM_256_KEY_SIZE];
	unsigned char salt[TLS_CIPHER_AES_GCM_256_SALT_SIZE];
	unsigned char rec_seq[TLS_CIPHER_AES_GCM_256_REC_SEQ_SIZE];
};
#endif

#ifndef TCP_ULP
#define TCP_ULP			31
#endif

#ifdef OPENCONNECT_OPENSSL
#include <openssl/ssl.h>
#elif defined(OPENCONNECT_GNUTLS)
#include <gnutls/gnutls.h>
#endif

#include "openconnect-internal.h"
#include "zxsec-record.h"
#include "zxsec-glue.h"
#include "zxsec_uapi.h"

/* 新路径默认开启；设成 0 即回到原来的拷贝路径，便于逐项 A/B。
 * ZXREC_TX_IOV   : 发送直接从 arena 写 socket（DTLS sendmmsg / CSTP writev）
 * ZXREC_RX_SPLIT : CSTP 收发 arena 分离，解密明文原地保留在 RX 槽
 * ZXREC_RX_ARENA : DTLS recvmmsg 直接收到 arena 槽
 */
static int zxrec_env_on(const char *name)
{
	const char *e = getenv(name);

	return !(e && !strcmp(e, "0"));
}

/* 老内核不认识 ZX_SEC_OP_F_USER_PTR：置位的 op 会被忽略 flag，按 data_off=0
 * 从 arena 偏移 0 解出垃圾，tag 校验失败后直接断线——它返回的是 -EBADMSG 或
 * -EINVAL，不是 -EOPNOTSUPP，所以走不到现有的跨页降级路径。
 * 启用前先查能力，命令不存在（老内核 default 分支）就当不支持。 */
static int zxsec_userptr_supported(void)
{
	uint64_t caps = 0;
	int fd, ok;

	fd = open(ZXSEC_DEV_SEC, O_RDWR);
	if (fd < 0)
		return 0;
	ok = ioctl(fd, ZXSEC_IOC_QUERY_CAPS, &caps) == 0 &&
	     (caps & ZXSEC_CAP_USER_PTR) != 0;
	close(fd);
	return ok;
}

/* 两个后端都用 vpninfo->dtls_ssl 保存数据报会话；HTTPS 会话的字段名不同。
 * 用 void * 比较只是为了给自管记录层一个“连接身份”，不做任何解引用。 */
#ifdef OPENCONNECT_OPENSSL
#define ZX_HTTPS_SESSION(v) ((void *)(v)->https_ssl)
#else
#define ZX_HTTPS_SESSION(v) ((void *)(v)->https_sess)
#endif
#define ZX_DTLS_SESSION(v) ((void *)(v)->dtls_ssl)

/* GnuTLS 补丁导出的辅助函数：返回当前 epoch 的记录序号（还没用于下一条记录）。
 * 弱引用让同一份 glue 在纯 OpenSSL 构建里也能编译。 */
extern int oc_zxsec_gnutls_get_seq(void *session, uint64_t *read_seq,
				   uint64_t *write_seq)
#ifdef OPENCONNECT_GNUTLS
	__attribute__((weak))
#endif
	;

/* CSTP pkt 复用池上限：openconnect-internal.h 的 free_pkt/alloc_pkt 使用它。
 * 原版 free_queue 仅缓存 max_qlen*2 = 64 个 pkt，CSTP 满速时在途包远超 64，
 * 每包都要 malloc(16KB)/free 并触发 musl heap 扩展/收缩（set_size/mmap ~8%）。
 * 默认 512 个（约 8MB 常驻上限），ZX_PKT_POOL_MAX=<n> 可覆盖（0/非法忽略）。 */
int zx_pkt_pool_max = 512;

static void __attribute__((constructor)) zx_pkt_pool_init(void)
{
	const char *e = getenv("ZX_PKT_POOL_MAX");

	if (e) {
		int v = atoi(e);

		if (v > 0)
			zx_pkt_pool_max = v;
	}
}

#define RX_DGRAM_MAX 32        /* 数据报批量上限（数组大小；实际受 arena 槽数限制） */
#define RX_DGRAM_DEF 16        /* 默认数据报批量（= 记录批量下限，arena 够时放大）*/
#define RX_RECS  ZXREC_MAX_BATCH /* 展开后单批记录上限（= 硬件 max_batch） */

/* RX 攒批：重负载（连续密集到达）时，单次 recvmmsg 往往只有 2-4 个数据报，
 * 每个小批都要一次 SUBMIT_BATCH ioctl + SEC 中断/tasklet。在主循环已判定
 * 为重负载后，若已收到数据报但不足目标数量，最多再等 coalesce 微秒把后续
 * 到达的数据报并进同一批，减少批次与中断次数；空闲/低负载第一批不等待，
 * 不给交互流量增加延迟。ZX_RX_COALESCE_US=0 关闭攒批。 */
#define RX_COALESCE_US_DEF   150
#define RX_COALESCE_US_MAX   5000
#define RX_TARGET_DGRAM_DEF  8
#define RX_HEAVY_GAP_US      5000   /* 距上次收包超过此值视为空闲，退出重负载 */
#define RX_HEAVY_FAST_US     3000   /* 间隔小于此值视为连续密集到达 */
#define RX_HEAVY_THRESH      2      /* 连续密集 N 次后才开始攒批 */
#define RX_BUF   1700          /* > MTU；DTLS 数据报上限 */

/* RX 解密线程环形缓冲（ZX_RX_DIRECT=0 回退路径）：每槽存一条已解密记录
 * （含 1B AC_PKT 类型）。槽步长 1728（>= RX_BUF 且 64B 对齐），256 槽约 432KB。 */
#define ZX_RXR_SLOTS      256
#define ZX_RXR_SLOT_SIZE  1728

/* 直投模式：rxcrypt 解密后直接把明文装进 pkt 投进 tunwriter 队列，
 * 取消 RX 环拷贝、唤醒管道与主循环 ring pop；队列上限即背压水位。
 * ZX_RX_DIRECT=0 回退旧环路径，ZX_RX_DIRECT_MAXQ 调背压上限。 */
#define ZX_RX_DIRECT_MAXQ_DEF 512
#define ZX_RX_PKT_SIZE  ((int)sizeof(struct pkt) + 1 + RX_BUF)
#define ZX_RX_PKT_CACHE_MAX 1024

/* NPU 忙时 glue 层重试上限（record 层已先做 8×500us，这里兜底 4×2ms） */
#define ZXSEC_GLUE_BUSY_RETRIES  4
#define ZXSEC_GLUE_BUSY_USLEEP   2000

/* LuCI 遥测导出：每秒把方向计数与记录层统计写到 /var/run（tmp+rename 原子替换）。
 * rpcd 插件读这个文件给 luci-app-openconnect 的状态页。ZXSEC_STATS=1 可关。
 * 多实例：proto 脚本 export INTERFACE=<接口名>，路径带接口名区分各连接；
 * 没有 INTERFACE（调试直跑）时落到全局文件。 */
#define ZXSEC_STATS_PERIOD_MS 1000

static const char *zxsec_stats_path(void)
{
	static char path[104];
	static int resolved;

	if (!resolved) {
		const char *ifc = getenv("INTERFACE");
		size_t n = ifc ? strlen(ifc) : 0;

		resolved = 1;
		if (ifc && n > 0 && n < 32 && !strpbrk(ifc, "/\\ ."))
			snprintf(path, sizeof(path),
				 "/var/run/openconnect-zxsec-%s.stats", ifc);
		else
			snprintf(path, sizeof(path),
				 "/var/run/openconnect-zxsec.stats");
	}
	return path;
}

/* CSTP/TCP：记录上限 16K 明文，但 TCP 一次 read 可能带回多条记录 */
#define CSTP_MAX_PLAIN 16384
#define CSTP_RXBUF  (64 * 1024)

/* CSTP 解密工作线程：把 main 的 SEC SUBMIT_BATCH + WC arena 明文拷贝
 * 挪到独立核，与 main 的 read(ssl_fd) 重叠。双槽 FIFO 在途，密文与明文
 * 都由槽自包含（普通内存 memcpy 替代 arena 拷贝）；CSTP 帧头/控制面/
 * 背压仍由 main 按原语义处理。ZX_CSTP_WORKER=0 回退原同步路径。 */
#define ZX_CW_SLOTS 2

/*
 * USER_PTR_DATA：接收缓冲区换成 hugetlb，让驱动 pin 之后硬件直接读写它，
 * 省掉“read() 到用户缓冲 → memcpy 到 arena”里的那一次拷贝。
 * 需要物理连续，所以只能用大页；没有预留 hugetlb 时自动退回 malloc + arena。
 */
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC     0x0001U
#endif
#ifndef MFD_HUGETLB
#define MFD_HUGETLB     0x0004U
#endif
#define ZXSEC_MFD_HUGE_2MB  (21U << 26)
#define ZXSEC_HUGE_SIZE     (2U * 1024U * 1024U)

/* 返回映射基址，*len 为实际长度；失败返回 NULL。 */
static uint8_t *zxsec_alloc_huge(size_t *len)
{
    void *p;
    int fd;

    fd = (int)syscall(SYS_memfd_create, "zxsec-rx",
                      MFD_CLOEXEC | MFD_HUGETLB | ZXSEC_MFD_HUGE_2MB);
    if (fd < 0)
        return NULL;
    if (ftruncate(fd, (off_t)ZXSEC_HUGE_SIZE)) {
        close(fd);
        return NULL;
    }
    p = mmap(NULL, ZXSEC_HUGE_SIZE, PROT_READ | PROT_WRITE,
             MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return NULL;
    *len = ZXSEC_HUGE_SIZE;
    return (uint8_t *)p;
}
#define CSTP_MAXREC (CSTP_MAX_PLAIN + ZXREC_OVERHEAD)
#define CSTP_PLBUF  (272 * 1024)   /* 非 RX_SPLIT 的明文暂存；越界有检查，不随批深放大 */
#define CSTP_AGGMAX (96 * 1024)    /* 上行一批最多攒 96KB（≤64 帧，每帧一条记录） */
#define CSTP_TXBUF  (CSTP_AGGMAX + ZXREC_MAX_BATCH * ZXREC_OVERHEAD + 256)

/* CSTP 收包背压：外层是 TCP（无丢包），内层 UDP 无反压时若 tun 写跟不上，
 * incoming_queue 会无限堆积导致 OOM（实测 1000M 注入 1s 内 VmData 涨到
 * 407MB、进程被 OOM killer 杀掉）。高水位（仅计 incoming_queue，不含
 * tunwriter 自身 256 槽队列）时继续读 ssl_fd 但丢弃解密出的明文：保持
 * TCP 窗口打开（停读会触发零窗口 persist 退避，吞吐冻结数秒），内存有界，
 * 过载表现为有界丢包，与 DTLS 路径一致。 */
#define ZX_CSTP_BP_HIGH 1024
static int g_cstp_bp_active;                   /* 1 = 当前处于丢弃模式 */
static unsigned long g_cstp_bp_pauses;         /* 进入丢弃模式次数 */
static unsigned long long g_cstp_bp_drops;     /* 丢弃的 TLS 记录数 */

/* 握手阶段 vpninfo 还没注册（TCP-only 时 dtls glue 根本不会初始化），
 * 先把 https_ssl 的 key/salt 暂存，等 cstp_connect() 里 bind 时再装。 */
struct zxsec_pending_key {
	void *ssl;
	int have;
	int keylen;
	uint8_t key[32];
	uint8_t salt[ZXREC_SALT_LEN];
	/* TLS1.3（RFC 8446）：没有 4B salt，只有 12B static IV。tls13=1 时
	 * bind 走 zxsec_rl_set_key13()，记录层进入 1.3 记录格式。 */
	int tls13;
	uint8_t iv13[ZXREC_IV13_LEN];
};

/* 暂存密钥只在 bind 之前需要；装进硬件会话后立刻清零，连接关闭时再兜底。 */
static void zxsec_wipe_pending(struct zxsec_pending_key *p)
{
	volatile uint8_t *v;

	if (!p)
		return;
	v = (volatile uint8_t *)p->key;
	for (size_t i = 0; i < sizeof(p->key); i++)
		v[i] = 0;
	v = (volatile uint8_t *)p->salt;
	for (size_t i = 0; i < sizeof(p->salt); i++)
		v[i] = 0;
	v = (volatile uint8_t *)p->iv13;
	for (size_t i = 0; i < sizeof(p->iv13); i++)
		v[i] = 0;
}

struct zxsec_glue {
	int enabled;                       /* DTLS gate 通过后置 1 */
	int dtls_key[2];                   /* DTLS 0=read 1=write 已从库钩子装 key */
	struct zxsec_rl *dtls_tx_rl;       /* DTLS 写方向独立记录层（TX 线程并行提交 SEC） */
	int dtls_tx_key;                   /* dtls_tx_rl 写 key 已装 */
	pthread_mutex_t dtls_tx_lock;      /* 串行化 dtls_tx_rl 的 seal+send 与 seq */
	int tls_active;                    /* CSTP gate 通过后置 1 */
	int tls_key[2];                    /* CSTP 0=read 1=write 已装 key */
	int tls13;                         /* CSTP 协商的是 TLS1.3 */
	void *tls_ssl;                     /* bind 时的 https_ssl，防串连接 */
	struct zxsec_rl *rl;
	struct zxsec_rl *tls_rl;
	struct zxsec_rl *tls_wrl;          /* CSTP 写方向独立 arena（RX_SPLIT） */
	struct openconnect_info *vpninfo;
	int tx_iov;                        /* 发送直接引用 arena */
	int rx_split;                      /* CSTP 收发槽分离 */
	int rx_arena;                      /* DTLS 直接收包到 arena */
	int dbg, no_txagg;                 /* 缓存热路径 env，避免每包 getenv */
	int ktls;                          /* CSTP 已切到内核 TLS（软件 crypto） */
	int ktls_ver;                      /* 0x0303 / 0x0304，仅调试用 */
	uint32_t rx_slot_size, rx_nslots;
	int rx_extra_used;                 /* 同报后续记录已占用的额外槽数 */
	struct zxsec_pending_key pend[2];

	/* CSTP 接收：记录缓冲 + 当前记录的明文（arena 槽会被下一次 seal 覆盖，
	 * 必须拷出来） */
	uint8_t *tls_rxbuf;
	size_t tls_rxbuf_cap;              /* tls_rxbuf 实际可读入的字节数 */
	int tls_rxbuf_huge;                /* 1 = hugetlb 映射，munmap 释放 */
	int userptr;                       /* ZXSEC_USERPTR：允许走原地解密 */
	int userptr_ok;                    /* 1 可用 / 0 未定 / -1 已降级 */
	size_t tls_rxoff, tls_rxlen;
	uint8_t *tls_plbuf;
	int tls_pl_n, tls_pl_idx;                       /* 已解密的记录队列 */
	uint8_t tls_pl_types[ZXREC_MAX_BATCH];          /* 解密后的真实记录类型 */
	size_t tls_pl_off[ZXREC_MAX_BATCH];
	size_t tls_pl_len[ZXREC_MAX_BATCH];
	size_t tls_pl_pos[ZXREC_MAX_BATCH];
	uint8_t *tls_pl_ptr[ZXREC_MAX_BATCH];           /* RX_SPLIT：直接指向 RX 槽 */
	uint8_t *tls_txbuf;
	size_t tls_tx_len;                 /* 已封装的记录长度 */
	size_t tls_tx_off;                 /* 已写出多少（非阻塞续写） */
	size_t tls_tx_done;                /* 本轮封完后覆盖到的明文偏移 */
	int tls_tx_plen;                   /* 对应上层那次写的长度 */
	int tls_tx_batch;                  /* 已封装数据是否覆盖了整个调用 */
	int tls_tx_nwire;                  /* TX_IOV：wire 记录条数 */
	size_t tls_tx_wire_len;            /* TX_IOV：这批 wire 的总字节数 */
	struct zxrec_wire tls_tx_wire[ZXREC_MAX_BATCH];  /* seal 直接写这里 */
	uint8_t *tls_agg;                  /* 上行攒批暂存（CSTP_AGGMAX） */

	/* RX 批量缓存 */
	uint8_t *rxbuf[RX_DGRAM_MAX];      /* recvmmsg 接收缓冲（每个数据报一块） */
	uint8_t *tx_outbuf;                /* DTLS 批量封包输出（27KB，避免栈分配） */
	struct iovec rxiov[RX_DGRAM_MAX];
	struct mmsghdr rxmsg[RX_DGRAM_MAX];
	int rx_dgram;                      /* 本次连接的数据报批量上限（≤RX_DGRAM_MAX） */
	int rx_coalesce_us;                /* 重负载攒批等待上限（0=关闭） */
	int rx_target_dgrams;              /* 攒批目标数据报数 */
	int rx_heavy;                      /* 连续密集到达计数（判定重负载） */
	long long rx_last_us;              /* 上次收包时间（µs） */
	/* 数据报级 pending：一批展开超过 RX_RECS 时，把没解完的数据报
	 * 留到下一轮，避免 recvmmsg 已收走的数据报被静默丢弃。 */
	int dgram_n, dgram_off;
	size_t dgram_inner_off;            /* 当前数据报内已消费的字节 */
	struct iovec reciov[RX_RECS];      /* 记录级视图：指向数据报内部 */
	uint32_t recslot[RX_RECS];         /* 每条记录使用的 arena 槽 */
	struct iovec plain[RX_RECS];       /* 解密输出 */
	int plain_len[RX_RECS];
	uint8_t types[RX_RECS];
	int cached;                        /* 当前缓存里待取的记录数 */
	int cached_off;

	/* LuCI 遥测：方向级调用/字节计数（read/write 入口边界，主循环单线程）。
	 * pkts 语义：DTLS = 数据报数（准）；CSTP = 读/写调用数（近似包数）。 */
	unsigned long long st_dtls_tx_pkts, st_dtls_tx_bytes;
	unsigned long long st_dtls_tx_dgrams;      /* 实际发出的 UDP 数据报数 */
	unsigned long long st_dtls_rx_pkts, st_dtls_rx_bytes;
	unsigned long long st_cstp_tx_pkts, st_cstp_tx_bytes;
	unsigned long long st_cstp_rx_pkts, st_cstp_rx_bytes;
	unsigned long st_dtls_busy, st_cstp_busy;  /* glue 层 EBUSY 重试次数 */
	unsigned long st_userptr_ok;               /* 原地解密成功批次数 */
	unsigned long st_userptr_fb;               /* 原地解密降级次数 */
	long long st_last_ms;              /* 上次 dump 的 CLOCK_MONOTONIC ms */
	long long st_boot_ms;              /* 统计起点（首次 dump 时确定） */
	int st_seq;                        /* dump 序号 */
};

static struct zxsec_glue g_zx = {
	.dtls_tx_lock = PTHREAD_MUTEX_INITIALIZER,
};

static int zx_txthread_enabled(void);
static void zx_txworker_flush(void);
static int zx_txworker_ready(const struct zxsec_glue *g);
static int zx_txworker_handoff(struct openconnect_info *vpninfo);

int zx_tunwriter_enabled(void);
static int zx_cpu_budget(void);
static void zx_tw_set_affinity(const char *envname);

static int zx_rxthread_enabled(void);
static int zx_rx_direct_enabled(void);
int zx_rxworker_direct(void);
int zx_rxworker_error(void);
static void zx_rx_direct_stats(int *qc, int *fc, int *pc,
			       unsigned long long *al,
			       unsigned long long *ea);
static void zx_rxworker_start(struct openconnect_info *vpninfo);
static void zx_rxworker_stop(struct openconnect_info *vpninfo);
static void zx_rxworker_pause(void);
static void zx_rxworker_resume(struct openconnect_info *vpninfo);
static int zx_rxworker_pop(struct zxsec_glue *g, unsigned char *buf,
			   int maxlen);

/* DTLS RX 解密线程状态（独立于 g_zx，见 zx_rxworker_* 实现）。
 * 直投模式下解密后的 pkt 直接挂进 tunwriter 队列；旧环路径下
 * started=1 时主线程的 zxsec_dtls_read 走环形缓冲。paused=1 表示当前
 * 处于握手/重连阶段，线程不读 socket，dtls_fd 交还主线程（GnuTLS）。 */
struct zx_rxworker {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	pthread_t tid;
	int started, quit, paused, active, space_wait, direct;
	int fd;
	int ctrl_rd, ctrl_wr;       /* 主线程 -> 工作线程：暂停/退出唤醒 */
	int wake_rd, wake_wr;       /* 旧环路径：工作线程 -> 主循环唤醒 */
	int err;                    /* 解密/收包错误（负值），主线程据此重连 */
	uint8_t *ring;
	int *rlens;
	int ring_cap, ring_head, ring_tail, ring_count;
	struct pkt *pkt_cache;      /* 直投模式：rxcrypt 独占的空闲 pkt 链表 */
	int pkt_cache_n;
	int maxq;
	unsigned long long batches, recs, bytes;
	unsigned long long allocs, eagain;
};

static struct zx_rxworker g_rxw = {
	.lock = PTHREAD_MUTEX_INITIALIZER,
	.cond = PTHREAD_COND_INITIALIZER,
	.ctrl_rd = -1, .ctrl_wr = -1,
	.wake_rd = -1, .wake_wr = -1,
	.maxq = ZX_RX_DIRECT_MAXQ_DEF,
};

/* CSTP 解密线程槽：state 0=FREE 1=RAW(待解密) 2=DONE(明文就绪) 3=HELD(主线程消费中)。
 * 严格 FIFO：main 只在 head 为 DONE 时取明文，worker 只处理 head 为 RAW 的槽。 */
struct zx_cw_slot {
	int state, err, nrecs;
	uint8_t types[ZXREC_MAX_BATCH];
	struct iovec recs[ZXREC_MAX_BATCH];
	int outlen[ZXREC_MAX_BATCH];
	size_t outoff[ZXREC_MAX_BATCH];
	uint8_t *cipher, *plain;
	size_t cap;
};

struct zx_cw {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	pthread_t tid;
	int started, quit, enabled;
	struct zx_cw_slot q[ZX_CW_SLOTS];
	int head, tail, count;
	unsigned long long batches, recs, bytes;
};

static struct zx_cw g_cw = {
	.lock = PTHREAD_MUTEX_INITIALIZER,
	.cond = PTHREAD_COND_INITIALIZER,
};

static int zx_cw_enabled(void);
static void zx_cw_start(struct openconnect_info *vpninfo);
static void zx_cw_stop(void);

/* ---------------- LuCI 遥测导出 ---------------- */

static long long zxsec_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static long long zxsec_now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

/* 每 1000ms 一次。调用点在主循环阻塞/等待入口：单次开销一次 clock_gettime
 * 加整数比较，到点才做一次小文件写（tmp+rename，rpcd 读不到半截内容）。 */
static void zxsec_stats_maybe_dump(void)
{
	struct zxsec_glue *g = &g_zx;
	unsigned long d_seal = 0, d_open = 0, d_bat = 0, d_busy = 0;
	unsigned long t_seal = 0, t_open = 0, t_bat = 0, t_busy = 0;
	unsigned long w_seal = 0, w_open = 0, w_bat = 0, w_busy = 0;
	unsigned long x_seal = 0, x_open = 0, x_bat = 0, x_busy = 0;
	char tmp[160];
	const char *stats_path;
	FILE *f;
	long long now;

	{
		static int enabled = -1;

		if (enabled < 0) {
			const char *e = getenv("ZXSEC_STATS");

			enabled = !(e && e[0] == '0');
		}
		if (!enabled)
			return;
	}

	now = zxsec_now_ms();
	if (now - g->st_last_ms < ZXSEC_STATS_PERIOD_MS)
		return;
	if (!g->st_boot_ms)
		g->st_boot_ms = now;
	g->st_last_ms = now;

	if (g->rl)
		zxsec_rl_stats(g->rl, &d_seal, &d_open, &d_bat, &d_busy);
	if (g->tls_rl)
		zxsec_rl_stats(g->tls_rl, &t_seal, &t_open, &t_bat, &t_busy);
	/* RX_SPLIT 下写方向用另一块 arena，seal 统计也要算进来 */
	if (g->tls_wrl)
		zxsec_rl_stats(g->tls_wrl, &w_seal, &w_open, &w_bat, &w_busy);
	if (g->dtls_tx_rl)
		zxsec_rl_stats(g->dtls_tx_rl, &x_seal, &x_open, &x_bat,
			       &x_busy);

	stats_path = zxsec_stats_path();
	snprintf(tmp, sizeof(tmp), "%s.tmp", stats_path);
	f = fopen(tmp, "we");
	if (!f)
		return;
	fprintf(f,
		"seq=%d\n"
		"uptime_ms=%lld\n"
		"dtls_tx_pkts=%llu\n"
		"dtls_tx_bytes=%llu\n"
		"dtls_tx_dgrams=%llu\n"
		"dtls_rx_pkts=%llu\n"
		"dtls_rx_bytes=%llu\n"
		"cstp_tx_pkts=%llu\n"
		"cstp_tx_bytes=%llu\n"
		"cstp_rx_pkts=%llu\n"
		"cstp_rx_bytes=%llu\n"
		"dtls_seal_ops=%lu\n"
		"dtls_open_ops=%lu\n"
		"dtls_batches=%lu\n"
		"cstp_seal_ops=%lu\n"
		"cstp_open_ops=%lu\n"
		"cstp_batches=%lu\n"
		"dtls_busy=%lu\n"
		"dtls_tx_seal_ops=%lu\n"
		"dtls_tx_batches=%lu\n"
		"dtls_tx_busy=%lu\n"
		"cstp_busy=%lu\n"
		"userptr_ok=%lu\n"
		"userptr_fb=%lu\n"
		"cstp_bp_pauses=%lu\n"
		"cstp_bp_drops=%llu\n",
		++g->st_seq, now - g->st_boot_ms,
		g->st_dtls_tx_pkts, g->st_dtls_tx_bytes,
		g->st_dtls_tx_dgrams,
		g->st_dtls_rx_pkts, g->st_dtls_rx_bytes,
		g->st_cstp_tx_pkts, g->st_cstp_tx_bytes,
		g->st_cstp_rx_pkts, g->st_cstp_rx_bytes,
		d_seal, d_open, d_bat,
		t_seal + w_seal, t_open + w_open, t_bat + w_bat,
		d_busy + x_busy + g->st_dtls_busy,
		x_seal, x_bat, x_busy,
		t_busy + w_busy + g->st_cstp_busy,
		g->st_userptr_ok, g->st_userptr_fb,
		g_cstp_bp_pauses, g_cstp_bp_drops);
	{
		int qc, fc, pc;
		unsigned long long al, ea;

		zx_rx_direct_stats(&qc, &fc, &pc, &al, &ea);
		fprintf(f, "rx_qcount=%d\nrx_freecount=%d\nrx_pkt_cache=%d\n"
			   "rx_allocs=%llu\nrx_eagain=%llu\n",
			qc, fc, pc, al, ea);
	}
	fclose(f);
	rename(tmp, stats_path);
}

int zxsec_glue_available(void)
{
	/* ZXSEC_DISABLE=1：强制走原生 OpenSSL 路径（A/B 对比基线） */
	if (getenv("ZXSEC_DISABLE"))
		return 0;
	return g_zx.enabled && g_zx.rl;
}

/* -------------------- TLS 库密钥钩子 -------------------- */

/* 两个后端共用的密钥分发：ssl 参数是会话对象（SSL* 或 gnutls_session_t）。 */
static void zxsec_on_keys(void *ssl, int is_dtls, int is_write, uint16_t epoch,
			  const unsigned char *key, size_t key_len,
			  const unsigned char *iv, size_t iv_len)
{
	struct openconnect_info *vpninfo = g_zx.vpninfo;
	int dir = is_write ? 1 : 0;

	if (iv_len != ZXREC_SALT_LEN || (key_len != 16 && key_len != 32))
		return;

	if (!is_dtls) {
		/* CSTP/TLS：握手时 vpninfo 可能还没注册，先按会话对象暂存 */
		struct zxsec_pending_key *p = &g_zx.pend[dir];

		p->ssl = ssl;
		p->have = 1;
		p->keylen = (int)key_len;
		memcpy(p->key, key, key_len);
		memcpy(p->salt, iv, ZXREC_SALT_LEN);

		if (g_zx.tls_active && g_zx.tls_rl && ssl == g_zx.tls_ssl &&
		    !zxsec_rl_set_key(g_zx.tls_rl, dir, key, (int)key_len, iv, 0, 0)) {
			g_zx.tls_key[dir] = 1;
#ifdef OPENCONNECT_GNUTLS
			/* 重协商会走到这里；GnuTLS 的新 epoch 序号不固定为 1。 */
			if (is_write && oc_zxsec_gnutls_get_seq) {
				uint64_t wseq = 0;
				if (oc_zxsec_gnutls_get_seq(ssl, NULL, &wseq) == 0)
					zxsec_rl_set_seq(g_zx.tls_rl, 1, wseq);
			}
#endif
			if (vpninfo)
				vpn_progress(vpninfo, PRG_DEBUG,
					     _("ZXSEC: CSTP %s keys reinstalled\n"),
					     is_write ? "write" : "read");
		}
		return;
	}

	if (!vpninfo || !g_zx.rl)
		return;
	if (ssl != ZX_DTLS_SESSION(vpninfo))
		return;

	if (is_write) {
		/* 写方向优先装进独立 tx_rl：TX 线程 seal/send 与主线程 RX
		 * 解密各自持有独立 fd/arena/session，可以并发提交到 SEC。 */
		struct zxsec_rl *wrl = g_zx.dtls_tx_rl ? g_zx.dtls_tx_rl : g_zx.rl;

		if (zxsec_rl_set_key(wrl, 1, key, (int)key_len, iv, epoch, 1)) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: DTLS write key install failed, batching disabled\n"));
			g_zx.dtls_key[1] = 0;
			g_zx.dtls_tx_key = 0;
			return;
		}
		g_zx.dtls_key[1] = 1;
		if (g_zx.dtls_tx_rl)
			g_zx.dtls_tx_key = 1;
#ifdef OPENCONNECT_GNUTLS
		/* 重密钥时同样按 GnuTLS 当前序号对齐（DTLS 高 16 位是 epoch）。 */
		if (oc_zxsec_gnutls_get_seq) {
			uint64_t wseq = 0;
			if (oc_zxsec_gnutls_get_seq(ssl, NULL, &wseq) == 0)
				zxsec_rl_set_seq(wrl, 1, wseq & 0xffffffffffffULL);
		}
#endif
	} else {
		if (zxsec_rl_set_key(g_zx.rl, 0, key, (int)key_len, iv, epoch, 1)) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: DTLS read key install failed, batching disabled\n"));
			g_zx.dtls_key[0] = 0;
			return;
		}
		g_zx.dtls_key[0] = 1;
	}
	vpn_progress(vpninfo, PRG_DEBUG,
		     _("ZXSEC: DTLS %s keys installed (epoch %u)\n"),
		     is_write ? "write" : "read", epoch);
}

#ifdef OPENCONNECT_OPENSSL
/* libssl t1_enc.c: tls1_change_cipher_state() 末尾的弱符号钩子 */
void oc_zxsec_on_keys(SSL *ssl, int is_dtls, int is_write,
		      uint16_t w_epoch,
		      const unsigned char *key, size_t key_len,
		      const unsigned char *iv, size_t iv_len)
{
	zxsec_on_keys((void *)ssl, is_dtls, is_write, w_epoch,
		      key, key_len, iv, iv_len);
}
#endif

#ifdef OPENCONNECT_GNUTLS
/*
 * GnuTLS constate.c: _gnutls_set_keys() 末尾的弱符号钩子。
 * 只会在 TLS1.2/DTLS1.2 密钥派生时触发（TLS1.3 走 _tls13_set_keys）。
 */
void oc_zxsec_gnutls_on_keys(void *session, int is_dtls, int epoch,
			     int is_write,
			     const unsigned char *key, size_t key_len,
			     const unsigned char *iv, size_t iv_len,
			     int cipher_id, int version_id)
{
	(void)version_id;

	/* 只接管 TLS1.2 风格的 GCM：salt(4)||seq(8)，无 XOR nonce。
	 * AES-128/256-GCM 的公开枚举值见 gnutls/gnutls.h。 */
	if (cipher_id != GNUTLS_CIPHER_AES_128_GCM &&
	    cipher_id != GNUTLS_CIPHER_AES_256_GCM)
		return;
	if (!is_dtls && version_id != GNUTLS_TLS1_2)
		return;
	if (is_dtls && version_id != GNUTLS_DTLS1_2)
		return;

	zxsec_on_keys(session, is_dtls, is_write, (uint16_t)epoch,
		      key, key_len, iv, iv_len);
}
#endif

/* -------------------- TLS1.3 密钥钩子 -------------------- */

/*
 * TLS1.3 与 1.2 的差别（RFC 8446 §5.2 / §7.3）：
 *   - 没有 4B salt：密钥 = key + 12B static IV，nonce = iv XOR seq；
 *   - application traffic key 是全新的密钥空间，两方向 seq 都从 0 起
 *     （client Finished 用的是 handshake traffic key，另一把 key）；
 *   - 外层记录头恒为 0x17/0x0303，真正的类型在密文内部，解密后从
 *     明文尾部取（0x17 数据 / 0x15 alert / 0x16 handshake=KeyUpdate）。
 * 只接 application traffic key：handshake 级密钥由库自己用（接管点在
 * 握手完成之后）。DTLS 1.3 不做（ocserv/openconnect 不协商）。
 */
static void zxsec_on_keys13(void *ssl, int is_write,
			    const unsigned char *key, size_t key_len,
			    const unsigned char *iv, size_t iv_len)
{
	struct openconnect_info *vpninfo = g_zx.vpninfo;
	int dir = is_write ? 1 : 0;

	if (iv_len != ZXREC_IV13_LEN || (key_len != 16 && key_len != 32))
		return;

	/* 与 1.2 相同：握手阶段先按会话对象暂存 */
	struct zxsec_pending_key *p = &g_zx.pend[dir];

	p->ssl = ssl;
	p->have = 1;
	p->keylen = (int)key_len;
	p->tls13 = 1;
	memcpy(p->key, key, key_len);
	memcpy(p->iv13, iv, ZXREC_IV13_LEN);

	if (g_zx.tls_active && g_zx.tls_rl && ssl == g_zx.tls_ssl &&
	    !zxsec_rl_set_key13(g_zx.tls_rl, dir, key, (int)key_len, iv)) {
		g_zx.tls_key[dir] = 1;
		if (vpninfo)
			vpn_progress(vpninfo, PRG_DEBUG,
				     _("ZXSEC: CSTP TLS1.3 %s keys reinstalled\n"),
				     is_write ? "write" : "read");
	}
}

#ifdef OPENCONNECT_OPENSSL
/* libssl tls13_enc.c: tls13_change_cipher_state() 末尾（application 级）
 * 的弱符号钩子，见 openssl 170 号补丁。 */
void oc_zxsec_on_keys13(SSL *ssl, int is_write,
			const unsigned char *key, size_t key_len,
			const unsigned char *iv, size_t iv_len)
{
	zxsec_on_keys13((void *)ssl, is_write, key, key_len, iv, iv_len);
}
#endif

#ifdef OPENCONNECT_GNUTLS
/*
 * GnuTLS constate.c: _tls13_set_keys() 末尾的弱符号钩子（110 号补丁）。
 * is_app 区分 STAGE_APP（application traffic key）与 STAGE_HS（握手级）——
 * 只接前者。STAGE_UPD_*（KeyUpdate）走 _tls13_update_keys()，不经过这里；
 * 读方向遇到 inner handshake 记录时按不支持处理（断线重连）。
 */
void oc_zxsec_gnutls13_on_keys(void *session, int is_write,
			       const unsigned char *key, unsigned key_len,
			       const unsigned char *iv, unsigned iv_len,
			       int cipher_id, int is_app)
{
	if (!is_app)
		return;
	if (cipher_id != GNUTLS_CIPHER_AES_128_GCM &&
	    cipher_id != GNUTLS_CIPHER_AES_256_GCM)
		return;

	zxsec_on_keys13(session, is_write, key, key_len, iv, iv_len);
}
#endif

/* -------------------- 生命周期 -------------------- */

void zxsec_glue_dtls_init(struct openconnect_info *vpninfo)
{
	uint8_t *arena = NULL;
	uint32_t slot_size = 0;

	/* 握手/重连前先停住 RX 解密线程：它持有 dtls_fd 的收包所有权，
	 * 新握手必须由主线程的 GnuTLS 读 socket。 */
	zx_rxworker_pause();
	g_zx.vpninfo = vpninfo;
	g_zx.tx_iov = zxrec_env_on("ZXREC_TX_IOV");
	g_zx.rx_arena = zxrec_env_on("ZXREC_RX_ARENA");
	g_zx.dbg = getenv("ZXSEC_DEBUG") != NULL;
	g_zx.no_txagg = getenv("ZXSEC_NO_TXAGG") != NULL;
	if (!g_zx.rl && zxsec_rl_init(&g_zx.rl)) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: cannot open %s, batching disabled\n"),
			     ZXSEC_DEV_SEC);
		return;
	}
	/* DTLS 写方向独立记录层：让 TX 线程的 seal/send 与 RX 线程之间的
	 * 解密使用各自的 arena/session，可以并发提交到 SEC 硬件。RX 线程
	 * 启用时也必须分离（否则主线程 TX 会与 RX 线程共用 g_zx.rl 的
	 * arena/session 及 seq）。失败则退回共用 g_zx.rl（RX 线程不启用）。 */
	if (!g_zx.dtls_tx_rl && (zx_txthread_enabled() || zx_rxthread_enabled())) {
		if (zxsec_rl_init(&g_zx.dtls_tx_rl)) {
			g_zx.dtls_tx_rl = NULL;
			vpn_progress(vpninfo, PRG_DEBUG,
				     _("ZXSEC: DTLS tx record layer init failed, fallback to shared\n"));
		}
	}
	if (g_zx.rl) {
		arena = zxsec_rl_arena(g_zx.rl, &slot_size);
		g_zx.rx_nslots = zxsec_rl_nslots(g_zx.rl);
	}
	g_zx.rx_slot_size = slot_size;
	/* RX_ARENA 要给同一数据报的第 2+ 条记录留独立槽（AAD 不能互相覆盖），
	 * 至少需要 2*RX_DGRAM_DEF 个槽；不足就退回普通 rxbuf 拷贝路径。
	 * 槽数充足时把数据报批量放大（最大 RX_DGRAM_MAX）：并入同一批的
	 * 数据报越多，一次 SUBMIT_BATCH 解的记录越多，IOCTL/SEC 中断越少。 */
	if (g_zx.rx_arena && (!arena || slot_size < ZXREC_AAD_OFF + RX_BUF ||
			      g_zx.rx_nslots < 2 * RX_DGRAM_DEF))
		g_zx.rx_arena = 0;
	g_zx.rx_dgram = RX_DGRAM_DEF;
	if (g_zx.rx_arena) {
		uint32_t cap = g_zx.rx_nslots / 2;
		const char *e = getenv("ZX_RX_DGRAM");

		if (cap > RX_DGRAM_MAX)
			cap = RX_DGRAM_MAX;
		if (cap >= RX_DGRAM_DEF)
			g_zx.rx_dgram = (int)cap;
		if (e && *e) {
			long v = strtol(e, NULL, 10);

			if (v >= 1 && (uint32_t)v <= cap)
				g_zx.rx_dgram = (int)v;
		}
	}
	g_zx.rx_coalesce_us = RX_COALESCE_US_DEF;
	g_zx.rx_target_dgrams = RX_TARGET_DGRAM_DEF;
	{
		const char *e = getenv("ZX_RX_COALESCE_US");

		if (e && *e) {
			long v = strtol(e, NULL, 10);

			if (v < 0)
				v = 0;
			if (v > RX_COALESCE_US_MAX)
				v = RX_COALESCE_US_MAX;
			g_zx.rx_coalesce_us = (int)v;
		}
		e = getenv("ZX_RX_TARGET_DGRAM");
		if (e && *e) {
			long v = strtol(e, NULL, 10);

			if (v >= 1 && v <= RX_DGRAM_MAX)
				g_zx.rx_target_dgrams = (int)v;
		}
	}
	if (!g_zx.rxbuf[0]) {
		for (int i = 0; i < RX_DGRAM_MAX; i++)
			g_zx.rxbuf[i] = malloc(RX_BUF);
	}
	if (!g_zx.tx_outbuf)
		g_zx.tx_outbuf = malloc(RX_RECS * RX_BUF);
	memset(g_zx.rxmsg, 0, sizeof(g_zx.rxmsg));
	for (int i = 0; i < RX_DGRAM_MAX; i++) {
		/* RX_ARENA：数据报直接落到第 i 个槽的数据区，省掉 rxbuf→arena */
		g_zx.rxiov[i].iov_base = g_zx.rx_arena
			? arena + (size_t)i * slot_size + ZXREC_AAD_OFF
			: g_zx.rxbuf[i];
		g_zx.rxiov[i].iov_len  = RX_BUF;
		g_zx.rxmsg[i].msg_hdr.msg_iov    = &g_zx.rxiov[i];
		g_zx.rxmsg[i].msg_hdr.msg_iovlen = 1;
	}
	g_zx.cached = 0;
	g_zx.dgram_n = g_zx.dgram_off = 0;
	g_zx.dgram_inner_off = 0;
	g_zx.rx_heavy = 0;
	g_zx.rx_last_us = 0;
	vpn_progress(vpninfo, PRG_DEBUG,
		     _("ZXSEC: DTLS rx batch: dgram=%d slots=%u arena=%d coalesce=%dus target=%d\n"),
		     g_zx.rx_dgram, g_zx.rx_nslots, g_zx.rx_arena,
		     g_zx.rx_coalesce_us, g_zx.rx_target_dgrams);
	g_zx.enabled = 0;		/* 等 gate 检查 */
	g_zx.dtls_key[0] = g_zx.dtls_key[1] = 0; /* 等库钩子送 key */
	g_zx.dtls_tx_key = 0;
	zx_txworker_flush();		/* 丢弃上一个连接的待发数据 */
}

/* 握手完成后调用：协商 DTLS1.2 + AES-GCM 才启用。
 * GnuTLS 的写序号在握手记录里已经前进，启用时必须按它的值对齐。 */
void zxsec_glue_dtls_check(struct openconnect_info *vpninfo)
{
	void *ssl = ZX_DTLS_SESSION(vpninfo);
	int ok = 0;
	const char *cipher_name = "AES-GCM";

	if (getenv("ZXSEC_DISABLE")) {
		g_zx.enabled = 0;
		return;
	}
	if (!g_zx.rl || !ssl) {
		g_zx.enabled = 0;
		return;
	}
#ifdef OPENCONNECT_OPENSSL
	{
		const SSL_CIPHER *c = SSL_get_current_cipher(ssl);
		int nid;

		if (SSL_version(ssl) == DTLS1_2_VERSION && c) {
			nid = SSL_CIPHER_get_cipher_nid(c);
			ok = (nid == NID_aes_128_gcm || nid == NID_aes_256_gcm);
			cipher_name = SSL_CIPHER_get_name(c);
		}
	}
#elif defined(OPENCONNECT_GNUTLS)
	{
		gnutls_cipher_algorithm_t c = gnutls_cipher_get(ssl);

		ok = (gnutls_protocol_get_version(ssl) == GNUTLS_DTLS1_2 &&
		      (c == GNUTLS_CIPHER_AES_128_GCM ||
		       c == GNUTLS_CIPHER_AES_256_GCM));
		if (c == GNUTLS_CIPHER_AES_128_GCM)
			cipher_name = "AES-128-GCM";
		else if (c == GNUTLS_CIPHER_AES_256_GCM)
			cipher_name = "AES-256-GCM";
	}
#endif
	if (!ok) {
		vpn_progress(vpninfo, PRG_INFO,
			     _("ZXSEC: DTLS version/cipher not AES-GCM/DTLS1.2, batching disabled\n"));
		g_zx.enabled = 0;
		return;
	}

	/* key-ready 门：TLS 库必须真的把 key/salt 送到钩子并装进 codec。
	 * 若混用了没打 keyhook 的 stock libssl/libgnutls，钩子不会被调用，
	 * dtls_key[] 仍为 0——此时必须禁用，否则会打出 ENABLED 日志却无法
	 * 解密（数据面拿不到 key）。这是与 CSTP 相同的就绪检查。 */
	if (!g_zx.dtls_key[0] || !g_zx.dtls_key[1]) {
		vpn_progress(vpninfo, PRG_INFO,
			     _("ZXSEC: DTLS keys not captured by keyhook (stock TLS library?), batching disabled\n"));
		g_zx.enabled = 0;
		return;
	}

#ifdef OPENCONNECT_GNUTLS
	if (oc_zxsec_gnutls_get_seq) {
		uint64_t wseq = 0;
		if (oc_zxsec_gnutls_get_seq(ssl, NULL, &wseq) == 0)
			zxsec_rl_set_seq(g_zx.dtls_tx_rl ? g_zx.dtls_tx_rl : g_zx.rl,
					 1, wseq & 0xffffffffffffULL);
	}
#endif
	g_zx.enabled = 1;
	vpn_progress(vpninfo, PRG_INFO,
		     _("ZXSEC: DTLS batch record layer ENABLED (%s)\n"),
		     cipher_name);
}

void zxsec_glue_dtls_activate(struct openconnect_info *vpninfo)
{
	vpninfo->zxsec_dtls_active = zxsec_glue_available();
	if (vpninfo->zxsec_dtls_active)
		zx_rxworker_resume(vpninfo);
}

void zxsec_glue_dtls_disable(void)
{
	zx_rxworker_pause();
	g_zx.enabled = 0;
	g_zx.cached = 0;
	g_zx.dgram_n = g_zx.dgram_off = 0;
	g_zx.dgram_inner_off = 0;
	/* 重连会重新握手、keyhook 重新装 key；先清掉旧epoch的就绪标志，
	 * 避免 stock 库场景下残留的 1 让 gate 误判。 */
	g_zx.dtls_key[0] = g_zx.dtls_key[1] = 0;
	g_zx.dtls_tx_key = 0;
	zx_txworker_flush();
}

/* -------------------- RX 批量 -------------------- */

/*
 * ocserv 会把多条 DTLS 记录合并进同一个 UDP 数据报（实测 1687 字节的
 * 数据报里含 2 条应用数据记录）。这里按记录头逐条切开，只保留应用数据
 * （0x17）—— 握手/CCS/alert 不经过批量层。返回可解密记录数。
 */
/* 从 g->dgram_off / dgram_inner_off 继续展开数据报里的应用数据记录。
 * 满 RX_RECS 条时停下并记录位置，剩余部分留到下一轮（不丢数据报）。
 * recslot[]：RX_ARENA 下第 1 条记录留在数据报原槽，后续记录分配额外槽，
 * 避免同报多条记录写同一槽时 AAD 互相覆盖。 */
static int flatten_dtls(struct zxsec_glue *g)
{
	int out = 0;

	for (int i = g->dgram_off; i < g->dgram_n && out < RX_RECS; i++) {
		/* RX_ARENA 时数据报直接落在 arena 槽里；rxbuf[i] 只是回退缓冲 */
		uint8_t *p = g->rxiov[i].iov_base;
		size_t len = g->rxmsg[i].msg_len;
		size_t off = (i == g->dgram_off) ? g->dgram_inner_off : 0;

		while (off + ZXREC_DTLS_HDR_LEN <= len) {
			const uint8_t *h = p + off;
			size_t rlen = ((size_t)h[11] << 8) | h[12];
			uint32_t slot;

			if (off + ZXREC_DTLS_HDR_LEN + rlen > len)
				break;		/* 截断的记录，整报丢弃剩余部分 */
			if (h[0] != 0x17 /* application_data */ ||
			    rlen < ZXREC_EXPLICIT_IV_LEN + ZXREC_TAG_LEN) {
				off += ZXREC_DTLS_HDR_LEN + rlen;
				continue;
			}
			if (out >= RX_RECS) {
				g->dgram_off = i;
				g->dgram_inner_off = off;
				return out;
			}
			if (!g->rx_arena) {
				slot = (uint32_t)out * g->rx_slot_size;
			} else if (off == 0) {
				/* 数据报首条记录：原地留在第 i 个槽 */
				slot = (uint32_t)i * g->rx_slot_size;
			} else {
				/* 同报第 2+ 条：用数据槽区之外的独立槽 */
				if (g->rx_extra_used >=
				    (int)(g->rx_nslots - (uint32_t)g->rx_dgram)) {
					g->dgram_off = i;
					g->dgram_inner_off = off;
					return out;
				}
				slot = (uint32_t)(g->rx_dgram + g->rx_extra_used)
				       * g->rx_slot_size;
				g->rx_extra_used++;
			}
			g->reciov[out].iov_base = (void *)h;
			g->reciov[out].iov_len  = ZXREC_DTLS_HDR_LEN + rlen;
			g->recslot[out] = slot;
			out++;
			off += ZXREC_DTLS_HDR_LEN + rlen;
		}
		/* 当前数据报解完，整报消费 */
		g->dgram_off = i + 1;
		g->dgram_inner_off = 0;
	}
	return out;
}

/* 收一批 DTLS 数据报（≤ g->rx_dgram）。先把内核队列里现有的数据报一次
 * 收干净；若仍不足目标且处于重负载（最近连续密集到达），最多再等
 * rx_coalesce_us 让后续数据报并进同一批，减少 SUBMIT_BATCH/中断次数。
 * 空闲时的第一批不等待，不给交互流量增加延迟。返回数据报数，0=无数据。 */
static int zx_rx_recv_batch(struct zxsec_glue *g, int fd)
{
	int total = 0;
	long long deadline = 0;

	while (total < g->rx_dgram) {
		int got = recvmmsg(fd, g->rxmsg + total,
				   (unsigned int)(g->rx_dgram - total),
				   MSG_DONTWAIT, NULL);

		if (got > 0) {
			total += got;
			continue;
		}
		if (got < 0 && errno == EINTR)
			continue;
		if (total == 0)
			return 0;	/* 空闲：不等待 */
		if (!g->rx_coalesce_us || g->rx_heavy < RX_HEAVY_THRESH ||
		    total >= g->rx_target_dgrams)
			break;
		{
			struct pollfd pfd = { .fd = fd, .events = POLLIN };
			struct timespec ts;
			long long now = zxsec_now_us();
			long long left;
			int r;

			if (!deadline)
				deadline = now + g->rx_coalesce_us;
			left = deadline - now;
			if (left <= 0)
				break;
			ts.tv_sec = (time_t)(left / 1000000);
			ts.tv_nsec = (long)((left % 1000000) * 1000);
			r = ppoll(&pfd, 1, &ts, NULL);
			if (r < 0 && errno == EINTR)
				continue;
			if (r <= 0)
				break;	/* 超时：先解现有这批 */
		}
	}
	return total;
}

/* 返回值：>0 = 记录长度（buf 已填 1B AC_PKT 类型 + 明文，与原版 ssl_nonblock_read
 *          的返回格式完全一致）；0 = 暂无数据；<0 = 错误（调用方重连） */
int zxsec_dtls_read(struct openconnect_info *vpninfo, unsigned char *buf,
		    int maxlen)
{
	struct zxsec_glue *g = &g_zx;

	/* RX 线程启用后，收包/解密/arena 拷贝都在工作线程，主线程只从
	 * 环形缓冲取明文记录；空闲返回 0，由唤醒管道驱动主循环重入。 */
	if (g_rxw.started && !g_rxw.paused)
		return zx_rxworker_pop(g, buf, maxlen);

	while (g->cached_off >= g->cached) {
		int n, r, busy = 0;

		g->cached = 0;
		g->cached_off = 0;
		/* 上一批未展开完的数据报优先处理，不重复收 */
		if (g->dgram_off >= g->dgram_n) {
			long long now_us = zxsec_now_us();
			int got;

			if (now_us - g->rx_last_us > RX_HEAVY_GAP_US)
				g->rx_heavy = 0;
			got = zx_rx_recv_batch(g, vpninfo->dtls_fd);
			if (got <= 0) {
				g->dgram_n = 0;
				return 0;	/* EAGAIN / 无数据 */
			}
			g->dgram_n = got;
			if (now_us - g->rx_last_us < RX_HEAVY_FAST_US) {
				if (g->rx_heavy < 8)
					g->rx_heavy++;
			} else {
				g->rx_heavy = 0;
			}
			g->rx_last_us = now_us;
			g->dgram_off = 0;
			g->dgram_inner_off = 0;
			g->rx_extra_used = 0;
		}
		n = flatten_dtls(g);
		if (n == 0)
			continue;		/* 本批全是非应用数据，继续收 */
		/* flatten 会推进 dgram_off；若解密因 NPU 忙失败，必须回退
		 * 这两个游标再重试，否则已收走的数据报会静默丢失。 */
		{
			int saved_off = g->dgram_off;
			size_t saved_inner = g->dgram_inner_off;

			do {
				r = zxsec_rl_open_dtls(g->rl, g->reciov, n,
						      g->plain, g->plain_len,
						      g->types, g->recslot,
						      g->rx_arena);
				if (r != -EBUSY)
					break;
				g->dgram_off = saved_off;
				g->dgram_inner_off = saved_inner;
				busy++;
				g->st_dtls_busy++;
				if (busy < ZXSEC_GLUE_BUSY_RETRIES)
					usleep(ZXSEC_GLUE_BUSY_USLEEP);
			} while (busy < ZXSEC_GLUE_BUSY_RETRIES);
		}
		if (r) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: DTLS batch decrypt failed: %s\n"),
				     strerror(-r));
			return -EIO;
		}
		g->cached = n;
	}

	{
		int i = g->cached_off;

		if (g->types[i] != 0x17) {
			/* 非应用数据记录（alert 等）：与原版行为一致，重连 */
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: non-app DTLS record type %02x\n"),
				     g->types[i]);
			return -EIO;
		}
		if (g->plain_len[i] + 1 > maxlen)
			return -EIO;
		/* 明文 = 1B AC_PKT 类型 + payload，直接还原原版格式 */
		memcpy(buf, g->plain[i].iov_base, g->plain_len[i]);
		g->cached_off++;
		g->st_dtls_rx_pkts++;
		g->st_dtls_rx_bytes += (unsigned long long)g->plain_len[i];
		return g->plain_len[i];
	}
}

/* -------------------- TX -------------------- */

/* DTLS 上行多记录合并进同一个 UDP 数据报。
 * RFC 6347 允许一个数据报内封装多条 DTLS 记录；ocserv 下行已经在这么做
 * （见 flatten_dtls 注释），客户端上行对称合并后，稀疏 ACK 攒批产生的
 * 多条小记录只需一次 UDP 发送，削掉 sendmmsg 与内核 skb 的固定开销。
 * ZX_TX_DGRAM_MERGE=0 关闭合并（回退每记录一个数据报）；
 * ZX_TX_DGRAM_MAX 覆盖单报字节上限（默认 1472 = IPv4 MTU 1500 下的
 * UDP payload 上限，保证 16 条带 timestamp 的 TCP ACK 记录合成 1 报）。 */
#define ZX_TX_DGRAM_MAX_DEF 1472
#define ZX_TX_REC_PER_DGRAM 16

struct zx_dgram_item {
	struct iovec iov[2];
	int niov;
	size_t len;
};

static int zx_tx_dgram_merge_enabled(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *e = getenv("ZX_TX_DGRAM_MERGE");

		cached = (e && e[0] == '0' && e[1] == '\0') ? 0 : 1;
	}
	return cached;
}

static size_t zx_tx_dgram_max(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *e = getenv("ZX_TX_DGRAM_MAX");
		long v = e ? atol(e) : ZX_TX_DGRAM_MAX_DEF;

		if (v < 256)
			v = 256;
		if (v > 1472)
			v = 1472;
		cached = (int)v;
	}
	return (size_t)cached;
}

/* 把 n 条线上记录（每条 1~2 个 iov）打包成若干 UDP 数据报。
 * iov_all 至少 2*RX_RECS 项；dgram_end[d] = 第 d 个数据报覆盖到的
 * 记录索引+1（保序、连续），供 sendmmsg 部分发送后换算成功记录数。 */
static int zx_dtls_pack_dgrams(const struct zx_dgram_item *items, int n,
			       struct iovec *iov_all, struct mmsghdr *msg,
			       int *dgram_end, size_t maxd, int merge)
{
	int d = 0, i = 0, used = 0;

	while (i < n) {
		int niov = 0, nrec = 0;
		size_t sz = 0;

		while (i < n && (merge ? (nrec < ZX_TX_REC_PER_DGRAM &&
					  (sz + items[i].len <= maxd || nrec == 0))
				       : (nrec == 0))) {
			for (int k = 0; k < items[i].niov; k++)
				iov_all[used++] = items[i].iov[k];
			niov += items[i].niov;
			sz += items[i].len;
			nrec++;
			i++;
		}
		memset(&msg[d], 0, sizeof(msg[d]));
		msg[d].msg_hdr.msg_iov = &iov_all[used - niov];
		msg[d].msg_hdr.msg_iovlen = (size_t)niov;
		dgram_end[d] = i;
		d++;
	}
	return d;
}

/* 发送已打包的数据报；返回成功发出的记录数（不是数据报数），
 * 与上层按 pkt 回收/requeue 的语义保持一致。调用方持 dtls_tx_lock。 */
static int zx_dtls_send_packed(int fd, struct mmsghdr *msg, int n_dgrams,
			       const int *dgram_end)
{
	int sent = -1;

	for (int tries = 0; tries < 100; tries++) {
		sent = sendmmsg(fd, msg, (unsigned int)n_dgrams, MSG_DONTWAIT);
		if (sent >= 0)
			break;
		if (errno != EAGAIN && errno != EWOULDBLOCK)
			break;
		{
			struct pollfd pfd = { .fd = fd, .events = POLLOUT,
					      .revents = 0 };

			poll(&pfd, 1, 10);
		}
	}
	if (sent > 0) {
		g_zx.st_dtls_tx_dgrams += (unsigned long long)sent;
		return dgram_end[sent - 1];
	}
	return sent;
}

/* 把 seal 输出的 wire[]（TX_IOV）或 dgram[]（回退）统一成发送项 */
static void zx_dtls_prepare_items(int tx_iov, const struct zxrec_wire *wire,
				  const struct iovec *dgram, int n,
				  struct zx_dgram_item *items)
{
	for (int i = 0; i < n; i++) {
		if (tx_iov) {
			items[i].iov[0] = wire[i].hdr;
			items[i].iov[1] = wire[i].body;
			items[i].niov = 2;
		} else {
			items[i].iov[0] = dgram[i];
			items[i].niov = 1;
		}
		items[i].len = 0;
		for (int k = 0; k < items[i].niov; k++)
			items[i].len += items[i].iov[k].iov_len;
	}
}

/* 单条记录写（keepalive/DPD 等控制包），走 codec 保持 seq 一致。
 * 与 TX 线程共用 dtls_tx_rl，故 seal+send 期间持有 dtls_tx_lock。 */
int zxsec_dtls_write(struct openconnect_info *vpninfo, void *buf, int len)
{
	struct zxsec_glue *g = &g_zx;
	struct zxsec_rl *wrl = g->dtls_tx_rl ? g->dtls_tx_rl : g->rl;
	struct iovec in = { buf, (size_t)len };
	struct zxrec_wire wire[1];
	struct iovec iov[2];
	struct msghdr msg;
	uint8_t *outbuf = g->tx_outbuf;
	size_t outcap = RX_RECS * RX_BUF;
	size_t outlen = 0;
	struct iovec dgram[1];
	int nd = 0, nw = 0, r = -EIO;

	pthread_mutex_lock(&g->dtls_tx_lock);
	if (g->tx_iov) {
		/* 记录头 + 显式 IV 与密文是 arena 里相邻的两个 iov，
		 * sendmsg 直接引用，不再拷贝到 tx_outbuf。 */
		for (int busy = 0; busy < ZXSEC_GLUE_BUSY_RETRIES; busy++) {
			r = zxsec_rl_seal_wire(wrl, 1, &in, 1, wire, 1,
					       &nw, NULL);
			if (r != -EBUSY)
				break;
			g->st_dtls_busy++;
			usleep(ZXSEC_GLUE_BUSY_USLEEP);
		}
		if (r) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: DTLS seal failed: %s\n"), strerror(-r));
			goto out_err;
		}
		iov[0] = wire[0].hdr;
		iov[1] = wire[0].body;
		memset(&msg, 0, sizeof(msg));
		msg.msg_iov = iov;
		msg.msg_iovlen = 2;
		r = (int)sendmsg(vpninfo->dtls_fd, &msg, MSG_DONTWAIT);
	} else {
		/* 复用批量路径的堆缓冲；与 TX 线程通过 dtls_tx_lock 串行。 */
		if (!outbuf) {
			vpn_progress(vpninfo, PRG_ERR, _("ZXSEC: tx buffer unavailable\n"));
			goto out_err;
		}
		for (int busy = 0; busy < ZXSEC_GLUE_BUSY_RETRIES; busy++) {
			r = zxsec_rl_seal(wrl, 1, &in, 1, outbuf, outcap, &outlen,
					  dgram, 1, &nd);
			if (r != -EBUSY)
				break;
			g->st_dtls_busy++;
			usleep(ZXSEC_GLUE_BUSY_USLEEP);
		}
		if (r) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: DTLS seal failed: %s\n"), strerror(-r));
			goto out_err;
		}
		r = (int)send(vpninfo->dtls_fd, dgram[0].iov_base, dgram[0].iov_len,
			      MSG_DONTWAIT);
	}
	pthread_mutex_unlock(&g->dtls_tx_lock);
	if (r < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			monitor_write_fd(vpninfo, dtls);
			return 0;
		}
		return -EIO;
	}
	g->st_dtls_tx_pkts++;
	g->st_dtls_tx_bytes += (unsigned long long)len;
	return len;

out_err:
	pthread_mutex_unlock(&g->dtls_tx_lock);
	return -EIO;
}

/* MTU 探测/keepalive 使用的阻塞语义包装（openconnect_dtls_read/write）。 */
int zxsec_dtls_write_wait(struct openconnect_info *vpninfo, void *buf, int len)
{
	int r = zxsec_dtls_write(vpninfo, buf, len);

	zxsec_stats_maybe_dump();
	while (r == 0) {
		struct pollfd pfd = { .fd = vpninfo->dtls_fd,
				      .events = POLLOUT, .revents = 0 };
		int pr;

		do {
			pr = poll(&pfd, 1, -1);
		} while (pr < 0 && errno == EINTR);
		if (pr < 0)
			return -EIO;
		r = zxsec_dtls_write(vpninfo, buf, len);
	}
	return r;
}

int zxsec_dtls_read_wait(struct openconnect_info *vpninfo, void *buf, int len,
			 unsigned ms)
{
	struct timeval start, now;
	unsigned elapsed = 0;

	zxsec_stats_maybe_dump();
	gettimeofday(&start, NULL);
	for (;;) {
		int r = zxsec_dtls_read(vpninfo, buf, len);

		if (r != 0)
			return r;
		if (ms) {
			gettimeofday(&now, NULL);
			elapsed = (unsigned)((now.tv_sec - start.tv_sec) * 1000 +
					     (now.tv_usec - start.tv_usec) / 1000);
			if (elapsed >= ms)
				return -ETIMEDOUT;
		}
		{
			struct pollfd pfd = { .events = POLLIN, .revents = 0 };
			int timeout = ms ? (int)(ms - elapsed) : -1;
			int pr, rxw;

			/* RX 线程活跃时 dtls_fd 由工作线程消费，主线程轮询
			 * 它永远等不到；改为等唤醒管道（可用记录/错误）。 */
			rxw = g_rxw.started && !g_rxw.paused &&
			      g_rxw.wake_rd >= 0;
			pfd.fd = rxw ? g_rxw.wake_rd : vpninfo->dtls_fd;
			do {
				pr = poll(&pfd, 1, timeout);
			} while (pr < 0 && errno == EINTR);
			if (pr < 0)
				return -EIO;
			if (!pr)
				return -ETIMEDOUT;
			if (rxw)
				zxsec_rx_drain_wake();
		}
	}
}

/*
 * TX 批量：一次榨干 outgoing_queue（≤RX_RECS 包）→ 一次 SUBMIT_BATCH
 * → 多记录合并 UDP 数据报 → sendmmsg。
 * 返回值与原版循环语义兼容：>0 发送包数；0 = EAGAIN（已 requeue）；<0 错误。
 * 注意：DTLS 压缩启用时不做批量（deflate_pkt 是共享单缓冲），返回 -ENOSYS
 * 由调用方回退逐包路径。
 */
int zxsec_dtls_tx_batch(struct openconnect_info *vpninfo)
{
	struct zxsec_glue *g = &g_zx;
	struct pkt *pkts[RX_RECS];
	struct iovec in[RX_RECS], dgram[RX_RECS];
	struct zxrec_wire wire[RX_RECS];
	struct mmsghdr msg[RX_RECS];
	uint8_t *outbuf = g->tx_outbuf;
	size_t outcap = RX_RECS * RX_BUF;
	size_t outlen = 0;
	int np = 0, n_dgrams = 0, n_wire = 0, sent, r, send_errno;
	struct zxsec_rl *wrl;

	if (vpninfo->dtls_compr)
		return -ENOSYS;
	if (!g->tx_iov && !outbuf)
		return -ENOMEM;

	/* TX 线程路径：主循环只把 outgoing_queue 移交给线程并回收 pkt，
	 * seal + sendmmsg 在工作线程里完成（与 RX 跨核并行）。 */
	if (zx_txworker_ready(g) && !vpninfo->dtls_tos_optname)
		return zx_txworker_handoff(vpninfo);

	wrl = g->dtls_tx_rl ? g->dtls_tx_rl : g->rl;

	while (vpninfo->outgoing_queue.head && np < RX_RECS) {
		struct pkt *this = dequeue_packet(&vpninfo->outgoing_queue);

		if (vpninfo->dtls_tos_optname)
			udp_tos_update(vpninfo, this);
		this->cstp.hdr[7] = AC_PKT_DATA;
		in[np].iov_base = &this->cstp.hdr[7];   /* 1B 类型 + payload */
		in[np].iov_len  = (size_t)this->len + 1;
		pkts[np++] = this;
	}
	if (!np)
		return 0;

	/* NPU 忙时重试：in[] 与 pkts[] 全部保持有效，无需 requeue。
	 * record 层已做短退避，这里只兜底极少数持续忙的情况。
	 * 与 TX 线程共享 dtls_tx_rl：seal 到 sendmmsg 完成前持有锁。 */
	pthread_mutex_lock(&g->dtls_tx_lock);
	for (int busy = 0; busy < ZXSEC_GLUE_BUSY_RETRIES; busy++) {
		if (g->tx_iov)
			r = zxsec_rl_seal_wire(wrl, 1, in, np, wire, RX_RECS,
					       &n_wire, NULL);
		else
			r = zxsec_rl_seal(wrl, 1, in, np, outbuf, outcap, &outlen,
					  dgram, np, &n_dgrams);
		if (r != -EBUSY)
			break;
		g->st_dtls_busy++;
		usleep(ZXSEC_GLUE_BUSY_USLEEP);
	}
	if (r) {
		pthread_mutex_unlock(&g->dtls_tx_lock);
		/* 失败：按逆序 requeue，保持原顺序 */
		for (int i = np - 1; i >= 0; i--)
			requeue_packet(&vpninfo->outgoing_queue, pkts[i]);
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: DTLS batch seal failed: %s\n"),
			     strerror(-r));
		return -EIO;
	}

	{
		int n_recs = g->tx_iov ? n_wire : n_dgrams;
		int dgram_end[RX_RECS];
		struct iovec iov_all[2 * RX_RECS];
		struct zx_dgram_item items[RX_RECS];

		zx_dtls_prepare_items(g->tx_iov, wire, dgram, n_recs, items);
		n_dgrams = zx_dtls_pack_dgrams(items, n_recs, iov_all, msg,
					       dgram_end, zx_tx_dgram_max(),
					       zx_tx_dgram_merge_enabled());
		sent = zx_dtls_send_packed(vpninfo->dtls_fd, msg, n_dgrams,
					   dgram_end);
	}
	send_errno = errno;
	pthread_mutex_unlock(&g->dtls_tx_lock);
	if (sent < 0) {
		if (send_errno == EAGAIN || send_errno == EWOULDBLOCK) {
			for (int i = np - 1; i >= 0; i--)
				requeue_packet(&vpninfo->outgoing_queue, pkts[i]);
			monitor_write_fd(vpninfo, dtls);
			return 0;
		}
		for (int i = np - 1; i >= 0; i--)
			requeue_packet(&vpninfo->outgoing_queue, pkts[i]);
		return -EIO;
	}
	for (int i = 0; i < sent; i++)
		free_pkt(vpninfo, pkts[i]);
	if (sent < np) {
		/* 部分发送：剩余按逆序 requeue，保持原顺序 */
		for (int i = np - 1; i >= sent; i--)
			requeue_packet(&vpninfo->outgoing_queue, pkts[i]);
	}
	return sent;
}

/* -------------------- CSTP / TLS1.2 -------------------- */

/*
 * 与 DTLS 的差别：
 *  - 没有数据报边界：一次 read 可能带回多条记录，也可能只有半条；
 *  - 读方向的 seq 来自记录体内的 8B 显式 nonce（OpenSSL 用 seq 填充），
 *    不需要自己维护；写方向按 TLS 库的当前 seq 对齐（OpenSSL 为 1，
 *    GnuTLS 需要读它的 sequence_number），此后所有 application_data
 *    都经过本层，计数器连续；
 *  - 接管点必须在 TLS 握手刚完成时（openconnect_*_connect 尾部）：
 *    认证 POST、HTTP CONNECT 也是普通 application_data，seq 必须从它们
 *    开始连续计数。晚到 CONNECT 前才接管的话，前面那些记录已经把 seq
 *    用掉了，第一条记录就会因 nonce/AAD 里的 seq 不匹配被服务端丢弃
 *    （现象：CONNECT 无响应、连接被关，重连一次反而好了——因为新连接
 *    上 CONNECT 是第一条应用记录）。
 */

/* ---- kTLS（可选，默认关）----
 * 把 CSTP 的记录层交给内核：握手完把 traffic key 装进 TLS_TX/TLS_RX，
 * 之后 socket 上读写的就是明文。它不改变线上格式，只是把“用户态自管
 * 记录层 + SUBMIT_BATCH”换成“内核逐记录 crypto”。
 *
 * 注意：ZX279133 的 SEC 驱动没有实现 tls_dev_add（CONFIG_TLS_DEVICE 也
 * 没开），所以 kTLS 走的是软件 crypto 路径，每条记录一次异步 aead 请求，
 * 不是批量。这个分支的定位是简化记录层，不是省 CPU；是否更快取决于
 * 单条 SEC 请求开销与省下的拷贝/uncached 读之间的对比。
 *
 * TLS1.3 的 post-handshake 消息（NewSessionTicket / KeyUpdate）kTLS 无法
 * 交给用户态，收到会解密失败，所以 TLS1.3 需要显式 ZXSEC_KTLS_TLS13=1。
 */

/* 内核 TLS1.2 的 nonce = salt(4) || explicit_iv(8)，explicit_iv 在加密时
 * 被 rec_seq 覆盖；TLS1.3 的 nonce = static_iv(12) XOR seq，内核同样按
 * salt || iv 拼，所以 iv13 要拆成 salt=前 4 字节、iv=后 8 字节。 */
static int ktls_set_key(int fd, int tx, int ver, int keylen,
			const uint8_t *key, const uint8_t *iv,
			const uint8_t *salt, uint64_t seq)
{
	union {
		struct tls12_crypto_info_aes_gcm_128 g128;
		struct tls12_crypto_info_aes_gcm_256 g256;
	} ci;
	uint8_t *rec_seq;
	socklen_t clen;
	int i;

	memset(&ci, 0, sizeof(ci));
	if (keylen == 16) {
		ci.g128.info.version = (unsigned short)ver;
		ci.g128.info.cipher_type = TLS_CIPHER_AES_GCM_128;
		memcpy(ci.g128.key, key, 16);
		memcpy(ci.g128.iv, iv, 8);
		memcpy(ci.g128.salt, salt, 4);
		rec_seq = ci.g128.rec_seq;
		clen = sizeof(ci.g128);
	} else if (keylen == 32) {
		ci.g256.info.version = (unsigned short)ver;
		ci.g256.info.cipher_type = TLS_CIPHER_AES_GCM_256;
		memcpy(ci.g256.key, key, 32);
		memcpy(ci.g256.iv, iv, 8);
		memcpy(ci.g256.salt, salt, 4);
		rec_seq = ci.g256.rec_seq;
		clen = sizeof(ci.g256);
	} else {
		return -EINVAL;
	}
	for (i = 0; i < 8; i++)
		rec_seq[i] = (uint8_t)(seq >> (56 - 8 * i));

	return setsockopt(fd, SOL_TLS, tx ? TLS_TX : TLS_RX, &ci, clen);
}

static int ktls_install(struct openconnect_info *vpninfo, int is13,
			const struct zxsec_pending_key *rd,
			const struct zxsec_pending_key *wr)
{
	int fd = vpninfo->ssl_fd;
	int ver = is13 ? TLS_1_3_VERSION : TLS_1_2_VERSION;
	uint8_t zero8[8] = { 0 };
	uint64_t rseq = is13 ? 0 : 1;
	uint64_t wseq = is13 ? 0 : 1;
	const uint8_t *riv, *wiv, *rsalt, *wsalt;

	if (!rd->have || !wr->have || rd->keylen != wr->keylen)
		return -EINVAL;

	if (is13) {
		rsalt = rd->iv13;
		riv = rd->iv13 + 4;
		wsalt = wr->iv13;
		wiv = wr->iv13 + 4;
	} else {
		riv = wiv = zero8;
		rsalt = rd->salt;
		wsalt = wr->salt;
	}

#ifdef OPENCONNECT_GNUTLS
	/* GnuTLS 的握手记录数不固定，必须读它当前的 sequence_number；
	 * OpenSSL 固定从 1 开始（Finished 用掉 0）。 */
	if (!is13 && oc_zxsec_gnutls_get_seq) {
		uint64_t rs = 0, ws = 0;

		if (oc_zxsec_gnutls_get_seq(g_zx.tls_ssl, &rs, &ws) == 0) {
			rseq = rs;
			wseq = ws;
		}
	}
#endif

	if (setsockopt(fd, SOL_TCP, TCP_ULP, "tls", 4) < 0) {
		vpn_progress(vpninfo, PRG_DEBUG,
			     _("ZXSEC: kTLS TCP_ULP failed: %s\n"),
			     strerror(errno));
		return -errno;
	}
	if (ktls_set_key(fd, 1, ver, wr->keylen, wr->key, wiv, wsalt,
			 wseq) < 0) {
		vpn_progress(vpninfo, PRG_DEBUG,
			     _("ZXSEC: kTLS TLS_TX failed: %s\n"),
			     strerror(errno));
		/* ULP 已装上，无法退回用户态记录层 */
		return -EIO;
	}
	if (ktls_set_key(fd, 0, ver, rd->keylen, rd->key, riv, rsalt,
			 rseq) < 0) {
		vpn_progress(vpninfo, PRG_DEBUG,
			     _("ZXSEC: kTLS TLS_RX failed: %s\n"),
			     strerror(errno));
		return -EIO;
	}
	return 0;
}

int zxsec_cstp_active(struct openconnect_info *vpninfo)
{
	if (!g_zx.tls_active || !g_zx.tls_rl || !g_zx.tls_rxbuf || !g_zx.tls_plbuf)
		return 0;
	if (ZX_HTTPS_SESSION(vpninfo) != g_zx.tls_ssl)
		return 0;
	return 1;
}

/* 连接关闭时调用：清掉与这条 SSL 绑定的全部状态。
 * 不清的话下一个 SSL 可能分到同一地址，zxsec_cstp_active() 会误判成
 * 已经被接管，用旧 key 去解密新连接的数据。 */
void zxsec_glue_tls_unbind(struct openconnect_info *vpninfo)
{
	(void)vpninfo;
	g_zx.tls_active = 0;
	g_zx.tls_ssl = NULL;
	g_zx.tls_key[0] = g_zx.tls_key[1] = 0;
	g_zx.tls13 = 0;
	g_zx.tls_rxoff = g_zx.tls_rxlen = 0;
	g_zx.tls_pl_n = g_zx.tls_pl_idx = 0;
	g_zx.tls_tx_len = g_zx.tls_tx_off = g_zx.tls_tx_done = 0;
	g_zx.tls_tx_plen = 0;
	g_zx.tls_tx_batch = 0;
	g_zx.tls_tx_nwire = 0;
	g_zx.tls_tx_wire_len = 0;
	g_zx.ktls = 0;
	g_zx.ktls_ver = 0;
	zxsec_wipe_pending(&g_zx.pend[0]);
	zxsec_wipe_pending(&g_zx.pend[1]);
	g_zx.pend[0].have = g_zx.pend[1].have = 0;
	g_zx.pend[0].tls13 = g_zx.pend[1].tls13 = 0;
}

/* 握手结束后调用一次：装 key、做 gate 检查（TLS1.2 与 TLS1.3 两个分支） */
void zxsec_glue_tls_bind(struct openconnect_info *vpninfo)
{
	void *ssl = ZX_HTTPS_SESSION(vpninfo);
	int ok = 0;
	const char *cipher_name = "AES-GCM";
	struct zxsec_pending_key ktls_rd = { 0 }, ktls_wr = { 0 };
	const char *ktls_env;
	int have_ktls_keys = 0;
	int is13;

	g_zx.vpninfo = vpninfo;
	g_zx.tx_iov = zxrec_env_on("ZXREC_TX_IOV");
	g_zx.rx_split = zxrec_env_on("ZXREC_RX_SPLIT");
	g_zx.dbg = getenv("ZXSEC_DEBUG") != NULL;
	g_zx.no_txagg = getenv("ZXSEC_NO_TXAGG") != NULL;
	g_zx.tls_active = 0;
	g_zx.ktls = 0;
	g_zx.ktls_ver = 0;
	g_zx.tls_key[0] = g_zx.tls_key[1] = 0;
	g_zx.tls13 = 0;
	g_zx.tls_ssl = ssl;
	g_zx.tls_rxoff = g_zx.tls_rxlen = 0;
	g_zx.tls_pl_n = g_zx.tls_pl_idx = 0;

	if (!ssl || getenv("ZXSEC_DISABLE"))
		return;

	g_zx.userptr = zx_cw_enabled() ? 0 : zxrec_env_on("ZXSEC_USERPTR");
	g_zx.userptr_ok = 0;
	if (g_zx.userptr && !zxsec_userptr_supported()) {
		/* 内核没有这个 UAPI：不报错，静默退回 arena，功能不受影响 */
		if (g_zx.dbg)
			fprintf(stderr,
				"[cstp] kernel has no USER_PTR support, using arena\n");
		g_zx.userptr = 0;
		g_zx.userptr_ok = -1;
	}
	if (!g_zx.tls_rxbuf) {
		size_t cap = 0;

		if (g_zx.userptr)
			g_zx.tls_rxbuf = zxsec_alloc_huge(&cap);
		if (g_zx.tls_rxbuf) {
			/* 尾部留 64 KiB：单条记录最大 16 KiB，这样任何一条都
			 * 不会跨 2 MiB 大页边界，物理连续性才有保证。 */
			g_zx.tls_rxbuf_huge = 1;
			g_zx.tls_rxbuf_cap = cap > 65536 ? cap - 65536 : cap;
		} else {
			/* 没预留 hugetlb：原地解密用不了，退回普通缓冲 */
			g_zx.userptr = 0;
			g_zx.userptr_ok = -1;
			g_zx.tls_rxbuf = malloc(CSTP_RXBUF);
			g_zx.tls_rxbuf_cap = CSTP_RXBUF;
		}
	}
	/* 原地解密要求明文留在 RX 缓冲里被上层直接读走；非 split 模式会
	 * 再 memcpy 一份到 tls_plbuf，等于把省下的拷贝又加回来。 */
	if (g_zx.userptr && !g_zx.rx_split)
		g_zx.rx_split = 1;
	if (!g_zx.tls_plbuf)
		g_zx.tls_plbuf = malloc(CSTP_PLBUF);
	if (!g_zx.tls_txbuf)
		g_zx.tls_txbuf = malloc(CSTP_TXBUF);
	if (!g_zx.tls_agg)
		g_zx.tls_agg = malloc(CSTP_AGGMAX);
	if (!g_zx.tls_rxbuf || !g_zx.tls_plbuf || !g_zx.tls_txbuf || !g_zx.tls_agg)
		return;

	if (!g_zx.tls_rl && zxsec_rl_init(&g_zx.tls_rl)) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: cannot open %s, CSTP offload disabled\n"),
			     ZXSEC_DEV_SEC);
		return;
	}
	/* RX_SPLIT：写方向用独立 arena，seal 才不会覆盖尚未读完的明文槽 */
	if (g_zx.rx_split && !g_zx.tls_wrl && zxsec_rl_init(&g_zx.tls_wrl)) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: cannot open %s for CSTP TX arena, split disabled\n"),
			     ZXSEC_DEV_SEC);
		g_zx.rx_split = 0;
	}

	/* 两个方向的 pend 必须是同一个 TLS 版本（一次连接不可能混用） */
	is13 = g_zx.pend[0].tls13 || g_zx.pend[1].tls13;
	if ((g_zx.pend[0].have && g_zx.pend[0].tls13 != is13) ||
	    (g_zx.pend[1].have && g_zx.pend[1].tls13 != is13)) {
		vpn_progress(vpninfo, PRG_DEBUG,
			     _("ZXSEC: CSTP mixed TLS version keys, record layer disabled\n"));
		return;
	}
	g_zx.tls13 = is13;

	for (int dir = 0; dir < 2; dir++) {
		struct zxsec_pending_key *p = &g_zx.pend[dir];
		struct zxsec_rl *kr = (dir == 1 && g_zx.rx_split)
			? g_zx.tls_wrl : g_zx.tls_rl;
		int r;

		if (!p->have || p->ssl != ssl)
			continue;
		if (p->tls13)
			r = zxsec_rl_set_key13(kr, dir, p->key,
					       p->keylen, p->iv13);
		else
			r = zxsec_rl_set_key(kr, dir, p->key,
					     p->keylen, p->salt, 0, 0);
		if (r) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: CSTP %s key install failed\n"),
				     dir ? "write" : "read");
			return;
		}
		g_zx.tls_key[dir] = 1;
		if (getenv("ZXSEC_DEBUG"))
			fprintf(stderr,
				"[cstp] bind %s ver=%s key=%02x%02x%02x%02x..%02x iv=%02x%02x%02x%02x ssl=%p\n",
				dir ? "wr" : "rd", p->tls13 ? "tls13" : "tls12",
				p->key[0], p->key[1], p->key[2],
				p->key[3], p->key[p->keylen - 1],
				p->tls13 ? p->iv13[0] : p->salt[0],
				p->tls13 ? p->iv13[1] : p->salt[1],
				p->tls13 ? p->iv13[2] : p->salt[2],
				p->tls13 ? p->iv13[3] : p->salt[3], p->ssl);
	}

	if (!g_zx.tls_key[0] || !g_zx.tls_key[1]) {
		vpn_progress(vpninfo, PRG_DEBUG,
			     _("ZXSEC: CSTP keys not captured, record layer disabled\n"));
		return;
	}

	/* 两方向密钥已装进硬件会话，用户态暂存副本不再需要。
	 * kTLS 需要原始 key/iv，先拷一份到栈上，装完立刻清。 */
	memcpy(&ktls_rd, &g_zx.pend[0], sizeof(ktls_rd));
	memcpy(&ktls_wr, &g_zx.pend[1], sizeof(ktls_wr));
	have_ktls_keys = 1;
	zxsec_wipe_pending(&g_zx.pend[0]);
	zxsec_wipe_pending(&g_zx.pend[1]);

#ifdef OPENCONNECT_OPENSSL
	{
		const SSL_CIPHER *c = SSL_get_current_cipher(ssl);
		int nid = c ? SSL_CIPHER_get_cipher_nid(c) : NID_undef;

		if (nid == NID_aes_128_gcm || nid == NID_aes_256_gcm) {
			if (is13 && SSL_version(ssl) == TLS1_3_VERSION) {
				ok = 1;
				cipher_name = c ? SSL_CIPHER_get_name(c)
						: "TLS1.3-AES-GCM";
			} else if (!is13 && SSL_version(ssl) == TLS1_2_VERSION) {
				ok = 1;
				cipher_name = c ? SSL_CIPHER_get_name(c) : "AES-GCM";
			}
		}
	}
#elif defined(OPENCONNECT_GNUTLS)
	{
		gnutls_cipher_algorithm_t c = gnutls_cipher_get(ssl);
		gnutls_protocol_t v = gnutls_protocol_get_version(ssl);

		if (c == GNUTLS_CIPHER_AES_128_GCM ||
		    c == GNUTLS_CIPHER_AES_256_GCM) {
			if (is13 && v == GNUTLS_TLS1_3) {
				ok = 1;
				cipher_name = (c == GNUTLS_CIPHER_AES_128_GCM)
					      ? "TLS1.3-AES-128-GCM"
					      : "TLS1.3-AES-256-GCM";
			} else if (!is13 && v == GNUTLS_TLS1_2) {
				ok = 1;
				cipher_name = (c == GNUTLS_CIPHER_AES_128_GCM)
					      ? "AES-128-GCM" : "AES-256-GCM";
			}
		}
	}
#endif
	if (!ok) {
		zxsec_wipe_pending(&ktls_rd);
		zxsec_wipe_pending(&ktls_wr);
		vpn_progress(vpninfo, PRG_DEBUG,
			     _("ZXSEC: CSTP version/cipher not supported by record layer, disabled\n"));
		return;
	}

#ifdef OPENCONNECT_GNUTLS
	if (!is13) {
		/* OpenSSL 的 Finished 用掉 seq 0，所以 set_key() 默认从 1 起。
		 * GnuTLS 的握手记录数不固定，直接读取它当前的 sequence_number。
		 * TLS1.3 不需要：application traffic key 是新密钥空间，
		 * set_key13() 已经把两方向 seq 归 0，读 EPOCH_WRITE_CURRENT
		 * 得到的也是同一个值。 */
		if (oc_zxsec_gnutls_get_seq) {
			uint64_t wseq = 0;
			if (oc_zxsec_gnutls_get_seq(ssl, NULL, &wseq) == 0)
				zxsec_rl_set_seq(g_zx.rx_split ? g_zx.tls_wrl
							       : g_zx.tls_rl, 1, wseq);
		}
	}
#endif

	g_zx.tls_active = 1;

	/* kTLS 可选路径：默认关，只有显式 ZXSEC_KTLS=1 才启用。
	 * TLS1.3 还需要 ZXSEC_KTLS_TLS13=1（post-handshake 消息风险）。 */
	ktls_env = getenv("ZXSEC_KTLS");
	if (have_ktls_keys && ktls_env && strcmp(ktls_env, "0")) {
		const char *e13 = getenv("ZXSEC_KTLS_TLS13");
		int allow13 = e13 && strcmp(e13, "0");
		int kr = -1;

		if (is13 && !allow13) {
			vpn_progress(vpninfo, PRG_INFO,
				     _("ZXSEC: kTLS skipped for TLS1.3 (set ZXSEC_KTLS_TLS13=1 to force)\n"));
		} else {
			kr = ktls_install(vpninfo, is13, &ktls_rd, &ktls_wr);
		}
		if (kr == 0) {
			g_zx.ktls = 1;
			g_zx.ktls_ver = is13 ? TLS_1_3_VERSION : TLS_1_2_VERSION;
			vpn_progress(vpninfo, PRG_INFO,
				     _("ZXSEC: CSTP kTLS ENABLED (%s)\n"),
				     cipher_name);
		} else if (kr == -EIO) {
			/* TCP_ULP 已经装上，socket 上的数据从此由内核
			 * 记录层解释；用户态记录层再读写只会双重加解密。 */
			g_zx.tls_active = 0;
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: kTLS key install failed after TCP_ULP, connection unusable\n"));
		} else if (kr != -1) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: kTLS setup failed, keeping userspace record layer\n"));
		}
	}
	zxsec_wipe_pending(&ktls_rd);
	zxsec_wipe_pending(&ktls_wr);

	if (!g_zx.ktls)
		vpn_progress(vpninfo, PRG_INFO,
			     _("ZXSEC: CSTP batch record layer ENABLED (%s)\n"),
			     cipher_name);
}

static int cstp_write_full(int fd, const uint8_t *p, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, p + off, len - off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return (int)off;	/* 写到哪里算哪里 */
			return -1;
		}
		if (!n)
			return -1;
		off += (size_t)n;
	}
	return (int)len;
}

/* 非阻塞 writev：跳过已经写掉的 skip 字节，返回本次新写出的字节数。
 * 0 = 一个字节都没写就 EAGAIN；-1 = 错误。 */
static int cstp_writev_at(int fd, const struct zxrec_wire *wire,
			  int nwire, size_t skip)
{
	struct iovec tmp[ZXREC_MAX_BATCH * 2];
	int i, n = 0;

	for (i = 0; i < nwire && n < ZXREC_MAX_BATCH * 2; i++) {
		const struct iovec *part[2] = { &wire[i].hdr, &wire[i].body };

		for (int k = 0; k < 2 && n < ZXREC_MAX_BATCH * 2; k++) {
			if (skip >= part[k]->iov_len) {
				skip -= part[k]->iov_len;
				continue;
			}
			tmp[n] = *part[k];
			tmp[n].iov_base = (uint8_t *)part[k]->iov_base + skip;
			tmp[n].iov_len -= skip;
			n++;
			skip = 0;
		}
	}
	if (!n)
		return 0;
	for (;;) {
		ssize_t w = writev(fd, tmp, n);

		if (w > 0)
			return (int)w;
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return 0;
		return -1;
	}
}

/* 非阻塞读一次进 rxbuf（顺带把残留移到头部）。
 * 返回 1 = 读到数据；0 = 暂无数据（EAGAIN）；-1 = 致命错误；-2 = 对端关闭。 */
static int cstp_fill(struct zxsec_glue *g, struct openconnect_info *vpninfo)
{
	ssize_t n;

	if (g->tls_rxoff && g->tls_rxlen) {
		memmove(g->tls_rxbuf, g->tls_rxbuf + g->tls_rxoff, g->tls_rxlen);
		g->tls_rxoff = 0;
	} else if (!g->tls_rxlen) {
		g->tls_rxoff = 0;
	}

	if (g->tls_rxlen >= g->tls_rxbuf_cap) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: CSTP rx buffer full without a complete record\n"));
		return -1;
	}

	for (;;) {
		n = read(vpninfo->ssl_fd, g->tls_rxbuf + g->tls_rxlen,
			 g->tls_rxbuf_cap - g->tls_rxlen);
		if (n < 0 && errno == EINTR)
			continue;
		break;
	}

	if (n == 0)
		return -2;
	if (n < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return 0;
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: CSTP read failed: %s\n"), strerror(errno));
		return -1;
	}

	g->tls_rxlen += (size_t)n;
	return 1;
}

/* ---- kTLS 的收发 ----
 * 内核接管记录层后 socket 上是明文流：
 *   RX：一次 read 可能带回多帧，也可能只有半帧，必须按 CSTP 头自己切；
 *   TX：一次 write 必须恰好一帧——ocserv 的 parse_cstp_data() 校验
 *       buf_size == 8 + pktlen，部分写会被拆成两条记录而断连。
 */
static int ktls_cstp_read(struct zxsec_glue *g,
			  struct openconnect_info *vpninfo,
			  void *buf, int maxlen)
{
	for (;;) {
		size_t avail = g->tls_rxlen;
		size_t off = g->tls_rxoff;
		size_t want = 0;

		if (avail) {
			if (maxlen == 1) {
				/* http.c 的 ssl_gets() 逐字节读，此时还不是
				 * CSTP 帧，按流返回，不能解析帧头。 */
				want = 1;
			} else if (avail >= 8) {
				size_t plen = ((size_t)g->tls_rxbuf[off + 4] << 8)
					      | g->tls_rxbuf[off + 5];

				if (plen > CSTP_MAX_PLAIN) {
					vpn_progress(vpninfo, PRG_ERR,
						     _("ZXSEC: kTLS bad CSTP length %zu\n"),
						     plen);
					return -EIO;
				}
				want = 8 + plen;
				if (want > (size_t)maxlen)
					want = (size_t)maxlen;
			}
			/* avail < 8 且不是逐字节读：等齐帧头再返回 */

			if (want && avail >= want) {
				memcpy(buf, g->tls_rxbuf + off, want);
				g->tls_rxoff += want;
				g->tls_rxlen -= want;
				if (!g->tls_rxlen)
					g->tls_rxoff = 0;
				if (maxlen != 1) {
					/* 逐字节读是 HTTP 阶段，不算隧道包 */
					g->st_cstp_rx_pkts++;
					g->st_cstp_rx_bytes +=
						(unsigned long long)want;
				}
				return (int)want;
			}
		}

		{
			int f = cstp_fill(g, vpninfo);

			if (f > 0)
				continue;
			if (f == -2)
				return 0;	/* EOF */
			if (f < 0)
				return -EIO;
			return -EAGAIN;
		}
	}
}

static int ktls_cstp_write(struct zxsec_glue *g,
			   struct openconnect_info *vpninfo,
			   void *buf, int len)
{
	ssize_t n;

	if (len == 0)
		return 0;

	n = send(vpninfo->ssl_fd, buf, (size_t)len,
		 MSG_DONTWAIT | MSG_NOSIGNAL);
	if (n < 0) {
		if (errno == EINTR || errno == EAGAIN ||
		    errno == EWOULDBLOCK)
			return -EAGAIN;
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: kTLS write failed: %s\n"),
			     strerror(errno));
		return -EIO;
	}
	if (n != (ssize_t)len) {
		/* 内核已经把前面的字节作为一条记录加密并排队，剩余部分
		 * 再写就是第二条记录。这个连接无法继续用。 */
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: kTLS short write %zd/%d\n"), n, len);
		return -EIO;
	}

	g->st_cstp_tx_pkts++;
	g->st_cstp_tx_bytes += (unsigned long long)len;
	return len;
}

/* 返回约定与 ssl_nonblock_read 一致：>0 字节数；0 = 连接结束；
 * -EAGAIN = 暂无数据（调用方决定等还是当 0）；<0 其他错误。
 *
 * 批量策略：上限固定 64（rl->max_batch），但每批条数 n 由积压量决定——
 * 拿到第一条完整记录后先不急着解密，继续非阻塞读把 socket 里已经到达的
 * 记录抽进 rxbuf，攒到 maxb 条或读到 EAGAIN 才发一次 SUBMIT_BATCH。
 * 对端没数据时第一次 top-up 就 EAGAIN，所以不会增加延迟（只是把“立刻
 * 到达的”数据合并成一批）；忙时积压多少就提交多少，最多 64。 */
/* CSTP 解密线程：与主线程构成两级流水线，把 SEC ioctl 等待和
 * WC arena 明文拷贝挪出 main，与 main 的 read(ssl_fd) 重叠。 */
static int zx_cw_enabled(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *e = getenv("ZX_CSTP_WORKER");

		if (e && e[0] == '0' && e[1] == '\0')
			cached = 0;
		else if (e && e[0] == '1' && e[1] == '\0')
			cached = 1;
		else
			cached = zx_cpu_budget() > 2 &&
				 zx_tunwriter_enabled();
	}
	return cached;
}

static void *zx_cw_fn(void *arg)
{
	struct zx_cw *cw = arg;
	struct zxsec_glue *g = &g_zx;

	prctl(PR_SET_NAME, "cstpcrypt", 0, 0, 0);
	zx_tw_set_affinity("ZX_CSTP_WORKER_CPU");

	for (;;) {
		struct zx_cw_slot *s;
		struct iovec out[ZXREC_MAX_BATCH];
		int outlen[ZXREC_MAX_BATCH];
		uint8_t outtypes[ZXREC_MAX_BATCH];
		size_t off = 0;
		int r = -EIO, i, busy;

		pthread_mutex_lock(&cw->lock);
		while (!cw->quit &&
		       (cw->count == 0 || cw->q[cw->head].state != 1))
			pthread_cond_wait(&cw->cond, &cw->lock);
		if (cw->quit && (cw->count == 0 || cw->q[cw->head].state != 1)) {
			pthread_mutex_unlock(&cw->lock);
			break;
		}
		s = &cw->q[cw->head];
		pthread_mutex_unlock(&cw->lock);

		for (busy = 0; busy < ZXSEC_GLUE_BUSY_RETRIES; busy++) {
			r = zxsec_rl_open_tls(g->tls_rl, s->recs, s->nrecs,
					      out, outlen, outtypes);
			if (r != -EBUSY)
				break;
			g->st_cstp_busy++;
			usleep(ZXSEC_GLUE_BUSY_USLEEP);
		}
		if (!r) {
			for (i = 0; i < s->nrecs; i++) {
				if (outlen[i] < 0 || off + outlen[i] > s->cap) {
					r = -EIO;
					break;
				}
				s->outoff[i] = off;
				s->outlen[i] = outlen[i];
				memcpy(s->plain + off, out[i].iov_base, outlen[i]);
				off += outlen[i];
			}
		}

		if (!r)
			memcpy(s->types, outtypes, s->nrecs);

		pthread_mutex_lock(&cw->lock);
		s->err = r;
		s->state = 2;		/* DONE */
		if (!r) {
			cw->batches++;
			cw->recs += s->nrecs;
			cw->bytes += off;
		}
		pthread_cond_broadcast(&cw->cond);
		while (!cw->quit && cw->count > 0 &&
		       cw->q[cw->head].state == 2)
			pthread_cond_wait(&cw->cond, &cw->lock);
		pthread_mutex_unlock(&cw->lock);
	}
	return NULL;
}

/* main 把已解析的密文记录拷进空闲槽并提交；等队列有空位（双槽背压）。 */
static int zx_cw_submit(struct zxsec_glue *g,
			const struct iovec *recs, const uint8_t *types,
			int nrecs, size_t cap)
{
	struct zx_cw *cw = &g_cw;
	struct zx_cw_slot *s;
	size_t off = 0;
	int i;

	pthread_mutex_lock(&cw->lock);
	while (!cw->quit && cw->count >= ZX_CW_SLOTS)
		pthread_cond_wait(&cw->cond, &cw->lock);
	if (cw->quit) {
		pthread_mutex_unlock(&cw->lock);
		return -EIO;
	}
	s = &cw->q[cw->tail];
	for (i = 0; i < nrecs; i++) {
		if (recs[i].iov_len > cap - off) {
			pthread_mutex_unlock(&cw->lock);
			return -EIO;
		}
		memcpy(s->cipher + off, recs[i].iov_base, recs[i].iov_len);
		s->recs[i].iov_base = s->cipher + off;
		s->recs[i].iov_len = recs[i].iov_len;
		off += recs[i].iov_len;
	}
	s->nrecs = nrecs;
	memcpy(s->types, types, nrecs);
	s->err = 0;
	s->state = 1;		/* RAW */
	cw->tail = (cw->tail + 1) % ZX_CW_SLOTS;
	cw->count++;
	pthread_cond_broadcast(&cw->cond);
	pthread_mutex_unlock(&cw->lock);
	return 0;
}

/* main 按 FIFO 取走已解密批次，明文指针挂到 g->tls_pl_*；
 * 槽保持 HELD 直到 g->tls_pl_n 条记录全部被上层消费完。 */
static int zx_cw_fetch(struct zxsec_glue *g)
{
	struct zx_cw *cw = &g_cw;
	struct zx_cw_slot *s;
	int i;

	pthread_mutex_lock(&cw->lock);
	while (!cw->quit && (cw->count == 0 || cw->q[cw->head].state != 2))
		pthread_cond_wait(&cw->cond, &cw->lock);
	if (cw->quit) {
		pthread_mutex_unlock(&cw->lock);
		return -EIO;
	}
	s = &cw->q[cw->head];
	if (s->err) {
		int err = s->err;

		cw->head = (cw->head + 1) % ZX_CW_SLOTS;
		cw->count--;
		s->state = 0;
		pthread_cond_broadcast(&cw->cond);
		pthread_mutex_unlock(&cw->lock);
		return err;
	}
	for (i = 0; i < s->nrecs; i++) {
		g->tls_pl_ptr[i] = s->plain + s->outoff[i];
		g->tls_pl_len[i] = (size_t)s->outlen[i];
		g->tls_pl_pos[i] = 0;
	}
	memcpy(g->tls_pl_types, s->types, s->nrecs);
	g->tls_pl_n = s->nrecs;
	g->tls_pl_idx = 0;
	s->state = 3;		/* HELD */
	pthread_mutex_unlock(&cw->lock);
	return 0;
}

static void zx_cw_release(void)
{
	struct zx_cw *cw = &g_cw;

	pthread_mutex_lock(&cw->lock);
	if (cw->count > 0 && cw->q[cw->head].state == 3) {
		cw->q[cw->head].state = 0;
		cw->head = (cw->head + 1) % ZX_CW_SLOTS;
		cw->count--;
		pthread_cond_broadcast(&cw->cond);
	}
	pthread_mutex_unlock(&cw->lock);
}

/* 取回一批解密结果并完成 CSTP 类型校验与背压判断。
 * 返回 1 = 明文已挂到 g->tls_pl_*（调用方 goto have_plain）；
 * 0 = 背压丢弃（返回 -EAGAIN）；<0 = 致命错误。 */
static int zx_cw_deliver(struct openconnect_info *vpninfo)
{
	struct zxsec_glue *g = &g_zx;
	int dbg = g->dbg;
	int r = zx_cw_fetch(g), i;

	if (r < 0) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: CSTP decrypt failed: %s\n"),
			     strerror(-r));
		return -EIO;
	}
	for (i = 0; i < g->tls_pl_n; i++) {
		if (g->tls13 && g->tls_pl_types[i] != 0x17) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: CSTP TLS1.3 inner record type %02x (KeyUpdate/PHA unsupported)\n"),
				     g->tls_pl_types[i]);
			return g->tls_pl_types[i] == 0x15 ? 0 : -EIO;
		}
	}
	if (vpninfo->incoming_queue.count >= ZX_CSTP_BP_HIGH) {
		if (!g_cstp_bp_active) {
			g_cstp_bp_active = 1;
			g_cstp_bp_pauses++;
			if (dbg)
				vpn_progress(vpninfo, PRG_INFO,
					     _("ZXSEC: CSTP rx drop mode on (q=%d)\n"),
					     vpninfo->incoming_queue.count);
		}
		g_cstp_bp_drops += g->tls_pl_n;
		g->tls_pl_n = g->tls_pl_idx = 0;
		return 0;
	}
	if (g_cstp_bp_active) {
		g_cstp_bp_active = 0;
		if (dbg)
			vpn_progress(vpninfo, PRG_INFO,
				     _("ZXSEC: CSTP rx drop mode off\n"));
	}
	return 1;
}

static void zx_cw_start(struct openconnect_info *vpninfo)
{
	struct zx_cw *cw = &g_cw;
	struct zxsec_glue *g = &g_zx;
	size_t cap = g->tls_rxbuf_cap ? g->tls_rxbuf_cap : CSTP_RXBUF;

	if (cw->started || !zx_cw_enabled() || g->ktls)
		return;
	for (int i = 0; i < ZX_CW_SLOTS; i++) {
		cw->q[i].cipher = malloc(cap);
		cw->q[i].plain = malloc(cap);
		if (!cw->q[i].cipher || !cw->q[i].plain) {
			for (int j = 0; j < ZX_CW_SLOTS; j++) {
				free(cw->q[j].cipher);
				free(cw->q[j].plain);
				cw->q[j].cipher = cw->q[j].plain = NULL;
			}
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZX_CW: buffer alloc failed\n"));
			return;
		}
		cw->q[i].cap = cap;
		cw->q[i].state = 0;
	}
	cw->quit = 0;
	cw->head = cw->tail = cw->count = 0;
	cw->batches = cw->recs = cw->bytes = 0;
	if (pthread_create(&cw->tid, NULL, zx_cw_fn, cw)) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZX_CW: pthread_create failed: %s\n"),
			     strerror(errno));
		for (int i = 0; i < ZX_CW_SLOTS; i++) {
			free(cw->q[i].cipher);
			free(cw->q[i].plain);
			cw->q[i].cipher = cw->q[i].plain = NULL;
		}
		return;
	}
	cw->started = 1;
	cw->enabled = 1;
	vpn_progress(vpninfo, PRG_INFO,
		     _("ZX_CW: CSTP decrypt thread started (cap=%zu)\n"), cap);
}

static void zx_cw_stop(void)
{
	struct zx_cw *cw = &g_cw;

	if (!cw->started)
		return;
	pthread_mutex_lock(&cw->lock);
	cw->quit = 1;
	cw->enabled = 0;
	pthread_cond_broadcast(&cw->cond);
	pthread_mutex_unlock(&cw->lock);
	pthread_join(cw->tid, NULL);
	for (int i = 0; i < ZX_CW_SLOTS; i++) {
		free(cw->q[i].cipher);
		free(cw->q[i].plain);
		cw->q[i].cipher = cw->q[i].plain = NULL;
	}
	cw->started = 0;
}

int zxsec_cstp_read(struct openconnect_info *vpninfo, void *buf, int maxlen)
{
	struct zxsec_glue *g = &g_zx;
	int dbg = g->dbg;
	int drained = 0;	/* 已经试过 top-up 且 socket 里确实没数据了 */
	int cw_submitted = 0;	/* 本轮已提交给解密线程的批次数 */
	int maxb = (int)zxsec_rl_max_batch(g->tls_rl);

	if (maxb < 1)
		maxb = ZXREC_MAX_BATCH;

	if (maxlen <= 0)
		return 0;

	zxsec_stats_maybe_dump();

	if (g->ktls)
		return ktls_cstp_read(g, vpninfo, buf, maxlen);

	/* 队列里还有已解密的记录（http.c 会 1 字节 1 字节地读响应头） */
have_plain:
	if (g_cw.enabled && g->tls_pl_idx >= g->tls_pl_n)
		zx_cw_release();
	if (g->tls_pl_idx < g->tls_pl_n) {
		int i = g->tls_pl_idx;
		size_t left = g->tls_pl_len[i] - g->tls_pl_pos[i];
		size_t n = left;

		if (n > (size_t)maxlen)
			n = (size_t)maxlen;
		{
			const uint8_t *src = g->rx_split
				? g->tls_pl_ptr[i] + g->tls_pl_pos[i]
				: g->tls_plbuf + g->tls_pl_off[i] + g->tls_pl_pos[i];

			memcpy(buf, src, n);
		}
		g->tls_pl_pos[i] += n;
		if (g->tls_pl_pos[i] >= g->tls_pl_len[i])
			g->tls_pl_idx++;
		g->st_cstp_rx_pkts++;
		g->st_cstp_rx_bytes += (unsigned long long)n;
		return (int)n;
	}

	for (;;) {
		struct iovec recs[ZXREC_MAX_BATCH];
		uint8_t types[ZXREC_MAX_BATCH];
		size_t consumed = 0;
		int nrecs = 0;

		if (g->tls_rxlen >= ZXREC_TLS_HDR_LEN) {
			zxsec_rl_stream_parse(g->tls_rxbuf + g->tls_rxoff,
					      g->tls_rxlen, recs, &nrecs,
					      types, &consumed, maxb);

			if (nrecs > 0 && !g->tls13 && types[0] != 0x17) {
				/* alert 当成对端关闭；renegotiation 不支持。
				 * （TLS1.3 外层记录恒为 0x17，不做此检查，
				 * 真正的类型在解密后的明文尾部。） */
				vpn_progress(vpninfo, PRG_ERR,
					     _("ZXSEC: CSTP non-app record type %02x\n"),
					     types[0]);
				return types[0] == 0x15 ? 0 : -EIO;
			}

			if (nrecs > 0 && !drained && nrecs < maxb) {
				/* 还装得下一批：先把已到达的数据抽干再解密，
				 * n 由当前积压量决定，上限才是 maxb。
				 * 缓冲已满时不要再读：否则 cstp_fill() 会把
				 * “已满但已有完整记录”误判为“满而无完整记录”
				 * 直接切断连接；先解密已有记录腾出空间。 */
				if (g->tls_rxlen < g->tls_rxbuf_cap) {
					int f = cstp_fill(g, vpninfo);

					if (f > 0)
						continue;	/* 又攒到记录，重新解析 */
					if (f < 0 && f != -2)
						return -EIO;
				}
				drained = 1;		/* EOF 留到下一轮再报 */
			}

			if (nrecs > 0 && g_cw.enabled && maxlen > 1) {
				int dr;

				/* 解密线程路径：密文拷入自包含槽后立刻推进
				 * 读缓冲。只要双槽还有空位就继续读下一批，
				 * 让 main 的 read(ssl_fd) 与 worker 的 SEC
				 * 解密+arena 拷贝真正重叠。 */
				g->tls_rxoff += consumed;
				g->tls_rxlen -= consumed;
				if (!g->tls_rxlen)
					g->tls_rxoff = 0;
				if (zx_cw_submit(g, recs, types, nrecs,
						 g->tls_rxbuf_cap) < 0)
					return -EIO;
				cw_submitted = 1;
				if (g_cw.count < ZX_CW_SLOTS &&
				    g->tls_rxlen < g->tls_rxbuf_cap)
					continue;
				dr = zx_cw_deliver(vpninfo);
				if (dr == 1)
					goto have_plain;
				return dr == 0 ? -EAGAIN : dr;
			}

			if (nrecs > 0) {
				struct iovec out[ZXREC_MAX_BATCH];
				int outlen[ZXREC_MAX_BATCH];
				size_t off = 0;
				int i, r;

				/* consumed 在解密成功后才推进，recs[] 期间保持
				 * 有效，NPU 忙时可直接重试整批。 */
				for (int busy = 0; busy < ZXSEC_GLUE_BUSY_RETRIES; busy++) {
					if (g->userptr && g->userptr_ok >= 0)
						r = zxsec_rl_open_tls_va(g->tls_rl, recs,
									 nrecs, out,
									 outlen, types);
					else
						r = zxsec_rl_open_tls(g->tls_rl, recs,
								      nrecs, out,
								      outlen, types);
					if (r == -EOPNOTSUPP && g->userptr_ok >= 0) {
						/* 缓冲区跨页不连续：永久降级，
						 * 立刻用 arena 路径重试同一批。 */
						g->userptr_ok = -1;
						g->st_userptr_fb++;
						if (dbg)
							fprintf(stderr,
								"[cstp] userptr unavailable, fallback to arena\n");
						continue;
					}
					if (r != -EBUSY)
						break;
					g->st_cstp_busy++;
					usleep(ZXSEC_GLUE_BUSY_USLEEP);
				}
				if (!r && g->userptr && g->userptr_ok == 0)
					g->userptr_ok = 1;
				if (!r && g->userptr && g->userptr_ok > 0)
					g->st_userptr_ok++;
				if (r) {
					vpn_progress(vpninfo, PRG_ERR,
						     _("ZXSEC: CSTP decrypt failed: %s\n"),
						     strerror(-r));
					return -EIO;
				}
				for (i = 0; i < nrecs; i++) {
					if (outlen[i] < 0 ||
					    (!g->rx_split &&
					     off + (size_t)outlen[i] > CSTP_PLBUF)) {
						vpn_progress(vpninfo, PRG_ERR,
							     _("ZXSEC: CSTP plaintext %d out of range\n"),
							     outlen[i]);
						return -EIO;
					}
					if (g->rx_split) {
						/* 写方向用的是另一块 arena，解密槽在本批
						 * 明文读完前不会被覆盖，直接引用即可。 */
						g->tls_pl_ptr[i] = out[i].iov_base;
						g->tls_pl_off[i] = 0;
					} else {
						memcpy(g->tls_plbuf + off, out[i].iov_base,
						       outlen[i]);
						g->tls_pl_off[i] = off;
						off += (size_t)outlen[i];
					}
					g->tls_pl_len[i] = (size_t)outlen[i];
					g->tls_pl_pos[i] = 0;
				}
				/* TLS1.3：解密后才知道真实类型。KeyUpdate 等
				 * post-handshake 消息不受支持（换 key 没法跟，
				 * 记录层会丢同步）——按连接错误断线重连；
				 * alert 按对端关闭处理。 */
				for (i = 0; i < nrecs; i++) {
					if (g->tls13 && types[i] != 0x17) {
						vpn_progress(vpninfo, PRG_ERR,
							     _("ZXSEC: CSTP TLS1.3 inner record type %02x (KeyUpdate/PHA unsupported)\n"),
							     types[i]);
						return types[i] == 0x15 ? 0 : -EIO;
					}
				}
				/* 背压：下游 tun 队列积压时继续读 ssl_fd 但丢弃本批
				 * 明文，保持 TCP 窗口打开（停读会触发零窗口 persist
				 * 退避，吞吐冻结数秒）；内存有界，过载表现为有界丢包。 */
				if (vpninfo->incoming_queue.count >= ZX_CSTP_BP_HIGH) {
					if (!g_cstp_bp_active) {
						g_cstp_bp_active = 1;
						g_cstp_bp_pauses++;
						if (dbg)
							vpn_progress(vpninfo, PRG_INFO,
								     _("ZXSEC: CSTP rx drop mode on (q=%d)\n"),
								     vpninfo->incoming_queue.count);
					}
					g_cstp_bp_drops += nrecs;
					g->tls_pl_n = g->tls_pl_idx = 0;
					g->tls_rxoff += consumed;
					g->tls_rxlen -= consumed;
					if (!g->tls_rxlen)
						g->tls_rxoff = 0;
					/* 必须交还主循环：否则 socket 持续可读时
					 * zxsec_cstp_read 会一直在内部丢弃，
					 * tun_mainloop 的 pump 得不到执行，队列
					 * 永远降不到高水位以下。 */
					return -EAGAIN;
				}
				if (g_cstp_bp_active) {
					g_cstp_bp_active = 0;
					if (dbg)
						vpn_progress(vpninfo, PRG_INFO,
							     _("ZXSEC: CSTP rx drop mode off\n"));
				}
				g->tls_pl_n = nrecs;
				g->tls_pl_idx = 0;
				g->tls_rxoff += consumed;
				g->tls_rxlen -= consumed;
				if (!g->tls_rxlen)
					g->tls_rxoff = 0;
				if (dbg)
					fprintf(stderr, "[cstp] rx batch n=%d bytes=%zu\n",
						nrecs, off);
				goto have_plain;
			}
		}

		/* 一条完整记录都还没凑齐：继续读 */
		{
			int f = cstp_fill(g, vpninfo);

			if (cw_submitted && f <= 0) {
				int dr = zx_cw_deliver(vpninfo);

				if (dr == 1)
					goto have_plain;
				return dr == 0 ? -EAGAIN : dr;
			}
			if (f > 0) {
				if (dbg)
					fprintf(stderr, "[cstp] rx raw buf=%zu\n",
						g->tls_rxlen);
				continue;
			}
			if (f == -2)
				return 0;
			if (f < 0)
				return -EIO;
			if (dbg)
				fprintf(stderr, "[cstp] rx eagain (buf=%zu)\n",
					g->tls_rxlen);
			return -EAGAIN;
		}
	}
}

/* 把 outgoing_queue 里已经就绪的包继续拼进 dst，每帧填一个 iovec。
 * 注意：ocserv 的 parse_cstp_data() 有硬校验 buf_size == 8 + pktlen，
 * 也就是“一条 TLS 记录只能装一个 CSTP 帧”，所以这里绝不把多帧并进同一条
 * 记录，而是每帧一条记录、多条记录走同一次 SUBMIT_BATCH。
 * 队列 FIFO，顺序不变；放不下就 requeue 回去，不丢包。
 * 只在没开压缩时做（LZS 逐包压缩，输出还在共享的 deflate_pkt 里）。 */
static int cstp_gather(struct openconnect_info *vpninfo, uint8_t *dst,
		       size_t space, struct iovec *iov, int n)
{
	size_t used = 0;
	int start = n;

	while (n < ZXREC_MAX_BATCH) {
		struct pkt *p = dequeue_packet(&vpninfo->outgoing_queue);
		size_t need;

		if (!p)
			break;
		need = (size_t)p->len + 8;
		if (used + need > space) {
			requeue_packet(&vpninfo->outgoing_queue, p);
			break;
		}
		/* cstp.c 是“写之前”才填 CSTP 头，队列里的 hdr 还是空的 */
		p->cstp.hdr[0] = 'S';
		p->cstp.hdr[1] = 'T';
		p->cstp.hdr[2] = 'F';
		p->cstp.hdr[3] = 1;
		p->cstp.hdr[4] = (unsigned char)(p->len >> 8);
		p->cstp.hdr[5] = (unsigned char)p->len;
		p->cstp.hdr[6] = AC_PKT_DATA;
		p->cstp.hdr[7] = 0;
		memcpy(dst + used, p->cstp.hdr, need);
		iov[n].iov_base = dst + used;
		iov[n].iov_len = need;
		used += need;
		n++;
		free_pkt(vpninfo, p);
	}
	return n - start;
}

/* TX_IOV 版：iov 直接指向 pkt 里的 CSTP 头 + payload，不 memcpy 到 tls_agg。
 * pkt 的所有权交给调用方：seal 成功后 free，失败时逆序 requeue。 */
static int cstp_gather_iov(struct openconnect_info *vpninfo,
			   struct iovec *iov, int n,
			   struct pkt **pkts, int max_pkts)
{
	int start = n;

	while (n < ZXREC_MAX_BATCH && n - start < max_pkts) {
		struct pkt *p = dequeue_packet(&vpninfo->outgoing_queue);

		if (!p)
			break;
		p->cstp.hdr[0] = 'S';
		p->cstp.hdr[1] = 'T';
		p->cstp.hdr[2] = 'F';
		p->cstp.hdr[3] = 1;
		p->cstp.hdr[4] = (unsigned char)(p->len >> 8);
		p->cstp.hdr[5] = (unsigned char)p->len;
		p->cstp.hdr[6] = AC_PKT_DATA;
		p->cstp.hdr[7] = 0;
		iov[n].iov_base = p->cstp.hdr;
		iov[n].iov_len  = (size_t)p->len + 8;
		pkts[n - start] = p;
		n++;
	}
	return n - start;
}

/* 已封装数据尽量写出去：1=写完，0=还没写完，-1=错误 */
static int cstp_drain(struct openconnect_info *vpninfo)
{
	struct zxsec_glue *g = &g_zx;
	int r;

	if (g->tx_iov && g->tls_tx_nwire) {
		r = cstp_writev_at(vpninfo->ssl_fd, g->tls_tx_wire,
				   g->tls_tx_nwire, g->tls_tx_off);
		if (r < 0) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: CSTP writev failed: %s\n"), strerror(errno));
			return -1;
		}
		g->tls_tx_off += (size_t)r;
		return g->tls_tx_off >= g->tls_tx_wire_len;
	}
	r = cstp_write_full(vpninfo->ssl_fd, g->tls_txbuf + g->tls_tx_off,
			    g->tls_tx_len - g->tls_tx_off);
	if (r < 0) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: CSTP write failed: %s\n"), strerror(errno));
		return -1;
	}
	g->tls_tx_off += (size_t)r;
	return g->tls_tx_off >= g->tls_tx_len;
}

static void cstp_tx_reset(void)
{
	struct zxsec_glue *g = &g_zx;

	g->tls_tx_len = g->tls_tx_off = g->tls_tx_done = 0;
	g->tls_tx_plen = 0;
	g->tls_tx_batch = 0;
	g->tls_tx_nwire = 0;
	g->tls_tx_wire_len = 0;
}

/* 返回约定与 ssl_nonblock_write 一致：成功返回 len；0（-EAGAIN）= 暂时写不动
 * （记录已封装好，调用方用同一块数据重试时续写，不会重封、seq 不会错位）。
 * CSTP 的 ssl_fd 是非阻塞的，不能假设一次 write() 能写完；上层一次给的长度
 * 也可能超过单个记录的上限（HTTP POST 正文），按 16K 明文切块封装。 */
int zxsec_cstp_write(struct openconnect_info *vpninfo, void *buf, int len)
{
	struct zxsec_glue *g = &g_zx;
	int dbg = g->dbg;
	size_t done = 0;
	int r;

	if (len == 0)
		return 0;
	if (len < 0) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZXSEC: CSTP write length %d out of range\n"), len);
		return -EIO;
	}

	if (g->ktls)
		return ktls_cstp_write(g, vpninfo, buf, len);

	if (g->tls_tx_len || g->tls_tx_nwire) {	/* 上一轮封好的还没写完 */
		if (g->tls_tx_plen != len) {
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: CSTP pending record %d vs new write %d\n"),
				     g->tls_tx_plen, len);
			return -EIO;
		}
		r = cstp_drain(vpninfo);
		if (r < 0)
			return -EIO;
		if (!r) {
			if (dbg)
				fprintf(stderr, "[cstp] tx partial %zu/%zu\n",
					g->tls_tx_off,
					g->tx_iov ? g->tls_tx_wire_len : g->tls_tx_len);
			return -EAGAIN;		/* 续写不重封 */
		}
		if (g->tls_tx_batch) {		/* 这一批就覆盖了整个调用 */
			cstp_tx_reset();
			g->st_cstp_tx_pkts++;
			g->st_cstp_tx_bytes += (unsigned long long)len;
			return len;
		}
		done = g->tls_tx_done;
		g->tls_tx_len = g->tls_tx_off = 0;
		g->tls_tx_nwire = 0;
		g->tls_tx_wire_len = 0;
	}

	while (done < (size_t)len) {
		struct iovec iov[ZXREC_MAX_BATCH];
		struct pkt *gathered[ZXREC_MAX_BATCH];
		struct zxsec_rl *wrl = g->rx_split ? g->tls_wrl : g->tls_rl;
		size_t round = (size_t)len - done;
		size_t total, outlen = 0;
		int nchunk = 0, n_gathered = 0, n_wire = 0, is_frame;

		if (round > CSTP_AGGMAX)
			round = CSTP_AGGMAX;
		total = round;

		/* 调用者写的是 CSTP 帧（'S','T','F',1）：每帧一条记录 */
		is_frame = (round >= 8 && ((uint8_t *)buf)[done] == 'S' &&
			    ((uint8_t *)buf)[done + 1] == 'T' &&
			    ((uint8_t *)buf)[done + 2] == 'F' &&
			    ((uint8_t *)buf)[done + 3] == 1);

		if (g->tx_iov) {
			/* 调用方的 buf 直接当 seal 输入，不再先进 tls_agg */
			if (is_frame) {
				iov[0].iov_base = (uint8_t *)buf + done;
				iov[0].iov_len = round;
				nchunk = 1;
				if (done + round == (size_t)len &&
				    !vpninfo->cstp_compr && !g->no_txagg)
					n_gathered = cstp_gather_iov(vpninfo, iov, 1,
								     gathered,
								     ZXREC_MAX_BATCH - 1),
					nchunk += n_gathered;
			} else {
				/* HTTP CONNECT / 认证请求：按 16K 明文切块 */
				while (nchunk < ZXREC_MAX_BATCH &&
				       (size_t)nchunk * CSTP_MAX_PLAIN < total) {
					size_t off = (size_t)nchunk * CSTP_MAX_PLAIN;
					size_t cl = total - off;

					if (cl > CSTP_MAX_PLAIN)
						cl = CSTP_MAX_PLAIN;
					iov[nchunk].iov_base = (uint8_t *)buf + done + off;
					iov[nchunk].iov_len = cl;
					nchunk++;
				}
			}
		} else {
			memcpy(g->tls_agg, (uint8_t *)buf + done, round);
			if (is_frame) {
				iov[0].iov_base = g->tls_agg;
				iov[0].iov_len = round;
				nchunk = 1;
				if (done + round == (size_t)len && !vpninfo->cstp_compr &&
				    !g->no_txagg)
					nchunk += cstp_gather(vpninfo, g->tls_agg + round,
							      CSTP_AGGMAX - round,
							      iov, nchunk);
			} else {
				while (nchunk < ZXREC_MAX_BATCH &&
				       (size_t)nchunk * CSTP_MAX_PLAIN < total) {
					size_t off = (size_t)nchunk * CSTP_MAX_PLAIN;
					size_t cl = total - off;

					if (cl > CSTP_MAX_PLAIN)
						cl = CSTP_MAX_PLAIN;
					iov[nchunk].iov_base = g->tls_agg + off;
					iov[nchunk].iov_len = cl;
					nchunk++;
				}
			}
		}

		for (int busy = 0; busy < ZXSEC_GLUE_BUSY_RETRIES; busy++) {
			if (g->tx_iov)
				r = zxsec_rl_seal_wire(wrl, 0, iov, nchunk,
						       g->tls_tx_wire,
						       ZXREC_MAX_BATCH,
						       &n_wire, &outlen);
			else
				r = zxsec_rl_seal(g->tls_rl, 0, iov, nchunk,
						  g->tls_txbuf, CSTP_TXBUF,
						  &outlen, NULL, 0, NULL);
			if (r != -EBUSY)
				break;
			g->st_cstp_busy++;
			usleep(ZXSEC_GLUE_BUSY_USLEEP);
		}
		if (r) {
			if (g->tx_iov) {
				for (int i = n_gathered - 1; i >= 0; i--)
					requeue_packet(&vpninfo->outgoing_queue,
						       gathered[i]);
			}
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZXSEC: CSTP seal failed: %s\n"), strerror(-r));
			return -EIO;
		}
		if (g->tx_iov) {
			for (int i = 0; i < n_gathered; i++)
				free_pkt(vpninfo, gathered[i]);
			/* seal 已直接写进常驻数组，无需再拷一次 iovec */
			g->tls_tx_nwire = n_wire;
			g->tls_tx_wire_len = outlen;
		} else {
			g->tls_tx_len = outlen;
		}
		g->tls_tx_off = 0;
		g->tls_tx_done = done + round;
		g->tls_tx_plen = len;
		g->tls_tx_batch = (g->tls_tx_done == (size_t)len);
		if (dbg)
			fprintf(stderr, "[cstp] tx seal plain=%zu records=%d out=%zu\n",
				total, nchunk, outlen);

		r = cstp_drain(vpninfo);
		if (r < 0)
			return -EIO;
		if (!r)
			return -EAGAIN;
		if (g->tls_tx_batch) {
			cstp_tx_reset();
			g->st_cstp_tx_pkts++;
			g->st_cstp_tx_bytes += (unsigned long long)len;
			return len;
		}
		done = g->tls_tx_done;
		g->tls_tx_len = g->tls_tx_off = 0;
		g->tls_tx_nwire = 0;
		g->tls_tx_wire_len = 0;
	}

	cstp_tx_reset();
	g->st_cstp_tx_pkts++;
	g->st_cstp_tx_bytes += (unsigned long long)len;
	return len;
}

/* -------------------- 阻塞语义包装 -------------------- */

/*
 * ssl_nonblock_read/write 需要“WANT_READ/WANT_WRITE → 0”的语义，保持非阻塞；
 * 而 openconnect_openssl_read/write/gets 这几个包装是给 HTTP 层用的，必须
 * 阻塞到有结果（HTTP CONNECT 的请求和响应都在这里过），所以在这里等 fd。
 */
static int cstp_wait_fd(int fd, short ev)
{
	struct pollfd pfd;
	int r;

	pfd.fd = fd;
	pfd.events = ev;
	pfd.revents = 0;
	do {
		r = poll(&pfd, 1, -1);
	} while (r < 0 && errno == EINTR);
	return r < 0 ? -1 : 0;
}

int zxsec_cstp_read_wait(struct openconnect_info *vpninfo, void *buf, int maxlen)
{
	int r;

	zxsec_stats_maybe_dump();
	while ((r = zxsec_cstp_read(vpninfo, buf, maxlen)) == -EAGAIN)
		if (cstp_wait_fd(vpninfo->ssl_fd, POLLIN))
			return -EIO;
	return r;
}

int zxsec_cstp_write_wait(struct openconnect_info *vpninfo, void *buf, int len)
{
	int r;

	zxsec_stats_maybe_dump();
	while ((r = zxsec_cstp_write(vpninfo, buf, len)) == -EAGAIN)
		if (cstp_wait_fd(vpninfo->ssl_fd, POLLOUT))
			return -EIO;
	return r;
}

/* -------------------- tun 写线程（多线程化数据面） -------------------- */

/*
 * 单线程时 write(tun) 占单核 29% 左右：每个包一次内核 skb 构造/注入。
 * 把它挪到独立线程后，主循环只负责 recvmmsg/解密/sendmmsg/read(tun)，
 * 两条流水线跨核并行；瓶颈从“单核 87% 打满”变成两核各自 ~60/30%。
 *
 * 线程边界：
 *   主线程  -> 写线程队列：struct pkt 链表（入队加锁，短临界区）
 *   写线程  -> 主线程回收区：写成功的 pkt 放 freelist，主线程 pump 时
 *              放回 vpninfo->free_queue（free_queue 仍只被主线程访问）
 *   写线程不访问 vpninfo 的任何队列/统计/事件循环状态，只 write(fd)。
 */
#define ZX_TW_MAXQ 256

struct zx_tunwriter {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	pthread_t tid;
	int started;
	int quit;
	int fd;
	struct pkt *head, *tail;
	int qcount;
	struct pkt *freelist;
	int freecount;
	unsigned long long done_pkts, done_bytes;
	unsigned long long drop_pkts;
};

static struct zx_tunwriter g_tw = {
	.lock = PTHREAD_MUTEX_INITIALIZER,
	.cond = PTHREAD_COND_INITIALIZER,
};

/* 系统在线 CPU 数（2 核/4 核机型自适应；不受 taskset/绑核影响）。 */
static int zx_online_cpu_count(void)
{
	long n = sysconf(_SC_NPROCESSORS_ONLN);

	if (n <= 0) {
		cpu_set_t set;

		CPU_ZERO(&set);
		if (sched_getaffinity(0, sizeof(set), &set) == 0)
			n = CPU_COUNT(&set);
	}
	return n > 0 ? (int)n : 1;
}

/* 进程初始允许的 CPU 数（在任何绑核之前采样）：4 核机取 4、2 核机取 2，
 * 也尊重 taskset/cpuset 限制。 */
static int zx_cpu_budget(void)
{
	static int n = -1;

	if (n < 0) {
		cpu_set_t set;

		CPU_ZERO(&set);
		if (sched_getaffinity(0, sizeof(set), &set) == 0 &&
		    CPU_COUNT(&set) > 0)
			n = CPU_COUNT(&set);
		else
			n = zx_online_cpu_count();
	}
	return n;
}

/* RX 解密线程开关：与 TX 线程相同，>2 核默认开启（4 核 133），<=2 核
 * 默认关闭（线程过多会互相抢占）；ZX_RX_THREAD=1/0 可强制。 */
static int zx_rxthread_enabled(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *e = getenv("ZX_RX_THREAD");

		if (e && e[0] == '0' && e[1] == '\0')
			cached = 0;
		else if (e && e[0] == '1' && e[1] == '\0')
			cached = 1;
		else
			/* 使用进程初始允许核数：主循环后续会把主线程绑到单核，
			 * 再调 sysconf 会被亲和性带回 1 而误判成 2 核。 */
			cached = zx_cpu_budget() > 2;
	}
	return cached;
}

/* 直投模式默认开启（依赖 tunwriter 线程；ZX_TUN_WRITER=0 时回退环路径）。
 * ZX_RX_DIRECT=0 可回退旧 RX 环 + 唤醒管道做 A/B。 */
static int zx_rx_direct_enabled(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *e = getenv("ZX_RX_DIRECT");
		long v;

		if (e) {
			v = atol(e);
			cached = (v != 0);
		} else {
			cached = zx_tunwriter_enabled();
		}
	}
	return cached;
}

int zx_rxworker_direct(void)
{
	/* CSTP 模式下 rxcrypt 线程虽然已创建但一直 paused/active=0，
	 * 此时 tunwriter 的 freelist 仍必须由主线程 pump 回收，
	 * 否则 CSTP 的 16KB pkt 会无限堆积触发 OOM。 */
	return g_rxw.started && g_rxw.direct && g_rxw.active &&
	       !g_rxw.paused;
}

int zx_rxworker_error(void)
{
	int err;

	pthread_mutex_lock(&g_rxw.lock);
	err = g_rxw.err;
	pthread_mutex_unlock(&g_rxw.lock);
	return err;
}

/* 绑核默认值：各线程可按环境变量单独覆盖；ZX_AFFINITY=0 关闭默认值。
 * 4 核实测单线程 RX 时 main=2、tunwriter=3、tx=1 + SEC 中断跟随 CPU2
 * 最优（下行 245 -> 310 Mbit/s）。启用 RX 解密线程后改为 main=0、
 * rxcrypt=2、tunwriter=3、tx=1：CPU0/CPU1 分别是 ethernet / idm-local
 * 网卡接收中断（IRQ44/47）与 NET_RX 软中断所落的核，每次运行的 UDP
 * 五元组随机决定落哪个核；让轻负载的 main 与网卡软中断共核、rxcrypt
 * 独占 CPU2、tx/tun 分居 CPU1/CPU3（实测稳定 ~338 Mbit/s；此前把
 * rxcrypt 放 0/1 或与 main 同核时，会因撞中断核或串行化掉到 200~275）。
 * SEC 中断跟随 RX 线程 CPU（未启用 RX 线程时跟随主线程 CPU）。
 * 2 核不默认绑核：实测固定绑主线程收益不稳定（RX 队列落到主线程所在
 * 核时会掉速），仍可用环境变量手动指定。其他核数不绑核。 */
static const char *zx_affinity_spec(const char *envname)
{
	const char *s = getenv(envname);
	const char *e;
	int n;

	if (s && *s)
		return s;
	e = getenv("ZX_AFFINITY");
	if (e && e[0] == '0' && e[1] == '\0')
		return NULL;
	n = zx_cpu_budget();
	if (n == 4) {
		if (!strcmp(envname, "ZX_MAIN_CPU"))
			return zx_rxthread_enabled() ? "0" : "2";
		if (!strcmp(envname, "ZX_TUN_WRITER_CPU"))
			return "3";
		if (!strcmp(envname, "ZX_TX_THREAD_CPU"))
			return "1";
		if (!strcmp(envname, "ZX_RX_THREAD_CPU"))
			return "2";
		if (!strcmp(envname, "ZX_CSTP_WORKER_CPU"))
			return "2";
	}
	return NULL;
}

/* "2" / "2,3" 形式；只在调用线程上生效（sched_setaffinity(0)）。
 * 不能与当前线程的亲和性取交集：父线程若已按 ZX_MAIN_CPU 绑到单核，
 * 之后创建的子线程会继承该单核掩码，导致子线程自己的配置与掩码交集为空
 * 而被忽略、所有线程挤在同一核上。内核会按 cpuset/在线核自动求交，
 * 掩码里没有可用 CPU 时返回 EINVAL 且不改动原亲和性，因此直接提交即可。 */
static void zx_tw_set_affinity(const char *envname)
{
	const char *s = zx_affinity_spec(envname);
	char buf[64];
	cpu_set_t set;
	char *tok, *save = NULL;
	int cpu;

	if (!s || !*s)
		return;
	strncpy(buf, s, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = 0;
	CPU_ZERO(&set);
	for (tok = strtok_r(buf, ", ", &save); tok;
	     tok = strtok_r(NULL, ", ", &save)) {
		cpu = atoi(tok);
		if (cpu >= 0 && cpu < CPU_SETSIZE)
			CPU_SET(cpu, &set);
	}
	if (CPU_COUNT(&set) == 0)
		return;
	(void)sched_setaffinity(0, sizeof(set), &set);
}

/* 有绑核配置时，默认把 SEC 完成中断（zx279133-ipsec-pd0）绑到主要
 * SUBMIT_BATCH 等待者所在 CPU：RX 解密线程启用时跟它（cpuenv=
 * "ZX_RX_THREAD_CPU"），否则跟主线程。中断在别的核时每次等待都要跨核
 * IPI 唤醒；实测 4 核下行从 ~282 提升到 ~310 Mbit/s（未跟随中断时）。
 * ZX_SEC_IRQ_FOLLOW=0 可关闭；找不到中断或写失败时静默跳过。 */
static void zx_sec_irq_follow(struct openconnect_info *vpninfo,
			      const char *cpuenv)
{
	const char *cpu = zx_affinity_spec(cpuenv);
	const char *en = getenv("ZX_SEC_IRQ_FOLLOW");
	FILE *f;
	char line[512], path[64];
	int irq = -1;

	if ((!cpu || !*cpu) && strcmp(cpuenv, "ZX_MAIN_CPU"))
		cpu = zx_affinity_spec("ZX_MAIN_CPU");
	if (!cpu || !*cpu)
		return;
	if (en && en[0] == '0' && en[1] == '\0')
		return;
	f = fopen("/proc/interrupts", "r");
	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		char *colon;

		if (!strstr(line, "zx279133-ipsec-pd0"))
			continue;
		colon = strchr(line, ':');
		if (!colon)
			continue;
		*colon = '\0';
		irq = atoi(line);
		break;
	}
	fclose(f);
	if (irq < 0)
		return;
	snprintf(path, sizeof(path), "/proc/irq/%d/smp_affinity_list", irq);
	f = fopen(path, "w");
	if (!f) {
		if (vpninfo)
			vpn_progress(vpninfo, PRG_DEBUG,
				     _("ZXSEC: cannot bind SEC irq %d to CPU %s: %s\n"),
				     irq, cpu, strerror(errno));
		return;
	}
	fputs(cpu, f);
	fclose(f);
	if (vpninfo)
		vpn_progress(vpninfo, PRG_INFO,
			     _("ZXSEC: SEC irq %d bound to CPU %s\n"),
			     irq, cpu);
}

/* 网卡接收中断与 NET_RX 软中断默认会随机落到 eth IRQ44(CPU0) 或
 * idm-local IRQ47(CPU1)，造成吞吐大幅波动（DTLS 299–326，CSTP 325–487）。
 * 实测把两条网卡中断固定到 TX 线程核 CPU1 最优：DTLS 稳定 340–342、
 * CSTP 465–490；绑到 main(CPU0) 时 NET_RX 把 main 顶到 55% 反成新瓶颈
 * （DTLS 仅 301），而 main 负责主循环与 ring pop、rxcrypt(CPU2) 与 SEC
 * 中断同核、tunwriter(CPU3) 独占，都不宜叠 NET_RX。CSTP 下 CPU1 空闲。
 * ZX_NET_IRQ_FOLLOW=0 关闭，ZX_NET_IRQ_CPU 可手动指定目标核。 */
static void zx_net_irq_follow(struct openconnect_info *vpninfo,
			      const char *cpuenv)
{
	const char *cpu;
	const char *en = getenv("ZX_NET_IRQ_FOLLOW");
	const char *names[] = { "19000000.ethernet", "zx279133-idm-local" };
	FILE *f;
	char line[512], path[64], buf[64];
	int bound = 0;

	if (en && en[0] == '0' && en[1] == '\0')
		return;
	cpu = getenv("ZX_NET_IRQ_CPU");
	if (!cpu || !*cpu)
		cpu = zx_affinity_spec(cpuenv);
	if (!cpu || !*cpu)
		return;
	snprintf(buf, sizeof(buf), "%s", cpu);
	f = fopen("/proc/interrupts", "r");
	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		char *colon;
		int k, irq;
		int match = 0;

		for (k = 0; k < (int)(sizeof(names) / sizeof(names[0])); k++) {
			if (strstr(line, names[k])) {
				match = 1;
				break;
			}
		}
		if (!match)
			continue;
		colon = strchr(line, ':');
		if (!colon)
			continue;
		*colon = '\0';
		irq = atoi(line);
		if (irq < 0)
			continue;
		snprintf(path, sizeof(path), "/proc/irq/%d/smp_affinity_list", irq);
		FILE *out = fopen(path, "w");
		if (out) {
			fputs(buf, out);
			fclose(out);
			bound++;
		}
	}
	fclose(f);
	if (vpninfo && bound)
		vpn_progress(vpninfo, PRG_INFO,
			     _("ZXSEC: %d net irq(s) bound to CPU %s\n"),
			     bound, buf);
}

static void *zx_tunwriter_fn(void *arg)
{
	struct zx_tunwriter *tw = arg;

	prctl(PR_SET_NAME, "tunwriter", 0, 0, 0);
	zx_tw_set_affinity("ZX_TUN_WRITER_CPU");

	for (;;) {
		struct pkt *batch, *p;
		struct pkt *freed_head = NULL, *freed_tail = NULL;
		int nfreed = 0;
		unsigned long long pkts = 0, bytes = 0, drops = 0;

		pthread_mutex_lock(&tw->lock);
		while (!tw->head && !tw->quit)
			pthread_cond_wait(&tw->cond, &tw->lock);
		if (tw->quit && !tw->head) {
			pthread_mutex_unlock(&tw->lock);
			break;
		}
		batch = tw->head;
		/* 直投模式每次只取一小批：pkt 回收更平滑，rxcrypt 的本地
		 * pkt_cache 命中率高，避免 tunwriter 攒几百包才归还导致
		 * rxcrypt 反复 malloc。CSTP 路径仍一次取完整批。 */
		if (zx_rxworker_direct() && tw->qcount > 64) {
			struct pkt *p = batch;
			int left = 64;

			while (--left > 0 && p->next)
				p = p->next;
			tw->head = p->next;
			p->next = NULL;
			tw->qcount -= 64;
		} else {
			tw->head = tw->tail = NULL;
			tw->qcount = 0;
		}
		/* 腾出队列空间：直投模式下 rxcrypt 可能正等背压水位下降 */
		pthread_cond_broadcast(&tw->cond);
		pthread_mutex_unlock(&tw->lock);

		p = batch;
		while (p) {
			struct pkt *next = p->next;
			int ok = 0, tries = 0;

			while (!ok) {
				ssize_t n = write(tw->fd, p->data, p->len);

				if (n == (ssize_t)p->len) {
					ok = 1;
					break;
				}
				if (n < 0 && errno == EINTR)
					continue;
				if (n >= 0)
					break;	/* 短写：tun 不会发生，按丢弃处理 */
				if (errno == EAGAIN || errno == EWOULDBLOCK ||
				    errno == ENOBUFS) {
					if (++tries > 5000)
						break;
					usleep(200);
					continue;
				}
				break;
			}
			if (ok) {
				pkts++;
				bytes += (unsigned long long)p->len;
			} else {
				drops++;
			}
			p->next = NULL;
			if (!freed_head) {
				freed_head = freed_tail = p;
			} else {
				freed_tail->next = p;
				freed_tail = p;
			}
			nfreed++;
			p = next;
		}

		pthread_mutex_lock(&tw->lock);
		tw->done_pkts += pkts;
		tw->done_bytes += bytes;
		tw->drop_pkts += drops;
		if (freed_head) {
			freed_tail->next = tw->freelist;
			tw->freelist = freed_head;
			tw->freecount += nfreed;
		}
		pthread_mutex_unlock(&tw->lock);
	}
	return NULL;
}

int zx_tunwriter_enabled(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *e = getenv("ZX_TUN_WRITER");

		cached = !(e && e[0] == '0' && e[1] == '\0');
	}
	return cached;
}

int zx_tunwriter_active(void)
{
	return g_tw.started;
}

int zx_tunwriter_start(struct openconnect_info *vpninfo)
{
	struct zx_tunwriter *tw = &g_tw;

	if (!zx_tunwriter_enabled())
		return 0;
	if (vpninfo->tun_fd < 0)
		return 0;
	if (tw->started) {
		/* tun fd 可能在重连后重建，跟着更新 */
		tw->fd = vpninfo->tun_fd;
		return 0;
	}

	pthread_mutex_lock(&tw->lock);
	tw->quit = 0;
	tw->head = tw->tail = NULL;
	tw->qcount = 0;
	tw->freelist = NULL;
	tw->freecount = 0;
	tw->done_pkts = tw->done_bytes = tw->drop_pkts = 0;
	tw->fd = vpninfo->tun_fd;
	pthread_mutex_unlock(&tw->lock);

	if (pthread_create(&tw->tid, NULL, zx_tunwriter_fn, tw)) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZX_TUNWRITER: pthread_create failed: %s\n"),
			     strerror(errno));
		return -errno;
	}
	tw->started = 1;
	vpn_progress(vpninfo, PRG_INFO,
		     _("ZX_TUNWRITER: tun writer thread started\n"));
	return 0;
}

void zx_tunwriter_stop(struct openconnect_info *vpninfo)
{
	struct zx_tunwriter *tw = &g_tw;
	struct pkt *p, *next, *fl;

	if (!tw->started)
		return;

	pthread_mutex_lock(&tw->lock);
	tw->quit = 1;
	pthread_cond_broadcast(&tw->cond);
	pthread_mutex_unlock(&tw->lock);

	pthread_join(tw->tid, NULL);

	pthread_mutex_lock(&tw->lock);
	tw->started = 0;
	tw->quit = 0;
	p = tw->head;
	tw->head = tw->tail = NULL;
	tw->qcount = 0;
	fl = tw->freelist;
	tw->freelist = NULL;
	tw->freecount = 0;
	vpninfo->stats.rx_pkts += tw->done_pkts;
	vpninfo->stats.rx_bytes += tw->done_bytes;
	tw->done_pkts = tw->done_bytes = 0;
	pthread_mutex_unlock(&tw->lock);

	/* 线程已退出，残留包/回收包都归主线程处理 */
	for (; p; p = next) {
		next = p->next;
		free_pkt(vpninfo, p);
	}
	for (; fl; fl = next) {
		next = fl->next;
		free_pkt(vpninfo, fl);
	}
	vpn_progress(vpninfo, PRG_INFO,
		     _("ZX_TUNWRITER: tun writer thread stopped\n"));
}

/* 主线程调用（tun_mainloop 里）：移交待写包 + 回收 pkt + 同步统计。 */
void zx_tunwriter_pump(struct openconnect_info *vpninfo)
{
	struct zx_tunwriter *tw = &g_tw;
	struct pkt *move_head = NULL, *move_tail = NULL;
	struct pkt *fl;
	unsigned long long dp, db;
	int room, nmove = 0;

	if (!tw->started)
		return;

	pthread_mutex_lock(&tw->lock);
	/* 直投模式下 tunwriter 回收的 pkt 归 rxcrypt 线程独占复用，
	 * 主线程不碰 freelist，避免跨线程访问 free_queue 池。 */
	if (zx_rxworker_direct()) {
		fl = NULL;
	} else {
		fl = tw->freelist;
		tw->freelist = NULL;
		tw->freecount = 0;
	}
	dp = tw->done_pkts;
	db = tw->done_bytes;
	tw->done_pkts = tw->done_bytes = 0;

	room = ZX_TW_MAXQ - tw->qcount;
	while (room-- > 0) {
		struct pkt *p = dequeue_packet(&vpninfo->incoming_queue);

		if (!p)
			break;
		p->next = NULL;
		if (!move_head) {
			move_head = move_tail = p;
		} else {
			move_tail->next = p;
			move_tail = p;
		}
		nmove++;
	}
	if (move_head) {
		int was_empty = (tw->head == NULL);

		if (!tw->head)
			tw->head = move_head;
		else
			tw->tail->next = move_head;
		tw->tail = move_tail;
		tw->qcount += nmove;
		if (was_empty)
			pthread_cond_signal(&tw->cond);
	}
	pthread_mutex_unlock(&tw->lock);

	if (dp) {
		vpninfo->stats.rx_pkts += dp;
		vpninfo->stats.rx_bytes += db;
	}
	while (fl) {
		struct pkt *next = fl->next;

		free_pkt(vpninfo, fl);
		fl = next;
	}
}

/* -------------------- DTLS TX 线程（多线程化数据面） -------------------- */

/*
 * 下行为主场景中，设备上行方向每 ~8 个 ACK 小包一次 sendmmsg，10s 压测
 * 占主循环 ~22% 单核；TX 的 seal 还占 SUBMIT_BATCH 的一半左右。把
 * “outgoing_queue → seal(tx_rl) → sendmmsg”整体挪到独立线程后：
 *   - 主线程只做 recvmmsg / RX 解密 / tun 写移交；
 *   - TX 线程用独立 zxsec_rl（自己的 fd + arena + 硬件 session）做
 *     DTLS 加密与发送，与主线程 RX 解密可并行提交 SEC；
 *   - 控制包（DPD/keepalive）仍走 zxsec_dtls_write()，用同一把
 *     dtls_tx_lock 与 TX 线程串行，保证 DTLS seq 连续。
 * ZX_TX_THREAD=0 可关闭（回到主循环同步批量发送）。
 */
#define ZX_TXW_MAXQ 128

/* TX 攒批：下行 TCP 满速时上行 ACK 稀疏到达，若 TX 线程每次被唤醒就
 * seal+sendmmsg，每 1–2 个 ACK 都要一次 SEC ioctl + 一次 UDP 发送，实测
 * txcrypt 烧掉 0.6 core（sendmsg 占该线程 86%）。重负载时最多再等
 * ZX_TX_COALESCE_US（默认 150us，0 关闭）把后续 ACK 并进同一批，
 * 减少 ioctl/sendmmsg 次数；空闲/低负载不等待，不增加交互延迟。
 * 攒批目标默认 16 条（与 ZX_TX_REC_PER_DGRAM 一致），使每批小 ACK
 * 正好合并成 1 个 UDP 数据报；ZX_TX_TARGET 可覆盖做 A/B。 */
#define ZX_TX_COALESCE_US_DEF 150
#define ZX_TX_COALESCE_US_MAX 1000
#define ZX_TX_TARGET_DEF      16
#define ZX_TX_TARGET_MAX      RX_RECS
#define ZX_TX_HEAVY_GAP_US    5000
#define ZX_TX_HEAVY_THRESH    2

static int zx_tx_target(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *e = getenv("ZX_TX_TARGET");
		long v = e ? atol(e) : ZX_TX_TARGET_DEF;

		if (v < 1)
			v = 1;
		if (v > ZX_TX_TARGET_MAX)
			v = ZX_TX_TARGET_MAX;
		cached = (int)v;
	}
	return cached;
}

struct zx_txworker {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	pthread_t tid;
	int started;
	int quit;
	int fd;
	struct pkt *head, *tail;
	int qcount;
	struct pkt *freelist;
	int freecount;
	unsigned long long done_pkts, done_bytes, drop_pkts;
	int err;                    /* 供主循环感知的重连错误（负 errno） */
	unsigned long gen;          /* flush 递增，旧批次错误不污染新连接 */
	long long last_push_us;     /* 最近一次入队时间（重负载判定） */
	int heavy;                  /* 连续密集入队计数 */
	long coalesce_us;           /* ZX_TX_COALESCE_US */
};

static struct zx_txworker g_txw = {
	.lock = PTHREAD_MUTEX_INITIALIZER,
	.cond = PTHREAD_COND_INITIALIZER,
};

static int zx_txthread_enabled(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *e = getenv("ZX_TX_THREAD");

		if (e && e[0] == '0' && e[1] == '\0')
			cached = 0;
		else if (e && e[0] == '1' && e[1] == '\0')
			cached = 1;
		else
			/* 默认仅在 3 核及以上（4 核 133）启用；
			 * 2 核机型上该线程收益被调度竞争抵消，默认关闭，
			 * 仅保留 tun 写线程。用初始允许核数，避免主线程
			 * 绑核后 sysconf 误报。 */
			cached = zx_cpu_budget() > 2;
	}
	return cached;
}

/* 在工作线程里加密并发送一批（≤RX_RECS 条）记录，多条小记录合并进
 * 同一 UDP 数据报。返回发送成功记录数，失败返回负值（主循环据此重连）。 */
static int zx_txworker_send_batch(struct pkt **pkts, int np, int fd)
{
	struct zxsec_glue *g = &g_zx;
	struct zxsec_rl *wrl = g->dtls_tx_rl;
	struct iovec in[RX_RECS], dgram[RX_RECS];
	struct zxrec_wire wire[RX_RECS];
	struct mmsghdr msg[RX_RECS];
	uint8_t *outbuf = g->tx_outbuf;
	size_t outcap = RX_RECS * RX_BUF;
	size_t outlen = 0;
	int n_dgrams = 0, n_wire = 0, sent = -1, r = -EIO;

	if (!wrl || (!g->tx_iov && !outbuf))
		return -EIO;

	for (int i = 0; i < np; i++) {
		in[i].iov_base = &pkts[i]->cstp.hdr[7];
		in[i].iov_len = (size_t)pkts[i]->len + 1;
	}

	pthread_mutex_lock(&g->dtls_tx_lock);
	for (int busy = 0; busy < ZXSEC_GLUE_BUSY_RETRIES; busy++) {
		if (g->tx_iov)
			r = zxsec_rl_seal_wire(wrl, 1, in, np, wire, RX_RECS,
					       &n_wire, NULL);
		else
			r = zxsec_rl_seal(wrl, 1, in, np, outbuf, outcap, &outlen,
					  dgram, np, &n_dgrams);
		if (r != -EBUSY)
			break;
		g->st_dtls_busy++;
		usleep(ZXSEC_GLUE_BUSY_USLEEP);
	}
	if (r) {
		pthread_mutex_unlock(&g->dtls_tx_lock);
		return -EIO;
	}

	{
		int n_recs = g->tx_iov ? n_wire : n_dgrams;
		int dgram_end[RX_RECS];
		struct iovec iov_all[2 * RX_RECS];
		struct zx_dgram_item items[RX_RECS];

		zx_dtls_prepare_items(g->tx_iov, wire, dgram, n_recs, items);
		n_dgrams = zx_dtls_pack_dgrams(items, n_recs, iov_all, msg,
					       dgram_end, zx_tx_dgram_max(),
					       zx_tx_dgram_merge_enabled());
		sent = zx_dtls_send_packed(fd, msg, n_dgrams, dgram_end);
	}
	pthread_mutex_unlock(&g->dtls_tx_lock);
	return sent;
}

static void *zx_txworker_fn(void *arg)
{
	struct zx_txworker *tw = arg;
	int target = zx_tx_target();

	prctl(PR_SET_NAME, "txcrypt", 0, 0, 0);
	zx_tw_set_affinity("ZX_TX_THREAD_CPU");

	for (;;) {
		struct pkt *pkts[RX_RECS];
		struct pkt *p, *prev = NULL;
		int np = 0, fd, sent;
		unsigned long gen;

		pthread_mutex_lock(&tw->lock);
		while (!tw->head && !tw->quit)
			pthread_cond_wait(&tw->cond, &tw->lock);
		if (tw->quit && !tw->head) {
			pthread_mutex_unlock(&tw->lock);
			break;
		}
		gen = tw->gen;
		fd = tw->fd;
		p = tw->head;
		while (p && np < target) {
			pkts[np++] = p;
			prev = p;
			p = p->next;
		}
		if (!p) {
			tw->head = tw->tail = NULL;
			tw->qcount = 0;
		} else {
			tw->head = p;
			tw->qcount -= np;
		}
		prev->next = NULL;

		/* 重负载攒批：不足目标且最近密集入队时，等一小段时间把
		 * 后续 ACK 并入同一批，减少 SEC ioctl 与 sendmmsg 次数。 */
		if (np < target && tw->coalesce_us > 0 &&
		    tw->heavy >= ZX_TX_HEAVY_THRESH &&
		    zxsec_now_us() - tw->last_push_us < ZX_TX_HEAVY_GAP_US &&
		    !tw->quit && tw->gen == gen) {
			struct timespec ts, now;
			int start = np;

			clock_gettime(CLOCK_REALTIME, &ts);
			ts.tv_nsec += tw->coalesce_us * 1000;
			if (ts.tv_nsec >= 1000000000L) {
				ts.tv_sec++;
				ts.tv_nsec -= 1000000000L;
			}
			/* 入队侧在队列由空变非空时会 signal；若只 timedwait 一次，
			 * 每来一个 ACK 都会被提前唤醒并立即发批，窗口再大也攒不满
			 * target。循环等待直到攒够 target 或绝对超时。 */
			while (np < target && !tw->quit && tw->gen == gen) {
				(void)pthread_cond_timedwait(&tw->cond,
							     &tw->lock, &ts);
				if (tw->gen != gen) {
					pkts[np - 1]->next = tw->freelist;
					tw->freelist = pkts[0];
					tw->freecount += np;
					break;
				}
				while (tw->head && np < target) {
					pkts[np++] = tw->head;
					tw->head = tw->head->next;
				}
				if (np >= target)
					break;
				clock_gettime(CLOCK_REALTIME, &now);
				if (now.tv_sec > ts.tv_sec ||
				    (now.tv_sec == ts.tv_sec &&
				     now.tv_nsec >= ts.tv_nsec))
					break;
				if (tw->heavy < ZX_TX_HEAVY_THRESH ||
				    zxsec_now_us() - tw->last_push_us >=
				    ZX_TX_HEAVY_GAP_US)
					break;
			}
			if (tw->gen != gen) {
				pthread_mutex_unlock(&tw->lock);
				continue;
			}
			if (!tw->head)
				tw->tail = NULL;
			tw->qcount -= (np - start);
			if (np > 0)
				pkts[np - 1]->next = NULL;
		}
		pthread_mutex_unlock(&tw->lock);

		sent = zx_txworker_send_batch(pkts, np, fd);

		pthread_mutex_lock(&tw->lock);
		if (sent < 0) {
			if (tw->gen == gen && !tw->err)
				tw->err = -EIO;
			tw->drop_pkts += (unsigned long long)np;
		} else {
			tw->done_pkts += (unsigned long long)sent;
			for (int i = 0; i < sent; i++)
				tw->done_bytes += (unsigned long long)pkts[i]->len;
			if (sent < np)
				tw->drop_pkts += (unsigned long long)(np - sent);
		}
		/* 无论成功失败都回收 pkt（链表已以 NULL 结尾） */
		pkts[np - 1]->next = tw->freelist;
		tw->freelist = pkts[0];
		tw->freecount += np;
		pthread_mutex_unlock(&tw->lock);
	}
	return NULL;
}

static int zx_txworker_start(struct openconnect_info *vpninfo)
{
	struct zx_txworker *tw = &g_txw;
	const char *e = getenv("ZX_TX_COALESCE_US");
	long us = ZX_TX_COALESCE_US_DEF;

	if (e) {
		long v = atol(e);
		if (v < 0)
			v = 0;
		if (v > ZX_TX_COALESCE_US_MAX)
			v = ZX_TX_COALESCE_US_MAX;
		us = v;
	}

	if (!zx_txthread_enabled() || tw->started)
		return 0;

	pthread_mutex_lock(&tw->lock);
	tw->coalesce_us = us;
	tw->heavy = 0;
	tw->last_push_us = 0;
	tw->quit = 0;
	tw->head = tw->tail = NULL;
	tw->qcount = 0;
	tw->freelist = NULL;
	tw->freecount = 0;
	tw->done_pkts = tw->done_bytes = tw->drop_pkts = 0;
	tw->err = 0;
	tw->fd = vpninfo->dtls_fd;
	pthread_mutex_unlock(&tw->lock);

	if (pthread_create(&tw->tid, NULL, zx_txworker_fn, tw)) {
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZX_TXWORKER: pthread_create failed: %s\n"),
			     strerror(errno));
		return -errno;
	}
	tw->started = 1;
	vpn_progress(vpninfo, PRG_INFO,
		     _("ZX_TXWORKER: DTLS tx thread started\n"));
	return 0;
}

static void zx_txworker_stop(struct openconnect_info *vpninfo)
{
	struct zx_txworker *tw = &g_txw;
	struct pkt *p, *next, *fl;

	if (!tw->started)
		return;

	pthread_mutex_lock(&tw->lock);
	tw->quit = 1;
	pthread_cond_broadcast(&tw->cond);
	pthread_mutex_unlock(&tw->lock);

	pthread_join(tw->tid, NULL);

	pthread_mutex_lock(&tw->lock);
	tw->started = 0;
	tw->quit = 0;
	p = tw->head;
	tw->head = tw->tail = NULL;
	tw->qcount = 0;
	fl = tw->freelist;
	tw->freelist = NULL;
	tw->freecount = 0;
	tw->err = 0;
	pthread_mutex_unlock(&tw->lock);

	for (; p; p = next) {
		next = p->next;
		free_pkt(vpninfo, p);
	}
	for (; fl; fl = next) {
		next = fl->next;
		free_pkt(vpninfo, fl);
	}
	vpn_progress(vpninfo, PRG_INFO,
		     _("ZX_TXWORKER: DTLS tx thread stopped\n"));
}

/* 重连/重新握手时丢弃旧连接遗留的待发与回收包，并屏蔽旧批次错误。 */
static void zx_txworker_flush(void)
{
	struct zx_txworker *tw = &g_txw;
	struct openconnect_info *vpninfo = g_zx.vpninfo;
	struct pkt *p, *fl, *next;

	pthread_mutex_lock(&tw->lock);
	tw->gen++;
	p = tw->head;
	tw->head = tw->tail = NULL;
	tw->qcount = 0;
	fl = tw->freelist;
	tw->freelist = NULL;
	tw->freecount = 0;
	tw->err = 0;
	tw->heavy = 0;
	tw->last_push_us = 0;
	pthread_mutex_unlock(&tw->lock);

	for (; p; p = next) {
		next = p->next;
		if (vpninfo)
			free_pkt(vpninfo, p);
		else
			free(p);
	}
	for (; fl; fl = next) {
		next = fl->next;
		if (vpninfo)
			free_pkt(vpninfo, fl);
		else
			free(fl);
	}
}

static int zx_txworker_ready(const struct zxsec_glue *g)
{
	return g_txw.started && g->enabled && g->dtls_tx_rl && g->dtls_tx_key;
}

/* 主线程调用（zxsec_dtls_tx_batch 入口）：回收 pkt、搬运 outgoing_queue
 * 到 TX 线程队列。返回搬运包数；TX 线程上次批次的错误优先返回。 */
static int zx_txworker_handoff(struct openconnect_info *vpninfo)
{
	struct zx_txworker *tw = &g_txw;
	struct pkt *fl;
	struct pkt *move_head = NULL, *move_tail = NULL;
	int nmove = 0, err, room;

	pthread_mutex_lock(&tw->lock);
	fl = tw->freelist;
	tw->freelist = NULL;
	tw->freecount = 0;
	err = tw->err;
	tw->err = 0;
	tw->done_pkts = tw->done_bytes = 0;
	tw->fd = vpninfo->dtls_fd;

	room = ZX_TXW_MAXQ - tw->qcount;
	while (room-- > 0 && vpninfo->outgoing_queue.head) {
		struct pkt *p = dequeue_packet(&vpninfo->outgoing_queue);

		p->cstp.hdr[7] = AC_PKT_DATA;
		p->next = NULL;
		if (!move_head) {
			move_head = move_tail = p;
		} else {
			move_tail->next = p;
			move_tail = p;
		}
		nmove++;
	}
	if (move_head) {
		int was_empty = (tw->head == NULL);
		long long now_us = zxsec_now_us();

		if (!tw->head)
			tw->head = move_head;
		else
			tw->tail->next = move_head;
		tw->tail = move_tail;
		tw->qcount += nmove;
		if (now_us - tw->last_push_us < ZX_TX_HEAVY_GAP_US) {
			if (tw->heavy < 8)
				tw->heavy++;
		} else {
			tw->heavy = 1;
		}
		tw->last_push_us = now_us;
		if (was_empty)
			pthread_cond_signal(&tw->cond);
	}
	pthread_mutex_unlock(&tw->lock);

	while (fl) {
		struct pkt *next = fl->next;

		if (vpninfo->free_queue.count < vpninfo->max_qlen * 2)
			requeue_packet(&vpninfo->free_queue, fl);
		else
			free(fl);
		fl = next;
	}
	if (err)
		return err;
	return nmove;
}

/* -------------------- DTLS RX 解密线程 -------------------- */

/* 主线程读环形缓冲（单消费者）：拷出明文记录，唤醒等空间的 RX 线程。 */
static int zx_rxworker_pop(struct zxsec_glue *g, unsigned char *buf, int maxlen)
{
	struct zx_rxworker *rw = &g_rxw;
	int idx, len, err;

	pthread_mutex_lock(&rw->lock);
	if (rw->ring_count == 0) {
		err = rw->err;
		pthread_mutex_unlock(&rw->lock);
		if (err) {
			if (g->vpninfo)
				vpn_progress(g->vpninfo, PRG_ERR,
					     _("ZXSEC: DTLS batch decrypt failed: %s\n"),
					     strerror(-err));
			return -EIO;
		}
		return 0;
	}
	idx = rw->ring_head;
	len = rw->rlens[idx];
	if (len < 0 || len + 1 > maxlen) {
		pthread_mutex_unlock(&rw->lock);
		return -EIO;
	}
	memcpy(buf, rw->ring + (size_t)idx * ZX_RXR_SLOT_SIZE, (size_t)len);
	rw->ring_head = (idx + 1) % rw->ring_cap;
	rw->ring_count--;
	if (rw->space_wait)
		pthread_cond_signal(&rw->cond);
	pthread_mutex_unlock(&rw->lock);
	g->st_dtls_rx_pkts++;
	g->st_dtls_rx_bytes += (unsigned long long)len;
	zxsec_stats_maybe_dump();
	return len;
}

/* -------------------- DTLS RX 直投（无环、无唤醒管道） -------------------- */

/* 从 tunwriter 回收链批量取回 pkt 到 rxcrypt 独占缓存：
 * 这样 free_queue/free_queue_big 仍只被主线程访问，不引入跨线程竞争。
 * 直投 pkt 统一按 ZX_RX_PKT_SIZE 分配，尺寸不符或缓存超上限的直接 free，
 * 保证内存有界且 cache 头节点永远可用（O(1)、无尺寸匹配扫描）。 */
static void zx_rx_direct_recycle(struct zx_rxworker *rw)
{
	struct zx_tunwriter *tw = &g_tw;
	struct pkt *fl;

	pthread_mutex_lock(&tw->lock);
	fl = tw->freelist;
	tw->freelist = NULL;
	tw->freecount = 0;
	pthread_mutex_unlock(&tw->lock);

	while (fl) {
		struct pkt *next = fl->next;

		fl->next = NULL;
		if (fl->alloc_len >= ZX_RX_PKT_SIZE &&
		    rw->pkt_cache_n < ZX_RX_PKT_CACHE_MAX) {
			fl->next = rw->pkt_cache;
			rw->pkt_cache = fl;
			rw->pkt_cache_n++;
		} else {
			free(fl);
		}
		fl = next;
	}
}

static struct pkt *zx_rx_direct_pkt_get(struct zx_rxworker *rw)
{
	struct pkt *p = rw->pkt_cache;

	if (p) {
		rw->pkt_cache = p->next;
		rw->pkt_cache_n--;
		p->next = NULL;
		return p;
	}
	p = malloc(ZX_RX_PKT_SIZE);
	if (p) {
		p->alloc_len = ZX_RX_PKT_SIZE;
		rw->allocs++;
	}
	return p;
}

static void zx_rx_direct_pkt_put(struct zx_rxworker *rw, struct pkt *p)
{
	if (p->alloc_len < ZX_RX_PKT_SIZE ||
	    rw->pkt_cache_n >= ZX_RX_PKT_CACHE_MAX) {
		free(p);
		return;
	}
	p->next = rw->pkt_cache;
	rw->pkt_cache = p;
	rw->pkt_cache_n++;
}

/* 直投背压：队列满时等 tunwriter 腾出空间（最多 5ms），仍满返回 -EAGAIN，
 * 丢弃本批剩余记录；UDP 无重传，由内层 TCP 重传与内核队列溢出兜底。 */
static int zx_rx_direct_enqueue(struct zx_rxworker *rw, struct pkt *p)
{
	struct zx_tunwriter *tw = &g_tw;
	struct timespec ts;
	int rc = 0;

	pthread_mutex_lock(&tw->lock);
	if (tw->qcount >= rw->maxq && !tw->quit) {
		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_nsec += 5000000L;
		if (ts.tv_nsec >= 1000000000L) {
			ts.tv_sec++;
			ts.tv_nsec -= 1000000000L;
		}
		while (tw->qcount >= rw->maxq && !tw->quit) {
			if (pthread_cond_timedwait(&tw->cond, &tw->lock, &ts)
			    == ETIMEDOUT)
				break;
		}
	}
	if (tw->qcount >= rw->maxq || tw->quit) {
		rw->eagain++;
		rc = -EAGAIN;
	} else {
		p->next = NULL;
		if (!tw->head) {
			tw->head = tw->tail = p;
			pthread_cond_signal(&tw->cond);
		} else {
			tw->tail->next = p;
			tw->tail = p;
		}
		tw->qcount++;
	}
	pthread_mutex_unlock(&tw->lock);
	return rc;
}

static void zx_rx_direct_stats(int *qc, int *fc, int *pc,
			       unsigned long long *al,
			       unsigned long long *ea)
{
	struct zx_tunwriter *tw = &g_tw;
	struct zx_rxworker *rw = &g_rxw;

	pthread_mutex_lock(&tw->lock);
	*qc = tw->qcount;
	*fc = tw->freecount;
	pthread_mutex_unlock(&tw->lock);
	pthread_mutex_lock(&rw->lock);
	*pc = rw->pkt_cache_n;
	*al = rw->allocs;
	*ea = rw->eagain;
	pthread_mutex_unlock(&rw->lock);
}

/* 把刚解密的 n 条记录从 WC arena 直接装进 pkt 投给 tunwriter：
 * 相比旧环路径，省掉 ring 拷贝 + 唤醒管道 + main ring pop memcpy。
 * 音频/控制记录（DPD/KEEPALIVE）在本线程就地处理，不进 tun 队列。 */
static int zx_rx_direct_publish(struct zx_rxworker *rw, int n)
{
	struct zxsec_glue *g = &g_zx;
	struct openconnect_info *vpninfo = g->vpninfo;
	unsigned long long bytes = 0;

	zx_rx_direct_recycle(rw);
	for (int i = 0; i < n; i++) {
		int len = g->plain_len[i];
		unsigned char *plain = g->plain[i].iov_base;
		struct pkt *p;

		if (g->types[i] != 0x17 || len <= 0 || len > RX_BUF)
			return -EIO;
		p = zx_rx_direct_pkt_get(rw);
		if (!p)
			return -ENOMEM;
		memcpy(p->data - 1, plain, (size_t)len);
		p->len = len - 1;

		switch (plain[0]) {
		case AC_PKT_DATA:
			if (zx_rx_direct_enqueue(rw, p) < 0) {
				zx_rx_direct_pkt_put(rw, p);
				return -EAGAIN;
			}
			break;
		case AC_PKT_DPD_OUT:
		{
			char magic = AC_PKT_DPD_RESP;

			if (vpninfo && zxsec_dtls_write(vpninfo, &magic, 1) != 1)
				vpn_progress(vpninfo, PRG_ERR,
					     _("Failed to send DPD response. Expect disconnect\n"));
			zx_rx_direct_pkt_put(rw, p);
			break;
		}
		case AC_PKT_DPD_RESP:
		case AC_PKT_KEEPALIVE:
			zx_rx_direct_pkt_put(rw, p);
			break;
		default:
			if (vpninfo)
				vpn_progress(vpninfo, PRG_ERR,
					     _("ZXSEC: unexpected DTLS pkt type %02x\n"),
					     plain[0]);
			zx_rx_direct_pkt_put(rw, p);
			break;
		}
		g->st_dtls_rx_pkts++;
		g->st_dtls_rx_bytes += (unsigned long long)len;
		bytes += (unsigned long long)len;
	}
	if (vpninfo)
		vpninfo->dtls_times.last_rx = time(NULL);
	pthread_mutex_lock(&rw->lock);
	rw->batches++;
	rw->recs += (unsigned long long)n;
	rw->bytes += bytes;
	pthread_mutex_unlock(&rw->lock);
	zxsec_stats_maybe_dump();
	return 0;
}

/* 把刚解密的 n 条记录从 WC arena 拷进环形缓冲：先在锁外写入空闲槽
 * （消费端只看 head..head+count，不会碰到），再短临界区发布 tail。
 * arena 读很慢（~9us/1400B），所以这次拷贝放在 RX 线程上。 */
static int zx_rxring_publish(struct zx_rxworker *rw, int n)
{
	struct zxsec_glue *g = &g_zx;
	int tail = rw->ring_tail;
	int cap = rw->ring_cap;
	unsigned long long bytes = 0;
	ssize_t wr;
	char c = 1;

	for (int i = 0; i < n; i++) {
		int idx = (tail + i) % cap;
		int len = g->plain_len[i];

		if (len < 0 || len > ZX_RXR_SLOT_SIZE)
			return -EIO;
		memcpy(rw->ring + (size_t)idx * ZX_RXR_SLOT_SIZE,
		       g->plain[i].iov_base, (size_t)len);
		rw->rlens[idx] = len;
		bytes += (unsigned long long)len;
	}
	pthread_mutex_lock(&rw->lock);
	if (rw->ring_count + n > cap) {
		pthread_mutex_unlock(&rw->lock);
		return -EIO;
	}
	rw->ring_tail = (tail + n) % cap;
	rw->ring_count += n;
	rw->batches++;
	rw->recs += (unsigned long long)n;
	rw->bytes += bytes;
	pthread_mutex_unlock(&rw->lock);

	/* 通知主循环（管道满时写 EAGAIN 也无妨，主循环此刻必然正忙，
	 * 不会睡在 epoll/poll 上；它下一轮会直接继续从环里取记录）。 */
	if (rw->wake_wr >= 0) {
		wr = write(rw->wake_wr, &c, 1);
		(void)wr;
	}
	return 0;
}

static void zx_rxworker_fail(struct zx_rxworker *rw, int err)
{
	ssize_t wr;
	char c = 1;

	pthread_mutex_lock(&rw->lock);
	if (!rw->err)
		rw->err = err ? err : -EIO;
	pthread_mutex_unlock(&rw->lock);
	if (rw->wake_wr >= 0) {
		wr = write(rw->wake_wr, &c, 1);
		(void)wr;
	}
}

/* 工作线程处理一批：recvmmsg（含重负载攒批）→ flatten → SUBMIT_BATCH
 * → 逐条把明文拷进环形缓冲。返回后由外层检查暂停/退出/空间。 */
static void zx_rxworker_do_batch(struct zx_rxworker *rw, int fd)
{
	struct zxsec_glue *g = &g_zx;

	for (;;) {
		int got, n, r, busy;

		if (g->dgram_off >= g->dgram_n) {
			long long now_us = zxsec_now_us();

			if (now_us - g->rx_last_us > RX_HEAVY_GAP_US)
				g->rx_heavy = 0;
			got = zx_rx_recv_batch(g, fd);
			if (got <= 0) {
				g->dgram_n = 0;
				return;
			}
			g->dgram_n = got;
			if (now_us - g->rx_last_us < RX_HEAVY_FAST_US) {
				if (g->rx_heavy < 8)
					g->rx_heavy++;
			} else {
				g->rx_heavy = 0;
			}
			g->rx_last_us = now_us;
			g->dgram_off = 0;
			g->dgram_inner_off = 0;
			g->rx_extra_used = 0;
		}
		n = flatten_dtls(g);
		if (n == 0)
			continue;
		{
			int saved_off = g->dgram_off;
			size_t saved_inner = g->dgram_inner_off;

			busy = 0;
			do {
				r = zxsec_rl_open_dtls(
					g->rl, g->reciov, n, g->plain,
					g->plain_len, g->types, g->recslot,
					g->rx_arena);
				if (r != -EBUSY)
					break;
				g->dgram_off = saved_off;
				g->dgram_inner_off = saved_inner;
				busy++;
				__atomic_add_fetch(&g->st_dtls_busy, 1,
						   __ATOMIC_RELAXED);
				if (busy < ZXSEC_GLUE_BUSY_RETRIES)
					usleep(ZXSEC_GLUE_BUSY_USLEEP);
			} while (busy < ZXSEC_GLUE_BUSY_RETRIES);
		}
		if (r) {
			zx_rxworker_fail(rw, r);
			return;
		}
		if (rw->direct) {
			int pr = zx_rx_direct_publish(rw, n);

			/* -EAGAIN 是背压丢包（UDP 语义），不当作解密失败重连 */
			if (pr < 0 && pr != -EAGAIN) {
				zx_rxworker_fail(rw, pr);
				return;
			}
		} else if (zx_rxring_publish(rw, n) < 0) {
			zx_rxworker_fail(rw, -EIO);
			return;
		}
		return;
	}
}

/* 等 socket 可读或主线程的暂停/退出控制信号；返回 1=可收包，
 * 0=控制信号已读（由调用方检查状态），<0=fd 失效。 */
static int zx_rxworker_wait(struct zx_rxworker *rw, int fd)
{
	struct pollfd pfds[2];
	int n = 0;

	pfds[n].fd = fd;
	pfds[n].events = POLLIN;
	pfds[n].revents = 0;
	n++;
	if (rw->ctrl_rd >= 0) {
		pfds[n].fd = rw->ctrl_rd;
		pfds[n].events = POLLIN;
		pfds[n].revents = 0;
		n++;
	}
	for (;;) {
		int r = poll(pfds, (nfds_t)n, -1);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n > 1 && (pfds[1].revents & POLLIN)) {
			char tmp[64];

			while (read(rw->ctrl_rd, tmp, sizeof(tmp)) > 0)
				;
		}
		if (pfds[0].revents & POLLNVAL)
			return -1;
		if (pfds[0].revents & (POLLIN | POLLERR | POLLHUP))
			return 1;
		if (n > 1 && (pfds[1].revents & POLLIN))
			return 0;
	}
}

static void *zx_rxworker_fn(void *arg)
{
	struct zx_rxworker *rw = &g_rxw;
	struct zxsec_glue *g = &g_zx;

	(void)arg;
	prctl(PR_SET_NAME, "rxcrypt", 0, 0, 0);
	zx_tw_set_affinity("ZX_RX_THREAD_CPU");

	pthread_mutex_lock(&rw->lock);
	for (;;) {
		while (!rw->quit &&
		       (rw->paused || rw->fd < 0 || rw->err))
			pthread_cond_wait(&rw->cond, &rw->lock);
		if (rw->quit) {
			rw->active = 0;
			pthread_cond_broadcast(&rw->cond);
			break;
		}
		rw->active = 1;
		rw->space_wait = 0;
		int fd = rw->fd;

		pthread_mutex_unlock(&rw->lock);
		for (;;) {
			int pending = (g->dgram_off < g->dgram_n);
			int ret = 1;

			if (!pending)
				ret = zx_rxworker_wait(rw, fd);
			if (ret > 0)
				zx_rxworker_do_batch(rw, fd);
			else if (ret < 0)
				zx_rxworker_fail(rw, -EIO);

			pthread_mutex_lock(&rw->lock);
			int stop = rw->quit || rw->paused ||
				   rw->fd != fd || rw->err;
			if (!stop && !rw->direct &&
			    rw->ring_count > rw->ring_cap - RX_RECS) {
				rw->space_wait = 1;
				while (!rw->quit && !rw->paused &&
				       rw->fd == fd && !rw->err &&
				       rw->ring_count >
					       rw->ring_cap - RX_RECS)
					pthread_cond_wait(&rw->cond,
							  &rw->lock);
				rw->space_wait = 0;
				stop = rw->quit || rw->paused ||
				       rw->fd != fd || rw->err;
			}
			if (stop) {
				rw->active = 0;
				pthread_cond_broadcast(&rw->cond);
				pthread_mutex_unlock(&rw->lock);
				break;
			}
			pthread_mutex_unlock(&rw->lock);
		}
	}
	pthread_mutex_unlock(&rw->lock);
	return NULL;
}

static void zx_rxworker_start(struct openconnect_info *vpninfo)
{
	struct zx_rxworker *rw = &g_rxw;
	int ctrl[2] = { -1, -1 }, wake[2] = { -1, -1 };
	int direct = zx_rx_direct_enabled();
	const char *e;

	if (!zx_rxthread_enabled() || rw->started)
		return;
	if (!direct) {
		rw->ring = malloc((size_t)ZX_RXR_SLOTS * ZX_RXR_SLOT_SIZE);
		rw->rlens = calloc(ZX_RXR_SLOTS, sizeof(int));
		if (!rw->ring || !rw->rlens) {
			free(rw->ring);
			free(rw->rlens);
			rw->ring = NULL;
			rw->rlens = NULL;
			vpn_progress(vpninfo, PRG_ERR,
				     _("ZX_RXWORKER: ring alloc failed\n"));
			return;
		}
	}
	if (pipe2(ctrl, O_NONBLOCK | O_CLOEXEC) ||
	    (!direct && pipe2(wake, O_NONBLOCK | O_CLOEXEC))) {
		if (ctrl[0] >= 0) {
			close(ctrl[0]);
			close(ctrl[1]);
		}
		if (wake[0] >= 0) {
			close(wake[0]);
			close(wake[1]);
		}
		free(rw->ring);
		free(rw->rlens);
		rw->ring = NULL;
		rw->rlens = NULL;
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZX_RXWORKER: pipe2 failed: %s\n"),
			     strerror(errno));
		return;
	}
	rw->maxq = ZX_RX_DIRECT_MAXQ_DEF;
	e = getenv("ZX_RX_DIRECT_MAXQ");
	if (e) {
		long v = atol(e);

		if (v >= 16 && v <= 4096)
			rw->maxq = (int)v;
	}
	pthread_mutex_lock(&rw->lock);
	rw->ctrl_rd = ctrl[0];
	rw->ctrl_wr = ctrl[1];
	rw->wake_rd = wake[0];
	rw->wake_wr = wake[1];
	rw->direct = direct;
	rw->quit = 0;
	rw->active = 0;
	rw->paused = 1;
	rw->space_wait = 0;
	rw->err = 0;
	rw->fd = -1;
	rw->ring_cap = ZX_RXR_SLOTS;
	rw->ring_head = rw->ring_tail = rw->ring_count = 0;
	rw->batches = rw->recs = rw->bytes = 0;
	rw->allocs = rw->eagain = 0;
	pthread_mutex_unlock(&rw->lock);

	if (pthread_create(&rw->tid, NULL, zx_rxworker_fn, NULL)) {
		int err = errno;

		close(ctrl[0]);
		close(ctrl[1]);
		if (wake[0] >= 0) {
			close(wake[0]);
			close(wake[1]);
		}
		free(rw->ring);
		free(rw->rlens);
		rw->ring = NULL;
		rw->rlens = NULL;
		rw->ctrl_rd = rw->ctrl_wr = -1;
		rw->wake_rd = rw->wake_wr = -1;
		vpn_progress(vpninfo, PRG_ERR,
			     _("ZX_RXWORKER: pthread_create failed: %s\n"),
			     strerror(err));
		return;
	}
	rw->started = 1;
	if (!direct) {
		vpninfo->zxrx_fd = wake[0];
#ifndef _WIN32
		monitor_fd_new(vpninfo, zxrx);
		monitor_read_fd(vpninfo, zxrx);
#endif
	}
	if (vpninfo->zxsec_dtls_active && zxsec_glue_available())
		zx_rxworker_resume(vpninfo);
	vpn_progress(vpninfo, PRG_INFO,
		     direct ? _("ZX_RXWORKER: DTLS rx direct started (maxq=%d)\n")
			    : _("ZX_RXWORKER: DTLS rx ring started (slots=%d)\n"),
		     direct ? rw->maxq : ZX_RXR_SLOTS);
}

static void zx_rxworker_stop(struct openconnect_info *vpninfo)
{
	struct zx_rxworker *rw = &g_rxw;
	ssize_t wr;
	char c = 1;

	if (!rw->started)
		return;
	pthread_mutex_lock(&rw->lock);
	rw->quit = 1;
	rw->paused = 1;
	if (rw->ctrl_wr >= 0) {
		wr = write(rw->ctrl_wr, &c, 1);
		(void)wr;
	}
	pthread_cond_broadcast(&rw->cond);
	pthread_mutex_unlock(&rw->lock);
	pthread_join(rw->tid, NULL);

	if (vpninfo && vpninfo->zxrx_fd >= 0) {
#ifndef _WIN32
		unmonitor_fd(vpninfo, zxrx);
#endif
		vpninfo->zxrx_fd = -1;
	}
	if (rw->ctrl_rd >= 0)
		close(rw->ctrl_rd);
	if (rw->ctrl_wr >= 0)
		close(rw->ctrl_wr);
	if (rw->wake_rd >= 0)
		close(rw->wake_rd);
	if (rw->wake_wr >= 0)
		close(rw->wake_wr);
	rw->ctrl_rd = rw->ctrl_wr = -1;
	rw->wake_rd = rw->wake_wr = -1;
	{
		struct pkt *p = rw->pkt_cache, *next;

		while (p) {
			next = p->next;
			free(p);
			p = next;
		}
		rw->pkt_cache = NULL;
		rw->pkt_cache_n = 0;
	}
	free(rw->ring);
	free(rw->rlens);
	rw->ring = NULL;
	rw->rlens = NULL;
	rw->ring_cap = rw->ring_head = rw->ring_tail = rw->ring_count = 0;
	rw->direct = 0;
	rw->started = 0;
	rw->quit = 0;
	rw->paused = 1;
	rw->active = 0;
	rw->err = 0;
	/* 若仍处于 ZXSEC DTLS 活动状态（仅 tun down 而 DTLS 未断的少见
	 * 情况），把 socket 监视还给主线程，走原单线程 RX 路径。 */
	if (vpninfo && vpninfo->dtls_fd >= 0 &&
	    vpninfo->zxsec_dtls_active) {
#ifndef _WIN32
		monitor_read_fd(vpninfo, dtls);
#endif
	}
	if (vpninfo)
		vpn_progress(vpninfo, PRG_INFO,
			     _("ZX_RXWORKER: DTLS rx thread stopped\n"));
}

/* 主线程在握手/重连前调用：停住 RX 线程收包并清空旧连接遗留记录。
 * 返回前保证工作线程已退出对 dtls_fd 的读取（active=0）。 */
static void zx_rxworker_pause(void)
{
	struct zx_rxworker *rw = &g_rxw;
	ssize_t wr;
	char c = 1, tmp[64];

	if (!rw->started)
		return;
	pthread_mutex_lock(&rw->lock);
	rw->paused = 1;
	rw->fd = -1;
	if (rw->ctrl_wr >= 0) {
		wr = write(rw->ctrl_wr, &c, 1);
		(void)wr;
	}
	pthread_cond_broadcast(&rw->cond);
	while (rw->active)
		pthread_cond_wait(&rw->cond, &rw->lock);
	rw->ring_head = rw->ring_tail = rw->ring_count = 0;
	rw->err = 0;
	rw->space_wait = 0;
	pthread_mutex_unlock(&rw->lock);
	if (rw->wake_rd >= 0)
		while (read(rw->wake_rd, tmp, sizeof(tmp)) > 0)
			;
	if (rw->direct) {
		/* 清掉旧连接尚未写入 tun 的记录，避免重连后串包 */
		struct zx_tunwriter *tw = &g_tw;
		struct pkt *p;

		pthread_mutex_lock(&tw->lock);
		p = tw->head;
		tw->head = tw->tail = NULL;
		tw->qcount = 0;
		if (p) {
			struct pkt *tail = p;

			while (tail->next)
				tail = tail->next;
			tail->next = tw->freelist;
			tw->freelist = p;
			tw->freecount = 0;
			pthread_cond_signal(&tw->cond);
		}
		pthread_mutex_unlock(&tw->lock);
	}
}

/* 握手成功、记录层启用后由主线程调用：把 dtls_fd 交给 RX 线程。 */
static void zx_rxworker_resume(struct openconnect_info *vpninfo)
{
	struct zx_rxworker *rw = &g_rxw;

	if (!rw->started || vpninfo->dtls_fd < 0)
		return;
	/* RX 线程要求 TX 使用独立记录层：否则主线程 TX 与 RX 线程共用
	 * g_zx.rl 的 arena/session（并发提交会互相覆盖）；此时退回单线程。 */
	if (!g_zx.dtls_tx_rl)
		return;
	pthread_mutex_lock(&rw->lock);
	rw->fd = vpninfo->dtls_fd;
	rw->err = 0;
	rw->paused = 0;
	pthread_cond_broadcast(&rw->cond);
	pthread_mutex_unlock(&rw->lock);
#ifndef _WIN32
	unmonitor_read_fd(vpninfo, dtls);
#endif
}

/* 主循环 epoll/select 收到唤醒事件后调用：清空唤醒管道。 */
void zxsec_rx_drain_wake(void)
{
	struct zx_rxworker *rw = &g_rxw;
	char tmp[256];

	if (rw->wake_rd < 0)
		return;
	while (read(rw->wake_rd, tmp, sizeof(tmp)) > 0)
		;
}

/* 数据面工作线程统一生命周期（主循环 tun up 后启动 / 退出前停止）。 */
void zx_dp_start(struct openconnect_info *vpninfo)
{
	static int aff_init;

	/* 只在首次启动时绑主线程与 SEC 中断：zx_dp_start 在数据面循环里
	 * 反复调用，重复写 /proc/irq 会白白吃掉大量系统调用开销。 */
	if (!aff_init) {
		aff_init = 1;
		(void)zx_cpu_budget();
		zx_tw_set_affinity("ZX_MAIN_CPU");
		zx_sec_irq_follow(vpninfo,
				  zx_rxthread_enabled() ? "ZX_RX_THREAD_CPU"
							: "ZX_MAIN_CPU");
		/* 网卡中断统一跟 TX 线程核 CPU1（TX 攒批后最轻，
		 * CSTP 下完全空闲），避免 NET_RX 撞 main/rxcrypt/tunwriter。 */
		zx_net_irq_follow(vpninfo, "ZX_TX_THREAD_CPU");
		vpn_progress(vpninfo, PRG_INFO,
			     _("ZXSEC: pkt pool max=%d\n"), zx_pkt_pool_max);
	}
	zx_tunwriter_start(vpninfo);
	zx_txworker_start(vpninfo);
	zx_rxworker_start(vpninfo);
	zx_cw_start(vpninfo);
}

void zx_dp_stop(struct openconnect_info *vpninfo)
{
	zx_cw_stop();
	zx_rxworker_stop(vpninfo);
	zx_txworker_stop(vpninfo);
	zx_tunwriter_stop(vpninfo);
}
