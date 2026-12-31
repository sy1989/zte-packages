/*
 * zxsec-record.c - openconnect 批量记录层实现
 *
 * 底层：/dev/zx279133-sec SUBMIT_BATCH ioctl（上限 64 条/次，实际每批 n 由积压量决定）+ arena mmap。
 * 槽位布局（与 zxsec-gnutls-backend.c / mihomo 反汇编一致）：
 *   [0..127]  AAD
 *   [128..]   数据（加密时明文/解密时密文）
 *   硬件在 [128+data_len] 处追加/读取 16B tag
 *
 * 解密约定（设备实测，zxsec-gnutls-backend.c 同款）：
 *   data_len = 密文长度；tag 紧跟其后放在槽内；result 负值 = 失败（含 tag 错）；
 *   成功时 result 不可靠，输出长度恒 = data_len（GCM ct/pt 等长）。
 */
#define _GNU_SOURCE
#include "zxsec-record.h"
#include "zxsec_uapi.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

/* 线上头写在 AAD 之后、数据区之前的空闲前缀里；AAD 实际最多 13B，
 * 选 16 字节对齐，后面 21B（DTLS 头 13 + 显式 IV 8）不会碰到 128。 */
#define ZXREC_WIRE_HDR_OFF 16

/* NPU 忙时的短退避参数：8 次 × 500us ≈ 4ms 上限 */
#define ZXREC_BUSY_RETRIES  8
#define ZXREC_BUSY_USLEEP   500

/* 诊断：ZXREC_DBG=1 时打印每个失败分支（selftest/现场排障用） */
#include <stdio.h>
#define ZXDBG(...)  do { if (zxdbg()) fprintf(stderr, "[zxdbg] " __VA_ARGS__); } while (0)
static int zxdbg(void)
{
    static int v = -1;
    if (v < 0)
        v = getenv("ZXREC_DBG") ? 1 : 0;
    return v;
}
#define ZXREC_MAX_AAD    128

/* tag 校验必须常量时间：不依赖 OpenSSL/GnuTLS 符号，两个后端通用。 */
static int zxsec_tag_diff(const void *a, const void *b, size_t n)
{
    const volatile uint8_t *x = (const volatile uint8_t *)a;
    const volatile uint8_t *y = (const volatile uint8_t *)b;
    uint8_t diff = 0;

    for (size_t i = 0; i < n; i++)
        diff |= (uint8_t)(x[i] ^ y[i]);
    return diff != 0;
}

/* 用户态密钥副本用完后清零（volatile 防止被优化掉）。 */
static void zxsec_wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;

    for (size_t i = 0; i < n; i++)
        v[i] = 0;
}

/* TLS/DTLS 版本字节 */
#define VER_TLS12_HI  0x03
#define VER_TLS12_LO  0x03
#define VER_DTLS12_HI 0xFE
#define VER_DTLS12_LO 0xFD

#define REC_APPDATA 0x17

struct zxrec_dir {
    uint32_t sess_id;            /* 驱动句柄，0 也是合法值 */
    int      have_key;           /* 密钥是否已安装（不能拿 sess_id!=0 判断） */
    uint8_t  salt[ZXREC_SALT_LEN];
    uint16_t epoch;              /* DTLS TX 用 */
    uint64_t seq;                /* TLS: 64b 计数器; DTLS TX: 48b 计数器 */
    int      alg_bit;
    int      keylen;
    uint8_t  key[32];
    /* TLS1.3：nonce = iv13 XOR seq（RFC 8446），无显式 nonce、无 salt */
    int      tls13;
    uint8_t  iv13[ZXREC_IV13_LEN];
};

struct zxsec_rl {
    int      fd;
    uint8_t *arena;
    uint32_t arena_size, slot_size, nslots, max_batch;
    /* ARENA_OPS: ops 数组在 arena 内的字节偏移；0 = 用普通用户指针。
     * 见 rl_submit() 的探测/回退。 */
    uint32_t ops_off;
    size_t   max_data;
    size_t   max_data_arena;   /* ops 数组所在槽的 payload 上限（< max_data）*/
    struct zxrec_dir r, w;
    int      is_dtls;
    int      sw_tag;             /* 缓存 ZXREC_SW_TAG，避免每批 getenv */
    /* 统计 */
    unsigned long seal_ops, open_ops, batches, busy_retries;
};

/* ---------------- 设备与槽位 ---------------- */

int zxsec_rl_init(struct zxsec_rl **out)
{
    struct zxsec_rl *rl;
    struct zx_sec_info info;
    struct zx_sec_arena_req sa;

    rl = calloc(1, sizeof(*rl));
    if (!rl)
        return -ENOMEM;

    rl->fd = open(ZXSEC_DEV_SEC, O_RDWR | O_CLOEXEC);
    if (rl->fd < 0) {
        int e = -errno;
        free(rl);
        return e;
    }

    memset(&info, 0, sizeof(info));
    if (ioctl(rl->fd, ZXSEC_IOC_INFO, &info) < 0 || info.abi_version != 1) {
        close(rl->fd);
        free(rl);
        return -EIO;
    }

    {
        const char *e = getenv("ZXREC_SW_TAG");

        rl->sw_tag = !(e && !strcmp(e, "0"));
    }

    rl->arena_size = info.arena_size ? info.arena_size : (2u << 20);
    rl->slot_size  = info.slot_size  ? info.slot_size  : (64u << 10);
    /* 上限固定 64（= ZXREC_MAX_BATCH），每批实际提交的条数 n 由 glue 层按
     * socket 积压量决定，不在这里限死。必须让上限与 stream_parse 的解析
     * 上限一致：两者不一致时（旧代码 parse 到 64、open 却按 16 校验）会整批
     * -EINVAL 被当成解密失败断线。ZXREC_BATCH 仅保留为调试用的下调旋钮，
     * 且只受驱动 max_batch clamp，不会再默认 16。
     * 槽步长只是用户态布局约定：1 MiB arena 放 64 槽收紧到 16 KiB，单 op
     * 上限随之从 65280 降到 16240。CSTP 帧 <= MTU 碰不到，只有满尺寸 TLS
     * 记录（16384+1+16=16401）会撞上限，这种情况日志里会报 record too long
     * 后断线重连。 */
    {
        uint32_t want = ZXREC_DEF_BATCH;   /* = ZXREC_MAX_BATCH = 64 */
        const char *e = getenv("ZXREC_BATCH");

        if (e && *e)
            want = (uint32_t)strtoul(e, NULL, 10);
        if (want > ZXREC_MAX_BATCH)
            want = ZXREC_MAX_BATCH;
        /* 老内核若上报更小的 max_batch，必须遵从，否则 SUBMIT_BATCH 会拒。 */
        if (info.max_batch && want > info.max_batch)
            want = info.max_batch;
        rl->max_batch = want ? want : ZXREC_DEF_BATCH;
    }
    if ((uint64_t)rl->slot_size * rl->max_batch > rl->arena_size) {
        uint32_t fit = rl->arena_size / rl->max_batch;

        if (fit >= 4096)
            rl->slot_size = fit;
    }
    rl->nslots   = rl->arena_size / rl->slot_size;
    /* 单 op payload 同时受槽位布局和驱动 max_op_len 限制；按槽位算出的
     * 65392 超过驱动上限 65280，必须 clamp，否则大包会被驱动拒绝。 */
    {
        size_t slot_max = (size_t)rl->slot_size - ZXREC_AAD_OFF - ZXREC_TAG_LEN;
        size_t hw_max = info.max_op_len ? (size_t)info.max_op_len : 65280u;

        rl->max_data = slot_max < hw_max ? slot_max : hw_max;
    }

    /* ARENA_OPS 布局：ops 数组贴 arena 尾部。
     * 数据槽仍占前 max_batch*slot_size 字节、槽数与批深度都不变；与 ops
     * 重叠的那一个槽把 payload 上限让出 ops_bytes（见 rl_slot_cap）。
     * 这样 1MiB arena / 16KiB slot / batch64（64 槽正好占满）也能启用，
     * 不必像旧布局那样要求 arena >= 数据区 + ops 额外空间。
     * 不主动调大 arena，NPU 侧资源占用与原路径完全一致。 */
    {
        uint32_t ops_bytes = (uint32_t)(ZXREC_MAX_BATCH * sizeof(struct zx_sec_op));
        uint32_t data_end  = rl->max_batch * rl->slot_size;
        const char *env = getenv("ZXREC_ARENA_OPS");

        rl->max_data_arena = rl->max_data;
        if (!(env && !strcmp(env, "0")) &&
            rl->arena_size >= data_end && rl->arena_size > ops_bytes) {
            uint32_t off = rl->arena_size - ops_bytes;   /* ops_bytes=4KiB，天然 8 对齐 */
            uint32_t ops_slot = (off / rl->slot_size) * rl->slot_size;
            uint32_t room = off - ops_slot;   /* ops 槽起点到 ops 起点的字节数 */
            /* ops 所在槽要同时放 AAD(128) + payload + tag(16)。留不下就禁用。
             * 用 room 与固定开销比，避免无符号减法下溢成巨大值。 */
            if (room >= ZXREC_AAD_OFF + ZXREC_TAG_LEN + 64) {
                size_t cap = (size_t)room - ZXREC_AAD_OFF - ZXREC_TAG_LEN;

                rl->ops_off = off;
                if (cap < rl->max_data_arena)
                    rl->max_data_arena = cap;
            }
        }
    }

    memset(&sa, 0, sizeof(sa));
    sa.size = rl->arena_size;
    if (ioctl(rl->fd, ZXSEC_IOC_SET_ARENA, &sa) < 0)
        ZXDBG("SET_ARENA failed: errno=%d (%s)\n", errno, strerror(errno));
    ZXDBG("init: arena_size=%u slot_size=%u max_batch=%u nslots=%u max_data=%zu ops_off=%u cap=%zu%s\n",
          rl->arena_size, rl->slot_size, rl->max_batch, rl->nslots, rl->max_data,
          rl->ops_off, rl->max_data_arena, rl->ops_off ? " (ARENA_OPS)" : "");

    rl->arena = mmap(NULL, rl->arena_size, PROT_READ | PROT_WRITE,
                     MAP_SHARED, rl->fd, 0);
    if (rl->arena == MAP_FAILED) {
        close(rl->fd);
        free(rl);
        return -EIO;
    }

    *out = rl;
    return 0;
}

uint8_t *zxsec_rl_arena(struct zxsec_rl *rl, uint32_t *slot_size)
{
    if (!rl)
        return NULL;
    if (slot_size)
        *slot_size = rl->slot_size;
    return rl->arena;
}

uint32_t zxsec_rl_nslots(struct zxsec_rl *rl)
{
    return rl ? rl->nslots : 0;
}

uint32_t zxsec_rl_max_batch(struct zxsec_rl *rl)
{
    return rl ? rl->max_batch : 0;
}

void zxsec_rl_close(struct zxsec_rl *rl)
{
    if (!rl)
        return;
    if (rl->r.have_key)
        ioctl(rl->fd, ZXSEC_IOC_FREE_SESS, &rl->r.sess_id);
    if (rl->w.have_key)
        ioctl(rl->fd, ZXSEC_IOC_FREE_SESS, &rl->w.sess_id);
    zxsec_wipe(rl->r.key, sizeof(rl->r.key));
    zxsec_wipe(rl->w.key, sizeof(rl->w.key));
    zxsec_wipe(rl->r.salt, sizeof(rl->r.salt));
    zxsec_wipe(rl->w.salt, sizeof(rl->w.salt));
    zxsec_wipe(rl->r.iv13, sizeof(rl->r.iv13));
    zxsec_wipe(rl->w.iv13, sizeof(rl->w.iv13));
    if (rl->arena)
        munmap(rl->arena, rl->arena_size);
    close(rl->fd);
    free(rl);
}

void zxsec_rl_stats(struct zxsec_rl *rl, unsigned long *seal_ops,
                    unsigned long *open_ops, unsigned long *batches,
                    unsigned long *busy_retries)
{
    if (!rl)
        return;
    if (seal_ops) *seal_ops = rl->seal_ops;
    if (open_ops) *open_ops = rl->open_ops;
    if (batches)  *batches  = rl->batches;
    if (busy_retries) *busy_retries = rl->busy_retries;
}

/* ---------------- 密钥 ---------------- */

static int rl_alloc_sess(struct zxsec_rl *rl, struct zxrec_dir *d)
{
    struct zx_sec_sess_req as;
    uint32_t old = d->sess_id;
    int rc;

    memset(&as, 0, sizeof(as));
    as.alg = (d->keylen == 16) ? ZXSEC_ALG_AES128_GCM_BIT
                               : ZXSEC_ALG_AES256_GCM_BIT;
    as.key_len = (uint32_t)d->keylen;
    memcpy(as.key, d->key, d->keylen);
    rc = ioctl(rl->fd, ZXSEC_IOC_ALLOC_SESS, &as);
    zxsec_wipe(as.key, sizeof(as.key));
    if (rc < 0) {
        ZXDBG("ALLOC_SESS failed: errno=%d (%s)\n", errno, strerror(errno));
        return -EIO;
    }
    d->sess_id = as.sess_id;
    ZXDBG("alloc dir sess_id=%u alg=%u key_len=%u\n",
          as.sess_id, as.alg, as.key_len);
    /* 换密钥时释放旧会话：sess_id=0 也是合法句柄，用 have_key 判断 */
    if (d->have_key)
        ioctl(rl->fd, ZXSEC_IOC_FREE_SESS, &old);
    return 0;
}

int zxsec_rl_set_key(struct zxsec_rl *rl, int dir,
                     const uint8_t *key, int keylen,
                     const uint8_t *salt, uint16_t epoch, int is_dtls)
{
    struct zxrec_dir *d = dir ? &rl->w : &rl->r;

    if (keylen != 16 && keylen != 32)
        return -EINVAL;
    rl->is_dtls = is_dtls;
    d->keylen  = keylen;
    d->alg_bit = (keylen == 16) ? ZXSEC_ALG_AES128_GCM_BIT
                                : ZXSEC_ALG_AES256_GCM_BIT;
    memcpy(d->key, key, keylen);
    memcpy(d->salt, salt, ZXREC_SALT_LEN);
    d->epoch = epoch;
    d->tls13 = 0;
    /* 新密钥 = 新序号空间。写方向两种传输都必须从 1 起：
     * libssl 已经用新密钥、seq 0 发过 Finished，若自管记录层也从 0 开始，
     * DTLS 服务端的重放窗口会把记录当重复包丢弃；TLS 服务端则会因为
     * nonce/AAD 里的 seq 不对而直接解密失败（表现为隧道内 0 回包）。
     * 读方向：DTLS 的 seq 在报文头里，TLS 从记录体内的显式 nonce 取，
     * 都不依赖这个计数器。 */
    d->seq = dir ? 1 : 0;
    if (rl_alloc_sess(rl, d))
        return -EIO;
    d->have_key = 1;
    return 0;
}

int zxsec_rl_set_key13(struct zxsec_rl *rl, int dir,
                       const uint8_t *key, int keylen,
                       const uint8_t *iv12)
{
    struct zxrec_dir *d = dir ? &rl->w : &rl->r;

    if (keylen != 16 && keylen != 32)
        return -EINVAL;
    /* TLS1.3 只走 CSTP/TCP 通道 */
    rl->is_dtls = 0;
    d->keylen  = keylen;
    d->alg_bit = (keylen == 16) ? ZXSEC_ALG_AES128_GCM_BIT
                                : ZXSEC_ALG_AES256_GCM_BIT;
    memcpy(d->key, key, keylen);
    memcpy(d->iv13, iv12, ZXREC_IV13_LEN);
    d->epoch = 0;
    d->tls13 = 1;
    /* TLS1.3 的 application traffic key 是全新的密钥空间，且没有
     * CCS-清零这种事：client Finished 用的是 handshake traffic key
     *（另一把 key），应用数据两方向都从 seq 0 起。 */
    d->seq = 0;
    if (rl_alloc_sess(rl, d))
        return -EIO;
    d->have_key = 1;
    return 0;
}

void zxsec_rl_set_seq(struct zxsec_rl *rl, int dir, uint64_t seq)
{
    if (!rl)
        return;
    (dir ? &rl->w : &rl->r)->seq = seq;
}

/* ---------------- nonce / aad / 记录头 ---------------- */

static void build_nonce(const struct zxrec_dir *d, uint8_t *nonce12,
                        uint64_t seq8)
{
    memcpy(nonce12, d->salt, ZXREC_SALT_LEN);
    for (int i = 0; i < 8; i++)
        nonce12[ZXREC_SALT_LEN + i] = (uint8_t)(seq8 >> (56 - 8 * i));
}

/* TLS1.3：nonce = static_iv XOR left_pad_12(seq)（RFC 8446 §5.2）。
 * seq 右对齐填 8 字节、左边补 4 字节 0 后与 iv13 逐字节 XOR。 */
static void build_nonce13(const struct zxrec_dir *d, uint8_t *nonce12,
                          uint64_t seq)
{
    uint8_t pad[ZXREC_IV13_LEN] = { 0 };

    for (int i = 0; i < 8; i++)
        pad[4 + i] = (uint8_t)(seq >> (56 - 8 * i));
    for (int i = 0; i < ZXREC_IV13_LEN; i++)
        nonce12[i] = d->iv13[i] ^ pad[i];
}

/* seq8: TLS = 内部计数器；DTLS = epoch<<48 | seq48 */
static void build_aad(uint8_t aad[ZXREC_AAD_LEN], uint64_t seq8,
                      size_t ct_len, int is_dtls)
{
    for (int i = 0; i < 8; i++)
        aad[i] = (uint8_t)(seq8 >> (56 - 8 * i));
    aad[8]  = REC_APPDATA;
    aad[9]  = is_dtls ? VER_DTLS12_HI : VER_TLS12_HI;
    aad[10] = is_dtls ? VER_DTLS12_LO : VER_TLS12_LO;
    aad[11] = (uint8_t)(ct_len >> 8);
    aad[12] = (uint8_t)(ct_len & 0xff);
}

/* TLS1.3：AAD 就是这条记录自己的 5B 记录头（opaque_type=0x17,
 * legacy_version=0x0303, uint16 length = 密文+tag）。 */
static void build_aad13(uint8_t aad[ZXREC_AAD13_LEN], size_t body_len)
{
    aad[0] = REC_APPDATA;
    aad[1] = VER_TLS12_HI;
    aad[2] = VER_TLS12_LO;
    aad[3] = (uint8_t)(body_len >> 8);
    aad[4] = (uint8_t)(body_len & 0xff);
}

/* ---------------- 批量提交核心 ---------------- */

/* ZXREC_SUBMIT_ONE=1：逐条 SUBMIT_ONE（排障用，验证 BATCH 解密路径问题） */
static int zx_one_mode(void)
{
    static int v = -1;
    if (v < 0)
        v = getenv("ZXREC_SUBMIT_ONE") ? 1 : 0;
    return v;
}

/* ops 存放位置：ARENA_OPS 启用时直接用 arena 尾部的数组（调用方填充
 * 时即写入 arena，新版 ZWRT 258 下是 cached arena），否则退回调用方栈上的数组。 */
static struct zx_sec_op *rl_ops_buf(struct zxsec_rl *rl,
                                    struct zx_sec_op *stack_ops)
{
    return rl->ops_off ? (struct zx_sec_op *)(rl->arena + rl->ops_off)
                       : stack_ops;
}

/* 单个槽允许的 payload：ARENA_OPS 下 ops 与最后一个数据槽共用 arena
 * 尾部，该槽要把尾部 ops_bytes 让出来，payload 上限相应收紧。其他槽
 * 不受影响，仍用 rl->max_data。调用方传入的是该槽的 slot_base。 */
static size_t rl_slot_cap(struct zxsec_rl *rl, uint32_t slot_base)
{
    if (rl->ops_off && (uint32_t)(rl->ops_off - slot_base) < rl->slot_size)
        return rl->max_data_arena;
    return rl->max_data;
}

static int rl_submit(struct zxsec_rl *rl, struct zx_sec_op *reqs,
                     int n)
{
    struct zx_sec_batch sb;
    int i, bad = 0;
    int use_arena = (rl->ops_off != 0 && !zx_one_mode());
    int busy_retries = 0;

    if (zx_one_mode()) {
        for (i = 0; i < n; i++) {
            if (ioctl(rl->fd, ZXSEC_IOC_SUBMIT_ONE, &reqs[i]) < 0) {
                ZXDBG("SUBMIT_ONE ioctl failed: errno=%d (%s)\n",
                      errno, strerror(errno));
                reqs[i].status = -EIO;
                bad = 1;
            } else if (reqs[i].status < 0) {
                ZXDBG("SUBMIT_ONE op %d rejected: status=%d\n",
                      i, reqs[i].status);
                bad = 1;
            }
        }
        rl->batches++;
        return bad ? -EBADMSG : 0;
    }

    for (;;) {
        memset(&sb, 0, sizeof(sb));
        sb.ops_ptr = use_arena ? (uint64_t)rl->ops_off
                               : (uint64_t)(uintptr_t)reqs;
        ZXSEC_BATCH_FLAGS(sb) = use_arena ? ZX_SEC_BATCH_F_ARENA_OPS : 0U;
        sb.count   = (uint32_t)n;

        if (ioctl(rl->fd, ZXSEC_IOC_SUBMIT_BATCH, &sb) >= 0)
            break;

        /* NPU 被其他用途占用时驱动返回 -EBUSY（inflight 满 / slot 用尽 /
         * reset 锁竞争），都是瞬时状态且发生在整批下发之前，没有部分提交。
         * 短退避重试；仍失败则返回 -EBUSY 由上层决定（glue 另有兜底重试），
         * 而非把它当成普通 ioctl 错误。总上限约 4ms，避免阻塞主循环。 */
        if (errno == EBUSY && busy_retries < ZXREC_BUSY_RETRIES) {
            busy_retries++;
            rl->busy_retries++;
            ZXDBG("SUBMIT_BATCH busy, retry %d/%d\n",
                  busy_retries, ZXREC_BUSY_RETRIES);
            usleep(ZXREC_BUSY_USLEEP);
            continue;
        }
        if (errno == EBUSY)
            return -EBUSY;

        /* 老内核/固件不认 ARENA_OPS（驱动会 -EINVAL），或 arena 地址
         * 不可 copy_from_user：关掉该路径，用同一批 ops 的真实地址重试。
         * reqs 指向 arena 尾部的数组，普通路径的 copy_*_user 同样合法。 */
        if (use_arena && (errno == EINVAL || errno == EFAULT)) {
            ZXDBG("ARENA_OPS unsupported (errno=%d), fallback to user ptr\n",
                  errno);
            rl->ops_off = 0;
            use_arena = 0;
            continue;
        }
        ZXDBG("SUBMIT_BATCH ioctl failed: errno=%d (%s) count=%u\n",
              errno, strerror(errno), sb.count);
        return -EIO;
    }
    /* ZWRT 官方语义：done = 处理条数，poll_completed = 是否轮询完成。
     * 旧逆向头把 +16 误命名为 result，这里按官方字段打印。 */
    ZXDBG("SUBMIT_BATCH done: done=%u poll_completed=%u\n",
          sb.done, sb.poll_completed);
    /* 驱动只在 zx_sec_submit_ops_kern() 整体成功时写 done=count。
     * 若 ioctl 返回 0 而 done < count，说明有 op 未被处理，它们的
     * status 还是提交前的旧值（通常 0），不能当成功往下走。 */
    if (sb.done != (uint32_t)n) {
        ZXDBG("SUBMIT_BATCH incomplete: done=%u expected=%d\n",
              sb.done, n);
        return -EIO;
    }
    /* 逐项检查 per-op status（硬件对非空 GCM 解密不验 tag，另做软件校验） */
    for (i = 0; i < n; i++)
        if (reqs[i].status < 0) {
            ZXDBG("BATCH op %d rejected: status=%d (len=%u)\n",
                  i, reqs[i].status, reqs[i].payload_len);
            bad = 1;
        }
    rl->batches++;
    return bad ? -EBADMSG : 0;
}

static void rl_fill_req(struct zx_sec_op *r, uint32_t sess,
                        uint32_t slot_base, uint32_t data_off,
                        size_t data_len, const uint8_t *nonce12,
                        size_t aad_len, int is_dec, uint64_t user_ptr)
{
    static int w4b0 = -1;

    memset(r, 0, ZXSEC_REQ_SIZE);
    r->sess_id = sess;
    if (w4b0 < 0) {
        const char *e = getenv("ZXREC_W4B0");
        w4b0 = e ? (int)strtol(e, NULL, 0) : 1;
    }
    /*
     * ZWRT 官方 UAPI：dir@4 = 0 加密 / 1 解密，tag_len@5，aad_len@6。
     * 默认解密置 1；ZXREC_W4B0=0 保留旧实验开关。
     * 注意：ZWRT 驱动对非空 GCM 只做 cipher-only，tag 仍由本文件软件校验。
     */
    r->dir = (uint8_t)(is_dec ? w4b0 : 0);
    r->tag_len = ZXREC_TAG_LEN;
    r->aad_len = (uint16_t)aad_len;
    r->data_off = data_off;
    r->aad_off = slot_base;              /* 旧结构里的 slot_off，官方名为 aad_off */
    r->payload_len = (uint32_t)data_len;
    memcpy(r->iv, nonce12, ZXREC_NONCE_LEN);
    if (user_ptr) {
        /* 原地解密：data_off 相对 user_ptr，硬件直接读写调用方缓冲区。
         * aad_off 仍是 arena 偏移——AAD 由驱动搬进槽内 ctx，不走用户内存。 */
        r->flags |= ZX_SEC_OP_F_USER_PTR;
        r->user_ptr = user_ptr;
    }
}

/* ---------------- 加密（TX） ---------------- */

int zxsec_rl_seal_wire(struct zxsec_rl *rl, int is_dtls,
                       const struct iovec *in, int n,
                       struct zxrec_wire *wire, int max_wire,
                       int *n_wire, size_t *wire_len)
{
    struct zxrec_dir *d = &rl->w;
    struct zx_sec_op stack_ops[ZXREC_MAX_BATCH];
    struct zx_sec_op *reqs = rl_ops_buf(rl, stack_ops);
    uint64_t seq8[ZXREC_MAX_BATCH];
    uint32_t slot_base[ZXREC_MAX_BATCH];
    size_t ct_len[ZXREC_MAX_BATCH];
    int tls13 = !is_dtls && d->tls13;
    size_t total = 0;
    uint64_t seq0 = d->seq;
    int ret;

    if (!d->have_key) {
        ZXDBG("seal: no key installed (set_key w missed?)\n");
        return -EINVAL;
    }
    if (n < 1 || n > (int)rl->max_batch) {
        ZXDBG("seal: bad n=%d max_batch=%u\n", n, rl->max_batch);
        return -EINVAL;
    }
    if (!wire || max_wire < n)
        return -ENOBUFS;

    for (int i = 0; i < n; i++) {
        slot_base[i] = (uint32_t)i * rl->slot_size;
        if (in[i].iov_len == 0 ||
            in[i].iov_len > rl_slot_cap(rl, slot_base[i])) {
            ZXDBG("seal: bad iov_len=%zu slot=%u cap=%zu\n",
                  in[i].iov_len, slot_base[i], rl_slot_cap(rl, slot_base[i]));
            return -EINVAL;
        }
        seq8[i] = is_dtls ? (((uint64_t)d->epoch << 48) | (d->seq & 0xffffffffffffULL))
                          : d->seq;
        ct_len[i] = in[i].iov_len;

        uint8_t *slot = rl->arena + slot_base[i];

        if (tls13) {
            /* TLS1.3 明文 = payload ‖ inner_content_type(0x17)，无 padding。
             * 密文长度 = 明文长度；记录体 = 密文 ‖ tag（无显式 nonce）。 */
            ct_len[i] = in[i].iov_len + 1;
            memcpy(slot + ZXREC_AAD_OFF, in[i].iov_base, in[i].iov_len);
            slot[ZXREC_AAD_OFF + in[i].iov_len] = REC_APPDATA;
            build_aad13((uint8_t *)slot, ct_len[i] + ZXREC_TAG_LEN);
        } else {
            build_aad(slot, seq8[i], ct_len[i], is_dtls);
            memcpy(slot + ZXREC_AAD_OFF, in[i].iov_base, in[i].iov_len);
        }

        {
            uint8_t nonce12[ZXREC_NONCE_LEN];

            if (tls13)
                build_nonce13(d, nonce12, seq8[i]);
            else
                build_nonce(d, nonce12, seq8[i]);
            rl_fill_req(&reqs[i], d->sess_id, slot_base[i],
                        slot_base[i] + ZXREC_AAD_OFF, ct_len[i],
                        nonce12, tls13 ? ZXREC_AAD13_LEN : ZXREC_AAD_LEN, 0,
                        0);
        }
        d->seq++;                       /* TLS 计数器跨记录递增 */
    }

    ret = rl_submit(rl, reqs, n);
    if (ret) {
        /* 序号在提交前就递增了；提交失败必须回滚，否则上层重试会留下
         * 序号空洞——CSTP/TLS 对端会因此全部解密失败。 */
        d->seq = seq0;
        return ret;
    }
    rl->seal_ops += (unsigned long)n;

    for (int i = 0; i < n; i++) {
        size_t rec_payload, hdr_len, prefix_len;
        uint8_t *slot = rl->arena + slot_base[i];
        uint8_t *h = slot + ZXREC_WIRE_HDR_OFF;
        uint64_t s = seq8[i] & 0xffffffffffffULL;

        if (tls13) {
            rec_payload = ct_len[i] + ZXREC_TAG_LEN;
            hdr_len = ZXREC_TLS_HDR_LEN;
            prefix_len = hdr_len;
        } else {
            rec_payload = ct_len[i] + ZXREC_EXPLICIT_IV_LEN + ZXREC_TAG_LEN;
            hdr_len = is_dtls ? ZXREC_DTLS_HDR_LEN : ZXREC_TLS_HDR_LEN;
            prefix_len = hdr_len + ZXREC_EXPLICIT_IV_LEN;
        }

        /* 线上头写在槽前缀，不再写进调用方的连续输出缓冲 */
        if (is_dtls) {
            h[0] = REC_APPDATA;
            h[1] = VER_DTLS12_HI;
            h[2] = VER_DTLS12_LO;
            h[3] = (uint8_t)(d->epoch >> 8);
            h[4] = (uint8_t)(d->epoch & 0xff);
            h[5] = (uint8_t)(s >> 40);
            h[6] = (uint8_t)(s >> 32);
            h[7] = (uint8_t)(s >> 24);
            h[8] = (uint8_t)(s >> 16);
            h[9] = (uint8_t)(s >> 8);
            h[10] = (uint8_t)s;
            h[11] = (uint8_t)(rec_payload >> 8);
            h[12] = (uint8_t)(rec_payload & 0xff);
        } else {
            h[0] = REC_APPDATA;
            h[1] = VER_TLS12_HI;
            h[2] = VER_TLS12_LO;
            h[3] = (uint8_t)(rec_payload >> 8);
            h[4] = (uint8_t)(rec_payload & 0xff);
        }
        if (!tls13) {
            /* 显式 nonce 紧跟记录头，放在同一个 iov 里；内容就是 seq8 */
            uint64_t sn = seq8[i];
            for (int k = 0; k < ZXREC_EXPLICIT_IV_LEN; k++)
                h[hdr_len + k] = (uint8_t)(sn >> (56 - 8 * k));
        }

        wire[i].hdr.iov_base = h;
        wire[i].hdr.iov_len  = prefix_len;
        wire[i].body.iov_base = slot + ZXREC_AAD_OFF;
        wire[i].body.iov_len  = rec_payload - (tls13 ? 0 : ZXREC_EXPLICIT_IV_LEN);
        total += wire[i].hdr.iov_len + wire[i].body.iov_len;
    }

    if (n_wire)
        *n_wire = n;
    if (wire_len)
        *wire_len = total;
    return 0;
}

int zxsec_rl_seal(struct zxsec_rl *rl, int is_dtls,
                  const struct iovec *in, int n,
                  uint8_t *out, size_t outcap, size_t *outlen,
                  struct iovec *dgram_out, int max_dgrams, int *n_dgrams)
{
    struct zxrec_wire wire[ZXREC_MAX_BATCH];
    int n_wire = 0, i;
    size_t total = 0, cursor = 0;
    int ret;

    ret = zxsec_rl_seal_wire(rl, is_dtls, in, n, wire, ZXREC_MAX_BATCH,
                             &n_wire, &total);
    if (ret)
        return ret;
    if (total > outcap)
        return -ENOBUFS;

    for (i = 0; i < n_wire; i++) {
        size_t start = cursor;

        memcpy(out + cursor, wire[i].hdr.iov_base, wire[i].hdr.iov_len);
        cursor += wire[i].hdr.iov_len;
        memcpy(out + cursor, wire[i].body.iov_base, wire[i].body.iov_len);
        cursor += wire[i].body.iov_len;
        if (dgram_out && i < max_dgrams) {
            dgram_out[i].iov_base = out + start;
            dgram_out[i].iov_len  = cursor - start;
        }
    }
    if (n_dgrams)
        *n_dgrams = is_dtls ? n_wire : 0;
    if (outlen)
        *outlen = cursor;
    return 0;
}

/* ---------------- 解密（RX） ---------------- */

/* 软件 tag 校验开关：初始化时从 ZXREC_SW_TAG 读入并缓存，热路径不再 getenv。
 * 运行时切换请用 zxsec_rl_set_sw_tag()（selftest / 排障）。 */
static int zx_sw_tag(struct zxsec_rl *rl)
{
    return rl->sw_tag;
}

void zxsec_rl_set_sw_tag(struct zxsec_rl *rl, int on)
{
    if (rl)
        rl->sw_tag = on ? 1 : 0;
}

int zxsec_rl_open_dtls(struct zxsec_rl *rl,
                       const struct iovec *in, int n,
                       struct iovec *out, int *out_lens, uint8_t *types,
                       const uint32_t *slot_ids, int input_in_arena)
{
    struct zxrec_dir *d = &rl->r;
    struct zx_sec_op stack_ops[ZXREC_MAX_BATCH];
    struct zx_sec_op *reqs = rl_ops_buf(rl, stack_ops);
    uint32_t slot_base[ZXREC_MAX_BATCH];
    uint32_t data_off[ZXREC_MAX_BATCH];
    size_t ct_len[ZXREC_MAX_BATCH];
    uint64_t seq8[ZXREC_MAX_BATCH];
    /* 逐条记录是否原地解密：第二个循环（tag 校验）还要用，必须按条保存 */
    int in_place[ZXREC_MAX_BATCH];
    /* 原地解密（in_place）时硬件重算的 tag 会盖掉线上 tag，先留一份 */
    uint8_t tag_save[ZXREC_MAX_BATCH][ZXREC_TAG_LEN];

    if (!d->have_key)
        return -EINVAL;
    if (n < 1 || n > (int)rl->max_batch)
        return -EINVAL;

    for (int i = 0; i < n; i++) {
        const uint8_t *p = in[i].iov_base;
        size_t len = in[i].iov_len;
        size_t rel = input_in_arena
            ? (size_t)((uintptr_t)p - (uintptr_t)rl->arena) : 0;
        uint32_t slot;
        uint16_t epoch;
        uint64_t seq48;

        if (len < ZXREC_DTLS_HDR_LEN + ZXREC_TAG_LEN || p[0] != REC_APPDATA) {
            ZXDBG("open_dtls[%d]: bad head type=%02x len=%zu\n", i, p[0], len);
            return -EBADMSG;
        }
        epoch = ((uint16_t)p[3] << 8) | p[4];
        seq48 = ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 32) |
                ((uint64_t)p[7] << 24) | ((uint64_t)p[8] << 16) |
                ((uint64_t)p[9] << 8) | p[10];
        /* 头部 payload = 显式 nonce + 密文 + tag */
        {
            size_t body = ((size_t)p[11] << 8) | p[12];

            if (body < ZXREC_EXPLICIT_IV_LEN + ZXREC_TAG_LEN) {
                ZXDBG("open_dtls[%d]: short body %zu\n", i, body);
                return -EBADMSG;
            }
            ct_len[i] = body - ZXREC_EXPLICIT_IV_LEN - ZXREC_TAG_LEN;
        }
        if (len != ZXREC_DTLS_HDR_LEN + ZXREC_EXPLICIT_IV_LEN
                   + ct_len[i] + ZXREC_TAG_LEN) {
            ZXDBG("open_dtls[%d]: len mismatch ct=%zu rec=%zu\n",
                  i, ct_len[i], len - ZXREC_DTLS_HDR_LEN);
            return -EBADMSG;
        }

        if (slot_ids)
            slot = slot_ids[i];
        else if (input_in_arena)
            slot = (uint32_t)(rel / rl->slot_size) * rl->slot_size;
        else
            slot = (uint32_t)i * rl->slot_size;
        if (slot >= rl->arena_size || slot % rl->slot_size) {
            ZXDBG("open_dtls[%d]: bad slot %u\n", i, slot);
            return -EINVAL;
        }
        /* 只有"数据报首条记录恰好落在自己槽的数据区"才能原地解密。
         * 同报后续记录虽也在 arena，但用的是另一个槽，必须拷过去。 */
        in_place[i] = input_in_arena && rel == (size_t)slot + ZXREC_AAD_OFF;
        slot_base[i] = slot;
        data_off[i] = in_place[i]
            ? (uint32_t)(rel + ZXREC_DTLS_HDR_LEN + ZXREC_EXPLICIT_IV_LEN)
            : slot + ZXREC_AAD_OFF;
        {
            size_t cap = rl_slot_cap(rl, slot);

            if (in_place[i])
                cap = cap > ZXREC_DTLS_HDR_LEN + ZXREC_EXPLICIT_IV_LEN
                    ? cap - (ZXREC_DTLS_HDR_LEN + ZXREC_EXPLICIT_IV_LEN) : 0;
            if (ct_len[i] > cap) {
                ZXDBG("open_dtls[%d]: ct too big %zu cap=%zu\n",
                      i, ct_len[i], cap);
                return -EINVAL;
            }
        }

        seq8[i] = ((uint64_t)epoch << 48) | seq48;
        if (in_place[i] && zx_sw_tag(rl))
            memcpy(tag_save[i],
                   p + ZXREC_DTLS_HDR_LEN + ZXREC_EXPLICIT_IV_LEN + ct_len[i],
                   ZXREC_TAG_LEN);
        {
            uint8_t *dst_slot = rl->arena + slot;

            build_aad(dst_slot, seq8[i], ct_len[i], 1);
            if (!in_place[i]) {
                /* 显式 nonce 留在原处，密文 + tag 进本槽数据区。
                 * 源可能同在 arena（同报后续记录）；目的已换成独立槽，
                 * 仍用 memmove 防重叠。 */
                memmove(dst_slot + ZXREC_AAD_OFF,
                        p + ZXREC_DTLS_HDR_LEN + ZXREC_EXPLICIT_IV_LEN,
                        ct_len[i] + ZXREC_TAG_LEN);
            }
        }

        uint8_t nonce12[ZXREC_NONCE_LEN];
        build_nonce(d, nonce12, seq8[i]);
        rl_fill_req(&reqs[i], d->sess_id, slot_base[i], data_off[i], ct_len[i],
                    nonce12, ZXREC_AAD_LEN, 1, 0);
    }

    int ret = rl_submit(rl, reqs, n);
    if (ret)
        return ret;
    rl->open_ops += (unsigned long)n;

    /*
     * 实测（设备 2026-11-26）：硬件解密不校验 tag，而是把重算的 GCM tag
     * 写回槽内 data_off+payload_len 处 —— tag 校验在软件做（16B 常量时间
     * 比较，开销可忽略）。任一记录不匹配返回 -EBADMSG。
     * ZXREC_SW_TAG=0 可关闭软件校验（硬件行为调查用）。
     */
    if (zx_sw_tag(rl)) {
        for (int i = 0; i < n; i++) {
            const uint8_t *wire_tag =
                in_place[i]
                ? tag_save[i]
                : (const uint8_t *)in[i].iov_base
                  + ZXREC_DTLS_HDR_LEN
                  + ZXREC_EXPLICIT_IV_LEN + ct_len[i];
            const uint8_t *hw_tag = rl->arena + data_off[i] + ct_len[i];
            if (zxsec_tag_diff(hw_tag, wire_tag, ZXREC_TAG_LEN)) {
                ZXDBG("open_dtls[%d]: tag mismatch (seq %llu)\n",
                      i, (unsigned long long)seq8[i]);
                return -EBADMSG;
            }
        }
    }
    for (int i = 0; i < n; i++) {
        out[i].iov_base = rl->arena + data_off[i];
        out_lens[i] = (int)ct_len[i];
        types[i] = REC_APPDATA;
    }
    return 0;
}

static int open_tls_impl(struct zxsec_rl *rl,
                         const struct iovec *in, int n,
                         struct iovec *out, int *out_lens,
                         uint8_t *types, int va)
{
    struct zxrec_dir *d = &rl->r;
    struct zx_sec_op stack_ops[ZXREC_MAX_BATCH];
    struct zx_sec_op *reqs = rl_ops_buf(rl, stack_ops);
    uint32_t slot_base[ZXREC_MAX_BATCH];
    uint32_t data_off[ZXREC_MAX_BATCH];
    uint64_t uptr[ZXREC_MAX_BATCH];
    /* 原地解密时硬件会把重算 tag 写回 tag 所在位置，把线上 tag 覆盖掉，
     * 所以提交前先留一份，软件校验才有参照。 */
    uint8_t tag_save[ZXREC_MAX_BATCH][ZXREC_TAG_LEN];
    size_t ct_len[ZXREC_MAX_BATCH];
    uint64_t seq8[ZXREC_MAX_BATCH];
    int tls13 = d->tls13;
    uint64_t seq0 = d->seq;

    if (!d->have_key)
        return -EINVAL;
    if (n < 1 || n > (int)rl->max_batch)
        return -EINVAL;

    for (int i = 0; i < n; i++) {
        const uint8_t *p = in[i].iov_base;
        size_t len = in[i].iov_len;

        if (len < ZXREC_TLS_HDR_LEN + ZXREC_TAG_LEN || p[0] != REC_APPDATA) {
            ZXDBG("open_tls[%d]: bad head type=%02x len=%zu\n", i, p[0], len);
            return -EBADMSG;
        }
        if (tls13) {
            /* TLS1.3 记录体 = 密文 ‖ tag，长度就是头里的 2B 字段 */
            size_t body = ((size_t)p[3] << 8) | p[4];

            if (body < ZXREC_TAG_LEN + 1) {
                /* 至少要装得下 inner content type + tag */
                ZXDBG("open_tls[%d]: short body %zu\n", i, body);
                return -EBADMSG;
            }
            ct_len[i] = body - ZXREC_TAG_LEN;
            if (len != ZXREC_TLS_HDR_LEN + body) {
                ZXDBG("open_tls[%d]: len mismatch ct=%zu rec=%zu\n",
                      i, ct_len[i], len - ZXREC_TLS_HDR_LEN);
                return -EBADMSG;
            }
            if (ct_len[i] > rl_slot_cap(rl, (uint32_t)i * rl->slot_size)) {
                ZXDBG("open_tls[%d]: ct too big %zu cap=%zu\n",
                      i, ct_len[i], rl_slot_cap(rl, (uint32_t)i * rl->slot_size));
                return -EINVAL;
            }
            /* 读方向没有显式 nonce：用内部计数器。批内逐条递增
             * （1.2 路径从记录里的显式 nonce 逐条重放，1.3 只能靠计数器，
             * 漏掉 +i 会让同批记录共用同一 nonce，第一条之后全部 tag 失败） */
            seq8[i] = d->seq + (uint64_t)i;
        } else {
            /* 头部 payload = 显式 nonce + 密文 + tag（GCM：密文长 = 明文长） */
            size_t body = ((size_t)p[3] << 8) | p[4];
            if (body < ZXREC_EXPLICIT_IV_LEN + ZXREC_TAG_LEN) {
                ZXDBG("open_tls[%d]: short body %zu\n", i, body);
                return -EBADMSG;
            }
            ct_len[i] = body - ZXREC_EXPLICIT_IV_LEN - ZXREC_TAG_LEN;
            if (len != ZXREC_TLS_HDR_LEN + ZXREC_EXPLICIT_IV_LEN
                       + ct_len[i] + ZXREC_TAG_LEN) {
                ZXDBG("open_tls[%d]: len mismatch ct=%zu rec=%zu\n",
                      i, ct_len[i], len - ZXREC_TLS_HDR_LEN);
                return -EBADMSG;
            }
            if ((ssize_t)ct_len[i] < 0) {
                ZXDBG("open_tls[%d]: payload < tag\n", i);
                return -EBADMSG;
            }
            if (ct_len[i] > rl_slot_cap(rl, (uint32_t)i * rl->slot_size)) {
                ZXDBG("open_tls[%d]: ct too big %zu cap=%zu\n",
                      i, ct_len[i], rl_slot_cap(rl, (uint32_t)i * rl->slot_size));
                return -EINVAL;
            }

            /* 显式 nonce 就是 seq，直接以记录内的为准，避免计数器漂移 */
            {
                uint64_t s = 0;
                for (int k = 0; k < ZXREC_EXPLICIT_IV_LEN; k++)
                    s = (s << 8) | p[ZXREC_TLS_HDR_LEN + k];
                seq8[i] = s;
                d->seq = s + 1;
            }
        }
        slot_base[i] = (uint32_t)i * rl->slot_size;
        uint8_t *slot = rl->arena + slot_base[i];
        const uint8_t *ct = p + ZXREC_TLS_HDR_LEN
                            + (tls13 ? 0 : ZXREC_EXPLICIT_IV_LEN);
        if (tls13) {
            /* AAD = 这条记录的 5B 记录头原样（0x17,0303,len 已在线上） */
            memcpy(slot, p, ZXREC_AAD13_LEN);
        } else {
            build_aad(slot, seq8[i], ct_len[i], 0);
        }
        if (va) {
            /* 密文留在调用方缓冲区里原地解密：user_ptr 指向密文起点，
             * data_off 相对它，驱动 pin 后由硬件直接读写这块内存。 */
            uptr[i] = (uint64_t)(uintptr_t)ct;
            data_off[i] = 0;
            if (zx_sw_tag(rl))
                memcpy(tag_save[i], ct + ct_len[i], ZXREC_TAG_LEN);
        } else {
            memcpy(slot + ZXREC_AAD_OFF, ct, ct_len[i] + ZXREC_TAG_LEN);
            uptr[i] = 0;
            data_off[i] = slot_base[i] + ZXREC_AAD_OFF;
        }

        {
            uint8_t nonce12[ZXREC_NONCE_LEN];

            if (tls13)
                build_nonce13(d, nonce12, seq8[i]);
            else
                build_nonce(d, nonce12, seq8[i]);
            rl_fill_req(&reqs[i], d->sess_id, slot_base[i], data_off[i],
                        ct_len[i], nonce12,
                        tls13 ? ZXREC_AAD13_LEN : ZXREC_AAD_LEN, 1,
                        uptr[i]);
        }
    }
    if (tls13)
        d->seq += (uint64_t)n;          /* 本批消耗的序号 */

    int ret = rl_submit(rl, reqs, n);
    if (ret) {
        /* 1.2 逐条重放 seq、1.3 批前 += n；提交失败都要回滚，避免重试
         * 时漏掉序号导致后续记录全部 tag 失配。 */
        d->seq = seq0;
        return ret;
    }
    rl->open_ops += (unsigned long)n;

    /* tag 校验在软件做（硬件把重算 tag 写回槽内，见上方注释） */
    if (zx_sw_tag(rl)) {
        for (int i = 0; i < n; i++) {
            const uint8_t *wire_tag = va
                ? tag_save[i]
                : (const uint8_t *)in[i].iov_base
                  + ZXREC_TLS_HDR_LEN
                  + (tls13 ? 0 : ZXREC_EXPLICIT_IV_LEN)
                  + ct_len[i];
            const uint8_t *hw_tag = va
                ? (const uint8_t *)(uintptr_t)uptr[i] + ct_len[i]
                : rl->arena + slot_base[i] + ZXREC_AAD_OFF + ct_len[i];
            if (zxsec_tag_diff(hw_tag, wire_tag, ZXREC_TAG_LEN)) {
                ZXDBG("open_tls[%d]: tag mismatch (seq %llu)\n",
                      i, (unsigned long long)seq8[i]);
                if (zxdbg() && !va) {
                    uint8_t *base = rl->arena + slot_base[i] + ZXREC_AAD_OFF;
                    fprintf(stderr, "[zxdbg]   wire_tag: ");
                    for (int k = 0; k < 16; k++) fprintf(stderr, "%02x", wire_tag[k]);
                    fprintf(stderr, "\n[zxdbg]   dump slot+128+ct-8 .. +56:\n");
                    for (int k = 0; k < 64; k++) {
                        fprintf(stderr, "%02x%s", base[(ssize_t)ct_len[i] - 8 + k],
                                (k % 16 == 15) ? "\n" : " ");
                    }
                }
                return -EBADMSG;
            }
        }
    }
    for (int i = 0; i < n; i++) {
        const uint8_t *plain = va
            ? (const uint8_t *)(uintptr_t)uptr[i]
            : rl->arena + slot_base[i] + ZXREC_AAD_OFF;

        out[i].iov_base = (void *)plain;
        if (tls13) {
            /* TLS1.3 明文 = inner_content_type ‖ payload ‖ padding(0..)。
             * 最后一个非 0 字节是 inner type，其前全部是有效 payload。 */
            ssize_t idx = (ssize_t)ct_len[i] - 1;

            while (idx >= 0 && plain[idx] == 0)
                idx--;
            if (idx < 0) {
                ZXDBG("open_tls[%d]: TLS1.3 empty inner type\n", i);
                return -EBADMSG;
            }
            if (types)
                types[i] = plain[idx];
            out_lens[i] = (int)idx;
        } else {
            if (types)
                types[i] = REC_APPDATA;
            out_lens[i] = (int)ct_len[i];
        }
    }
    return 0;
}

int zxsec_rl_open_tls(struct zxsec_rl *rl,
                      const struct iovec *in, int n,
                      struct iovec *out, int *out_lens,
                      uint8_t *types)
{
    return open_tls_impl(rl, in, n, out, out_lens, types, 0);
}

int zxsec_rl_open_tls_va(struct zxsec_rl *rl,
                         const struct iovec *in, int n,
                         struct iovec *out, int *out_lens,
                         uint8_t *types)
{
    return open_tls_impl(rl, in, n, out, out_lens, types, 1);
}

int zxsec_rl_stream_parse(const uint8_t *buf, size_t len,
                          struct iovec *recs, int *n_recs,
                          uint8_t *types, size_t *consumed, int max_recs)
{
    size_t pos = 0;
    int n = 0;

    if (max_recs < 1)
        max_recs = 1;
    if (max_recs > ZXREC_MAX_BATCH)
        max_recs = ZXREC_MAX_BATCH;
    while (pos + ZXREC_TLS_HDR_LEN <= len && n < max_recs) {
        size_t payload = ((size_t)buf[pos + 3] << 8) | buf[pos + 4];
        size_t total = ZXREC_TLS_HDR_LEN + payload;
        if (pos + total > len)
            break;                       /* 半包，等下一次读 */
        recs[n].iov_base = (void *)(buf + pos);
        recs[n].iov_len  = total;
        types[n] = buf[pos];
        n++;
        pos += total;
    }
    *n_recs = n;
    *consumed = pos;
    return 0;
}
