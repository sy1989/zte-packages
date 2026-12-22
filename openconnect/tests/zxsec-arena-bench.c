// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zxsec-arena-bench - 量化 ZXSEC 数据面里三件真正花钱的事
 *
 *  1) 从 WC arena 读明文的代价 vs 从普通内存读（uncached 惩罚）
 *  2) 一条记录的加解密开销（SUBMIT_BATCH 摊销到每条）
 *  3) 每批的固定开销（小 payload 批提交，几乎只剩 ioctl + 描述符）
 *
 * 用途：在决定"继续抠 memcpy"还是"改驱动/换 kTLS"之前先拿到数字。
 * 只有在 (1) 明显高于 (2)+(3) 时，继续优化拷贝才有意义。
 *
 * 构建（OpenWrt SDK 内，交叉编译器名按实际工具链调整）：
 *   $CC -O2 -Wall -Wextra -std=gnu99 \
 *       -I../src -o zxsec-arena-bench zxsec-arena-bench.c
 *
 * 运行（设备上，需要 root 与 /dev/zx279133-sec）：
 *   ./zxsec-arena-bench                 # 默认 1 MiB arena、16 条一批
 *   ./zxsec-arena-bench -s 4096 -b 64   # 4 MiB arena、64 条一批
 *   ./zxsec-arena-bench -n 20000        # 加长拷贝循环
 *
 * 注意：工具只做加密/解密，不校验 GCM tag（硬件对非空 payload 不验 tag），
 * 因此数字反映的是纯吞吐，不是正确性测试。
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/ioctl.h>
#include <sys/mman.h>

#include "zx279133_sec.h"

/* 与 zxsec-record.c 保持一致：AAD 放在槽首，密文/明文从 +128 开始。 */
#define BENCH_AAD_OFF   128
#define BENCH_AAD_LEN   13
#define BENCH_TAG_LEN   16

/* 典型 DTLS/CSTP 记录：MTU 1500 - IP/UDP/DTLS 头 ≈ 1400 字节明文。 */
static const size_t g_sizes[] = { 256, 512, 1400, 4096, 16384, 65536 };

struct bench_ctx {
	int      fd;
	uint8_t *arena;
	size_t   arena_size;
	size_t   slot;
	uint32_t max_batch;
	uint32_t sess;
};

static double now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static void fmt_rate(char *buf, size_t cap, size_t len, double ns_per_op)
{
	double mbps = ns_per_op > 0.0
		    ? (double)len / ns_per_op * 1e3    /* B/ns -> MB/s */
		    : 0.0;

	snprintf(buf, cap, "%8.1f ns  %8.1f MB/s", ns_per_op, mbps);
}

/*
 * 在若干槽之间轮转，避免总命中同一段地址；读方向累加校验值防止被优化掉，
 * 写方向每次 dmb 一次，让 WC/NC 写真正落地（两边同样处理，比较公平）。
 * 偏移按 nslots 取模，arena 再小也不会越过 mmap 末尾。
 */
static double bench_memcpy(int to_arena, const struct bench_ctx *c,
			   uint8_t *dst_base, const uint8_t *src_base,
			   size_t len, int iters)
{
	size_t nslots = c->slot ? (c->arena_size - BENCH_AAD_OFF) / c->slot : 1;
	uint8_t *tmp;
	double t0, t1;
	unsigned sum = 0;

	if (nslots == 0)
		nslots = 1;

	tmp = malloc(len ? len : 1);
	if (!tmp)
		return -1.0;
	memset(tmp, 0x5a, len);

	for (int i = 0; i < 4; i++) {          /* 预热 */
		size_t off = (size_t)(i % nslots) * c->slot + BENCH_AAD_OFF;

		if (to_arena)
			memcpy(dst_base + off, tmp, len);
		else
			memcpy(tmp, src_base + off, len);
	}

	t0 = now_ns();
	for (int i = 0; i < iters; i++) {
		size_t off = (size_t)(i % nslots) * c->slot + BENCH_AAD_OFF;

		if (to_arena) {
			memcpy(dst_base + off, tmp, len);
			__sync_synchronize();
		} else {
			memcpy(tmp, src_base + off, len);
			sum += tmp[i % len];
		}
	}
	t1 = now_ns();

	if (sum == 0xdeadbeefU)               /* 不可达，仅保留 sum 的生命周期 */
		fprintf(stderr, " ");

	free(tmp);
	return (t1 - t0) / (double)iters;
}

static int submit_batch(struct bench_ctx *c, struct zx_sec_op *ops, unsigned n)
{
	struct zx_sec_batch sb;

	for (int busy = 0; busy < 200; busy++) {
		memset(&sb, 0, sizeof(sb));
		sb.ops_ptr = (uint64_t)(uintptr_t)ops;
		sb.count   = n;

		if (ioctl(c->fd, ZX_SEC_IOC_SUBMIT_BATCH, &sb) == 0) {
			if (sb.done != n)
				return -EIO;
			return 0;
		}
		if (errno != EBUSY)
			return -errno;
		usleep(200);
	}
	return -EBUSY;
}

/*
 * 填一批 op：data_off 指向槽内 +128，AAD 指向槽首。
 * payload 越小，(3) 里的固定开销占比越高。
 */
static void fill_ops(struct bench_ctx *c, struct zx_sec_op *ops, unsigned n,
		     unsigned payload, uint8_t dir)
{
	for (unsigned i = 0; i < n; i++) {
		uint32_t base = (uint32_t)((i % 16) * c->slot);

		memset(&ops[i], 0, sizeof(ops[i]));
		ops[i].sess_id     = c->sess;
		ops[i].dir         = dir;
		ops[i].tag_len     = BENCH_TAG_LEN;
		ops[i].aad_len     = BENCH_AAD_LEN;
		ops[i].data_off    = base + BENCH_AAD_OFF;
		ops[i].aad_off     = base;
		ops[i].payload_len = payload;
		memset(ops[i].iv, 0x11, 12);
	}
}

static int alloc_sess(struct bench_ctx *c)
{
	struct zx_sec_sess_req r;

	memset(&r, 0, sizeof(r));
	r.alg     = ZX_SEC_ALG_AES_128_GCM;
	r.key_len = 16;
	memset(r.key, 0x5a, 16);

	if (ioctl(c->fd, ZX_SEC_IOC_ALLOC_SESS, &r) < 0)
		return -errno;
	c->sess = r.sess_id;
	return 0;
}

static int run_bench(struct bench_ctx *c, int iters)
{
	struct zx_sec_op *ops;
	uint8_t *mirror;
	char line[96], base[96];
	unsigned batch = c->max_batch > 16 ? 16 : c->max_batch;
	double t0, t1;
	int ret = 0, r;

	/* 参照缓冲：大小与 arena 相同，布局也相同，便于同址对比。 */
	mirror = aligned_alloc(4096, (c->arena_size + 4095) & ~(size_t)4095);
	if (!mirror) {
		fprintf(stderr, "mirror alloc failed\n");
		return 1;
	}
	memset(mirror, 0x5a, c->arena_size);
	memset(c->arena, 0x5a, c->arena_size);

	printf("\n== 1. 拷贝代价：arena(uncached) vs 普通内存 ==\n");
	printf("   %-8s %-34s %-34s %s\n", "长度", "arena 读", "普通内存读", "倍数");
	for (unsigned s = 0; s < sizeof(g_sizes) / sizeof(g_sizes[0]); s++) {
		size_t len = g_sizes[s];
		double a, m;

		if (len > c->slot - BENCH_AAD_OFF)
			continue;
		a = bench_memcpy(0, c, NULL, c->arena, len, iters);
		m = bench_memcpy(0, c, NULL, mirror, len, iters);
		if (a < 0.0 || m < 0.0) {
			ret = 1;
			break;
		}
		fmt_rate(line, sizeof(line), len, a);
		snprintf(base, sizeof(base), "%8.1f ns  %8.1f MB/s", m,
			 (double)len / m * 1e3);
		printf("   %-8zu %-34s %-34s %.2fx\n", len, line, base,
		       m > 0.0 ? a / m : 0.0);
	}

	printf("\n   写方向（含每次 dmb）：\n");
	printf("   %-8s %-34s %-34s %s\n", "长度", "arena 写", "普通内存写", "倍数");
	for (unsigned s = 0; s < sizeof(g_sizes) / sizeof(g_sizes[0]); s++) {
		size_t len = g_sizes[s];
		double a, m;

		if (len > c->slot - BENCH_AAD_OFF)
			continue;
		a = bench_memcpy(1, c, c->arena, NULL, len, iters);
		m = bench_memcpy(1, c, mirror, NULL, len, iters);
		if (a < 0.0 || m < 0.0) {
			ret = 1;
			break;
		}
		fmt_rate(line, sizeof(line), len, a);
		snprintf(base, sizeof(base), "%8.1f ns  %8.1f MB/s", m,
			 (double)len / m * 1e3);
		printf("   %-8zu %-34s %-34s %.2fx\n", len, line, base,
		       m > 0.0 ? a / m : 0.0);
	}

	ops = calloc(batch, sizeof(*ops));
	if (!ops) {
		free(mirror);
		return 1;
	}

	/* 2. 一条 1400B 记录的加解密：整批时间 / 条数 */
	printf("\n== 2. 单条记录加解密（batch=%u, payload=1400B）==\n", batch);
	fill_ops(c, ops, batch, 1400, ZX_SEC_DIR_ENCRYPT);
	t0 = now_ns();
	for (int i = 0; i < iters; i++) {
		/* 先加密再解密交替：加密写出的密文+tag 正好是下一次解密的输入，
		 * 否则第一轮会对 0x5a 垃圾做解密，tag 校验失败。 */
		uint8_t dir = (i & 1) ? ZX_SEC_DIR_DECRYPT : ZX_SEC_DIR_ENCRYPT;

		fill_ops(c, ops, batch, 1400, dir);
		r = submit_batch(c, ops, batch);
		if (r < 0) {
			printf("   SUBMIT_BATCH failed: %s\n", strerror(-r));
			ret = 1;
			goto out;
		}
	}
	t1 = now_ns();
	printf("   %8.1f ns/条   %8.1f 条/s   (每批 %8.1f ns)\n",
	       (t1 - t0) / (double)iters / batch,
	       (double)iters * batch / ((t1 - t0) / 1e9),
	       (t1 - t0) / (double)iters);

	/* 3. 同一批但 payload 只有 16B：几乎只剩 ioctl + 描述符开销 */
	printf("\n== 3. 每批固定开销（batch=%u, payload=16B）==\n", batch);
	fill_ops(c, ops, batch, 16, ZX_SEC_DIR_ENCRYPT);
	t0 = now_ns();
	for (int i = 0; i < iters; i++) {
		r = submit_batch(c, ops, batch);
		if (r < 0) {
			printf("   SUBMIT_BATCH failed: %s\n", strerror(-r));
			ret = 1;
			goto out;
		}
	}
	t1 = now_ns();
	printf("   %8.1f ns/批   %8.1f ns/条（摊销）\n",
	       (t1 - t0) / (double)iters,
	       (t1 - t0) / (double)iters / batch);

	/* 4. 单条提交，看批处理到底省了多少 */
	printf("\n== 4. 逐条提交（SUBMIT_BATCH count=1, payload=1400B）==\n");
	t0 = now_ns();
	for (int i = 0; i < iters; i++) {
		fill_ops(c, ops, 1, 1400, ZX_SEC_DIR_ENCRYPT);
		r = submit_batch(c, ops, 1);
		if (r < 0) {
			printf("   SUBMIT_BATCH failed: %s\n", strerror(-r));
			ret = 1;
			goto out;
		}
	}
	t1 = now_ns();
	printf("   %8.1f ns/条\n", (t1 - t0) / (double)iters);

out:
	free(ops);
	free(mirror);
	return ret;
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"usage: %s [-s arena_KiB] [-n iters] [-b batch]\n"
		"  -s  arena 大小，默认 1024 KiB（驱动上限 4096）\n"
		"  -n  拷贝与批次循环次数，默认 5000\n"
		"  -b  批次深度上限，默认取驱动 max_batch\n",
		argv0);
}

int main(int argc, char **argv)
{
	struct bench_ctx c = { .fd = -1 };
	struct zx_sec_info info;
	struct zx_sec_arena_req areq;
	int arena_kib = 1024, iters = 5000, want_batch = 0;
	int opt, ret;

	while ((opt = getopt(argc, argv, "s:n:b:h")) != -1) {
		switch (opt) {
		case 's': arena_kib = atoi(optarg); break;
		case 'n': iters = atoi(optarg); break;
		case 'b': want_batch = atoi(optarg); break;
		default: usage(argv[0]); return 2;
		}
	}
	if (iters < 100)
		iters = 100;

	c.fd = open(ZX_SEC_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (c.fd < 0) {
		fprintf(stderr, "open %s: %s\n", ZX_SEC_DEV_PATH, strerror(errno));
		return 1;
	}

	memset(&info, 0, sizeof(info));
	if (ioctl(c.fd, ZX_SEC_IOC_GET_INFO, &info) < 0) {
		fprintf(stderr, "GET_INFO: %s\n", strerror(errno));
		close(c.fd);
		return 1;
	}
	printf("ZXSEC: abi=%u queue=PD%u depth=%u max_batch=%u slot=%u "
	       "max_op_len=%u arena=%u\n",
	       info.abi_version, info.queue_id, info.queue_depth,
	       info.max_batch, info.slot_size, info.max_op_len,
	       info.arena_size);

	memset(&areq, 0, sizeof(areq));
	areq.size = (uint32_t)arena_kib * 1024U;
	if (ioctl(c.fd, ZX_SEC_IOC_INIT_ARENA, &areq) < 0) {
		fprintf(stderr, "INIT_ARENA(%d KiB): %s\n", arena_kib,
			strerror(errno));
		close(c.fd);
		return 1;
	}
	c.arena_size = areq.size;
	c.slot       = info.slot_size ? info.slot_size : 65536;
	c.max_batch  = info.max_batch ? info.max_batch : 16;
	if (want_batch > 0 && (uint32_t)want_batch < c.max_batch)
		c.max_batch = (uint32_t)want_batch;

	c.arena = mmap(NULL, c.arena_size, PROT_READ | PROT_WRITE, MAP_SHARED,
		       c.fd, 0);
	if (c.arena == MAP_FAILED) {
		fprintf(stderr, "mmap(%zu): %s\n", c.arena_size, strerror(errno));
		close(c.fd);
		return 1;
	}
	printf("arena: %zu KiB, slot=%zu, 槽数=%zu\n",
	       c.arena_size / 1024, c.slot, c.arena_size / c.slot);

	if (alloc_sess(&c) < 0) {
		fprintf(stderr, "ALLOC_SESS(AES-128-GCM): %s\n", strerror(errno));
		munmap(c.arena, c.arena_size);
		close(c.fd);
		return 1;
	}

	ret = run_bench(&c, iters);

	ioctl(c.fd, ZX_SEC_IOC_FREE_SESS, &c.sess);
	munmap(c.arena, c.arena_size);
	close(c.fd);
	return ret;
}
