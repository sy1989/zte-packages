/*
 * zxsec_uapi.h - compatibility shim for the ZWRT official ZXSEC UAPI
 *
 * The ABI used to be reverse-engineered from a firmware binary and lived in
 * this file.  ZWRT now ships the authoritative definition at:
 *
 *   package/zte/zx-sec-ctl/src/zx279133_sec.h
 *
 * A byte-identical copy is vendored next to this file as zx279133_sec.h so
 * this package still builds in SDKs without the ZTE core package.  Keep the
 * copy in sync with ZWRT; setup-feed.sh performs a non-blocking comparison.
 *
 * Historical names used by zxsec-record.c are mapped to the official ones.
 * No ioctl numbers or struct layouts are redefined here.
 */
#ifndef ZXSEC_UAPI_H
#define ZXSEC_UAPI_H

#include <stdint.h>

#include "zx279133_sec.h"

/* ZWRT 内核补丁（target/linux/zte/patches-7.3/257-crypto-zx279133-ipsec.patch）
 * 定义了 SUBMIT_ONE (0x06)，但 zx-sec-ctl 自带的 UAPI 头漏了它。
 * 用官方 _IOWR 宏从同一 MAGIC 派生，不恢复硬编码魔数。 */
#ifndef ZX_SEC_IOC_SUBMIT_ONE
#define ZX_SEC_IOC_SUBMIT_ONE	_IOWR(ZX_SEC_IOC_MAGIC, 0x06, struct zx_sec_op)
#endif

/* 老内核没有能力查询命令，0x07 落进 default 分支返回 -ENOTTY。
 * 保留回退定义，这样用新头文件编的二进制在老内核上也能编译并降级。 */
#ifndef ZX_SEC_IOC_QUERY_CAPS
#define ZX_SEC_CAP_USER_PTR	(1ULL << 0)
#define ZX_SEC_IOC_QUERY_CAPS	_IOR(ZX_SEC_IOC_MAGIC, 0x07, __u64)
#endif

/* ZWRT 内核补丁 257 定义了 ARENA_OPS（ops_ptr 作为 arena 内字节偏移），
 * 但 zx-sec-ctl 自带的 UAPI 头漏了。值与内核补丁一致，回退探测见
 * zxsec-record.c:rl_submit()。 */
#ifndef ZX_SEC_BATCH_F_ARENA_OPS
#define ZX_SEC_BATCH_F_ARENA_OPS	(1U << 0)
#define ZX_SEC_BATCH_F_MASK		ZX_SEC_BATCH_F_ARENA_OPS
#endif
/* zx-sec-ctl 头把 batch 末字段命名为 reserved，内核补丁是
 * union { flags, reserved } —— 同一 4 字节偏移，统一访问名。 */
#define ZXSEC_BATCH_FLAGS(sb)	((sb).reserved)

/* ---- device paths ---- */
#define ZXSEC_DEV_SEC		ZX_SEC_DEV_PATH
#define ZXSEC_DEV_CTL		"/dev/zx279133-ctl"

/* ---- ioctls ---- */
#define ZXSEC_IOC_INFO		ZX_SEC_IOC_GET_INFO
#define ZXSEC_IOC_SET_ARENA	ZX_SEC_IOC_INIT_ARENA
#define ZXSEC_IOC_ALLOC_SESS	ZX_SEC_IOC_ALLOC_SESS
#define ZXSEC_IOC_FREE_SESS	ZX_SEC_IOC_FREE_SESS
#define ZXSEC_IOC_SUBMIT_BATCH	ZX_SEC_IOC_SUBMIT_BATCH
#define ZXSEC_IOC_SUBMIT_ONE	ZX_SEC_IOC_SUBMIT_ONE

/* ---- capability bits ---- */
#define ZXSEC_IOC_QUERY_CAPS	ZX_SEC_IOC_QUERY_CAPS
#define ZXSEC_CAP_USER_PTR	ZX_SEC_CAP_USER_PTR

/* ---- algorithm IDs (official enum values, historically called *_BIT) ---- */
#define ZXSEC_ALG_AES128_GCM_BIT	ZX_SEC_ALG_AES_128_GCM
#define ZXSEC_ALG_AES256_GCM_BIT	ZX_SEC_ALG_AES_256_GCM
#define ZXSEC_ALG_AES128_CCM_BIT	ZX_SEC_ALG_AES_128_CCM
#define ZXSEC_ALG_AES128_CTR_BIT	ZX_SEC_ALG_AES_128_CTR
#define ZXSEC_ALG_AES256_CTR_BIT	ZX_SEC_ALG_AES_256_CTR
#define ZXSEC_ALG_AES128_CBC_BIT	ZX_SEC_ALG_AES_128_CBC
#define ZXSEC_ALG_AES256_CBC_BIT	ZX_SEC_ALG_AES_256_CBC
#define ZXSEC_ALG_SM4_128_CBC_BIT	ZX_SEC_ALG_SM4_128_CBC
#define ZXSEC_ALG_SM4_128_CTR_BIT	ZX_SEC_ALG_SM4_128_CTR
#define ZXSEC_ALG_HMAC_SHA256_BIT	ZX_SEC_ALG_HMAC_SHA256
#define ZXSEC_ALG_HMAC_SM3_BIT		ZX_SEC_ALG_HMAC_SM3
#define ZXSEC_ALG_AES192_GCM_BIT	ZX_SEC_ALG_AES_192_GCM

/* ---- type aliases ---- */
typedef struct zx_sec_info		zxsec_info;
typedef struct zx_sec_arena_req		zxsec_set_arena;
typedef struct zx_sec_sess_req		zxsec_alloc_sess;
typedef struct zx_sec_op		zxsec_op_request;
typedef struct zx_sec_batch		zxsec_submit_batch;
typedef uint32_t			zxsec_sess_id_t;

#define ZXSEC_REQ_SIZE			sizeof(struct zx_sec_op)

#endif /* ZXSEC_UAPI_H */
