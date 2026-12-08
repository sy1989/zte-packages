#!/bin/sh
# setup-feed.sh - 在 OpenWrt / ImmortalWrt SDK 根目录执行，把本仓库的两个包
# 确定性地接入构建树，避免官方 feed 的同名包（openconnect / gnutls）抢先被选中。
#
# 用法（在 SDK 根目录）：
#   sh /path/to/zte-packages/setup-feed.sh
# 或显式指定仓库路径：
#   sh /path/to/zte-packages/setup-feed.sh /path/to/zte-packages
#
# 做三件事（可重复执行，幂等）：
#   1. 在 feeds.conf 顶部注册 src-link zte（已存在则改写路径，不重复添加）；
#   2. 清掉已装的同名包符号链接（关键：install_src 见 installed 标志会直接跳过）；
#   3. update + 用 -p zte 显式安装 openconnect / libgnutls。
# 最后做 PASS/FAIL 验证：符号链接指向本仓库、版本/补丁/后端选项正确。
#
# 注意：本仓库不再收录 openssl。libopenssl 由主树 package/libs/openssl 提供
# （wpad-openssl 等包强制依赖它）。openconnect 的 OpenSSL 后端需要 libssl 里的
# 160/170 号 key hook 补丁，缺了它仍能编译运行，只是 ZXSEC 记录层不激活、
# 静默退回原生 OpenSSL 路径。要恢复 OpenSSL 后端见 snapshot/openssl-backend 分支。

set -e

ZTE_REPO=$(cd "$(dirname "$0")" && pwd)
[ -n "$1" ] && ZTE_REPO=$(cd "$1" && pwd)

fail() { echo "FAIL: $*" >&2; exit 1; }

[ -f ./scripts/feeds ] || fail "请在 SDK 根目录执行（当前目录没有 scripts/feeds）"
for d in openconnect gnutls; do
	[ -d "$ZTE_REPO/$d" ] || fail "$ZTE_REPO 不是完整的 zte-packages（缺 $d/）"
done

echo "==> zte-packages : $ZTE_REPO"
echo "==> SDK         : $(pwd)"

# ---- 1. 注册 feed（置顶 + 幂等） ----
CONF=feeds.conf
[ -f "$CONF" ] || cp feeds.conf.default "$CONF"
if grep -q '^src-link zte ' "$CONF"; then
	# 用 sed 替换已有行（路径里 '/' 用 '|' 作分隔符）
	sed -i "s|^src-link zte .*|src-link zte $ZTE_REPO|" "$CONF"
else
	sed -i "1i src-link zte $ZTE_REPO" "$CONF"
fi
echo "[1/3] feeds.conf 首行: $(head -1 "$CONF")"

# ---- 2. 清掉已装的同名包 ----
# installed 标志为 1 时 install_src() 直接 return，必须先卸载再装。
./scripts/feeds uninstall openconnect libgnutls >/dev/null 2>&1 || true
rm -f package/feeds/*/openconnect package/feeds/*/gnutls package/feeds/*/libgnutls 2>/dev/null || true
# 过时的 tmp/info/.packageinfo-<name> 会让 is_core_src() 误判同名包为 core
# （例如之前手动复制过 package/openconnect 的 SDK），install 直接被拒；
# 删掉强制 prepare-tmpinfo 重新生成。
rm -f tmp/info/.packageinfo-openconnect tmp/info/.packageinfo-gnutls 2>/dev/null || true
[ -d tmp/info ] && make prepare-tmpinfo OPENWRT_BUILD= >/dev/null 2>&1 || true
echo "[2/3] 已清除同名包旧链接与过时元数据"

# ---- 3. 更新并从 zte 显式安装 ----
./scripts/feeds update zte
./scripts/feeds install -p zte openconnect
./scripts/feeds install -p zte libgnutls
echo "[3/3] 已从 zte feed 安装 openconnect / libgnutls"

# ---- 验证 ----
echo
echo "===== 验证 ====="
rc=0
check() {
	if eval "$2"; then
		echo "  PASS  $1"
	else
		echo "  FAIL  $1" >&2
		rc=1
	fi
}

# 符号链接必须指向本仓库（feeds/zte 是 src-link，最终解析到我们的目录）
check "openconnect 来自本仓库" \
	"[ \"\$(readlink -f package/feeds/zte/openconnect 2>/dev/null)\" = \"$ZTE_REPO/openconnect\" ]"
check "gnutls 来自本仓库" \
	"[ \"\$(readlink -f package/feeds/zte/gnutls 2>/dev/null)\" = \"$ZTE_REPO/gnutls\" ]"

# 不能有官方 feed 的同名链接残留
check "无官方 openconnect 链接" \
	"[ ! -e package/feeds/packages/openconnect ]"
check "无官方 gnutls 链接" \
	"[ ! -e package/feeds/packages/gnutls ]"

# 版本钉死
check "openconnect 版本 9.12" \
	"grep -q '^PKG_VERSION:=9.12' package/feeds/zte/openconnect/Makefile"
check "gnutls 版本 3.8.10" \
	"grep -q '^PKG_VERSION:=3.8.10' package/feeds/zte/gnutls/Makefile"

# 关键补丁都在
check "gnutls keyhook 补丁" \
	"[ -f package/feeds/zte/gnutls/patches/100-zxsec-key-hook.patch ]"
check "gnutls TLS1.3 keyhook 补丁" \
	"[ -f package/feeds/zte/gnutls/patches/110-zxsec-tls13-keyhook.patch ]"
check "openconnect GnuTLS 补丁" \
	"[ -f package/feeds/zte/openconnect/patches/140-gnutls-record-layer.patch ]"

# 默认后端必须是 GnuTLS：本仓库已不再提供带 key hook 的 libssl，
# 选 OPENCONNECT_OPENSSL 能编译能跑，但 ZXSEC 记录层不激活。
check "openconnect 默认后端为 GnuTLS" \
	"grep -A2 'prompt \"TLS backend\"' package/feeds/zte/openconnect/Config.in | grep -q 'default OPENCONNECT_GNUTLS'"

# ---- Advisory（只提示，不改变 rc / PASS / FAIL） ----
echo
echo "===== Advisory（非阻断） ====="
ZWRT_UAPI="package/zte/zx-sec-ctl/src/zx279133_sec.h"
OUR_UAPI="$ZTE_REPO/openconnect/src/zx279133_sec.h"
if [ -f "$ZWRT_UAPI" ] && [ -f "$OUR_UAPI" ]; then
	if cmp -s "$ZWRT_UAPI" "$OUR_UAPI"; then
		echo "  INFO  UAPI 头与 ZWRT 一致"
	else
		echo "  WARN  UAPI 头与 ZWRT 不一致：$ZWRT_UAPI"
		echo "        请从 ZWRT 重新复制 zx279133_sec.h（不影响本次接入）"
	fi
else
	echo "  INFO  跳过 UAPI 比对（SDK 无 ZWRT zx-sec-ctl 源码）"
fi

if command -v zx-sec-ctl >/dev/null 2>&1 && [ -e /dev/zx279133-sec ]; then
	echo "  INFO  设备在线，运行 zx-sec-ctl info / selftest（失败仅提示）"
	zx-sec-ctl info || true
	zx-sec-ctl selftest || true
else
	echo "  INFO  跳过设备 KAT（构建主机无 /dev/zx279133-sec）"
fi

# 选了 OpenSSL 后端但没有 key hook 的 libssl -> 能编能跑，只是没加速。
if grep -q '^CONFIG_OPENCONNECT_OPENSSL=y' .config 2>/dev/null; then
	echo "  WARN  已选 OPENCONNECT_OPENSSL，但本仓库不再提供带 160/170 号"
	echo "        key hook 的 libssl；记录层不会激活，CSTP/DTLS 走原生 OpenSSL。"
	echo "        需要该后端请切到 snapshot/openssl-backend 分支。"
fi

echo
if [ "$rc" -eq 0 ]; then
	echo "全部 PASS：两个包已正确接入，可以 make menuconfig 了。"
else
	echo "有 FAIL 项，请检查 feeds.conf 与 package/feeds/zte/ 下的链接。" >&2
fi
exit "$rc"
