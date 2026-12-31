#!/bin/sh
# setup-feed.sh - 在 OpenWrt / ImmortalWrt SDK 根目录执行，把本仓库的八个包
# 确定性地接入构建树，避免官方 feed 的同名包（openconnect / gnutls / easycwmp）抢先被选中。
#
# 用法（在 SDK 根目录）：
#   sh /path/to/zte-packages/setup-feed.sh
# 或显式指定仓库路径：
#   sh /path/to/zte-packages/setup-feed.sh /path/to/zte-packages
#
# 做三件事（可重复执行，幂等）：
#   1. 在 feeds.conf 顶部注册 src-link zte（已存在则改写路径，不重复添加）；
#   2. 清掉已装的同名包符号链接（关键：install_src 见 installed 标志会直接跳过）；
#   3. update + 用 -p zte 显式安装 openconnect / libgnutls / easycwmp / luci-app-easycwmp / libmicroxml / luci-app-zte-tr069 / zte-iptv-epg-jiangsu；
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
for d in openconnect gnutls easycwmp luci-app-easycwmp libmicroxml luci-app-zte-tr069 zte-iptv-epg-jiangsu; do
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
./scripts/feeds uninstall openconnect libgnutls easycwmp luci-app-easycwmp libmicroxml luci-app-zte-tr069 zte-iptv-epg-jiangsu >/dev/null 2>&1 || true
rm -f package/feeds/*/openconnect package/feeds/*/gnutls package/feeds/*/libgnutls package/feeds/*/easycwmp package/feeds/*/luci-app-easycwmp package/feeds/*/libmicroxml package/feeds/*/luci-app-zte-tr069 package/feeds/*/zte-iptv-epg-jiangsu 2>/dev/null || true
# 过时的 tmp/info/.packageinfo-<name> 会让 is_core_src() 误判同名包为 core
# （例如之前手动复制过 package/openconnect 的 SDK），install 直接被拒；
# 删掉强制 prepare-tmpinfo 重新生成。
rm -f tmp/info/.packageinfo-openconnect tmp/info/.packageinfo-gnutls tmp/info/.packageinfo-easycwmp tmp/info/.packageinfo-luci-app-easycwmp tmp/info/.packageinfo-libmicroxml tmp/info/.packageinfo-luci-app-zte-tr069 tmp/info/.packageinfo-zte-iptv-epg-jiangsu 2>/dev/null || true
[ -d tmp/info ] && make prepare-tmpinfo OPENWRT_BUILD= >/dev/null 2>&1 || true
echo "[2/3] 已清除同名包旧链接与过时元数据"

# ---- 3. 更新并从 zte 显式安装 ----
./scripts/feeds update zte
./scripts/feeds install -p zte openconnect
./scripts/feeds install -p zte libgnutls
./scripts/feeds install -p zte easycwmp
./scripts/feeds install -p zte luci-app-easycwmp
./scripts/feeds install -p zte libmicroxml
./scripts/feeds install -p zte luci-app-zte-tr069
./scripts/feeds install -p zte zte-iptv-epg-jiangsu
echo "[3/3] 已从 zte feed 安装 openconnect / libgnutls / easycwmp / luci-app-easycwmp / libmicroxml / luci-app-zte-tr069 / zte-iptv-epg-jiangsu"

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
check "easycwmp 来自本仓库" \
	"[ \"\$(readlink -f package/feeds/zte/easycwmp 2>/dev/null)\" = \"$ZTE_REPO/easycwmp\" ]"
check "luci-app-easycwmp 来自本仓库" \
	"[ \"\$(readlink -f package/feeds/zte/luci-app-easycwmp 2>/dev/null)\" = \"$ZTE_REPO/luci-app-easycwmp\" ]"
check "libmicroxml 来自本仓库" \
	"[ \"\$(readlink -f package/feeds/zte/libmicroxml 2>/dev/null)\" = \"$ZTE_REPO/libmicroxml\" ]"
check "luci-app-zte-tr069 来自本仓库" \
	"[ \"\$(readlink -f package/feeds/zte/luci-app-zte-tr069 2>/dev/null)\" = \"$ZTE_REPO/luci-app-zte-tr069\" ]"
check "zte-iptv-epg-jiangsu 来自本仓库" \
	"[ \"\$(readlink -f package/feeds/zte/zte-iptv-epg-jiangsu 2>/dev/null)\" = \"$ZTE_REPO/zte-iptv-epg-jiangsu\" ]"

# 不能有官方 feed 的同名链接残留
check "无官方 openconnect 链接" \
	"[ ! -e package/feeds/packages/openconnect ]"
check "无官方 gnutls 链接" \
	"[ ! -e package/feeds/packages/gnutls ]"
check "无官方 easycwmp 链接" \
	"[ ! -e package/feeds/packages/easycwmp ]"
check "无官方 luci-app-easycwmp 链接" \
	"[ ! -e package/feeds/packages/luci-app-easycwmp ]"

# 版本钉死
check "openconnect 版本 9.12" \
	"grep -q '^PKG_VERSION:=9.12' package/feeds/zte/openconnect/Makefile"
check "gnutls 版本 3.8.10" \
	"grep -q '^PKG_VERSION:=3.8.10' package/feeds/zte/gnutls/Makefile"
check "easycwmp 版本 1.8.6" \
	"grep -q '^PKG_VERSION:=1.8.6' package/feeds/zte/easycwmp/Makefile"
check "easycwmp 默认 TR-098" \
	"grep -q '^	default EASYCWMP_DATA_MODEL_TR98' package/feeds/zte/easycwmp/Config.in"
check "luci-app-easycwmp 版本 1.0.0" \
	"grep -q '^PKG_VERSION:=1.0.0' package/feeds/zte/luci-app-easycwmp/Makefile"
check "libmicroxml 版本 20150318" \
	"grep -q '^PKG_VERSION:=20150318' package/feeds/zte/libmicroxml/Makefile"
check "easycwmp 源码 URL 指向新路径" \
	"grep -q 'easycwmp.org/downloads/easycwmp/' package/feeds/zte/easycwmp/Makefile"
check "easycwmp 进程隔离用户" \
	"grep -q 'adduser -S -u 3000' package/feeds/zte/easycwmp/Makefile"
check "luci-app-zte-tr069 进程隔离脚本" \
	"grep -q 'uidrange' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl && grep -q 'uidrange' package/feeds/zte/luci-app-zte-tr069/root/etc/udhcpc.user.d/50-zte-tr069"
check "easycwmp 动态 IP 绑定补丁" \
	"[ -f package/feeds/zte/easycwmp/patches/200-isolation-bind-local-ip.patch ]"
check "TR069 Connection Request 精准放行" \
	"grep -q \"input='DROP'\" package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl && grep -q 'Allow-TR069-ConnectionRequest' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl"
check "TR069 DHCP hook 使用 netifd/udhcpc 正确变量" \
	"grep -q '\${INTERFACE:-' package/feeds/zte/luci-app-zte-tr069/root/etc/udhcpc.user.d/50-zte-tr069 && grep -q 'DEV=\"\${interface:-}\"' package/feeds/zte/luci-app-zte-tr069/root/etc/udhcpc.user.d/50-zte-tr069 && grep -q 'GW=\"\${router%% \*}\"' package/feeds/zte/luci-app-zte-tr069/root/etc/udhcpc.user.d/50-zte-tr069"
check "TR069 配置探测与一键套用" \
	"grep -q 'probe)' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl && grep -q \"reqopts='43'\" package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl && grep -q '/usr/sbin/zte-tr069-ctl probe' package/feeds/zte/luci-app-zte-tr069/root/usr/share/rpcd/acl.d/luci-app-zte-tr069.json && grep -q 'buildProbeCard' package/feeds/zte/luci-app-zte-tr069/htdocs/luci-static/resources/view/zte-tr069/main.js"
check "TR069 ACS 下发默认捕获展示、可选自动应用" \
	"[ -f package/feeds/zte/easycwmp/files/easycwmp-wrapper ] && grep -q 'easycwmp-real' package/feeds/zte/easycwmp/files/easycwmp-wrapper && grep -q 'acs_commands.jsonl' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl && grep -q 'acs_downlink' package/feeds/zte/luci-app-zte-tr069/htdocs/luci-static/resources/view/zte-tr069/main.js && grep -q 'auto_apply' package/feeds/zte/luci-app-zte-tr069/root/etc/config/tr069"
check "TR069 受限 setuid helper（仅 UID 3000 + 白名单）" \
	"[ -f package/feeds/zte/easycwmp/files/zte-tr069-apply.c ] && grep -q 'getuid() != CWMP_UID' package/feeds/zte/easycwmp/files/zte-tr069-apply.c && grep -q 'chmod 4755' package/feeds/zte/easycwmp/Makefile && grep -q 'zte-tr069-apply' package/feeds/zte/easycwmp/Makefile && grep -q 'AUTO_APPLY' package/feeds/zte/easycwmp/files/easycwmp-wrapper"
check "TR069 Connection Request 默认端口 58000" \
	"[ -f package/feeds/zte/easycwmp/patches/300-default-connection-request-port-58000.patch ] && grep -q 'option port 58000' package/feeds/zte/easycwmp/patches/300-default-connection-request-port-58000.patch && grep -q 'easycwmp.@local\[0\].port 58000' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl"
check "TR069 CR 端口自动配置（X_FH / ConnectionRequestURL）" \
	"grep -q 'ConnectionRequestPort' package/feeds/zte/easycwmp/files/zte-tr069-apply.c && grep -q 'port_ok' package/feeds/zte/easycwmp/files/zte-tr069-apply.c && grep -q 'normalize_cr_port\|port_from_url' package/feeds/zte/easycwmp/files/easycwmp-wrapper && [ -f package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-port-sync ] && grep -q 'zte-tr069-port-sync' package/feeds/zte/luci-app-zte-tr069/Makefile && grep -q 'acs_suggest_port' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl"
check "TR069 运营商 / 省份预设表（含原厂默认凭据）" \
	"[ -f package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/presets.json ] && grep -q 'acs_username' package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/presets.json && grep -q 'cr_password' package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/presets.json && grep -q 'presets.json' package/feeds/zte/luci-app-zte-tr069/Makefile && grep -q 'applyPreset' package/feeds/zte/luci-app-zte-tr069/htdocs/luci-static/resources/view/zte-tr069/main.js"
check "TR069 江苏电信私有参数发送/接收" \
	"[ -f package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/vendor-params.json ] && grep -q 'X_CT-COM_UserInfo' package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/vendor-params.json && grep -q 'FH_HGU_CH_CT_Jiangsu' package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/vendor-params.json && grep -q 'vendor-params.json' package/feeds/zte/luci-app-zte-tr069/Makefile && grep -q 'vendor_catalog' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl && grep -q 'buildVendorCard' package/feeds/zte/luci-app-zte-tr069/htdocs/luci-static/resources/view/zte-tr069/main.js && grep -q 'entry_execute_method_root_vendor' package/feeds/zte/easycwmp/files/zte-vendor && grep -q 'vendor_param' package/feeds/zte/easycwmp/files/zte-vendor && grep -q '\"--vendor\"' package/feeds/zte/easycwmp/files/zte-tr069-apply.c && grep -q 'zte-vendor' package/feeds/zte/easycwmp/Makefile && grep -q 'X_CT-COM' package/feeds/zte/easycwmp/files/easycwmp-wrapper"
check "TR069 私有参数实时取值（root 缓存 + 逐行选择）" \
	"[ -f package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-vendor-collect ] && [ -f package/feeds/zte/easycwmp/files/zte-vendor-get ] && grep -q 'vendor-live.json' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-vendor-collect && grep -q 'vendor-live.json' package/feeds/zte/easycwmp/files/zte-vendor-get && grep -q 'zte-vendor-get' package/feeds/zte/easycwmp/files/zte-vendor && grep -q 'zte-vendor-collect' package/feeds/zte/luci-app-zte-tr069/Makefile && grep -q 'zte-vendor-get' package/feeds/zte/easycwmp/Makefile && grep -q 'zte-vendor-collect --loop' package/feeds/zte/luci-app-zte-tr069/root/etc/init.d/zte-tr069 && grep -q '\"live\": 1' package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/vendor-params.json && grep -q 'mode' package/feeds/zte/easycwmp/files/zte-tr069-apply.c && grep -q 'live_value' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl && grep -q 'refresh-live' package/feeds/zte/luci-app-zte-tr069/root/usr/share/rpcd/acl.d/luci-app-zte-tr069.json && grep -q 'modeBox' package/feeds/zte/luci-app-zte-tr069/htdocs/luci-static/resources/view/zte-tr069/main.js"
check "TR069 运营商私有参数模板与隔离" \
	"[ -f package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/vendor-params.json ] && grep -q '\"isp_profiles\"' package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/vendor-params.json && grep -q '\"recommended\": 1' package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/vendor-params.json && grep -q '\"isp_code\"' package/feeds/zte/luci-app-zte-tr069/root/usr/share/zte-tr069/presets.json && grep -q 'isp_code' package/feeds/zte/luci-app-zte-tr069/root/etc/config/tr069 && grep -q 'tr069.main.isp_code' package/feeds/zte/easycwmp/files/zte-vendor && grep -q 'isp_code' package/feeds/zte/easycwmp/files/zte-tr069-apply.c && grep -q 'current_isp' package/feeds/zte/luci-app-zte-tr069/root/usr/sbin/zte-tr069-ctl && grep -q 'setVendorTemplateUci' package/feeds/zte/luci-app-zte-tr069/htdocs/luci-static/resources/view/zte-tr069/main.js"

# 关键补丁都在
check "江苏电信 IPTV 播放列表/EPG 包完整" \
	"[ -f package/feeds/zte/zte-iptv-epg-jiangsu/files/gbk2uni.bin ] && grep -q 'gbk2uni.bin' package/feeds/zte/zte-iptv-epg-jiangsu/Makefile && grep -q 'playlist_epg_enabled' package/feeds/zte/zte-iptv-epg-jiangsu/files/zte-iptv-playlist.uc && grep -q 'catchup-source' package/feeds/zte/zte-iptv-epg-jiangsu/files/zte-iptv-playlist.uc && grep -q 'extra-channels.txt' package/feeds/zte/zte-iptv-epg-jiangsu/Makefile && [ -f package/feeds/zte/zte-iptv-epg-jiangsu/files/extra-channels.txt ] && grep -q 'channel-order.txt' package/feeds/zte/zte-iptv-epg-jiangsu/Makefile && [ -f package/feeds/zte/zte-iptv-epg-jiangsu/files/channel-order.txt ] && grep -q 'CONFLICTS:=zte-iptv-epg-shanghai' package/feeds/zte/zte-iptv-epg-jiangsu/Makefile"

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
	echo "全部 PASS：八个包已正确接入，可以 make menuconfig 了。"
else
	echo "有 FAIL 项，请检查 feeds.conf 与 package/feeds/zte/ 下的链接。" >&2
fi
exit "$rc"
