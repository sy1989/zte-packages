#!/bin/sh
# Behavior tests for the integrated server-switch helper.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="${TMPDIR:-/tmp}/oc-switch-test-$$"
BIN="$TMP/bin"
LOG="$TMP/log"
STATE="$TMP/state"
HELPER="$ROOT/root/usr/libexec/openconnect/switch"

cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

mkdir -p "$BIN"
: > "$LOG"

cat > "$BIN/uci" <<'SH'
#!/bin/sh
[ "$1" = "-q" ] && shift
cmd="$1"
key="${2:-}"
state="$OC_TEST_STATE"
log="$OC_TEST_LOG"

case "$cmd" in
	get)
		case "$key" in
			openconnect-ui.*.enable|openconnect-ui.*.servername_selected|openconnect-ui.*.port|openconnect-ui.*.usergroup)
				short="${key#openconnect-ui.}"
				sed -n "s/^$short=//p" "$state"
				;;
			openconnect-ui.*)
				short="${key#openconnect-ui.}"
				if grep -q "^$short.type=vpn$" "$state"; then echo vpn; else exit 1; fi
				;;
			network.*)
				# 任意 network.<section>.<option>：state 里有就直接返回，模拟 uci 合并后的读取
				if grep -q "^$key=" "$state"; then
					sed -n "s/^$key=//p" "$state"
					exit 0
				fi
				short="${key#network.}"
				if grep -q "^network.$short.exists=1$" "$state"; then echo interface; else exit 1; fi
				;;
			*) exit 1 ;;
		esac
		;;
	show)
		case "$key" in
			openconnect-ui)
				sed -n 's/^\([^.]*\)\.type=vpn$/openconnect-ui.\1=vpn/p' "$state"
				;;
			openconnect-ui.*)
				# uci show <pkg>.<section>：用于区分"选项为空"和"选项没配"
				sec="${key#openconnect-ui.}"
				sed -n "s/^\($sec\.[^=]*\)=\(.*\)$/openconnect-ui.\1='\2'/p" "$state"
				;;
			*) exit 1 ;;
		esac
		;;
	set|delete|add_list|commit)
		echo "uci $cmd $key" >> "$log"
		;;
	*) exit 1 ;;
esac
SH

cat > "$BIN/ifdown" <<'SH'
#!/bin/sh
echo "ifdown $1" >> "$OC_TEST_LOG"
SH

cat > "$BIN/ifup" <<'SH'
#!/bin/sh
echo "ifup $1" >> "$OC_TEST_LOG"
SH

cat > "$BIN/ifstatus" <<'SH'
#!/bin/sh
if grep -q "^$1.up=1$" "$OC_TEST_STATE"; then
	echo '{"up": true}'
else
	echo '{"up": false}'
fi
SH

chmod +x "$BIN/uci" "$BIN/ifdown" "$BIN/ifup" "$BIN/ifstatus"

run_helper() {
	PATH="$BIN:$PATH" OC_TEST_LOG="$LOG" OC_TEST_STATE="$STATE" sh "$HELPER" "$@"
}

assert_log() {
	expected="$1"
	actual="$(cat "$LOG")"
	if [ "$actual" != "$expected" ]; then
		echo "Expected:" >&2; printf '%s\n' "$expected" >&2
		echo "Actual:" >&2; printf '%s\n' "$actual" >&2
		exit 1
	fi
	: > "$LOG"
}

# 1. 同步 URL 与 auto（无 http 前缀自动补 https）
cat > "$STATE" <<'EOF'
network.op.exists=1
EOF
run_helper sync-network op test.com 0
assert_log "uci set network.op.uri=https://test.com
uci set network.op.auto=0
uci commit network"

# 2. 选中的服务器变化 → 重连
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.servername_selected=1.com
network.op.exists=1
EOF
run_helper apply-row op 1.com 1 test.com
assert_log "uci set network.op.uri=https://1.com
uci set network.op.auto=1
uci commit network
ifdown op
ifup op"

# 3. 选中项未变但接口掉线 → 只拉起
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.servername_selected=1.com
network.op.exists=1
EOF
run_helper apply-row op 1.com 1 1.com
assert_log "uci set network.op.uri=https://1.com
uci set network.op.auto=1
uci commit network
ifup op"

# 4. apply-all：禁用且当前 up → 只 ifdown
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=0
op.servername_selected=1.com
op.up=1
network.op.exists=1
network.op.uri=https://old.com
network.op.auto=1
EOF
run_helper apply-all
assert_log "uci set network.op.uri=https://1.com
uci set network.op.auto=0
uci commit network
ifdown op"

# 5. 非法 section 名必须拒绝
cat > "$STATE" <<'EOF'
network.op.exists=1
EOF
if run_helper sync-network bad-name test.com 1 >/dev/null 2>&1; then
	echo "invalid section was accepted" >&2
	exit 1
fi
[ -s "$LOG" ] && { echo "unexpected log for invalid section" >&2; exit 1; }

# 6. uri 只写 scheme://host:port；uri 里的用户组路径拆出来写 network.usergroup
#    （proto 用 --usergroup 传，和把组放在 URL 路径里等价）
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.servername_selected=2.com
network.op.exists=1
network.op.uri=https://1.com:8443/group
network.op.auto=1
EOF
run_helper apply-row op 2.com 1 1.com
assert_log "uci set network.op.uri=https://2.com:8443
uci set network.op.auto=1
uci set network.op.usergroup=group
uci commit network
ifdown op
ifup op"

# 7. 条目写成完整 URL 时端口以条目为准，路径同样拆到 usergroup
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.servername_selected=https://3.com:9443/other
network.op.exists=1
network.op.uri=https://1.com:8443/group
network.op.auto=1
EOF
run_helper apply-row op https://3.com:9443/other 1 1.com
assert_log "uci set network.op.uri=https://3.com:9443
uci set network.op.auto=1
uci set network.op.usergroup=other
uci commit network
ifdown op
ifup op"

# 8. 旧配置只有 server(+port)：uri 与 server/port 同步更新，端口沿用旧配置
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.servername_selected=2.com
network.op.exists=1
network.op.server=1.com
network.op.port=8443
network.op.auto=1
EOF
run_helper apply-row op 2.com 1 1.com
assert_log "uci set network.op.uri=https://2.com:8443
uci set network.op.auto=1
uci set network.op.server=2.com
uci set network.op.port=8443
uci commit network
ifdown op
ifup op"

# 9. 接口显式配了 usergroup：不继承 uri 路径，用户组交给 --usergroup
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.servername_selected=2.com
network.op.exists=1
network.op.uri=https://1.com/g1
network.op.usergroup=g1
network.op.auto=1
EOF
run_helper apply-row op 2.com 1 1.com
assert_log "uci set network.op.uri=https://2.com
uci set network.op.auto=1
uci commit network
ifdown op
ifup op"

# 10. IPv6 带方括号的条目：主机名替换后端口保留
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.servername_selected=[2001:db8::2]
network.op.exists=1
network.op.uri=https://[2001:db8::1]:8443/g
network.op.auto=1
EOF
run_helper apply-row op '[2001:db8::2]' 1 '[2001:db8::1]'
assert_log "uci set network.op.uri=https://[2001:db8::2]:8443
uci set network.op.auto=1
uci set network.op.usergroup=g
uci commit network
ifdown op
ifup op"

# 11. apply-all：先规划再写入，端口/路径只换算一次（不能被自己刚写的 uri 带偏）
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.servername_selected=2.com
op.up=1
network.op.exists=1
network.op.uri=https://1.com:8443/group
network.op.auto=1
EOF
run_helper apply-all
assert_log "uci set network.op.uri=https://2.com:8443
uci set network.op.auto=1
uci set network.op.usergroup=group
uci commit network
ifdown op
ifup op"

# 12. 裸 IPv6（用户没写方括号）也要拼出合法 URI
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.servername_selected=2001:db8::2
network.op.exists=1
network.op.uri=https://[2001:db8::1]:8443/g
network.op.auto=1
EOF
run_helper apply-row op '2001:db8::2' 1 '2001:db8::1'
assert_log "uci set network.op.uri=https://[2001:db8::2]:8443
uci set network.op.auto=1
uci set network.op.usergroup=g
uci commit network
ifdown op
ifup op"

# 13. openconnect-ui 里的端口优先于 uri 里的旧端口
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.port=9443
op.servername_selected=2.com
network.op.exists=1
network.op.uri=https://1.com:8443/g1
network.op.auto=1
EOF
run_helper apply-row op 2.com 1 1.com
assert_log "uci set network.op.uri=https://2.com:9443
uci set network.op.auto=1
uci set network.op.usergroup=g1
uci commit network
ifdown op
ifup op"

# 14. openconnect-ui 里的用户组优先于 uri 路径
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.usergroup=hq
op.servername_selected=2.com
network.op.exists=1
network.op.uri=https://1.com:8443/g1
network.op.auto=1
EOF
run_helper apply-row op 2.com 1 1.com
assert_log "uci set network.op.uri=https://2.com:8443
uci set network.op.auto=1
uci set network.op.usergroup=hq
uci commit network
ifdown op
ifup op"

# 15. openconnect-ui 里显式写空 usergroup = 不用用户组，清掉 network 里的旧值
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.usergroup=
op.servername_selected=2.com
network.op.exists=1
network.op.uri=https://1.com/g1
network.op.usergroup=old
network.op.auto=1
EOF
run_helper apply-row op 2.com 1 1.com
assert_log "uci set network.op.uri=https://2.com
uci set network.op.auto=1
uci delete network.op.usergroup
uci commit network
ifdown op
ifup op"

# 16. 只有 port/usergroup、还没配服务器列表的 section：apply-all 不能动 network
cat > "$STATE" <<'EOF'
op.type=vpn
op.enable=1
op.port=8443
op.usergroup=hq
network.op.exists=1
network.op.uri=https://1.com
network.op.auto=1
EOF
run_helper apply-all
assert_log "uci commit network"

echo "server-switch helper tests passed"
