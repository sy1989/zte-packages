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
			openconnect-ui.*.enable|openconnect-ui.*.servername_selected)
				short="${key#openconnect-ui.}"
				sed -n "s/^$short=//p" "$state"
				;;
			openconnect-ui.*)
				short="${key#openconnect-ui.}"
				if grep -q "^$short.type=vpn$" "$state"; then echo vpn; else exit 1; fi
				;;
			network.*.uri|network.*.auto)
				sed -n "s/^$key=//p" "$state"
				;;
			network.*)
				short="${key#network.}"
				if grep -q "^network.$short.exists=1$" "$state"; then echo interface; else exit 1; fi
				;;
			*) exit 1 ;;
		esac
		;;
	show)
		[ "$key" = "openconnect-ui" ] || exit 1
		sed -n 's/^\([^.]*\)\.type=vpn$/openconnect-ui.\1=vpn/p' "$state"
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

echo "server-switch helper tests passed"
