// SPDX-License-Identifier: Apache-2.0
// Jiangsu Telecom IPTV portal playlist / EPG fetcher for zte-iptv-msd
// (optional zte-iptv-epg-jiangsu extension package).
// Runs under standalone ucode; uses curl + openssl (no Python).
//
// Tested against the Jiangsu Telecom (Yancheng) ITV portal:
//   /auth (CTCGetAuthInfo) -> 3DES Authenticator -> /uploadAuthInfo ->
//   getServiceList -> EPG index.jsp -> load-balanced index.jsp ->
//   funcportalauth.jsp -> frameset_builder.jsp (channel table) ->
//   prevue_list.jsp (program guide, dateindex -1..8 = tomorrow, today..-8d).
//
// The ITV IPv4 source address is taken from the existing router-side IPoE
// session managed by zte-iptv-ctl (zte_iptv_wan on br-iptv / pon.<vlan>);
// this package never dials a second IPoE session of its own.

import { popen, readfile, writefile, unlink, rename, stat, mkdir, chmod } from 'fs';
import { cursor } from 'uci';

const WORKDIR = '/var/run/zte-iptv-msd';
const M3U_PATH = WORKDIR + '/playlist.m3u';
const STATUS_PATH = WORKDIR + '/playlist.status.json';
const EPG_PATH = WORKDIR + '/epg_jiangsu.xml';
const TMP_BODY = WORKDIR + '/.playlist.http.body';
const TMP_HDR = WORKDIR + '/.playlist.http.hdr';
const TMP_JAR = WORKDIR + '/.playlist.cookies';
const USER_AGENT = 'Mozilla/5.0 (Linux; Android 17; Apple TV) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Safari/537.36';
const DEFAULT_AUTH_HOST = 'itv.jsinfo.net:8298';
// Jiangsu ITV catch-up (回看) HLS gateway; reachable via the ITV interface
// (LAN clients are routed there by the zte_iptv_wan policy rules).
// Full URL: <CATCHUP_BASE><contentid>/index.m3u8?Playtype=1&Playseek=...
//
// The 6060 front gateway creates a NEW session per request and 302s it to a
// random storage node; the shallow nodes (180.100.58.x) only retain recent
// hours, so requests for older windows 404 ~50% of the time (measured
// 2027-01-02: Zhejiang 4KSDR Dec-31 evening hit 58.76/58.77 -> 404,
// 43.134/43.135 -> 200, correlation perfect). The deep-archive nodes
// (180.100.43.x) serve every channel over the full retention depth and
// accept direct sessions (they mint their own IASHttpSessionId), so point
// the catch-up source straight at one node and skip the flaky front. If
// the node ever disappears, switch back to the front gateway:
//   http://180.96.165.41:6060/00000002/
const CATCHUP_BASE = 'http://180.100.43.135:6610/00000002/';
const CATCHUP_QUERY = '/index.m3u8?Playtype=1&Playseek={utc:YmdHMS}-{utcend:YmdHMS}';
// 4K HDR channels: the 6060 HLS catch-up always returns HTTP 404 for their
// content ids, but the portal timeshift RTSP path
// (rtsp://<host>:554/00000001/<videoid>, same id as ChannelSDP) does serve
// the full catch-up over RTSP when given a Playseek range. Tested 2027-01-01:
// works without AuthInfo/usercode/stbid, returns HEVC 3840x2160, Playseek
// honoured (30 min window = duration 1800). RTSP is UDP-only here, so the
// player must use rtsp_transport=udp.
const RTSP_CATCHUP_BASE = 'rtsp://180.100.72.210:554/00000001/';
const RTSP_CATCHUP_QUERY = '?Playseek={utc:YmdHMS}-{utcend:YmdHMS}';
// OTT Navigator cannot use the IPTV-Simple {utc:YmdHMS} format spec: it
// falls back to {utc} = unix epoch, and the 6060 node returns 400 for epoch
// values (verified 2027-01-01) while accepting only UTC "YmdHMS" strings.
// Use OTT's date-part variables (device timezone) with its 1.7.4 time-shift
// argument: parts of (local - 8h) == UTC wall clock, since the portal is
// CST (UTC+8). Requires OTT Navigator >= 1.7.4.
// https://faq.ott-nav.com/formats/catchup
// NOTE: verified by decompiling OTT Navigator 1.7.7.1 (classes4.dex,
// enum ix4): the date-part variables exist ONLY in the dollar-prefixed
// form "${start-year}" / "${start-year:<shift>}"; the brace form
// "{start-year:...}" is NOT a token and stays in the URL verbatim
// (OTT then falls back to live on the failing archive URL). The shift
// argument supports s/m/h/d suffixes and negative values and is applied
// on the epoch before formatting (safe across midnight). Assumes the
// device timezone is CST (Asia/Shanghai), matching the portal.
const OTT_UTC = '${start-year:-8h}${start-mon:-8h}${start-day:-8h}${start-hour:-8h}${start-min:-8h}${start-sec:-8h}';
const OTT_UTCEND = '${end-year:-8h}${end-mon:-8h}${end-day:-8h}${end-hour:-8h}${end-min:-8h}${end-sec:-8h}';
const OTT_CATCHUP_QUERY = '/index.m3u8?Playtype=1&Playseek=' + OTT_UTC + '-' + OTT_UTCEND;
const OTT_RTSP_CATCHUP_QUERY = '?Playseek=' + OTT_UTC + '-' + OTT_UTCEND;
const M3U_OTT_PATH = WORKDIR + '/playlist-ott.m3u';
// IPTVnator (Electron, hls.js) fits neither existing variant: its
// {utc:YmdHMS} format spec fills DEVICE-LOCAL wall clock (verified in its
// catchup.utils.ts formatLocalDateTime, "as Kodi does"), and OTT's
// ${start-year:-8h} does not even match its placeholder pattern (hyphens
// are outside [A-Za-z]+, passed through verbatim). It does implement the
// TiviMate/OTT parenthesized templates with a timezone suffix
// (catchup-paren-template.util.ts), so ${(...)yyyyMMddHHmmss|UTC} yields
// the UTC wall clock the portal requires. TiviMate understands the same
// parenthesized syntax. RTSP catch-up entries use the same parenthesized
// UTC template: players with an mpv/ffmpeg backend (IPTVnator Embedded MPV,
// TiviMate with HW/ffmpeg decoder) can open rtsp:// and need the UTC
// Playseek string there too; browser-only engines (hls.js) cannot play
// rtsp:// regardless of template.
const TIV_UTC = '${(b)yyyyMMddHHmmss|UTC}';
const TIV_UTCEND = '${(e)yyyyMMddHHmmss|UTC}';
const TIV_CATCHUP_QUERY = '/index.m3u8?Playtype=1&Playseek=' + TIV_UTC + '-' + TIV_UTCEND;
const TIV_RTSP_CATCHUP_QUERY = '?Playseek=' + TIV_UTC + '-' + TIV_UTCEND;
const M3U_TIV_PATH = WORKDIR + '/playlist-tiv.m3u';
const RTSP_CATCHUP_IDS = [
	'01000000000000000000000239595559', // 东方卫视4KHDR
	'01000000000000000000000237706555', // 北京卫视4KHDR
	'01000000000000000000000239595444', // 四川卫视4KHDR
	'01000000000000000000000239595563', // 山东卫视4KHDR
	'01000000000000000000000238866526', // 江苏卫视4KHDR
	'01000000000000000000000239595122', // 浙江卫视4KHDR
	'01000000000000000000000239595496'  // 湖南卫视4KHDR
];
// Content ids with no catch-up at all on the Jiangsu server (6060 HLS 404
// and RTSP timeshift "562 Wait MLSS TimeOut" in every tested slot).
// These are the 广东/深圳 4K HDR channels; writing catchup-source for them
// breaks live playback in players that use catchup for live TV (Kodi
// "play EPG as live"), so skip them.
// NOTE: the 4K SDR channels (e.g. 浙江/湖南卫视4KSDR) DO have HLS catch-up,
// only a few programmes return 404 (server-side gaps), so they stay on 6060.
const NO_CATCHUP_IDS = [
	'01000000000000000000000238060080', // 广东卫视4KHDR
	'01000000000000000000000238060232'  // 深圳卫视4KHDR
];

function catchup_ok(id) {
	for (let x in NO_CATCHUP_IDS)
		if (x == id)
			return false;
	return true;
}

function rtsp_catchup(id) {
	for (let x in RTSP_CATCHUP_IDS)
		if (x == id)
			return true;
	return false;
}
// GBK -> Unicode table (126 lead bytes x 190 trail bytes, little-endian uint16).
// musl iconv on OpenWrt has no GBK conversion, so prevue_list.jsp (charset=GBK)
// is decoded with this table before JSON parsing.
const GBK_TABLE_PATH = '/usr/share/zte-iptv-msd/gbk2uni.bin';
const GBK_TABLE_SIZE = 126 * 190 * 2;
// Extra channels not present in the account's portal channel table
// (e.g. 4K SDR/HDR channels the portal omits). A user copy in
// /etc/zte-iptv-msd replaces the bundled file when present.
const EXTRA_CHANNEL_FILES = [
	'/etc/zte-iptv-msd/extra-channels.txt',
	'/usr/share/zte-iptv-msd/extra-channels.txt'
];
// Channel ordering / grouping table: one line per multicast address,
// "ip:port|group-title" (the group is optional, '#' starts a comment).
// Listed channels come first in that order with that group; unlisted
// channels keep the portal order and the "IPTV" group afterwards.
// A user copy in /etc replaces the bundled one, like extra-channels.txt.
const CHANNEL_ORDER_FILES = [
	'/etc/zte-iptv-msd/channel-order.txt',
	'/usr/share/zte-iptv-msd/channel-order.txt'
];
let gbk_table_raw = null;
let gbk_table_loaded = false;

function shq(s) {
	let out = "'";
	for (let i = 0; i < length(s); i++) {
		let ch = substr(s, i, 1);
		if (ch == "'")
			out += "'\\''";
		else
			out += ch;
	}
	return out + "'";
}

function urlencode(s) {
	let out = '';
	for (let i = 0; i < length(s); i++) {
		let c = ord(s, i);
		let ch = substr(s, i, 1);
		if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
		    c == 45 || c == 95 || c == 46 || c == 126) {
			out += ch;
		} else {
			out += sprintf('%%%02X', c);
		}
	}
	return out;
}

function encode_form(pairs) {
	let out = [];
	for (let i = 0; i < length(pairs); i++)
		push(out, urlencode(pairs[i][0]) + '=' + urlencode(pairs[i][1]));
	return join('&', out);
}

function html_unescape(s) {
	let t = s;
	t = replace(t, /&quot;/g, '"');
	t = replace(t, /&#39;/g, "'");
	t = replace(t, /&apos;/g, "'");
	t = replace(t, /&lt;/g, '<');
	t = replace(t, /&gt;/g, '>');
	t = replace(t, /&amp;/g, '&');
	return t;
}

function xml_escape(s) {
	let out = '';
	for (let i = 0; i < length(s); i++) {
		let ch = substr(s, i, 1);
		if (ch == '&')
			out += '&amp;';
		else if (ch == '<')
			out += '&lt;';
		else if (ch == '>')
			out += '&gt;';
		else if (ch == '"')
			out += '&quot;';
		else if (ch == "'")
			out += '&apos;';
		else {
			let c = ord(ch, 0);
			if (c == 9 || c == 10 || c == 13 || c >= 32)
				out += ch;
			else
				out += ' ';
		}
	}
	return out;
}

function gbk_table() {
	if (!gbk_table_loaded) {
		gbk_table_loaded = true;
		let raw = readfile(GBK_TABLE_PATH);
		if (raw && length(raw) >= GBK_TABLE_SIZE)
			gbk_table_raw = raw;
	}
	return gbk_table_raw;
}

function utf8_cp(cp) {
	if (cp < 0x80)
		return sprintf('%c', cp);
	if (cp < 0x800)
		return sprintf('%c%c', 0xC0 | (cp >> 6), 0x80 | (cp & 0x3F));
	if (cp < 0x10000)
		return sprintf('%c%c%c', 0xE0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
	return sprintf('%c%c%c%c', 0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3F),
		0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
}

function gbk_to_utf8(s) {
	let tbl = gbk_table();
	if (tbl == null)
		return s;
	let n = length(s);
	let out = '';
	let buf = [];
	let i = 0;
	while (i < n) {
		let b = ord(s, i);
		if (b < 0x80) {
			push(buf, substr(s, i, 1));
			i++;
		} else if (b == 0x80) {
			push(buf, utf8_cp(0x20AC));
			i++;
		} else if (b >= 0x81 && b <= 0xFE && i + 1 < n) {
			let b2 = ord(s, i + 1);
			if (b2 >= 0x30 && b2 <= 0x39) {
				// GB18030 4-byte sequence (character outside GBK): consume, emit U+FFFD
				push(buf, utf8_cp(0xFFFD));
				i += (i + 3 < n) ? 4 : (n - i);
			} else if (b2 >= 0x40 && b2 <= 0xFE && b2 != 0x7F) {
				let ti = (b2 < 0x7F) ? (b2 - 0x40) : (b2 - 0x41);
				let off = ((b - 0x81) * 190 + ti) * 2;
				let cp = ord(tbl, off) | (ord(tbl, off + 1) << 8);
				if (cp == 0)
					cp = 0xFFFD;
				push(buf, utf8_cp(cp));
				i += 2;
			} else {
				push(buf, utf8_cp(0xFFFD));
				i++;
			}
		} else {
			push(buf, utf8_cp(0xFFFD));
			i++;
		}
		if (length(buf) >= 1024) {
			out += join('', buf);
			buf = [];
		}
	}
	if (length(buf) > 0)
		out += join('', buf);
	return out;
}

function get_attr(tag, name) {
	let low = lc(tag);
	name = lc(name);
	let from = 0;
	while (from < length(low)) {
		let i0 = index(substr(low, from), name);
		if (i0 < 0)
			return null;
		let i = from + i0;
		let before = (i == 0) ? ' ' : substr(low, i - 1, 1);
		let afterIdx = i + length(name);
		let after = (afterIdx >= length(low)) ? ' ' : substr(low, afterIdx, 1);
		if (match(before, /[a-z0-9_-]/) || match(after, /[a-z0-9_-]/)) {
			from = afterIdx;
			continue;
		}
		let j = afterIdx;
		while (j < length(low) && match(substr(low, j, 1), /[ \t\r\n]/))
			j++;
		if (substr(low, j, 1) != '=') {
			from = afterIdx;
			continue;
		}
		j++;
		while (j < length(low) && match(substr(low, j, 1), /[ \t\r\n]/))
			j++;
		let q = substr(low, j, 1);
		if (q == '"' || q == "'") {
			let end = index(substr(low, j + 1), q);
			if (end < 0)
				return null;
			return html_unescape(substr(tag, j + 1, end));
		}
		let k = j;
		while (k < length(low) && !match(substr(low, k, 1), /[ \t\r\n>]/))
			k++;
		return html_unescape(substr(tag, j, k - j));
	}
	return null;
}

function url_join(base, rel) {
	rel = trim(rel || '');
	if (!length(rel))
		return base;
	if (match(rel, /^https?:\/\//))
		return rel;
	let bm = match(base, /^(https?:\/\/[^\/]+)(.*)$/);
	if (!bm)
		return rel;
	let origin = bm[1];
	let path = bm[2] || '';
	if (substr(rel, 0, 1) == '/')
		return origin + rel;
	let q = index(path, '?');
	if (q >= 0)
		path = substr(path, 0, q);
	let slash = 0;
	for (let i = 0; i < length(path); i++)
		if (substr(path, i, 1) == '/')
			slash = i;
	let dir = (slash > 0) ? substr(path, 0, slash + 1) : '/';
	return origin + dir + rel;
}

function origin_of(url) {
	let m = match(url || '', /^(https?:\/\/[^\/]+)/);
	return m ? m[1] : '';
}

function parse_forms(body, base_url) {
	let forms = [];
	let low = lc(body);
	let pos = 0;
	while (pos < length(body)) {
		let sub = substr(low, pos);
		let s0 = index(sub, '<form');
		if (s0 < 0)
			break;
		let s = pos + s0;
		let gt = index(substr(low, s), '>');
		if (gt < 0)
			break;
		gt = s + gt;
		let tag = substr(body, s, gt - s + 1);
		let action = get_attr(tag, 'action') || '';
		let method = lc(get_attr(tag, 'method') || 'get');
		let rest = substr(low, gt + 1);
		let e0 = index(rest, '</form');
		let end = (e0 >= 0) ? (gt + 1 + e0) : length(body);
		let seg = substr(body, gt + 1, end - gt - 1);
		let lowseg = lc(seg);
		let fields = [];
		let ipos = 0;
		while (ipos < length(seg)) {
			let si0 = index(substr(lowseg, ipos), '<input');
			if (si0 < 0)
				break;
			let is = ipos + si0;
			let igt0 = index(substr(seg, is), '>');
			if (igt0 < 0)
				break;
			let igt = is + igt0;
			let itag = substr(seg, is, igt - is + 1);
			let name = get_attr(itag, 'name');
			if (name != null)
				push(fields, [name, get_attr(itag, 'value') || '']);
			ipos = igt + 1;
		}
		push(forms, { action: url_join(base_url, action), method: method, fields: fields });
		pos = end + 7;
	}
	return forms;
}

function parse_header_value(header_text, name) {
	let lines = split(header_text || '', /\r?\n/);
	let val = '';
	let lname = lc(name);
	for (let l in lines) {
		let p = index(l, ':');
		if (p <= 0)
			continue;
		if (lc(trim(substr(l, 0, p))) == lname)
			val = trim(substr(l, p + 1));
	}
	return val;
}

function http_request(opts) {
	let method = (opts.method || 'GET');
	let url = opts.url;
	unlink(TMP_BODY);
	unlink(TMP_HDR);
	let cmd = 'curl -sS -L --max-redirs 6 --connect-timeout 8 --max-time 25 --noproxy "*" -A ' + shq(USER_AGENT);
	if (opts.iface)
		cmd += ' --interface ' + shq(opts.iface);
	cmd += ' -D ' + shq(TMP_HDR) + ' -o ' + shq(TMP_BODY) + " -w '%{http_code} %{url_effective}'";
	if (opts.cookie_jar)
		cmd += ' -c ' + shq(TMP_JAR) + ' -b ' + shq(TMP_JAR);
	if (opts.headers) {
		for (let h in opts.headers)
			cmd += ' -H ' + shq(h);
	}
	if (opts.form != null) {
		let body = encode_form(opts.form);
		if (method == 'POST') {
			cmd += " -H 'Content-Type: application/x-www-form-urlencoded'";
			cmd += ' --data-raw ' + shq(body);
		} else {
			url += (index(url, '?') >= 0 ? '&' : '?') + body;
		}
	}
	cmd += ' ' + shq(url);
	let fd = popen(cmd, 'r');
	if (!fd)
		return { code: 0, url: url, body: '', headers: '', error: '无法执行 curl' };
	let out = fd.read('all') || '';
	fd.close();
	let parts = split(trim(out), /[ \t\r\n]+/);
	let code = (length(parts) > 0 && match(parts[0], /^[0-9]+$/)) ? +parts[0] : 0;
	let final_url = (length(parts) > 1) ? parts[1] : url;
	let body = readfile(TMP_BODY) || '';
	let headers = readfile(TMP_HDR) || '';
	unlink(TMP_BODY);
	unlink(TMP_HDR);
	return { code: code, url: final_url, body: body, headers: headers };
}

function normalize_mac(mac) {
	let hex = replace(mac || '', /[^0-9A-Fa-f]/g, '');
	if (length(hex) != 12)
		return uc(trim(mac || ''));
	hex = uc(hex);
	let out = [];
	for (let i = 0; i < 12; i += 2)
		push(out, substr(hex, i, 2));
	return join(':', out);
}

function rand8() {
	let u = readfile('/proc/sys/kernel/random/uuid') || '';
	let digits = replace(u, /[^0-9]/g, '');
	if (length(digits) < 8)
		return sprintf('%08d', (time() * 7919 + 1234567) % 100000000);
	return substr(digits, 0, 8);
}

function build_authenticator(cfg, authinfo) {
	let pad = cfg.password;
	if (length(pad) > 24)
		pad = substr(pad, 0, 24);
	while (length(pad) < 24)
		pad += '0';
	let keyhex = '';
	for (let i = 0; i < 24; i++)
		keyhex += sprintf('%02x', ord(pad, i));
	// RAND$AuthInfo$UserID$STBID$IPTV_IP$MAC$$CTC (3DES-EDE ECBs, key = password right-padded with '0').
	let plain = rand8() + '$' + authinfo + '$' + cfg.userid + '$' + cfg.stbid + '$' +
		cfg.itv_ip + '$' + cfg.mac + '$$CTC';
	let tail = " | hexdump -ve '1/1 \"%02x\"'";
	let cmd = "printf '%s' " + shq(plain) +
		' | openssl enc -des-ede3-ecb -K ' + shq(keyhex) + ' -nosalt 2>/dev/null' + tail;
	let fd = popen(cmd, 'r');
	let out = fd ? trim(fd.read('all') || '') : '';
	if (fd)
		fd.close();
	if (!length(out) || !match(out, /^[0-9a-f]+$/)) {
		// OpenSSL 3 may need the legacy provider for 3DES.
		cmd = "printf '%s' " + shq(plain) +
			' | openssl enc -des-ede3-ecb -provider legacy -provider default -K ' +
			shq(keyhex) + ' -nosalt 2>/dev/null' + tail;
		fd = popen(cmd, 'r');
		out = fd ? trim(fd.read('all') || '') : '';
		if (fd)
			fd.close();
	}
	if (!length(out) || !match(out, /^[0-9a-f]+$/))
		die('3DES authenticator 加密失败（请检查 openssl-util）');
	return uc(out);
}

function js_config_value(body, key) {
	let ms = match(body, /(CTC|js)SetConfig\s*\(\s*'([^']*)'\s*,\s*'([^']*)'/g);
	if (!ms)
		return '';
	for (let m in ms) {
		if (m[2] == key)
			return html_unescape(m[3]);
	}
	return '';
}

function convert_igmp_url(url) {
	let m = match(url || '', /^(igmp|rtp):\/\/(@)?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):([0-9]+)/);
	if (!m)
		return '';
	return m[3] + ':' + m[4];
}

function resolve_itv(override) {
	let c = cursor();
	let cands = [];
	if (length(override))
		push(cands, override);
	let wan_dev = c.get('network', 'zte_iptv_wan', 'device');
	if (wan_dev != null && length('' + wan_dev))
		push(cands, '' + wan_dev);
	push(cands, 'br-iptv');
	let vid = c.get('zte_iptv', 'main', 'vlan_id');
	if (vid != null && match('' + vid, /^[0-9]+$/))
		push(cands, 'pon.' + vid);
	for (let d in cands) {
		let dev = trim(d || '');
		if (!length(dev) || stat('/sys/class/net/' + dev) == null)
			continue;
		let fd = popen('ip -4 -o addr show dev ' + shq(dev) + ' 2>/dev/null', 'r');
		let out = fd ? (fd.read('all') || '') : '';
		if (fd)
			fd.close();
		let m = match(out, /inet\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\//);
		if (m)
			return { iface: dev, ip: m[1] };
	}
	return null;
}

function parse_portal_channels(body) {
	let info_map = {};
	let ims = match(body, /jsSetChannelInfo\s*\(\s*'([^']*)'\s*,\s*'[^']*'\s*,\s*'[^']*'\s*,\s*'[^']*'\s*,\s*'([^']*)'/g);
	if (ims) {
		for (let m in ims)
			info_map[m[2]] = m[1];
	}
	let out = [];
	let ms = match(body, /jsSetConfig\s*\(\s*'Channel'\s*,\s*'([^']*)'\s*\)/g);
	if (!ms)
		return out;
	for (let m in ms) {
		let raw = m[1];
		let id = get_attr(raw, 'ChannelID') || '';
		let name = trim(get_attr(raw, 'ChannelName') || '');
		let no = get_attr(raw, 'UserChannelID') || '';
		let target = convert_igmp_url(get_attr(raw, 'ChannelURL') || '');
		if (!length(id) || !length(target))
			continue;
		let mixno = info_map[id];
		if (mixno == null)
			mixno = '';
		// ChannelSDP carries the portal time-shift RTSP URL
		// (rtsp://.../<type>/<contentid>?AuthInfo=...); the 32-digit
		// content id is also the id used by the 6060 catch-up server.
		let sdp = get_attr(raw, 'ChannelSDP') || '';
		let catchup_id = '';
		let cm = match(sdp, /rtsp:\/\/[^\/]+\/[0-9]+\/([0-9]+)/);
		if (cm && length(cm[1]))
			catchup_id = cm[1];
		if (!length(name))
			name = '频道 ' + (length(no) ? no : id);
		push(out, {
			id: id,
			name: name,
			no: (length(no) && match(no, /^[0-9]+$/)) ? +no : 0,
			target: target,
			mixno: '' + mixno,
			catchup_id: catchup_id
		});
	}
	return out;
}

function fetch_portal(cfg) {
	let auth_base = 'http://' + cfg.auth_host;
	let login_url = auth_base + '/auth?UserID=' + urlencode(cfg.userid) + '&Action=Login&Mode=MENU';
	let r = http_request({
		method: 'GET', url: login_url, iface: cfg.iface, cookie_jar: true
	});
	if (r.code != 200)
		die(sprintf('Portal /auth HTTP %d', r.code));
	let am = match(r.body, /CTCGetAuthInfo\s*\(\s*'([^']+)'\s*\)/);
	if (!am || !length(am[1]))
		die('Portal /auth 未返回 CTCGetAuthInfo（请检查账号/认证服务器地址）');
	let authinfo = html_unescape(am[1]);
	let authenticator = build_authenticator(cfg, authinfo);
	r = http_request({
		method: 'POST', url: auth_base + '/uploadAuthInfo', iface: cfg.iface,
		cookie_jar: true, headers: [ 'Referer: ' + login_url ],
		form: [
			[ 'UserID', cfg.userid ],
			[ 'Authenticator', authenticator ],
			[ 'AccessMethod', 'dhcp' ],
			[ 'AccessUserName', cfg.userid ]
		]
	});
	if (r.code != 200)
		die(sprintf('Portal /uploadAuthInfo HTTP %d', r.code));
	let usertoken = js_config_value(r.body, 'UserToken');
	let epg_domain = js_config_value(r.body, 'EPGDomain');
	let usergroup = js_config_value(r.body, 'UserGroupNMB');
	if (!length(usertoken))
		die('Portal 认证失败（未返回 UserToken，请检查业务账号/密码/STBID）');

	// Service list: gives the EPG index.jsp entry URL.
	r = http_request({
		method: 'GET', url: auth_base + '/getServiceList', iface: cfg.iface,
		cookie_jar: true, headers: [ 'Referer: ' + auth_base + '/uploadAuthInfo' ]
	});
	let service_url = '';
	if (r.code == 200) {
		let lm = match(r.body, /location\s*=\s*['"]([^'"]+)['"]/);
		if (lm && length(lm[1]))
			service_url = html_unescape(lm[1]);
	}
	if (!length(service_url)) {
		if (!length(epg_domain))
			die('Portal 未返回 EPG 地址（getServiceList/EPGDomain 均为空）');
		let sep = (index(epg_domain, '?') >= 0) ? '&' : '?';
		service_url = epg_domain + sep + 'UserGroupNMB=' + urlencode(usergroup) +
			'&EPGGroupNMB=&UserToken=' + urlencode(usertoken) +
			'&UserID=' + urlencode(cfg.userid) + '&STBID=' + urlencode(cfg.stbid);
	}
	if (!match(service_url, /^https?:\/\//))
		service_url = url_join(epg_domain || auth_base, service_url);
	r = http_request({
		method: 'GET', url: service_url, iface: cfg.iface, cookie_jar: true
	});
	if (r.code != 200)
		die(sprintf('EPG index HTTP %d', r.code));

	// EAS load-balance page: top.document.location = 'http://<epg-ip>:33200/...index.jsp?loadbalanced=1...'
	let bm = match(r.body, /(top\.)?document\.location\s*=\s*['"]([^'"]*index\.jsp[^'"]*)['"]/);
	if (bm && length(bm[2])) {
		let lb_url = url_join(r.url, html_unescape(bm[2]));
		r = http_request({
			method: 'GET', url: lb_url, iface: cfg.iface, cookie_jar: true,
			headers: [ 'Referer: ' + r.url ]
		});
		if (r.code != 200)
			die(sprintf('EPG 负载均衡入口 HTTP %d', r.code));
	}

	let portal_base = origin_of(r.url);
	if (!length(portal_base))
		die('无法解析 EPG 服务地址');
	let sid = parse_header_value(r.headers, 'x-frame-sessionid');
	let frame_headers = [ 'X-Frame-UserToken: ' + usertoken ];
	if (length(sid))
		push(frame_headers, 'X-Frame-SessionID: ' + sid);

	// Portal auth form (funcportalauth.jsp) embedded in the load-balanced index page.
	let forms = parse_forms(r.body, r.url);
	let pa = null;
	for (let x in forms) {
		if (index(x.action, 'funcportalauth') >= 0) {
			pa = x;
			break;
		}
	}
	if (pa != null) {
		let pm = (pa.method == 'post') ? 'POST' : 'GET';
		let pr = http_request({
			method: pm, url: pa.action, form: pa.fields, iface: cfg.iface,
			cookie_jar: true, headers: frame_headers
		});
		if (pr.code != 200)
			die(sprintf('funcportalauth HTTP %d', pr.code));
	}

	// frameset_judger.jsp is required as Referer for frameset_builder.jsp.
	let judger_url = portal_base + '/iptvepg/function/frameset_judger.jsp';
	let jr = http_request({
		method: 'GET', url: judger_url, iface: cfg.iface, cookie_jar: true,
		headers: frame_headers
	});
	if (jr.code != 200)
		die(sprintf('frameset_judger HTTP %d', jr.code));

	let builder_headers = [];
	for (let h in frame_headers)
		push(builder_headers, h);
	push(builder_headers, 'Referer: ' + judger_url);
	let fr = http_request({
		method: 'POST', url: portal_base + '/iptvepg/function/frameset_builder.jsp',
		iface: cfg.iface, cookie_jar: true, headers: builder_headers,
		form: [
			[ 'MAIN_WIN_SRC', '/iptvepg/frame224/../frame310/first_channel_play.jsp?tempno=777' ],
			[ 'NEED_UPDATE_STB', '1' ],
			[ 'BUILD_ACTION', 'FRAMESET_BUILDER' ],
			[ 'hdmistatus', '' ]
		]
	});
	if (fr.code != 200)
		die(sprintf('frameset_builder HTTP %d', fr.code));
	let channels = parse_portal_channels(fr.body);
	if (length(channels) == 0)
		die('Portal 频道表为空（frameset_builder 未返回 Channel 配置）');
	return {
		channels: channels,
		portal_base: portal_base,
		auth_host: cfg.auth_host,
		frame_headers: frame_headers,
		usertoken: usertoken,
		sid: sid
	};
}

function parse_epg_time(s) {
	// Returns bare "YYYYMMDDHHMMSS". The XMLTV " +0800" zone suffix is
	// appended exactly once at the <programme> build site below — adding it
	// here too produced "… +0800 +0800", which strict parsers (IPTVnator
	// saxes parser) reject as an invalid date and silently drop ALL
	// programmes for every channel (verified 2027-01-02).
	let m = match(trim(s || ''), /^([0-9]{4})\.([0-9]{2})\.([0-9]{2})\s+([0-9]{2}):([0-9]{2}):([0-9]{2})$/);
	if (!m)
		return '';
	return m[1] + m[2] + m[3] + m[4] + m[5] + m[6];
}

// Portal channels whose own prevue_list.jsp query returns no programmes on
// the Jiangsu EPG server (verified 2027-01-01: every 4K HDR/SDR channel
// except 江苏卫视4KHDR/4KSDR is empty), mapped to the same-station HD
// channel whose guide is available. fetch_epg queries the HD channel but
// stores the programmes under the 4K channel's own XMLTV id, so players
// show EPG (and therefore the catch-up menu) for the 4K channel.
const EPG_BORROW_NAMES = {
	'东方卫视4KHDR': '东方卫视HD',
	'东方卫视4KSDR': '东方卫视HD',
	'北京卫视4KHDR': '北京卫视HD',
	'北京卫视4K': '北京卫视HD',
	'浙江卫视4KHDR': '浙江卫视HD',
	'浙江卫视4KSDR': '浙江卫视HD',
	'四川卫视4KHDR': '四川卫视HD',
	'四川卫视4KSDR': '四川卫视HD',
	'湖南卫视4KHDR': '湖南卫视HD',
	'湖南卫视4KSDR': '湖南卫视HD',
	'山东卫视4KHDR': '山东卫视HD',
	'山东卫视4KSDR': '山东卫视HD',
	'广东卫视4KHDR': '广东卫视HD',
	'广东卫视4KSDR': '广东卫视HD',
	'深圳卫视4KHDR': '深圳卫视HD',
	'深圳卫视4KSDR': '深圳卫视HD'
};

function fetch_prevue(cfg, portal_base, frame_headers, src_ch, target_id, days, seen, progs) {
	let got = 0;
	// dateindex -1 is tomorrow (verified 2027-01-01: returns 2027-01-02 with
	// isFuture=1; -2 and below are empty). Fetch tomorrow plus today..-(days-1),
	// i.e. days+1 days total.
	for (let d = -1; d < days; d++) {
		let rec = 'userId%3D' + urlencode(cfg.userid) + '%26channelId%3D' +
			urlencode(src_ch.mixno) + '%26num%3D6';
		let url = portal_base + '/iptvepg/frame1194/CHANNEL_PLAYER_UTILS/datas/prevue_list.jsp' +
			'?channelcode=' + urlencode(src_ch.id) +
			'&framecode=frame1194&versiondir=CHANNEL_PLAYER_UTILS' +
			'&dateindex=' + d + '&stbtype=hd&recommpara=' + rec + '&debug=&ajax=1';
		let r = http_request({
			method: 'GET', url: url, iface: cfg.iface, cookie_jar: true,
			headers: frame_headers
		});
		if (r.code != 200)
			continue;
		let data = null;
		try {
			// prevue_list.jsp is served as text/plain;charset=GBK.
			data = json(trim(gbk_to_utf8(r.body)));
		} catch (e) {
			data = null;
		}
		if (data == null || type(data) != 'object' || type(data.channelPrevue) != 'array')
			continue;
		for (let p in data.channelPrevue) {
			let title = trim(p.prevuename || '');
			let st = parse_epg_time(p.begintime);
			let en = parse_epg_time(p.endtime);
			if (!length(title) || !length(st) || !length(en))
				continue;
			let key = target_id + '|' + (p.prevuecode || (st + '|' + en));
			if (seen[key])
				continue;
			seen[key] = 1;
			// " +0800" TZ suffix: XMLTV times without one are treated as
			// UTC by spec-compliant parsers (OTT Navigator included),
			// which shifts catchup template fills 8h into the future and
			// makes every programme play the same "latest/live" window.
			push(progs, '<programme start="' + st + ' +0800" stop="' + en + ' +0800" channel="' + xml_escape(target_id) + '">\n' +
				'<title lang="zh">' + xml_escape(title) + '</title>\n' +
				'</programme>');
			got++;
		}
	}
	return got;
}

function fetch_epg(cfg, channels, portal_base, frame_headers, days) {
	let seen = {};
	let have = {};
	let progs = [];
	let count = 0;
	let by_name = {};
	for (let ch in channels) {
		if (ch.name && by_name[ch.name] == null)
			by_name[ch.name] = ch;
	}
	for (let ch in channels) {
		if (!length(ch.mixno))
			continue;
		let got = fetch_prevue(cfg, portal_base, frame_headers, ch, ch.id, days, seen, progs);
		if (got == 0) {
			let bn = EPG_BORROW_NAMES[ch.name];
			if (bn != null) {
				let donor = by_name[bn];
				if (donor != null && length(donor.mixno) && donor.id != ch.id)
					got = fetch_prevue(cfg, portal_base, frame_headers, donor, ch.id, days, seen, progs);
			}
		}
		count += got;
		if (got > 0)
			have[ch.id] = 1;
	}
	if (count == 0)
		die('官方 EPG 未返回任何节目');
	let lines = [ '<?xml version="1.0" encoding="UTF-8"?>',
		'<tv generator-info-name="zte-iptv-epg-jiangsu">' ];
	for (let ch in channels) {
		push(lines, '<channel id="' + xml_escape(ch.id) + '"><display-name lang="zh">' +
			xml_escape(ch.name) + '</display-name></channel>');
	}
	for (let l in progs)
		push(lines, l);
	push(lines, '</tv>');
	writefile(EPG_PATH + '.tmp', join('\n', lines) + '\n');
	rename(EPG_PATH + '.tmp', EPG_PATH);
	// The script runs with umask 077 under msd; published files must be
	// world-readable or uhttpd returns 403 for the /www symlinks.
	chmod(EPG_PATH, 420);
	return { program_count: count, channel_count: length(have) };
}

function get_router_ip() {
	let c = cursor();
	let v = c.get('network', 'lan', 'ipaddr') || '192.168.1.1';
	if (type(v) == 'array')
		v = v[0] || '192.168.1.1';
	return split('' + v, '/')[0] || '192.168.1.1';
}

function get_msd_port() {
	let c = cursor();
	let p = c.get('zte_msd', 'main', 'port');
	p = (p != null && match('' + p, /^[0-9]+$/)) ? +p : 4022;
	return p;
}

function write_status(st) {
	writefile(STATUS_PATH + '.tmp', sprintf('%J', st));
	rename(STATUS_PATH + '.tmp', STATUS_PATH);
	chmod(STATUS_PATH, 420);
}

function old_status() {
	let old = {};
	let raw = readfile(STATUS_PATH);
	if (raw) {
		try {
			let j = json(raw);
			if (type(j) == 'object')
				old = j;
		} catch (e) {}
	}
	return old;
}

function set_error(msg) {
	let old = old_status();
	let now = time();
	let st = {
		ok: false,
		last_attempt: now,
		last_success: old.last_success || 0,
		last_error: '' + msg,
		channel_count: old.channel_count || 0,
		m3u_path: M3U_PATH,
		m3u_url: 'http://' + get_router_ip() + ':' + get_msd_port() + '/playlist.m3u',
		epg_host: old.epg_host || '',
		epg_url: old.epg_url || '',
		epg_count: old.epg_count || 0,
		epg_program_count: old.epg_program_count || 0,
		last_epg_success: old.last_epg_success || 0,
		last_epg_error: old.last_epg_error || ''
	};
	write_status(st);
	return 1;
}

function load_extra_channels(channels) {
	let seen = {};
	let by_id = {};
	let by_name = {};
	for (let ch in channels) {
		seen[ch.target] = true;
		if (length(ch.id)) {
			by_id[ch.id] = ch;
			if (ch.name && by_name[ch.name] == null)
				by_name[ch.name] = ch;
		}
	}
	let out = [];
	for (let path in EXTRA_CHANNEL_FILES) {
		let raw = readfile(path);
		if (raw == null)
			continue;
		let lines = split(raw, /\r?\n/);
		for (let ln in lines) {
			let line = trim(ln);
			if (!length(line) || substr(line, 0, 1) == '#')
				continue;
			let f = split(line, '|');
			if (length(f) < 3)
				continue;
			let no = +trim(f[0]);
			let name = trim(f[1]);
			let target = trim(f[2]);
			if (!length(name) || !match(target, /^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]+$/))
				continue;
			if (seen[target])
				continue;
			seen[target] = true;
			// Optional 4th field: portal channel id or portal channel name
			// whose EPG (XMLTV channel id) and catch-up id this extra
			// channel reuses (e.g. the HD counterpart).
			let id = '';
			let catchup_id = '';
			if (length(f) >= 4) {
				let epg_ref = trim(f[3]);
				if (length(epg_ref)) {
					let src = by_id[epg_ref];
					if (src == null)
						src = by_name[epg_ref];
					if (src != null) {
						id = src.id || '';
						catchup_id = src.catchup_id || '';
					}
				}
			}
			push(out, {
				id: id, name: name, no: (no > 0 ? no : 0), target: target,
				mixno: '', catchup_id: catchup_id
			});
		}
		// user override file replaces the bundled one
		break;
	}
	return out;
}

function load_channel_order() {
	for (let path in CHANNEL_ORDER_FILES) {
		let raw = readfile(path);
		if (raw == null)
			continue;
		let entries = [];
		let seen = {};
		let lines = split(raw, /\r?\n/);
		for (let ln in lines) {
			let line = trim(split(ln, '#')[0] || '');
			if (!length(line))
				continue;
			let f = split(line, '|');
			let addr = trim(f[0] || '');
			if (!match(addr, /^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]+$/))
				continue;
			if (seen[addr])
				continue;
			seen[addr] = true;
			let group = (length(f) > 1) ? trim(f[1] || '') : '';
			push(entries, { target: addr, group: group });
		}
		// user override file replaces the bundled one
		return entries;
	}
	return null;
}

function reorder_channels(channels, order) {
	let slots = [];
	let used = {};
	for (let entry in order) {
		// first channel with this multicast address takes the slot;
		// duplicates (e.g. 开机直播专用 shares CCTV1's stream) stay at the end
		for (let i = 0; i < length(channels); i++) {
			if (!used[i] && channels[i].target == entry.target) {
				used[i] = true;
				if (length(entry.group || ''))
					channels[i].group = entry.group;
				push(slots, channels[i]);
				break;
			}
		}
	}
	let out = [];
	for (let ch in slots)
		push(out, ch);
	for (let i = 0; i < length(channels); i++) {
		if (!used[i])
			push(out, channels[i]);
	}
	return { channels: out, matched: length(slots) };
}

function write_m3u(channels, router_ip, port, epg_url, catchup, sequential, variant) {
	let lines = [];
	if (length(epg_url))
		push(lines, '#EXTM3U x-tvg-url="' + epg_url + '"');
	else
		push(lines, '#EXTM3U');
	let count = 0;
	for (let ch in channels) {
		let name = replace(ch.name || '', /[\r\n]+/g, ' ');
		name = replace(name, /"/g, "'");
		name = trim(name);
		if (!length(name))
			name = '频道';
		let id = replace('' + (ch.id || ''), /"/g, "'");
		// When the playlist is reordered, renumber channels sequentially so
		// players that sort by channel number (Kodi PVR) follow the new order.
		let no = (sequential || !(ch.no && ch.no > 0)) ? (count + 1) : ch.no;
		let group = trim('' + (ch.group || ''));
		if (!length(group))
			group = 'IPTV';
		group = replace(group, /"/g, "'");
		let ext = '#EXTINF:-1 tvg-id="' + id + '" tvg-chno="' + no + '" tvg-name="' + name +
			'" group-title="' + group + '"';
		let is_rtsp = false;
		if (catchup != null && length(ch.catchup_id || '') && catchup_ok(ch.catchup_id)) {
			let src = '';
			is_rtsp = rtsp_catchup(ch.catchup_id);
			// OTT Navigator variant: it does not know the "vod" catchup
			// type (its types are default/append/shift/archive/timeshift/
			// flussonic/xc), so write "default" (= fill catchup-source
			// variables verbatim) and its own template syntax.
			if (variant == 'ott')
				src = is_rtsp ? (RTSP_CATCHUP_BASE + ch.catchup_id + OTT_RTSP_CATCHUP_QUERY)
					      : (catchup.base + ch.catchup_id + OTT_CATCHUP_QUERY);
			else if (variant == 'tiv')
				src = is_rtsp ? (RTSP_CATCHUP_BASE + ch.catchup_id + TIV_RTSP_CATCHUP_QUERY)
					      : (catchup.base + ch.catchup_id + TIV_CATCHUP_QUERY);
			else if (is_rtsp)
				src = RTSP_CATCHUP_BASE + ch.catchup_id + RTSP_CATCHUP_QUERY;
			else
				src = catchup.base + ch.catchup_id + CATCHUP_QUERY;
			// HTTP 6060 catchup feeds are ordinary VOD HLS playlists. Use
			// catchup="vod" so IPTV Simple expands the template itself and
			// plays the result as a normal VOD stream (no
			// inputstream.ffmpegdirect "stream_mode=catchup" properties).
			// The catchup stream mode reopens FFmpeg on every seek
			// (SeekCatchupStream -> OpenWithFFmpeg) and crashes Kodi on
			// Windows (0xc0000005 inside inputstream.ffmpegdirect.dll);
			// as plain VOD, FFmpegStream::SeekTime just calls
			// av_seek_frame. RTSP has no VOD playlist to seek in, keep
			// catchup="default" there (and let the built-in ffmpeg open it).
			let ctype = (variant != '') ? 'default' : (is_rtsp ? 'default' : 'vod');
			ext += ' catchup="' + ctype + '" catchup-days="' + catchup.days +
				'" catchup-source="' + src + '"';
		}
		push(lines, ext + ',' + name);
		// #KODIPROP lines are Kodi-specific; OTT/IPTVnator ignore them but
		// keep the non-Kodi variants clean.
		if (variant == '' && catchup != null && length(ch.catchup_id || '') && catchup_ok(ch.catchup_id)) {
			if (is_rtsp) {
				// built-in ffmpeg opens rtsp:// directly
				push(lines, '#KODIPROP:inputstream=inputstream.ffmpeg');
			}
			else {
				// pin to ffmpegdirect (plain VOD mode, not catchup mode):
				// with useInputstreamAdaptiveforHls=0 IPTV Simple would
				// otherwise pick the built-in ffmpeg to play the m3u8 VOD,
				// which cannot demux HLS (no network protocols built in).
				push(lines, '#KODIPROP:inputstream=inputstream.ffmpegdirect');
				push(lines, '#KODIPROP:inputstream.ffmpegdirect.manifest_type=hls');
			}
		}
		push(lines, 'http://' + router_ip + ':' + port + '/rtp/' + ch.target);
		count++;
	}
	if (count == 0)
		die('没有可用的组播频道地址');
	let m3u_path = (variant == 'ott') ? M3U_OTT_PATH
		     : (variant == 'tiv') ? M3U_TIV_PATH
		     : M3U_PATH;
	writefile(m3u_path + '.tmp', join('\n', lines) + '\n');
	rename(m3u_path + '.tmp', m3u_path);
	chmod(m3u_path, 420);
	return count;
}

function cmd_fetch() {
	if (stat(WORKDIR) == null)
		mkdir(WORKDIR, 0755);
	let c = cursor();
	let s = c.get_all('zte_msd', 'main') || {};
	let cfg = {
		userid: trim('' + (s.playlist_userid ?? '')),
		password: trim('' + (s.playlist_password ?? '')),
		stbid: trim('' + (s.playlist_stbid ?? s.playlist_sn ?? '')),
		mac: normalize_mac(trim('' + (s.playlist_mac ?? ''))),
		auth_host: trim('' + (s.playlist_auth_host ?? DEFAULT_AUTH_HOST)),
		iface_override: trim('' + (s.playlist_itv_iface ?? '')),
		epg_enabled: ('' + (s.playlist_epg_enabled ?? '1')) != '0',
		extra_enabled: ('' + (s.playlist_extra_enabled ?? '1')) != '0',
		order_enabled: ('' + (s.playlist_order_enabled ?? '1')) != '0',
		catchup_enabled: ('' + (s.playlist_catchup_enabled ?? '1')) != '0',
		catchup_days: +((s.playlist_catchup_days ?? 3)),
		catchup_base: trim('' + (s.playlist_catchup_base ?? CATCHUP_BASE)),
		epg_days: +((s.playlist_epg_days ?? 3)),
		epg_interval: +((s.playlist_epg_interval ?? 21600))
	};
	if (!length(cfg.auth_host))
		cfg.auth_host = DEFAULT_AUTH_HOST;
	cfg.auth_host = replace(cfg.auth_host, /^https?:\/\//, '');
	cfg.auth_host = replace(cfg.auth_host, /\/+$/, '');
	if (!length(cfg.catchup_base))
		cfg.catchup_base = CATCHUP_BASE;
	if (!match(cfg.catchup_base, /\/$/))
		cfg.catchup_base += '/';
	if (!(cfg.catchup_days > 0) || cfg.catchup_days > 30)
		cfg.catchup_days = 3;
	if (!length(cfg.epg_days) || cfg.epg_days < 1 || cfg.epg_days > 9)
		cfg.epg_days = 3;
	if (!(cfg.epg_interval > 0))
		cfg.epg_interval = 21600;
	try {
		if (!length(cfg.userid) || !length(cfg.password) || !length(cfg.stbid) || !length(cfg.mac))
			die('缺少江苏电信 IPTV 配置（需 playlist_userid / playlist_password / playlist_stbid(或 playlist_sn) / playlist_mac）');
		if (!match(cfg.mac, /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/))
			die('机顶盒 MAC 格式无效（需 12 位十六进制）');
		let itv = resolve_itv(cfg.iface_override);
		if (itv == null)
			die('未发现已获取地址的 ITV 内网接口（请启用 zte_iptv_wan 旁路拨号 / bridge_router_ipoe 或 ipoe_route）');
		cfg.iface = itv.iface;
		cfg.itv_ip = itv.ip;
		let portal = fetch_portal(cfg);
		let router_ip = get_router_ip();
		let port = get_msd_port();
		let now = time();
		let old = old_status();
		let epg_url = cfg.epg_enabled ? ('http://' + router_ip + '/epg_jiangsu.xml') : '';
		let raw_count = length(portal.channels);
		let channels = [];
		for (let ch in portal.channels)
			push(channels, ch);
		let extra_count = 0;
		if (cfg.extra_enabled) {
			let extra = load_extra_channels(portal.channels);
			extra_count = length(extra);
			for (let x in extra)
				push(channels, x);
		}
		let ordered = false;
		let order_count = 0;
		if (cfg.order_enabled) {
			let order = load_channel_order();
			if (order != null && length(order)) {
				let res = reorder_channels(channels, order);
				channels = res.channels;
				order_count = res.matched;
				ordered = (order_count > 0);
			}
		}
		let group_count = 0;
		let groups_seen = {};
		for (let ch in channels) {
			let g = length(ch.group || '') ? ch.group : 'IPTV';
			if (!groups_seen[g]) {
				groups_seen[g] = true;
				group_count++;
			}
		}
		let catchup = null;
		if (cfg.catchup_enabled)
			catchup = { base: cfg.catchup_base, days: cfg.catchup_days };
		let catchup_count = 0;
		if (catchup != null) {
			for (let ch in channels) {
				if (length(ch.catchup_id || '') && catchup_ok(ch.catchup_id))
					catchup_count++;
			}
		}
		let count = write_m3u(channels, router_ip, port, epg_url, catchup, ordered);
		// Second copy for OTT Navigator: catchup="default" + its own
		// date-part template (see OTT_* constants above).
		write_m3u(channels, router_ip, port, epg_url, catchup, ordered, 'ott');
		// Third copy for IPTVnator / TiviMate: parenthesized template with
		// |UTC timezone suffix (see TIV_* constants above).
		write_m3u(channels, router_ip, port, epg_url, catchup, ordered, 'tiv');
		let st = {
			ok: true,
			last_attempt: now,
			last_success: now,
			last_error: '',
			channel_count: count,
			raw_channel_count: raw_count,
			extra_channel_count: extra_count,
			order_enabled: cfg.order_enabled,
			ordered_channel_count: order_count,
			group_count: group_count,
			catchup_channel_count: catchup_count,
			catchup_days: (catchup != null) ? catchup.days : 0,
			m3u_path: M3U_PATH,
			m3u_url: 'http://' + router_ip + ':' + port + '/playlist.m3u',
			m3u_url_ott: 'http://' + router_ip + '/playlist-ott.m3u',
			m3u_url_tiv: 'http://' + router_ip + '/playlist-tiv.m3u',
			epg_host: portal.auth_host,
			epg_enabled: cfg.epg_enabled,
			epg_url: epg_url,
			epg_count: old.epg_count || 0,
			epg_program_count: old.epg_program_count || 0,
			last_epg_success: old.last_epg_success || 0,
			last_epg_error: old.last_epg_error || '',
			prev_success: old.last_success || 0
		};
		if (cfg.epg_enabled) {
			let due = (old.last_epg_success == null || !(old.last_epg_success > 0) ||
				(now - old.last_epg_success) >= cfg.epg_interval || stat(EPG_PATH) == null);
			if (due) {
				try {
					let ep = fetch_epg(cfg, portal.channels, portal.portal_base,
						portal.frame_headers, cfg.epg_days);
					st.last_epg_success = now;
					st.epg_count = ep.channel_count;
					st.epg_program_count = ep.program_count;
					st.last_epg_error = '';
				} catch (e2) {
					let emsg = (type(e2) == 'string') ? e2 : ('' + e2);
					st.last_epg_error = emsg;
					if (stat(EPG_PATH) == null) {
						st.epg_count = 0;
						st.epg_program_count = 0;
					}
				}
			}
		} else {
			st.last_epg_error = '';
		}
		write_status(st);
		unlink(TMP_JAR);
		unlink(TMP_BODY);
		unlink(TMP_HDR);
		print(sprintf('%d channels, %s%s\n', count, st.m3u_url,
			(length(st.last_epg_error) ? ', epg error: ' + st.last_epg_error : '')));
		return 0;
	} catch (e) {
		unlink(TMP_JAR);
		unlink(TMP_BODY);
		unlink(TMP_HDR);
		let msg = (type(e) == 'string') ? e : ('' + e);
		return set_error(msg);
	}
}

function cmd_status() {
	let raw = readfile(STATUS_PATH);
	if (raw && length(trim(raw))) {
		print(raw);
		if (!match(raw, /\n$/))
			print('\n');
		return 0;
	}
	print('{"ok":false,"channel_count":0,"last_error":"尚未拉取","m3u_url":"http://' + get_router_ip() + ':' + get_msd_port() + '/playlist.m3u"}\n');
	return 0;
}

function cmd_error() {
	let old = old_status();
	print(old.last_error || '');
	return 0;
}

let cmd = (length(ARGV) > 0) ? ARGV[0] : 'fetch';
if (cmd == 'fetch')
	exit(cmd_fetch());
else if (cmd == 'status')
	exit(cmd_status());
else if (cmd == 'last-error')
	exit(cmd_error());
else if (cmd == 'set-error')
	exit(set_error((length(ARGV) > 1) ? ARGV[1] : '播放列表拉取失败'));
else {
	print('Usage: zte-iptv-playlist.uc {fetch|status|last-error|set-error <msg>}\n');
	exit(2);
}
