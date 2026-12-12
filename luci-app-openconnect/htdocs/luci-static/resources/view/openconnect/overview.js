'use strict';
'require rpc';
'require poll';
'require form';
'require uci';
'require ui';
'require view';
'require dom';

/*
 * network 里的连接地址是 openconnect proto 的写法：
 *   uri='https://host[:port][/usergroup]'   （luci-proto-openconnect 只写这个）
 *   server='host' + port='443'              （旧配置 / 命令行写法，uri 优先）
 * 官方 proto 没有独立的 usergroup 字段，--usergroup 值就在 uri 路径里，
 * 所以这里只取主机名用于显示和匹配，端口与路径由本页写回时沿用。
 */

function switchList(value) {
	if (Array.isArray(value))
		return value;

	if (value == null || value === '')
		return [];

	return [ value ];
}

function parseUri(value) {
	var raw = String(value || '').trim();

	if (!raw)
		return null;

	var m = raw.match(/^(?:([A-Za-z][A-Za-z0-9+.-]*):\/\/)?(\[[^\]]*\]|[^\/:]*)(?::(\d+))?(\/[^?#]*)?$/);

	if (!m || !m[2]) {
		/* 没加方括号的 IPv6：整串当主机名，与 switch helper 的处理保持一致 */
		if (!/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(raw) && raw.split(':').length > 2)
			return { scheme: '', host: raw, port: '', path: '' };

		return null;
	}

	return {
		scheme: m[1] || '',
		host: m[2].replace(/^\[|\]$/g, ''),
		port: m[3] || '',
		path: m[4] || ''
	};
}

/* 拼回 scheme://host[:port][path]，path 由调用方决定带不带 */
function composeUri(parsed) {
	var host = parsed.host;

	if (host.indexOf(':') >= 0 && host.charAt(0) != '[')
		host = '[' + host + ']';

	return '%s://%s%s%s'.format(parsed.scheme || 'https', host,
		parsed.port ? ':' + parsed.port : '', parsed.path || '');
}

/* 接口当前的服务器，统一成 host[:port]（不带协议头），用作下拉框的值 */
function currentServer(name) {
	var parsed = parseUri(uci.get('network', name, 'uri'));

	if (parsed && parsed.host)
		return parsed.port ? '%s:%s'.format(parsed.host, parsed.port) : parsed.host;

	var server = uci.get('network', name, 'server') || '';
	var port = uci.get('network', name, 'port') || '';

	return server ? (port ? '%s:%s'.format(server, port) : server) : '';
}

/* 已知服务器：openconnect-ui 里记的列表 + 接口当前地址，去重后按主机名排序 */
function knownServers(name) {
	var list = [];
	var seen = {};

	function add(value) {
		var label = currentServerLabel(value);

		if (!label || seen[label])
			return;

		seen[label] = true;
		list.push(label);
	}

	switchList(uci.get('openconnect-ui', name, 'servernames')).forEach(add);
	add(currentServer(name));

	return list.sort();
}

function currentServerLabel(value) {
	var parsed = parseUri(value);

	if (!parsed || !parsed.host)
		return '';

	return parsed.port ? '%s:%s'.format(parsed.host, parsed.port) : parsed.host;
}

function ensureUiSection(name) {
	if (!uci.get('openconnect-ui', name))
		uci.add('openconnect-ui', 'vpn', name);
}

/*
 * init 脚本的 apply-all 会用 openconnect-ui.<接口>.enable 回写 network.auto，
 * 没写这个选项时会被当成“不启用”而把接口 ifdown 掉。页面里“自动连接”列是唯一
 * 开关，所以每碰一次 section 就把它的值镜像进去。
 */
function mirrorAuto(name) {
	var auto = uci.get('network', name, 'auto');

	ensureUiSection(name);
	uci.set('openconnect-ui', name, 'enable', (auto === '0' || auto === 0) ? '0' : '1');
}

/* 把选中的服务器记进 openconnect-ui，供 init 脚本 / 下次打开页面使用 */
function rememberServer(name, selected, keep) {
	var list = knownServers(name);

	[ selected, keep ].forEach(function(item) {
		var label = currentServerLabel(item);

		if (label && list.indexOf(label) < 0)
			list.push(label);
	});

	ensureUiSection(name);
	uci.set('openconnect-ui', name, 'servernames', list.sort());

	if (selected && currentServerLabel(selected))
		uci.set('openconnect-ui', name, 'servername_selected', currentServerLabel(selected));

	mirrorAuto(name);
}

/*
 * 用户组：openconnect-ui 是我们的配置源，network.usergroup 是给 proto 的副本
 * （--usergroup）。init 脚本在应用服务器切换时会再同步一次，值相同，不会打架。
 */
function writeGroup(name, group) {
	ensureUiSection(name);
	uci.set('openconnect-ui', name, 'usergroup', group);

	if (group)
		uci.set('network', name, 'usergroup', group);
	else
		uci.remove('network', name, 'usergroup');
}

/* 只换主机（下拉框切换），端口与用户组路径沿用接口当前值 */
function applyServer(name, value) {
	var picked = parseUri(value);
	var host = picked ? picked.host : '';

	if (!host)
		return;

	var old = uci.get('network', name, 'uri') || '';
	var oldLabel = currentServerLabel(old);
	var cur = parseUri(old) || { scheme: '', host: '', port: '', path: '' };
	var uri = composeUri({
		scheme: cur.scheme || (picked && picked.scheme) || 'https',
		host: host,
		port: (picked && picked.port) || cur.port || '',
		path: cur.path || ''
	});

	if (uri === old)
		return;

	uci.set('network', name, 'uri', uri);

	var port = (picked && picked.port) || cur.port || '';
	var group = (cur.path || '').replace(/^\//, '');

	ensureUiSection(name);
	uci.set('openconnect-ui', name, 'port', port);
	rememberServer(name, value, oldLabel);   /* 旧服务器留在列表里，方便切回去 */
	writeGroup(name, group);
}

/* 表单里改完整 URL 时，把端口和用户组同步进 openconnect-ui（我们的配置） */
function syncOwnExtras(name, uri) {
	var parsed = parseUri(uri);
	var oldLabel = currentServerLabel(uci.get('network', name, 'uri'));

	ensureUiSection(name);
	uci.set('openconnect-ui', name, 'port', (parsed && parsed.port) || '');
	writeGroup(name, (parsed && parsed.path) ? parsed.path.replace(/^\//, '') : '');

	if (parsed && parsed.host)
		rememberServer(name, composeUri({ scheme: parsed.scheme, host: parsed.host, port: parsed.port, path: '' }), oldLabel);
}

/* 端口单独改时只替换 uri 里的端口，保留 scheme/host/用户组路径 */
function setUriPort(name, port) {
	var parsed = parseUri(uci.get('network', name, 'uri'));
	var scheme = 'https';
	var host = '';
	var path = '';

	if (parsed) {
		scheme = parsed.scheme || scheme;
		host = parsed.host;
		path = parsed.path || '';
	} else {
		host = uci.get('network', name, 'server') || '';
	}

	if (!host)
		return;

	uci.set('network', name, 'uri', composeUri({ scheme: scheme, host: host, port: port || '', path: path }));

	ensureUiSection(name);
	uci.set('openconnect-ui', name, 'port', port || '');
}

var callStatus = rpc.declare({
	object: 'luci.openconnect',
	method: 'status',
	expect: { '': {} }
});

var callLogs = rpc.declare({
	object: 'luci.openconnect',
	method: 'logs',
	params: [ 'lines' ],
	expect: { '': {} }
});

var callAction = rpc.declare({
	object: 'luci.openconnect',
	method: 'action',
	params: [ 'name', 'interface' ],
	expect: { '': {} }
});

function fmtBytes(v) {
	if (v == null || isNaN(v))
		return '-';
	var u = [ 'B', 'KiB', 'MiB', 'GiB', 'TiB' ];
	var i = 0, n = v;
	while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
	return (i ? n.toFixed(2) : n) + ' ' + u[i];
}

function fmtRate(p0, c0, ms) {
	if (p0 == null || c0 == null || !ms)
		return '-';
	var r = Math.max(0, (c0 - p0) * 1000 / ms);
	return fmtBytes(r) + '/s';
}

function fmtPps(p0, c0, ms) {
	if (p0 == null || c0 == null || !ms)
		return '-';
	var r = Math.max(0, (c0 - p0) * 1000 / ms);
	return (r < 1000 ? Math.round(r) : (r / 1000).toFixed(1) + 'k') + '/s';
}

function batchAvg(ops, batches) {
	return (ops && batches) ? (ops / batches).toFixed(1) : '-';
}

/*
 * 表格里的「服务器」列：每行一个下拉框，选项是该接口已知的服务器列表。
 * 选中即把 network.uri 改到那台机器（端口、用户组沿用），提交由页面上的
 * 「保存并应用」统一完成。
 */
var ServerSelect = form.ListValue.extend({
	__name__: 'CBI.ServerSelect',

	cfgvalue: function(section_id) {
		return currentServer(section_id);
	},

	renderWidget: function(section_id, option_index, cfgvalue) {
		var servers = knownServers(section_id);
		var value = cfgvalue || '';

		this.keylist = [];
		this.vallist = [];

		if (!servers.length)
			this.value('', _('未设置'));

		for (var i = 0; i < servers.length; i++)
			this.value(servers[i], servers[i]);

		/* 当前值不在列表里（例如刚手填了别的地址）时补一个，避免下拉框显示空白 */
		if (value && servers.indexOf(value) < 0)
			this.value(value, value);

		return this.super('renderWidget', [ section_id, option_index, cfgvalue ]);
	},

	write: function(section_id, value) {
		if (value)
			applyServer(section_id, value);

		return Promise.resolve();
	}
});

return view.extend({
	handleCommand: function(name, ifc) {
		return callAction(name, ifc).then(function() {
			window.setTimeout(function() { poll.refresh(); }, 800);
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('命令执行失败：%s').format(e.message || e)), 'error');
		});
	},

	load: function() {
		return Promise.all([
			callStatus(),
			uci.load('network'),
			uci.load('openconnect-ui').catch(function() { return null; })
		]);
	},

	/* 单个接口：状态表 + 按钮 + 遥测表 */
	renderIface: function(self, st, dt, prevRates) {
		var up = (st.up == '1' || st.up === 1);
		var ifc = st.interface || '-';

		var rows = [
			[ _('隧道 IP'), st.tunnel_ip || '-' ],
			[ _('连接时长'), st.uptime_s ? '%d 秒'.format(st.uptime_s) : '-' ],
			[ _('openconnect 进程'), st.procs ],
			[ _('ZXSEC 设备'), st.zxsec_dev ? '/dev/zx279133-sec ✓' : _('不可用（回退软件加密）') ]
		];

		var statusTbl = E('table', { 'class': 'table' });
		for (var i = 0; i < rows.length; i++)
			statusTbl.appendChild(E('tr', {}, [
				E('td', { 'style': 'width:33%' }, [ rows[i][0] ]),
				E('td', {}, [ rows[i][1] ])
			]));

		var buttons = E('div', { 'style': 'margin: .6em 0' }, [
			E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': ui.createHandlerFn(self, 'handleCommand', 'up', ifc) }, _('连接')),
			' ',
			E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': ui.createHandlerFn(self, 'handleCommand', 'down', ifc) }, _('断开')),
			' ',
			E('button', { 'class': 'btn cbi-button cbi-button-reload', 'click': ui.createHandlerFn(self, 'handleCommand', 'restart', ifc) }, _('重连')),
			' ',
			E('button', { 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.createHandlerFn(self, 'handleCommand', 'reset_stats', ifc) }, _('清零遥测'))
		]);

		var telePart;
		var dirs = [
			[ _('DTLS 发送'), 'dtls_tx_pkts', 'dtls_tx_bytes' ],
			[ _('DTLS 接收'), 'dtls_rx_pkts', 'dtls_rx_bytes' ],
			[ _('CSTP 发送'), 'cstp_tx_pkts', 'cstp_tx_bytes' ],
			[ _('CSTP 接收'), 'cstp_rx_pkts', 'cstp_rx_bytes' ]
		];

		if (!st.zxsec_active) {
			telePart = E('div', { 'class': 'cbi-section-descr' },
				_('尚未生成遥测（连接且 ZXSEC 记录层接管后自动出现）'));
		} else {
			var prev = prevRates[ifc] || {};
			telePart = E('table', { 'class': 'table' });
			telePart.appendChild(E('tr', { 'class': 'tr-table-titles' }, [
				E('th', {}, _('方向')),
				E('th', {}, _('字节速率')),
				E('th', {}, _('包/调用速率')),
				E('th', {}, _('累计字节')),
				E('th', {}, _('包/调用数'))
			]));
			for (var i = 0; i < dirs.length; i++) {
				var d = dirs[i];
				telePart.appendChild(E('tr', {}, [
					E('td', {}, [ d[0] ]),
					E('td', {}, [ fmtRate(prev[d[1]], st[d[1]], dt) ]),
					E('td', {}, [ fmtPps(prev[d[0]], st[d[0]], dt) ]),
					E('td', {}, [ fmtBytes(st[d[1]]) ]),
					E('td', {}, [ st[d[0]] ])
				]));
			}
			telePart.appendChild(E('tr', {}, [
				E('td', {}, [ _('DTLS 记录层') ]),
				E('td', { 'colspan': 4 }, [
					_('加密 %d 条 / %d 批（%s 条/批），解密 %d 条').format(
						st.dtls_seal_ops || 0, st.dtls_batches || 0,
						batchAvg(st.dtls_seal_ops, st.dtls_batches),
						st.dtls_open_ops || 0)
				])
			]));
			telePart.appendChild(E('tr', {}, [
				E('td', {}, [ _('CSTP 记录层') ]),
				E('td', { 'colspan': 4 }, [
					_('加密 %d 条 / %d 批（%s 条/批），解密 %d 条').format(
						st.cstp_seal_ops || 0, st.cstp_batches || 0,
						batchAvg(st.cstp_seal_ops, st.cstp_batches),
						st.cstp_open_ops || 0)
				])
			]));
		}

		return E('div', { 'class': 'cbi-map', 'style': 'margin-bottom:1em' }, [
			E('h3', {}, [ ifc, ' ', up ? E('span', { 'class': 'label success' }, _('已连接')) : E('span', { 'class': 'label' }, _('未连接')) ]),
			statusTbl,
			buttons,
			E('h3', {}, _('ZXSEC 硬件遥测')),
			telePart
		]);
	},

	render: function(st0) {
		var self = this;
		var prevRates = {};   /* ifc -> 上一轮计数（算速率用） */
		var prevTime = Date.now();
		var uriLoaded = {};   /* 弹窗里“服务器地址”渲染时的原值，用于判断是否被人改过 */
		var portLoaded = {};

		var connWrap = E('div', {});
		var logBody = E('pre', { 'style': 'max-height:220px; overflow:auto; font-size:small' }, [ _('加载中…') ]);

		var renderAll = function(st) {
			connWrap.replaceChildren();
			var list = (st && st.interfaces) || [];
			for (var i = 0; i < list.length; i++) {
				connWrap.appendChild(self.renderIface(self, list[i], prevTime ? Date.now() - prevTime : 0, prevRates));
				prevRates[list[i].interface] = list[i];
			}
			if (!list.length)
				connWrap.appendChild(E('div', { 'class': 'cbi-section-descr' },
					_('还没有 proto=openconnect 的接口，在下方“VPN 接口”里添加。')));
			if (st && st.npu_tun)
				connWrap.appendChild(E('div', { 'class': 'cbi-map' }, [
					E('h3', {}, _('NPU tun 直灌（全局）')),
					E('pre', { 'style': 'white-space:pre-wrap; margin:0; font-size:small' }, [ st.npu_tun ])
				]));
		};

		renderAll(st0);

		var logCard = E('div', { 'class': 'cbi-map' }, [
			E('h3', {}, _('日志')),
			logBody
		]);

		var map = new form.Map('network', _('OpenConnect VPN'),
			_('每个 proto=openconnect 的接口是一条独立的客户端连接（各自的 openconnect 进程与遥测）。'));

		var s = map.section(form.GridSection, 'interface', _('VPN 接口'));
		/*
		 * 不能设成匿名 section：LuCI 的 GridSection 只对命名 section 渲染 Name 列，
		 * 匿名时表格里看不到 network 的接口名（vpn0 / op-sg 之类），新增时也没法
		 * 指定名字，只能由 UCI 自动编号。接口名是遥测、证书、日志共用标识。
		 */
		s.anonymous = false;
		s.addremove = true;
		s.modaltitle = _('OpenConnect 接口');
		s.nodescriptions = true;   /* 表格里不要那行说明文字，太占位、还会撑歪各列 */
		s.filter = function(section_id) {
			return uci.get('network', section_id, 'proto') == 'openconnect';
		};

		s.tab('general', _('基本设置'));
		s.tab('advanced', _('高级设置'));

		/* ---- 表格里只留四列：名称 / 自动连接 / 服务器 / 用户名 ---- */

		var o = s.taboption('general', form.Flag, 'auto', _('自动连接'));
		o.width = '80px';
		o.write = function(section_id, value) {
			var auto = (value === '0' || value === 0) ? '0' : '1';

			uci.set('network', section_id, 'auto', auto);

			/* 有 openconnect-ui section 就顺手同步，避免 init 脚本按旧值回写 auto */
			if (uci.get('openconnect-ui', section_id))
				uci.set('openconnect-ui', section_id, 'enable', auto);

			return Promise.resolve();
		};

		o = s.taboption('general', ServerSelect, 'server', _('服务器'));
		o.width = '40%';
		o.rmempty = false;
		o.placeholder = _('选择或添加');

		o = s.taboption('general', form.Value, 'username', _('用户名'));
		o.width = '22%';

		/* ---- 以下都只在“编辑”弹窗里出现 ---- */

		o = s.taboption('general', form.Value, 'uri', _('服务器地址'),
			_('完整 URL，如 https://host:8443/staff（路径即用户组）。填了就以它为准，优先于上面的下拉框。'));
		o.modalonly = true;
		o.rmempty = false;
		o.load = function(section_id) {
			var value = uci.get('network', section_id, 'uri') || uci.get('network', section_id, 'server') || '';

			uriLoaded[section_id] = value;
			return value;
		};
		o.write = function(section_id, value) {
			/* 没动过就跳过，免得把上面下拉框刚选好的服务器又覆盖回去 */
			if (value === (uriLoaded[section_id] || ''))
				return Promise.resolve();

			var parsed = parseUri(value);

			syncOwnExtras(section_id, value);
			uci.set('network', section_id, 'uri', parsed ? composeUri(parsed) : value);

			return Promise.resolve();
		};

		o = s.taboption('general', form.Value, 'password', _('密码'));
		o.modalonly = true;
		o.password = true;

		o = s.taboption('general', form.ListValue, 'vpn_protocol', _('模拟客户端'));
		o.modalonly = true;
		o.value('', _('自动'));
		o.value('anyconnect', 'Cisco AnyConnect');
		o.value('nc', 'Juniper');
		o.value('gp', 'GlobalProtect');
		o.value('f5', 'F5');
		o.value('fortinet', 'Fortinet');

		o = s.taboption('advanced', form.Value, 'uri_port', _('端口'),
			_('留空 = 443。改这里会写回服务器地址里的端口，用户组路径不变。'));
		o.modalonly = true;
		o.datatype = 'port';
		o.placeholder = '443';
		o.load = function(section_id) {
			var parsed = parseUri(uci.get('network', section_id, 'uri'));
			var value = (parsed && parsed.port) || '';

			portLoaded[section_id] = value;
			return value;
		};
		o.write = function(section_id, value) {
			if ((value || '') === (portLoaded[section_id] || ''))
				return Promise.resolve();

			setUriPort(section_id, value || '');
			return Promise.resolve();
		};

		o = s.taboption('advanced', form.Value, 'usergroup', _('用户组'),
			_('写 network.usergroup，交给 --usergroup；同时存 openconnect-ui。'));
		o.modalonly = true;
		o.load = function(section_id) {
			return uci.get('openconnect-ui', section_id, 'usergroup') || '';
		};
		o.write = function(section_id, value) {
			writeGroup(section_id, value || '');
			return Promise.resolve();
		};

		o = s.taboption('advanced', form.Flag, 'no_dtls', _('禁用 DTLS'), _('只走 TCP(CSTP) 通道'));
		o.modalonly = true;

		o = s.taboption('advanced', form.Flag, 'pfs', _('要求 PFS'));
		o.modalonly = true;

		o = s.taboption('advanced', form.Value, 'mtu', _('TUN MTU'));
		o.modalonly = true;

		o = s.taboption('advanced', form.Value, 'authgroup', _('认证组'));
		o.modalonly = true;

		o = s.taboption('advanced', form.ListValue, 'token_mode', _('OTP 令牌'));
		o.modalonly = true;
		o.value('', _('无'));
		o.value('totp', 'TOTP');
		o.value('hotp', 'HOTP');

		o = s.taboption('advanced', form.Value, 'token_secret', _('OTP 密钥'));
		o.modalonly = true;
		o.password = true;
		o.depends('token_mode', 'totp');
		o.depends('token_mode', 'hotp');

		o = s.taboption('advanced', form.Value, 'serverhash', _('服务器证书指纹'), _('--servercert='));
		o.modalonly = true;

		o = s.taboption('advanced', form.Value, 'proxy', _('代理服务器'));
		o.modalonly = true;

		o = s.taboption('advanced', form.Value, 'reconnect_timeout', _('重连超时（秒）'));
		o.modalonly = true;

		var root = E('div', {}, [
			E('div', { 'class': 'cbi-map' }, [
				E('h3', {}, _('连接状态')),
				connWrap
			]),
			E('div', { 'id': 'oc-map-holder' }),
			logCard
		]);

		return map.render().then(function(mapNode) {
			root.querySelector('#oc-map-holder').appendChild(mapNode);

			poll.add(function() {
				return callStatus().then(function(next) {
					renderAll(next);
					prevTime = Date.now();
				});
			}, 5);

			return callLogs(120).then(function(r) {
				if (r && r.logs)
					logBody.textContent = r.logs;
				return root;
			});
		});
	}
});
