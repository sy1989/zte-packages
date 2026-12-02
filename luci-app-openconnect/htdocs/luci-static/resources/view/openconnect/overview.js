'use strict';
'require rpc';
'require poll';
'require form';
'require uci';
'require ui';
'require view';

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

return view.extend({
	handleCommand: function(name, ifc) {
		return callAction(name, ifc).then(function() {
			window.setTimeout(function() { poll.refresh(); }, 800);
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('命令执行失败：%s').format(e.message || e)), 'error');
		});
	},

	load: function() {
		return Promise.all([ callStatus(), uci.load('network') ]);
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

		var map = new form.Map('network', _('OpenConnect VPN 接口'),
			_('每个 proto=openconnect 的接口都是一条独立的客户端连接（各自的 openconnect 进程与遥测）。ZXSEC 硬件记录层在协商出 DTLS1.2 / CSTP TLS1.2+ AES-GCM 时自动接管，无需额外开关。'));

		var s = map.section(form.GridSection, 'interface', _('VPN 接口'));
		s.anonymous = true;
		s.addremove = true;
		s.modaltitle = _('OpenConnect 接口');
		s.filter = function(section_id) {
			return uci.get('network', section_id, 'proto') == 'openconnect';
		};

		s.tab('general', _('基本设置'));
		s.tab('advanced', _('高级设置'));

		s.taboption('general', form.Flag, 'auto', _('开机自动连接'));
		var o = s.taboption('general', form.Value, 'server', _('服务器地址'), _('域名或 IP[:端口]'));
		o.rmempty = false;
		s.taboption('general', form.Value, 'username', _('用户名'));
		o = s.taboption('general', form.Value, 'password', _('密码'), _('保存于 /etc/config/network（明文）'));
		o.password = true;
		o = s.taboption('general', form.ListValue, 'vpn_protocol', _('模拟客户端'));
		o.value('', _('自动'));
		o.value('anyconnect', 'Cisco AnyConnect');
		o.value('nc', 'Juniper');
		o.value('gp', 'GlobalProtect');
		o.value('f5', 'F5');
		o.value('fortinet', 'Fortinet');

		s.taboption('advanced', form.Flag, 'no_dtls', _('禁用 DTLS'), _('仅用 TCP 通道；ZXSEC 对两个通道都生效'));
		s.taboption('advanced', form.Flag, 'pfs', _('要求 PFS'));
		s.taboption('advanced', form.Value, 'mtu', _('TUN MTU'));
		s.taboption('advanced', form.Value, 'authgroup', _('认证组'));
		s.taboption('advanced', form.Value, 'usergroup', _('用户组'));
		o = s.taboption('advanced', form.ListValue, 'token_mode', _('OTP 令牌'));
		o.value('', _('无'));
		o.value('totp', 'TOTP');
		o.value('hotp', 'HOTP');
		o = s.taboption('advanced', form.Value, 'token_secret', _('OTP 密钥'));
		o.password = true;
		o.depends('token_mode', 'totp');
		o.depends('token_mode', 'hotp');
		o = s.taboption('advanced', form.Value, 'serverhash', _('服务器证书指纹'), _('--servercert='));
		s.taboption('advanced', form.Value, 'proxy', _('代理服务器'));
		s.taboption('advanced', form.Value, 'reconnect_timeout', _('重连超时（秒）'));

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
