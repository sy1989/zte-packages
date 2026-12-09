'use strict';
'require rpc';
'require poll';
'require form';
'require fs';
'require uci';
'require ui';
'require view';
'require dom';

var SWITCH_INIT = '/etc/init.d/openconnect-servers';
var SECTION_RE = /^[A-Za-z0-9_]+$/;

function switchList(value) {
	if (Array.isArray(value))
		return value;

	if (value == null || value === '')
		return [];

	return [ value ];
}

/*
 * 每接口的附加属性（端口、用户组）是本包自己的配置，存在 openconnect-ui 里；
 * network 的 uri 只留 scheme://host[:port]，用户组写 network.usergroup（--usergroup）。
 * 选项没配（而不是空值）时才从 network 现有 uri / usergroup 里认领一次，
 * 页面保存后就以 openconnect-ui 为准。
 */
function rowExtras(section, name) {
	var parsed = parseUri(uci.get('network', name, 'uri'));
	var port = '';
	var group = '';

	if (section && section.port !== undefined)
		port = section.port;
	else if (parsed)
		port = parsed.port;

	if (section && section.usergroup !== undefined)
		group = section.usergroup;
	else if (parsed && parsed.path)
		group = parsed.path.replace(/^\//, '');
	else
		group = uci.get('network', name, 'usergroup') || '';

	return { port: port, usergroup: group };
}

function switchRowFromSection(section) {
	var servernames = switchList(section.servernames).slice();
	var stored = section.servername_selected || '';
	var actual = currentServer(section['.name']);
	var extras = rowExtras(section, section['.name']);

	/*
	 * 官方 luci-proto-openconnect / 命令行可能改过 uri，此时 openconnect-ui 里的
	 * servername_selected 已过期。以接口实际连接的地址为准，并把它并进列表，
	 * 否则页面上点一次保存就会把用户刚改的服务器覆盖回去。
	 */
	if (actual && serverHost(actual) !== serverHost(stored)) {
		if (servernames.indexOf(actual) < 0 && !servernames.some(function(name) { return serverHost(name) === serverHost(actual); }))
			servernames.push(actual);

		stored = actual;
	}

	return {
		name: section['.name'],
		enable: section.enable === '1',
		servernames: servernames,
		selected: pickSelected(servernames, stored),
		port: extras.port,
		usergroup: extras.usergroup,
		menuOpen: false,
		deleted: false
	};
}

function sortSwitchRows(rows) {
	rows.sort(function(a, b) { return a.name.localeCompare(b.name); });
	return rows;
}

/*
 * network 里的连接地址是 openconnect proto 的写法：
 *   uri='https://host[:port][/usergroup]'   （luci-proto-openconnect 只写这个）
 *   server='host' + port='443'              （旧配置 / 命令行写法，uri 优先）
 * 官方 proto 没有独立的 usergroup 字段，--usergroup 值就在 uri 路径里，
 * 所以这里只取主机名用于显示和匹配，端口与路径由 switch helper 写回时沿用。
 */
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

function serverHost(value) {
	var parsed = parseUri(value);

	return parsed ? parsed.host : String(value || '').trim();
}

/* 拼回 scheme://host[:port]，不带路径（用户组单独存） */
function buildUri(parsed) {
	var host = parsed.host;

	if (host.indexOf(':') >= 0 && host.charAt(0) != '[')
		host = '[' + host + ']';

	return '%s://%s%s'.format(parsed.scheme || 'https', host, parsed.port ? ':' + parsed.port : '');
}

function ensureUiSection(name) {
	if (!uci.get('openconnect-ui', name))
		uci.add('openconnect-ui', 'vpn', name);
}

/*
 * 用户组：openconnect-ui 是我们的配置源，network.usergroup 是给 proto 的副本
 * （--usergroup）。helper 在应用服务器切换时会再同步一次，值相同，不会打架。
 */
function writeGroup(name, group) {
	ensureUiSection(name);
	uci.set('openconnect-ui', name, 'usergroup', group);

	if (group)
		uci.set('network', name, 'usergroup', group);
	else
		uci.remove('network', name, 'usergroup');
}

/* 表单里改 uri 时，把端口和用户组同步进 openconnect-ui（我们的配置） */
function syncOwnExtras(name, uri) {
	var parsed = parseUri(uri);

	ensureUiSection(name);
	uci.set('openconnect-ui', name, 'port', (parsed && parsed.port) || '');
	writeGroup(name, (parsed && parsed.path) ? parsed.path.replace(/^\//, '') : '');
}

function pickSelected(list, value) {
	if (!value)
		return list[0] || '';

	if (list.indexOf(value) >= 0)
		return value;

	var host = serverHost(value);

	for (var i = 0; i < list.length; i++)
		if (host && serverHost(list[i]) === host)
			return list[i];

	return value;
}

/* 接口当前的服务器：uri 优先，退回旧配置的 server(+port) */
function currentServer(name) {
	var parsed = parseUri(uci.get('network', name, 'uri'));

	if (parsed)
		return parsed.host;

	var server = uci.get('network', name, 'server') || '';
	var port = uci.get('network', name, 'port') || '';

	return server ? (port ? '%s:%s'.format(server, port) : server) : '';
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

return view.extend({
	handleCommand: function(name, ifc) {
		return callAction(name, ifc).then(function() {
			window.setTimeout(function() { poll.refresh(); }, 800);
		}).catch(function(e) {
			ui.addNotification(null, E('p', {}, _('命令执行失败：%s').format(e.message || e)), 'error');
		});
	},

	/* ---------------- 服务器切换（移植自 luci-app-myvpns） ---------------- */

	closeSwitchMenus: function() {
		var changed = false;
		for (var i = 0; i < this.switchRows.length; i++) {
			if (this.switchRows[i].menuOpen) {
				this.switchRows[i].menuOpen = false;
				changed = true;
			}
		}
		if (changed)
			this.renderSwitchRows();
	},

	readSwitchRows: function() {
		var self = this;
		var known = {};
		var rows = [];

		(uci.sections('openconnect-ui', 'vpn') || []).forEach(function(section) {
			known[section['.name']] = true;
			rows.push(switchRowFromSection(section));
		});

		uci.sections('network', 'interface').forEach(function(section) {
			var name = section['.name'];
			if (section.proto !== 'openconnect' || known[name])
				return;

			var selected = currentServer(name);
			var extras = rowExtras(null, name);

			rows.push({
				name: name,
				enable: uci.get('network', name, 'auto') !== '0',
				servernames: selected ? [ selected ] : [],
				selected: selected,
				port: extras.port,
				usergroup: extras.usergroup,
				menuOpen: false,
				deleted: false
			});
		});

		this.switchOriginal = {};
		this.switchRows = sortSwitchRows(rows);
		this.switchRows.forEach(function(row) {
			self.switchOriginal[row.name] = { selected: row.selected, enable: row.enable };
		});
	},

	renderSwitchRows: function() {
		var active = this.switchRows.filter(function(row) { return !row.deleted; });
		var cells = [].concat.apply([], active.map(this.renderSwitchRow.bind(this)));
		dom.content(this.switchBody, cells);
	},

	renderSwitchRow: function(row) {
		var self = this;
		var serverInput = E('input', { 'class': 'cbi-input-text', 'placeholder': _('主机名或完整 URL') });
		var items = row.servernames.map(function(servername) {
			return E('div', { 'class': 'oc-combo-item' }, [
				E('button', {
					'type': 'button',
					'class': 'btn oc-combo-label',
					'click': function(ev) {
						ev.stopPropagation();
						self.selectSwitchServer(row, servername);
					}
				}, servername),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-remove oc-combo-remove',
					'click': function(ev) {
						ev.stopPropagation();
						self.removeSwitchServer(row, servername);
					}
				}, '-')
			]);
		});

		if (!items.length)
			items.push(E('div', { 'class': 'oc-combo-item' },
				[ E('span', { 'class': 'oc-combo-label' }, _('暂无服务器')) ]));

		items.push(E('div', { 'class': 'oc-combo-add' }, [
			serverInput,
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-add',
				'click': function(ev) {
					ev.stopPropagation();
					self.addSwitchServer(row, serverInput);
				}
			}, '+')
		]));

		var combo = E('div', {
			'class': 'oc-combo',
			'click': function(ev) { ev.stopPropagation(); }
		}, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button oc-combo-toggle',
				'click': function(ev) {
					ev.stopPropagation();
					row.menuOpen = !row.menuOpen;
					self.renderSwitchRows();
				}
			}, [
				E('span', {}, row.selected || _('未选择')),
				E('span', {}, row.menuOpen ? '▲' : '▼')
			]),
			row.menuOpen ? E('div', { 'class': 'oc-combo-menu' }, items) : ''
		]);

		return [
			E('div', { 'class': 'oc-switch-cell' }, [
				E('input', {
					'type': 'checkbox',
					'checked': row.enable ? 'checked' : null,
					'change': function(ev) { row.enable = ev.target.checked; }
				})
			]),
			E('div', { 'class': 'oc-switch-cell' }, [ row.name ]),
			E('div', { 'class': 'oc-switch-cell' }, [ combo ]),
			E('div', { 'class': 'oc-switch-cell' }, [
				E('input', {
					'class': 'cbi-input-text',
					'placeholder': '443',
					'value': row.port || '',
					'change': function(ev) { row.port = (ev.target.value || '').trim(); }
				})
			]),
			E('div', { 'class': 'oc-switch-cell' }, [
				E('input', {
					'class': 'cbi-input-text',
					'placeholder': _('无'),
					'value': row.usergroup || '',
					'change': function(ev) { row.usergroup = (ev.target.value || '').trim(); }
				})
			]),
			E('div', { 'class': 'oc-switch-cell oc-switch-actions' }, [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-remove',
					'click': ui.createHandlerFn(self, 'deleteSwitchRow', row)
				}, _('删除'))
			])
		];
	},

	addSwitchRow: function(select) {
		var name = select && select.value;
		if (!name)
			return;

		for (var i = 0; i < this.switchRows.length; i++) {
			if (this.switchRows[i].name === name) {
				this.switchRows[i].deleted = false;
				this.renderSwitchRows();
				return;
			}
		}

		var selected = currentServer(name);
		var extras = rowExtras(null, name);

		this.switchRows.push({
			name: name,
			enable: false,
			servernames: selected ? [ selected ] : [],
			selected: selected,
			port: extras.port,
			usergroup: extras.usergroup,
			menuOpen: false,
			deleted: false
		});
		sortSwitchRows(this.switchRows);
		this.renderSwitchRows();
	},

	selectSwitchServer: function(row, servername) {
		row.selected = servername;
		row.menuOpen = false;
		this.renderSwitchRows();
	},

	addSwitchServer: function(row, input) {
		var servername = (input.value || '').trim();
		if (!servername)
			return;

		if (row.servernames.indexOf(servername) === -1)
			row.servernames.push(servername);

		row.selected = servername;
		row.menuOpen = true;
		input.value = '';
		this.renderSwitchRows();
	},

	removeSwitchServer: function(row, servername) {
		var index = row.servernames.indexOf(servername);
		if (index === -1)
			return;

		row.servernames.splice(index, 1);
		if (row.selected === servername)
			row.selected = row.servernames[0] || '';

		this.renderSwitchRows();
	},

	deleteSwitchRow: function(row) {
		row.deleted = true;
		this.renderSwitchRows();
	},

	writeSwitchConfig: function() {
		var self = this;
		var current = {};

		this.switchRows.forEach(function(row) {
			if (row.deleted) {
				if (self.switchOriginal[row.name])
					uci.remove('openconnect-ui', row.name);
				return;
			}

			current[row.name] = true;
			if (!uci.get('openconnect-ui', row.name))
				uci.add('openconnect-ui', 'vpn', row.name);

			uci.set('openconnect-ui', row.name, 'enable', row.enable ? '1' : '0');
			uci.set('openconnect-ui', row.name, 'servernames', row.servernames);
			uci.set('openconnect-ui', row.name, 'port', row.port || '');
			uci.set('openconnect-ui', row.name, 'usergroup', row.usergroup || '');

			if (row.selected)
				uci.set('openconnect-ui', row.name, 'servername_selected', row.selected);
			else
				uci.unset('openconnect-ui', row.name, 'servername_selected');
		});

		Object.keys(this.switchOriginal).forEach(function(name) {
			if (!current[name] && uci.get('openconnect-ui', name))
				uci.remove('openconnect-ui', name);
		});

		return uci.save();
	},

	handleSwitchSave: function() {
		return this.writeSwitchConfig();
	},

	handleSwitchSaveApply: function() {
		return this.writeSwitchConfig()
			.then(function() { return ui.changes.apply(); })
			.then(function() { return fs.exec(SWITCH_INIT, [ 'reload' ]); })
			.then(function() { window.location.reload(); })
			.catch(function(e) {
				ui.addNotification(null, E('p', {}, _('保存并应用失败：%s').format(e.message || e)), 'error');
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

		/* 服务器切换卡片 */
		this.readSwitchRows();
		this.switchBody = E('div', { 'style': 'display:contents' });
		this.switchOutside = this.closeSwitchMenus.bind(this);
		document.addEventListener('click', this.switchOutside);

		var ifaceSelect = E('select', { 'class': 'cbi-input-select' });
		var switchNames = {};
		this.switchRows.forEach(function(row) { switchNames[row.name] = true; });
		uci.sections('network', 'interface').forEach(function(section) {
			if (section.proto !== 'openconnect' || switchNames[section['.name']])
				return;
			ifaceSelect.appendChild(E('option', { 'value': section['.name'] }, section['.name']));
		});

		var switchCard = E('div', { 'class': 'cbi-map', 'style': 'margin-bottom:1em' }, [
			E('style', [
				'.oc-sw-grid{display:grid;grid-template-columns:70px 130px minmax(220px,1fr) 68px 110px 80px;column-gap:12px;row-gap:8px;align-items:center}',
				'.oc-sw-head{font-weight:bold;border-bottom:1px solid var(--border-color-low,#ddd);padding-bottom:4px}',
				'.oc-sw-actions{text-align:right}',
				'.oc-combo{position:relative;min-width:0}',
				'.oc-combo-toggle{width:100%;text-align:left;display:flex;justify-content:space-between;align-items:center}',
				'.oc-combo-menu{position:absolute;z-index:20;left:0;right:0;margin-top:2px;background:var(--background-color-high,#fff);border:1px solid var(--border-color-medium,#ccc);box-shadow:0 2px 8px rgba(0,0,0,.16)}',
				'.oc-combo-item{display:flex;align-items:center;gap:4px;padding:4px}',
				'.oc-combo-item:hover{background:var(--background-color-medium,#f3f3f3)}',
				'.oc-combo-label{min-width:0;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-align:left}',
				'.oc-combo-remove{min-width:2.4em}',
				'.oc-combo-add{display:flex;gap:4px;padding:4px;border-top:1px solid var(--border-color-low,#ddd)}',
				'.oc-combo-add .cbi-input-text{min-width:0;flex:1}',
				'@media(max-width:700px){.oc-sw-grid{grid-template-columns:44px 80px minmax(140px,1fr) 56px 84px 56px;column-gap:6px}}'
			].join('\n')),
			E('h3', {}, _('服务器切换')),
			E('div', { 'class': 'cbi-section-descr' },
				_('为每个接口维护服务器列表、端口与用户组；这些附加属性存在 /etc/config/openconnect-ui。保存并应用只写 network 的 uri（scheme://host[:port]）与 usergroup，URL 或用户组变化时才重连。')),
			E('div', { 'class': 'oc-sw-grid' }, [
				E('div', { 'class': 'oc-sw-head' }, _('启用')),
				E('div', { 'class': 'oc-sw-head' }, _('接口')),
				E('div', { 'class': 'oc-sw-head' }, _('当前服务器')),
				E('div', { 'class': 'oc-sw-head' }, _('端口')),
				E('div', { 'class': 'oc-sw-head' }, _('用户组')),
				E('div', { 'class': 'oc-sw-head oc-sw-actions' }, ''),
				this.switchBody
			]),
			E('div', { 'style': 'display:flex;gap:6px;align-items:center;margin:8px 0' }, [
				ifaceSelect,
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-add',
					'click': ui.createHandlerFn(this, 'addSwitchRow', ifaceSelect)
				}, _('添加接口'))
			]),
			E('div', { 'style': 'display:flex;gap:6px' }, [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'click': ui.createHandlerFn(this, 'handleSwitchSave')
				}, _('仅保存')),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-apply',
					'click': ui.createHandlerFn(this, 'handleSwitchSaveApply')
				}, _('保存并应用'))
			])
		]);
		this.renderSwitchRows();

		var map = new form.Map('network', _('OpenConnect VPN 接口'),
			_('每个 proto=openconnect 的接口都是一条独立的客户端连接（各自的 openconnect 进程与遥测）。ZXSEC 硬件记录层在协商出 DTLS1.2 / CSTP TLS1.2+ AES-GCM 时自动接管，无需额外开关。'));

		var s = map.section(form.GridSection, 'interface', _('VPN 接口'),
			_('第一列的 Name 就是 network 里的接口名（如 vpn0、op-sg），新增时先填名字；服务器切换、证书、日志和遥测都用这个名字定位接口。'));
		/*
		 * 不能设成匿名 section：LuCI 的 GridSection 只对命名 section 渲染 Name 列，
		 * 匿名时表格里看不到 network 的接口名（vpn0 / op-sg 之类），新增时也没法
		 * 指定名字，只能由 UCI 自动编号。接口名是遥测、证书、日志和服务器切换
		 * 共用的标识，必须显式可见、可填。
		 */
		s.anonymous = false;
		s.addremove = true;
		s.modaltitle = _('OpenConnect 接口');
		s.filter = function(section_id) {
			return uci.get('network', section_id, 'proto') == 'openconnect';
		};

		s.tab('general', _('基本设置'));
		s.tab('advanced', _('高级设置'));

		s.taboption('general', form.Flag, 'auto', _('开机自动连接'));
		var o = s.taboption('general', form.Value, 'uri', _('服务器地址'), _('完整 URL（https://host:443/path）；旧配置的 server 字段仍兼容。端口与用户组会同步到 openconnect-ui'));
		o.rmempty = false;
		o.load = function(section_id) {
			return uci.get('network', section_id, 'uri') || uci.get('network', section_id, 'server') || '';
		};
		o.write = function(section_id, value) {
			var parsed = parseUri(value);

			syncOwnExtras(section_id, value);
			uci.set('network', section_id, 'uri', parsed ? buildUri(parsed) : value);
			return Promise.resolve();
		};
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
		var o = s.taboption('advanced', form.Value, 'usergroup', _('用户组'), _('存 openconnect-ui，同时写 network.usergroup 交给 --usergroup'));
		o.load = function(section_id) {
			return uci.get('openconnect-ui', section_id, 'usergroup') || '';
		};
		o.write = function(section_id, value) {
			writeGroup(section_id, value || '');
			return Promise.resolve();
		};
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
			switchCard,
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
	},

	remove: function() {
		if (this.switchOutside)
			document.removeEventListener('click', this.switchOutside);
	}
});
