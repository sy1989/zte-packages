'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require fs';
'require ui';

var callIfStatus = rpc.declare({
	object: 'network.interface.tr069_wan',
	method: 'status',
	expect: {}
});

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: [ 'name' ],
	expect: { '': {} }
});

var callRcInit = rpc.declare({
	object: 'rc',
	method: 'init',
	params: [ 'name', 'action' ]
});

var PROBE_CMD = '/usr/sbin/zte-tr069-ctl';

function callProbe() {
	return fs.exec(PROBE_CMD, [ 'probe' ]).then(function(res) {
		var raw = (res && typeof res.stdout === 'string') ? res.stdout.trim() : '';
		return raw ? JSON.parse(raw) : {};
	});
}

function serviceRunning(svc) {
	if (!svc || !svc.instances)
		return false;
	for (var k in svc.instances)
		if (svc.instances[k].running)
			return true;
	return false;
}

function hostFromUrl(url) {
	if (!url)
		return '';
	var s = String(url).replace(/^[a-zA-Z]+:\/\//, '').replace(/^[^@]*@/, '');
	return s.split(/[:/]/)[0] || '';
}

function btn(label, primary, click) {
	return E('button', {
		'class': primary ? 'btn primary' : 'btn',
		'type': 'button',
		'style': 'margin:4px 6px 4px 0;',
		'click': click
	}, label);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('tr069'),
			uci.load('easycwmp'),
			callIfStatus().catch(function() { return {}; }),
			callServiceList('easycwmpd').catch(function() { return {}; }),
			callProbe().catch(function() { return {}; })
		]);
	},

	handleApply: function() {
		return callRcInit('zte-tr069', 'restart').then(function() {
			ui.addNotification(null, E('p', {}, _('已应用 TR069 通道配置，1.5 秒后刷新…')), 'info');
			window.setTimeout(function() { location.reload(); }, 1500);
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, _('应用失败：%s').format(err)), 'danger');
		});
	},

	buildProbeCard: function(p, container, map) {
		var self = this;
		var lease = p.lease || {};
		var sug = p.suggest || {};
		var vlans = Array.isArray(p.olt_vlans) ? p.olt_vlans : [];
		var presets = (p.presets && Array.isArray(p.presets.presets)) ? p.presets.presets : [];
		var rows = [];

		function kv(label, value) {
			return E('tr', {}, [
				E('td', { 'style': 'padding:3px 12px 3px 0;color:var(--text-color-secondary);white-space:nowrap;' }, label),
				E('td', { 'style': 'padding:3px 0;word-break:break-all;' }, value || '-')
			]);
		}

		rows.push(kv(_('PON 物理口'), p.pon_dev));
		rows.push(kv(_('PON 出厂 MAC'), p.factory_mac));
		rows.push(kv(_('OLT 下发 VLAN'),
			vlans.length ? E('span', {}, [
				vlans.join(', '),
				' ',
				E('span', { 'style': 'color:var(--text-color-secondary);' }, _('（点击右侧按钮可直接选用）'))
			]) : _('未获取到（需 OLT 在线且 zte-ponctl datapath 有数据）')));
		rows.push(kv(_('现有 IPTV VLAN'), p.iptv_vlan));
		rows.push(kv(_('当前 TR069 租约'),
			lease.ip ? _('IP %s / 网关 %s / DNS %s').format(lease.ip, lease.gateway || '-', lease.dns || '-') : _('未获取租约')));
		rows.push(kv(_('DHCP Option 43'),
			lease.acs_url ? E('a', { 'href': lease.acs_url, 'target': '_blank' }, lease.acs_url) :
			(lease.opt43_text || _('未下发'))));
		rows.push(kv(_('当前 ACS'), p.current_acs_url || p.current_acs_domain || _('未配置')));
		var crPort = p.current_cwmp_port || '58000';
		if (p.acs_suggest_port && p.acs_suggest_port !== crPort)
			crPort = E('span', {}, [ crPort, ' ', E('em', { 'style': 'color:var(--status-info);font-style:normal;' },
				_('（ACS 建议 %s）').format(p.acs_suggest_port)) ]);
		rows.push(kv(_('Connection Request 端口'), crPort));

		// ACS downlink commands captured by the easycwmp wrapper. Only displayed:
		// easycwmpd runs as UID 3000 and cannot write UCI, so nothing is auto-applied.
		var downlink = Array.isArray(p.acs_downlink) ? p.acs_downlink.filter(function(c) {
			return c && /^(set|add|delete|download|upload|factory_reset|reboot)$/.test(c.command || '');
		}).slice(-20).reverse() : [];
		var dlRows = downlink.map(function(c) {
			var detail = c.parameter ?
				(c.parameter + (c.argument ? ' = ' + c.argument : '')) : (c.argument || '-');
			return E('tr', {}, [
				E('td', { 'style': 'padding:3px 12px 3px 0;white-space:nowrap;color:var(--text-color-secondary);' }, c.command),
				E('td', { 'style': 'padding:3px 0;word-break:break-all;' }, detail)
			]);
		});

		var vlanBtns = vlans.map(function(v) {
			return btn(_('选用 VLAN %s').format(v), false, function() {
				uci.set('tr069', 'main', 'vlan_id', String(v));
				uci.save().then(function() {
					ui.addNotification(null, E('p', {}, _('已设 TR069 VLAN 为 %s，点“保存并应用”生效。').format(v)), 'info');
					location.reload();
				});
			});
		});

		var adopt = function() {
			var mac = sug.macaddr || p.factory_mac || '';
			var acsUrl = lease.acs_url || sug.acs_url_from_dhcp || '';
			var acsDomain = sug.acs_domain || hostFromUrl(acsUrl);
			var changed = [];
			if (sug.vlan_id)
				changed.push('VLAN ' + sug.vlan_id);
			if (mac)
				changed.push('MAC ' + mac);
			if (acsDomain)
				changed.push('ACS ' + acsDomain);

			ui.showModal(_('一键套用探测配置'), [
				E('p', {}, _('将套用以下探测结果并立即应用 TR069 通道：')),
				E('p', { 'style': 'font-weight:bold;' }, changed.length ? changed.join(' / ') : _('无可套用的新配置')),
				E('p', { 'class': 'spacer' }, _('ACS 账号与密码无法从 OLT/DHCP 获取，请在 EasyCwmp 页面另行填写。应用会重载网络，可能导致短暂断连。')),
				E('div', { 'class': 'right' }, [
					btn(_('取消'), false, function() { ui.hideModal(); }),
					btn(_('套用并应用'), true, function() {
						ui.hideModal();
						// Save form edits first, then overlay discovered values so
						// stale form fields cannot overwrite the adopted settings.
						map.save().then(function() {
							if (sug.vlan_id)
								uci.set('tr069', 'main', 'vlan_id', String(sug.vlan_id));
							if (mac)
								uci.set('tr069', 'main', 'macaddr', mac);
							uci.set('tr069', 'main', 'enabled', '1');
							if (acsDomain)
								uci.set('tr069', 'main', 'acs_domain', acsDomain);
							if (acsUrl)
								uci.set('easycwmp', '@acs[0]', 'url', acsUrl);
							return uci.save();
						}).then(function() {
							return self.handleApply();
						}).catch(function(err) {
							ui.addNotification(null, E('p', {}, _('套用失败：%s').format(err)), 'danger');
						});
					})
				])
			]);
		};

		// ISP/province presets from ZTE G7615 stock configurations, including
		// factory-default ACS and Connection Request credentials.
		var findPreset = function(id) {
			for (var i = 0; i < presets.length; i++)
				if (presets[i].id === id)
					return presets[i];
			return null;
		};

		var presetSelect = E('select', {
			'class': 'cbi-input-select',
			'style': 'max-width:420px;margin:0 6px 6px 0;'
		}, [ E('option', { 'value': '' }, _('选择运营商 / 省份预设…')) ].concat(presets.map(function(e) {
			return E('option', { 'value': e.id },
				e.isp + ' · ' + e.province + ' (VLAN ' + e.vlan_id +
				', ACS ' + (e.acs_username || '-') + '/' + (e.acs_password || '-') + ')');
		})));

		var applyPreset = function() {
			var e = findPreset(presetSelect.value);
			if (!e) {
				ui.addNotification(null, E('p', {}, _('请先选择一个运营商 / 省份预设')), 'warning');
				return;
			}
			ui.showModal(_('套用运营商 / 省份预设'), [
				E('p', {}, _('将套用以下原厂预设并立即应用 TR069 通道：')),
				E('p', { 'style': 'font-weight:bold;word-break:break-all;' },
					e.isp + ' · ' + e.province + ' / VLAN ' + e.vlan_id + ' / ' + (e.acs_url || '-')),
				E('p', { 'style': 'word-break:break-all;' },
					_('ACS 认证：%s / %s；Connection Request 认证：%s / %s').format(
						e.acs_username || '-', e.acs_password || '-',
						e.cr_username || '-', e.cr_password || '-')),
				E('p', { 'class': 'spacer' },
					_('以上为原厂默认凭据，运营商注册后可能改写；套用时一并写入 EasyCwmp。Connection Request 端口默认 58000。' +
					  '同时会把私有参数切换为「%s」推荐模板（仅启用该运营商适用、有实时数据源的非敏感字段，并覆盖当前私有参数勾选）。' +
					  '应用会重载网络，可能导致短暂断连。').format(e.isp || _('当前运营商'))),
				E('div', { 'class': 'right' }, [
					btn(_('取消'), false, function() { ui.hideModal(); }),
					btn(_('套用并应用'), true, function() {
						ui.hideModal();
						map.save().then(function() {
							uci.set('tr069', 'main', 'vlan_id', String(e.vlan_id));
							uci.set('tr069', 'main', 'enabled', '1');
							uci.set('tr069', 'main', 'isp_code', e.isp_code || '');
							self.setVendorTemplateUci(p, e.isp_code || '');
							// Empty acs_domain for IP-literal ACS: the hook must not nslookup an IP
							uci.set('tr069', 'main', 'acs_domain', e.acs_domain || '');
							if (e.acs_url)
								uci.set('easycwmp', '@acs[0]', 'url', e.acs_url);
							// ACS-side HTTP auth and the ACS->CPE Connection Request auth
							if (e.acs_username)
								uci.set('easycwmp', '@acs[0]', 'username', e.acs_username);
							if (e.acs_password)
								uci.set('easycwmp', '@acs[0]', 'password', e.acs_password);
							if (e.cr_username)
								uci.set('easycwmp', '@local[0]', 'username', e.cr_username);
							if (e.cr_password)
								uci.set('easycwmp', '@local[0]', 'password', e.cr_password);
							return uci.save();
						}).then(function() {
							return self.handleApply();
						}).catch(function(err) {
							ui.addNotification(null, E('p', {}, _('套用预设失败：%s').format(err)), 'danger');
						});
					})
				])
			]);
		};

		return E('fieldset', { 'class': 'cbi-section' }, [
			E('legend', {}, _('配置探测与一键套用')),
			E('div', { 'style': 'padding:4px 10px;' }, [
				E('div', { 'style': 'color:var(--text-color-secondary);margin-bottom:8px;' },
					_('从 ZWRT 的 PON 接口、OLT 数据面及 TR069 DHCP 租约中读取可用参数；不会修改系统，点按钮后才套用。')),
				E('table', { 'style': 'width:100%;border-collapse:collapse;margin-bottom:8px;' }, rows),
				E('div', { 'style': 'margin:8px 0 6px;color:var(--text-color-secondary);' },
					_('ACS 下发记录（仅保存展示，不自动生效；显示最近 20 条）')),
				E('table', { 'style': 'width:100%;border-collapse:collapse;margin-bottom:8px;' },
					dlRows.length ? dlRows : [E('tr', {}, [
						E('td', { 'style': 'padding:3px 0;color:var(--text-color-secondary);' },
							_('暂无 ACS 下发参数'))
					])]),
				E('div', { 'style': 'margin:8px 0 6px;color:var(--text-color-secondary);' },
					_('运营商 / 省份预设（源自中兴原厂默认配置，含 ACS 与 Connection Request 默认账号密码）')),
				E('div', { 'style': 'margin-bottom:8px;' }, [
					presetSelect,
					btn(_('套用预设'), false, applyPreset)
				]),
				E('div', {}, [
					btn(_('刷新探测'), false, function() {
						callProbe().then(function(np) {
							var fresh = self.buildProbeCard(np, container, map);
							container.replaceChild(fresh, container.firstChild);
						}).catch(function(err) {
							ui.addNotification(null, E('p', {}, _('探测失败：%s').format(err)), 'danger');
						});
					}),
					btn(_('一键套用探测配置'), true, adopt)
				].concat(vlanBtns))
			])
		]);
	},

	// Apply an operator's private-parameter template into the UCI diff.
	// Only live-sourced, non-secret rows recommended for that operator are
	// enabled for sending; rows belonging to other operators are disabled
	// (send=0, recv=0) while keeping their manually entered values.
	// Caller is responsible for uci.save().
	setVendorTemplateUci: function(p, ispCode) {
		var catalog = (p.vendor_catalog && Array.isArray(p.vendor_catalog.params)) ? p.vendor_catalog.params : [];
		var current = {};
		var keep = {};
		(p.vendor_params || []).forEach(function(e) { current[e.path] = e; });

		catalog.forEach(function(param) {
			var isp = param.isp || 'all';
			var match = !ispCode || isp === 'all' || isp === ispCode;
			var rec = match && param.recommended === 1 && param.live === 1 &&
				!!param.source && param.source !== 'acs.password';
			var cur = current[param.path] || {};
			var sec = 'vendor_' + param.id;
			var mode = rec ? 'live' : ((cur.mode === 'live' && param.live === 1) ? 'live' : 'manual');
			if (!rec && !match) {
				// Never register a foreign-operator row: drop its section.
				return;
			}
			if (rec || cur.send === '1' || cur.recv === '1' || cur.value || mode === 'live') {
				uci.set('tr069', sec, 'vendor_param');
				uci.set('tr069', sec, 'path', param.path);
				uci.set('tr069', sec, 'type', param.type || 'xsd:string');
				uci.set('tr069', sec, 'isp', isp);
				uci.set('tr069', sec, 'value', cur.value || '');
				uci.set('tr069', sec, 'send', rec ? '1' : '0');
				uci.set('tr069', sec, 'recv', '0');
				uci.set('tr069', sec, 'mode', mode);
				uci.set('tr069', sec, 'source', mode === 'live' ? (param.source || '') : '');
				keep[sec] = true;
			}
		});
		(p.vendor_params || []).forEach(function(e) {
			if (!keep[e.section])
				uci.delete('tr069', e.section);
		});
	},

	buildVendorCard: function(p, container, map) {
		var self = this;
		var catalog = (p.vendor_catalog && Array.isArray(p.vendor_catalog.params)) ? p.vendor_catalog.params : [];
		var vendors = (p.vendor_catalog && p.vendor_catalog.vendors) ? p.vendor_catalog.vendors : {};
		var ispProfiles = (p.vendor_catalog && p.vendor_catalog.isp_profiles) ? p.vendor_catalog.isp_profiles : {};
		var ispLabel = function(code) { return ispProfiles[code || 'all'] || code || _('全部运营商'); };
		var current = {};
		(p.vendor_params || []).forEach(function(e) { current[e.path] = e; });

		var sendBox = {}, recvBox = {}, valInput = {}, modeBox = {}, liveCell = {}, rowMap = {};
		var rows = [];

		function mkCheck(checked) {
			return E('input', { 'type': 'checkbox', 'checked': checked ? true : null,
				'style': 'width:auto;margin:0;' });
		}

		function applyMode(id) {
			var live = modeBox[id].value === 'live';
			recvBox[id].disabled = live;
			if (live)
				recvBox[id].checked = false;
			valInput[id].disabled = live;
			valInput[id].title = live ? _('实时模式下此项仅作数据源不可用时的回退值') : '';
		}

		catalog.forEach(function(param) {
			var cur = current[param.path] || {};
			var isLive = param.live === 1 && !!param.source;
			var mode = (cur.mode === 'live' && isLive) ? 'live' : 'manual';
			var send = mkCheck(cur.send === '1');
			var recv = mkCheck((cur.recv === '1') && mode !== 'live');
			var val = E('input', {
				'type': 'text', 'class': 'cbi-input-text', 'value': cur.value || '',
				'style': 'width:100%;min-width:120px;', 'placeholder': _('手动/回退值')
			});
			var modeSel = E('select', {
				'class': 'cbi-input-select', 'style': 'width:auto;margin:0;min-width:76px;'
			}, isLive ? [
				E('option', { 'value': 'manual' }, _('手动')),
				E('option', { 'value': 'live' }, _('实时'))
			] : [
				E('option', { 'value': 'manual', 'disabled': true }, _('仅手动'))
			]);
			modeSel.value = mode;
			var liveLabel = E('span', {
				'style': 'color:var(--text-color-secondary);word-break:break-all;'
			}, cur.live_value || (isLive ? _('(暂无)') : '-'));

			sendBox[param.id] = send;
			recvBox[param.id] = recv;
			valInput[param.id] = val;
			modeBox[param.id] = modeSel;
			liveCell[param.id] = liveLabel;

			modeSel.addEventListener('change', function() { applyMode(param.id); });
			applyMode(param.id);

			var tr = E('tr', { 'data-vendor': param.vendor, 'data-isp': param.isp || 'all' }, [
				E('td', { 'style': 'padding:3px 8px;text-align:center;white-space:nowrap;' }, [
					send, E('label', {}, _('发送'))
				]),
				E('td', { 'style': 'padding:3px 8px;text-align:center;white-space:nowrap;' }, [
					recv, E('label', {}, _('接收'))
				]),
				E('td', { 'style': 'padding:3px 8px;white-space:nowrap;' }, modeSel),
				E('td', { 'style': 'padding:3px 8px;white-space:nowrap;color:var(--text-color-secondary);' }, ispLabel(param.isp)),
				E('td', { 'style': 'padding:3px 8px;word-break:break-all;' }, param.path),
				E('td', { 'style': 'padding:3px 8px;white-space:nowrap;color:var(--text-color-secondary);' }, param.type || 'xsd:string'),
				E('td', { 'style': 'padding:3px 8px;' }, val),
				E('td', { 'style': 'padding:3px 8px;max-width:180px;' }, liveLabel),
				E('td', { 'style': 'padding:3px 8px;color:var(--text-color-secondary);' }, param.desc || '')
			]);
			rowMap[param.id] = tr;
			rows.push(tr);
		});

		if (!rows.length)
			rows.push(E('tr', {}, [ E('td', { 'colspan': '9', 'style': 'padding:6px 0;color:var(--text-color-secondary);' },
				_('未找到私有参数目录（/usr/share/zte-tr069/vendor-params.json 缺失）')) ]));

		var vendorKeys = Object.keys(vendors);
		var vendorOptions = [];
		if (vendorKeys.length > 1)
			vendorOptions.push(E('option', { 'value': '' }, _('全部厂商')));
		vendorKeys.forEach(function(code) {
			vendorOptions.push(E('option', { 'value': code }, vendors[code] || code));
		});
		var vendorFilter = E('select', { 'class': 'cbi-input-select', 'style': 'max-width:200px;margin:0 6px 6px 0;' }, vendorOptions);
		var ispOptions = [ E('option', { 'value': '' }, _('全部运营商')) ];
		if (p.current_isp)
			ispOptions.push(E('option', { 'value': p.current_isp },
				_('当前运营商：%s').format(ispLabel(p.current_isp))));
		[ 'telecom', 'mobile', 'unicom' ].forEach(function(code) {
			ispOptions.push(E('option', { 'value': code }, ispLabel(code)));
		});
		var ispFilter = E('select', { 'class': 'cbi-input-select', 'style': 'max-width:200px;margin:0 6px 6px 0;' }, ispOptions);

		function applyFilters() {
			Object.keys(rowMap).forEach(function(id) {
				var tr = rowMap[id];
				var okVendor = !vendorFilter.value || tr.getAttribute('data-vendor') === vendorFilter.value;
				var rowIsp = tr.getAttribute('data-isp') || 'all';
				var okIsp = !ispFilter.value || rowIsp === 'all' || rowIsp === ispFilter.value;
				tr.style.display = (okVendor && okIsp) ? '' : 'none';
			});
		}
		vendorFilter.addEventListener('change', applyFilters);
		ispFilter.addEventListener('change', applyFilters);
		applyFilters();

		function setAll(which, state) {
			catalog.forEach(function(param) {
				var rowIsp = param.isp || 'all';
				if (vendorFilter.value && param.vendor !== vendorFilter.value)
					return;
				if (ispFilter.value && rowIsp !== 'all' && rowIsp !== ispFilter.value)
					return;
				if (which === 'recv' && modeBox[param.id].value === 'live')
					return;
				(which === 'send' ? sendBox : recvBox)[param.id].checked = state;
			});
		}

		function applyOperatorTemplate() {
			var code = ispFilter.value || p.current_isp;
			if (!code) {
				ui.addNotification(null, E('p', {}, _('请先选择运营商，或套用运营商 / 省份预设')), 'warning');
				return;
			}
			ui.showModal(_('套用运营商私有参数模板'), [
				E('p', {}, _('将私有参数切换为「%s」推荐模板：仅启用该运营商适用、有实时数据源的非敏感字段，关闭其他运营商字段，并覆盖当前勾选。').format(ispLabel(code))),
				E('div', { 'class': 'right' }, [
					btn(_('取消'), false, function() { ui.hideModal(); }),
					btn(_('套用模板'), true, function() {
						ui.hideModal();
						uci.set('tr069', 'main', 'isp_code', code);
						self.setVendorTemplateUci(p, code);
						uci.save().then(function() {
							return fs.exec('/usr/sbin/zte-tr069-ctl', [ 'refresh-live' ]).catch(function() {});
						}).then(function() {
							ui.addNotification(null, E('p', {}, _('已套用 %s 私有参数模板，将在下一次 Inform 生效。').format(ispLabel(code))), 'info');
							window.setTimeout(function() { location.reload(); }, 1200);
						}).catch(function(err) {
							ui.addNotification(null, E('p', {}, _('套用失败：%s').format(err)), 'danger');
						});
					})
				])
			]);
		}

		function saveVendor(restart) {
			var sectionIds = {};
			catalog.forEach(function(param) {
				var s = sendBox[param.id].checked ? '1' : '0';
				var mode = modeBox[param.id].value;
				var r = (recvBox[param.id].checked && mode !== 'live') ? '1' : '0';
				var v = valInput[param.id].value || '';
				var sec = 'vendor_' + param.id;
				if (s === '1' || r === '1' || v !== '' || mode === 'live') {
					uci.set('tr069', sec, 'vendor_param');
					uci.set('tr069', sec, 'path', param.path);
					uci.set('tr069', sec, 'type', param.type || 'xsd:string');
					uci.set('tr069', sec, 'value', v);
					uci.set('tr069', sec, 'send', s);
					uci.set('tr069', sec, 'recv', r);
					uci.set('tr069', sec, 'mode', mode);
					uci.set('tr069', sec, 'source', (mode === 'live' && param.source) ? param.source : '');
					uci.set('tr069', sec, 'isp', param.isp || 'all');
					sectionIds[sec] = true;
				}
			});
			// delete stale sections no longer selected / removed from catalog
			(p.vendor_params || []).forEach(function(e) {
				if (!sectionIds[e.section])
					uci.delete('tr069', e.section);
			});
			return uci.save().then(function() {
				return fs.exec('/usr/sbin/zte-tr069-ctl', [ 'refresh-live' ]).catch(function() {});
			}).then(function() {
				if (restart)
					return callRcInit('easycwmpd', 'restart');
			}).then(function() {
				ui.addNotification(null, E('p', {}, _('私有参数选择已保存，将在下一次 Inform 生效。')), 'info');
				window.setTimeout(function() { location.reload(); }, 1200);
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, _('保存失败：%s').format(err)), 'danger');
			});
		}

		function refreshLive() {
			return fs.exec('/usr/sbin/zte-tr069-ctl', [ 'refresh-live' ]).then(function(res) {
				var raw = (res && typeof res.stdout === 'string') ? res.stdout.trim() : '';
				var data = raw ? JSON.parse(raw) : {};
				var byPath = {};
				(data.vendor_params || []).forEach(function(e) { byPath[e.path] = e; });
				catalog.forEach(function(param) {
					var e = byPath[param.path];
					var txt = (e && e.live_value) ? e.live_value : (param.live === 1 ? _('(暂无)') : '-');
					liveCell[param.id].textContent = txt;
				});
				ui.addNotification(null, E('p', {}, _('实时值已刷新。')), 'info');
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, _('刷新失败：%s').format(err)), 'danger');
			});
		}

		var vendorNames = vendorKeys.map(function(code) { return vendors[code] || code; });
		return E('fieldset', { 'class': 'cbi-section' }, [
			E('legend', {}, vendorNames.length
				? _('私有参数（%s，发送 / 接收 / 取值来源）').format(vendorNames.join(' / '))
				: _('厂商私有参数（发送 / 接收 / 取值来源）')),
			E('div', { 'style': 'padding:4px 10px;' }, [
				E('div', { 'style': 'color:var(--text-color-secondary);margin-bottom:8px;line-height:1.5;' },
					_('目录依据烽火 HG5582A 江苏电信（CH_CT / Jiangsu）原厂预配置 FH_HGU_CH_CT_Jiangsu 与 /fhconf/tr.conf 重建，全部为 X_CT-COM_* 参数；' +
					  '如需扩展其他厂商或运营商，在 /usr/share/zte-tr069/vendor-params.json 的 vendors 与 params 中追加即可。' +
					  '勾选“发送”后该参数会随 Inform 上报、ACS 也能读取；勾选“接收”后 ACS 下发的 ' +
					  'SetParameterValues 会被写入“手动/回退值”栏（默认全部关闭）。' +
					  '逐行可选“手动”（上报手填值）或“实时”（由 root 采集器读取系统真实运行数据并缓存，' +
					  'easycwmpd 只读缓存；无实时源或数据暂不可用时会回退到手填值）。' +
					  '实时行禁止 ACS 写入。每条参数标注适用运营商（%s）；当前运营商由 tr069.main.isp_code 决定，' +
					  '套用运营商 / 省份预设时会自动切换为对应的推荐模板，非本运营商字段不会注册到数据模型。' +
					  '当前运营商：%s。').format(
							Object.keys(ispProfiles).map(ispLabel).join(' / '),
							p.current_isp ? ispLabel(p.current_isp) : _('未设置（自定义）'))),
				E('div', { 'style': 'margin-bottom:8px;' }, [
					vendorFilter,
					ispFilter,
					btn(_('套用所选运营商模板'), true, applyOperatorTemplate),
					btn(_('全选发送'), false, function() { setAll('send', true); }),
					btn(_('取消发送'), false, function() { setAll('send', false); }),
					btn(_('全选接收'), false, function() { setAll('recv', true); }),
					btn(_('取消接收'), false, function() { setAll('recv', false); }),
					btn(_('刷新实时值'), false, refreshLive)
				]),
				E('div', { 'style': 'overflow-x:auto;' }, [
					E('table', { 'style': 'width:100%;border-collapse:collapse;' }, [
						E('thead', {}, E('tr', {}, [
							E('th', { 'style': 'padding:4px 8px;text-align:left;' }, _('发送')),
							E('th', { 'style': 'padding:4px 8px;text-align:left;' }, _('接收')),
							E('th', { 'style': 'padding:4px 8px;text-align:left;' }, _('来源')),
							E('th', { 'style': 'padding:4px 8px;text-align:left;' }, _('适用运营商')),
							E('th', { 'style': 'padding:4px 8px;text-align:left;' }, _('参数路径')),
							E('th', { 'style': 'padding:4px 8px;text-align:left;' }, _('类型')),
							E('th', { 'style': 'padding:4px 8px;text-align:left;' }, _('手动 / 回退值')),
							E('th', { 'style': 'padding:4px 8px;text-align:left;' }, _('当前实时值')),
							E('th', { 'style': 'padding:4px 8px;text-align:left;' }, _('说明'))
						])),
						E('tbody', {}, rows)
					])
				]),
				E('div', { 'style': 'margin-top:8px;' }, [
					btn(_('仅保存'), false, function() { saveVendor(false); }),
					btn(_('保存并立即上报'), true, function() { saveVendor(true); })
				])
			])
		]);
	},

	render: function(data) {
		var m, s, o;
		var st = data[2] || {};
		var running = serviceRunning(data[3]);
		var probeData = data[4] || {};
		var self = this;

		m = new form.Map('tr069', _('TR069 管理通道'),
			_('进程级隔离：easycwmpd 以专用 UID 运行，ip rule uidrange 把它发出的' +
			  '所有包强制锁进 TR069 独立路由表，从 VLAN 出去，物理上碰不到主 WAN。' +
			  'ACS 域名由 hook 用 TR069 DNS 解析成 IP 后写回，easycwmpd 零 DNS 查询，' +
			  'dnsmasq 和系统 DNS 完全不受影响。修改后点“保存并应用”会自动重载。'));

		/* ---------- 运行状态 ---------- */
		s = m.section(form.TypedSection, 'tr069', _('运行状态'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.DummyValue, '_status', _('通道状态'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			var up = st.up == true;
			var addr = (st['ipv4-address'] || []).map(function(a) { return a.address; }).join(', ');
			var dns = (st['dns-server'] || []).join(', ');
			var rows = [
				_('接口') + ': ' + (up ? '<b>' + _('已连接') + '</b>' : _('未连接')),
				_('TR069 IP') + ': ' + (addr || '-'),
				_('TR069 DNS') + ': ' + (dns || '-'),
				_('easycwmpd') + ': ' + (running ? '<b>' + _('运行中') + '</b>' : _('未运行'))
			];
			return rows.join('<br>');
		};

		/* ---------- 通道配置 ---------- */
		s = m.section(form.NamedSection, 'main', 'tr069', _('通道配置'));

		o = s.option(form.Flag, 'enabled', _('启用 TR069 通道'));
		o.description = _('开启后创建 VLAN 子接口与独立路由表；关闭会移除相关配置。');

		o = s.option(form.Value, 'wan_dev', _('上游物理接口'));
		o.description = _('承载 TR069 VLAN 的物理网口；auto 自动检测 PON 接口。');
		o.placeholder = 'auto';
		o.datatype = 'string';

		o = s.option(form.Value, 'vlan_id', _('TR069 VLAN ID'));
		o.description = _('电信 TR069 管理 VLAN，各省不同（常见 46）；范围 1-4094。');
		o.datatype = 'range(1,4094)';
		o.default = '46';

		o = s.option(form.Value, 'vlan_prio', _('802.1Q 优先级 (PCP)'));
		o.description = _('留空使用默认值。');
		o.datatype = 'range(0,7)';
		o.optional = true;

		o = s.option(form.Value, 'ip4table', _('独立路由表 ID'));
		o.description = _('必须不同于 IPTV 通道的 108；范围 1-252。');
		o.datatype = 'range(1,252)';
		o.default = '109';

		o = s.option(form.Value, 'metric', _('路由 metric'));
		o.datatype = 'uinteger';
		o.default = '109';

		o = s.option(form.Value, 'macaddr', _('MAC 地址覆盖'));
		o.description = _('设置 TR069 VLAN 子接口的 MAC（即 DHCP 请求的源 MAC），可用于运营商 MAC 绑定；留空继承 PON 物理口 MAC。');
		o.datatype = 'macaddr';
		o.optional = true;

		o = s.option(form.Flag, 'firewall', _('创建独立防火墙区域'));
		o.description = _('input DROP / forward REJECT / output ACCEPT，仅精准放行 TR069 VLAN 来的 Connection Request（ACS 触发 Inform）。');
		o.default = '1';

		/* ---------- ACS 与 DNS ---------- */
		s = m.section(form.NamedSection, 'main', 'tr069', _('ACS 与 DNS'));

		o = s.option(form.Value, 'acs_domain', _('ACS 域名'));
		o.description = _('留空则从 easycwmp 的 ACS URL 自动提取一次。 hook 会用 TR069 通道的 DNS ' +
			'把此域名解析成 IP 写回 ACS URL，easycwmpd 直接用 IP 连接、零 DNS 查询，' +
			'dnsmasq 和系统 DNS 完全不受影响。');
		o.placeholder = _('自动检测');
		o.datatype = 'hostname';
		o.optional = true;

		o = s.option(form.Flag, 'auto_apply', _('自动应用 ACS 下发的 TR069 配置'));
		o.description = _('开启后，ACS 下发的 ManagementServer 参数（ACS 地址/账号密码、周期上报、' +
			'Connection Request 账号密码）以及 Connection Request 端口（X_FH_ConnectionRequestPort 或 ' +
			'ConnectionRequestURL 中的端口）会由受限 helper 自动写入 easycwmp 配置并生效；' +
			'端口变更会自动更新防火墙放行规则并重启 easycwmpd 重新绑定（可能导致短暂断连）。' +
			'其余参数（LAN/WAN/宽带、VLAN 等业务配置）始终只记录展示、不会自动改动。' +
			'默认关闭：关闭时所有下发内容仅保存在 /var/run/zte-tr069/acs_commands.jsonl 供查看。');

		o = s.option(form.Value, 'cwmp_uid', _('进程隔离 UID'));
		o.description = _('easycwmpd 运行的专用 UID（默认 3000，由 easycwmp 包创建）。' +
			'ip rule uidrange 按此 UID 把所有进程流量锁进独立表，这是彻底隔离的关键，不要随意改。');
		o.datatype = 'uinteger';
		o.default = '3000';

		/* ---------- 操作按钮 ---------- */
		s = m.section(form.TypedSection, 'tr069', _('操作'));
		s.anonymous = true;
		o = s.option(form.Button, '_apply', _('应用通道配置'));
		o.inputtitle = _('保存并应用');
		o.inputstyle = 'apply';
		o.onclick = function() {
			return ui.showModal(_('应用 TR069 通道配置'), [
				E('p', {}, _('将写入网络/防火墙配置并重载网络，可能导致短暂断连。确认继续？')),
				E('div', { 'class': 'right' }, [
					E('button', {
						'class': 'btn',
						'click': function(ev) { ui.hideModal(); uci.save(); }
					}, _('仅保存')),
					' ',
					E('button', {
						'class': 'btn primary',
						'click': function(ev) { ui.hideModal(); uci.save().then(function() { return m.save(); }).then(function() { self.handleApply(); }); }
					}, _('保存并重启通道'))
				])
			]);
		};

		return m.render().then(function(mapNode) {
			var probeWrap = E('div');
			probeWrap.appendChild(self.buildProbeCard(probeData, probeWrap, m));
			var vendorWrap = E('div');
			vendorWrap.appendChild(self.buildVendorCard(probeData, vendorWrap, m));
			return E('div', {}, [ probeWrap, vendorWrap, mapNode ]);
		});
	}
});
