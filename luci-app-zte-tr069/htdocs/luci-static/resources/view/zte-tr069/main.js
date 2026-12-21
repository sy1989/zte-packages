'use strict';
'require view';
'require form';
'require uci';
'require rpc';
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

function serviceRunning(svc) {
	if (!svc || !svc.instances)
		return false;
	for (var k in svc.instances)
		if (svc.instances[k].running)
			return true;
	return false;
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('tr069'),
			uci.load('easycwmp'),
			callIfStatus().catch(function() { return {}; }),
			callServiceList('easycwmpd').catch(function() { return {}; })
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

	render: function(data) {
		var m, s, o;
		var st = data[2] || {};
		var running = serviceRunning(data[3]);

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
			'把此域名解析成 IP 并写回 ACS URL，easycwmpd 直接用 IP 连接、零 DNS 查询，' +
			'dnsmasq 和系统 DNS 完全不受影响。');
		o.placeholder = _('自动检测');
		o.datatype = 'hostname';
		o.optional = true;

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

		var self = this;
		return m.render();
	}
});
