'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';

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

function serviceRunning(map) {
	var svc = map ? map.easycwmpd : null;
	if (!svc || !svc.instances)
		return false;

	for (var k in svc.instances) {
		if (svc.instances[k].running)
			return true;
	}

	return false;
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('easycwmp'),
			callServiceList('easycwmpd').catch(function() { return {}; })
		]);
	},

	handleAction: function(action) {
		return callRcInit('easycwmpd', action).then(function() {
			ui.addNotification(null, E('p', {}, _('已执行：%s，1 秒后刷新页面…').format(action)), 'info');
			window.setTimeout(function() { location.reload(); }, 1200);
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, _('操作失败：%s').format(err)), 'danger');
		});
	},

	render: function(data) {
		var self = this;
		var running = serviceRunning(data[1]);
		var m, s, o;

		m = new form.Map('easycwmp', _('EasyCwmp · TR-069 客户端'),
			_('EasyCwmp 让本设备作为 CPE（用户端设备），接受 ACS 自动配置服务器的远程管理：' +
			  '参数下发、固件升级、故障诊断等。修改后请点击页面底部的“保存并应用”。'));

		/* ---------- 基本设置 ---------- */
		s = m.section(form.TypedSection, 'local', _('基本设置'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'enable', _('启用服务'),
			_('关闭后 easycwmpd 不会启动，已配置的参数会保留。'));
		o.rmempty = false;

		o = s.option(form.Value, 'interface', _('上报使用的接口'),
			_('ACS 连接与设备上报所用的网络接口，一般填写 br-lan 或 wan。'));
		o.placeholder = 'br-lan';
		o.rmempty = true;

		o = s.option(form.Value, 'port', _('本地监听端口'),
			_('ACS Connection Request 触发端口，默认 58000（对齐中兴原厂固件）。'));
		o.datatype = 'port';
		o.placeholder = '58000';

		o = s.option(form.ListValue, 'authentication', _('认证方式'));
		o.value('Digest', 'Digest');
		o.value('Basic', 'Basic');

		o = s.option(form.ListValue, 'logging_level', _('日志级别'));
		o.value('0', _('0 - 严重'));
		o.value('1', _('1 - 警告'));
		o.value('2', _('2 - 通知'));
		o.value('3', _('3 - 信息'));
		o.value('4', _('4 - 调试'));

		/* ---------- ACS 服务器 ---------- */
		s = m.section(form.TypedSection, 'acs', _('ACS 服务器'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Value, 'url', _('ACS 地址'),
			_('例如 http://acs.example.com:8080/openacs/acs 或 https://acs.example.com:8443/acs'));
		o.datatype = 'url';
		o.placeholder = 'http://acs.example.com:8080/openacs/acs';
		o.rmempty = false;

		o = s.option(form.Value, 'username', _('ACS 用户名'));
		o.rmempty = true;

		o = s.option(form.Value, 'password', _('ACS 密码'));
		o.password = true;
		o.rmempty = true;

		o = s.option(form.Value, 'parameter_key', _('ParameterKey'));
		o.rmempty = true;

		o = s.option(form.Flag, 'periodic_enable', _('启用周期上报'),
			_('按固定间隔向 ACS 发送 Inform 心跳。'));
		o.rmempty = false;

		o = s.option(form.Value, 'periodic_interval', _('周期（秒）'));
		o.datatype = 'uinteger';
		o.placeholder = '3600';
		o.depends('periodic_enable', '1');

		/* ---------- 设备信息 ---------- */
		s = m.section(form.TypedSection, 'device', _('设备信息（上报给 ACS）'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Value, 'manufacturer', _('厂商'));
		o.rmempty = false;

		o = s.option(form.Value, 'oui', _('OUI'));
		o.placeholder = 'FFFFFF';

		o = s.option(form.Value, 'product_class', _('产品型号'));
		o.rmempty = false;

		o = s.option(form.Value, 'serial_number', _('序列号'));
		o.rmempty = false;

		o = s.option(form.Value, 'hardware_version', _('硬件版本'));

		o = s.option(form.Value, 'software_version', _('软件版本'));

		/* ---------- 运行状态与操作 ---------- */
		s = m.section(form.NamedSection, 'ctl', 'ctl', _('运行状态与操作'));
		s.anonymous = true;

		o = s.option(form.DummyValue, '_status', _('服务状态'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return E('span', {
				style: 'font-weight:bold;color:%s'.format(running ? '#2e7d32' : '#c62828')
			}, running ? _('运行中') : _('已停止'));
		};

		o = s.option(form.DummyValue, '_process', _('进程'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return E('code', {}, '/usr/sbin/easycwmpd' + (running ? ' -f --boot' : ''));
		};

		o = s.option(form.DummyValue, '_actions', _('服务操作'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			function btn(label, action, cls) {
				return E('button', {
					'class': 'cbi-button ' + (cls || 'cbi-button-action'),
					'style': 'margin-right:8px',
					'click': function(ev) {
						ev.preventDefault();
						self.handleAction(action);
					}
				}, label);
			}

			return E('div', {}, [
				btn(_('启动'), 'start', 'cbi-button-apply'),
				btn(_('停止'), 'stop', 'cbi-button-reset'),
				btn(_('重启并发送 Inform'), 'restart', 'cbi-button-action'),
				E('button', {
					'class': 'cbi-button',
					'click': function(ev) {
						ev.preventDefault();
						self.handleAction('reload');
					}
				}, _('重新加载配置'))
			]);
		};

		o = s.option(form.DummyValue, '_hint', '');
		o.rawhtml = true;
		o.cfgvalue = function() {
			return E('p', {
				'style': 'color:#666;margin:0'
			}, _('提示：本地查看数据模型可执行 easycwmp get value；查看日志可执行 logread | grep easycwmp。'));
		};

		return m.render();
	}
});
