'use strict';
'require rpc';
'require form';
'require network';
'require validation';

/*
 * netifd proto 'openconnect' 的 LuCI 注册，与 openconnect/files/openconnect.sh
 * 的 proto_config_add_* 一一对应。自包含在本 app 内，不依赖 luci-proto-openconnect。
 */

const callGetCertificates = rpc.declare({
	object: 'luci.openconnect',
	method: 'getCertificates',
	params: [ 'interface' ],
	expect: { '': {} }
});

const callSetCertificates = rpc.declare({
	object: 'luci.openconnect',
	method: 'setCertificates',
	params: [ 'interface', 'user_certificate', 'user_privatekey', 'ca_certificate' ],
	expect: { '': {} }
});

network.registerPatternVirtual(/^vpn-.+$/);

function sanitizeCert(s) {
	if (typeof(s) != 'string')
		return '';

	s = s.trim();

	if (s == '')
		return s;

	s = s.replace(/\r?\n/g, '\n');

	if (!s.match(/\n$/))
		s += '\n';

	return s;
}

function validateCert(priv, section_id, value) {
	if (!value || !value.trim())
		return true;

	const beg = priv ? /^-----BEGIN (RSA )?PRIVATE KEY-----$/ : /^-----BEGIN CERTIFICATE-----$/;
	const end = priv ? /^-----END (RSA )?PRIVATE KEY-----$/ : /^-----END CERTIFICATE-----$/;
	const lines = value.trim().split(/[\r\n]/);
	const base64 = /^(?:[A-Za-z0-9+\/]{4})*(?:[A-Za-z0-9+\/]{2}==|[A-Za-z0-9+\/]{3}=)?$/;
	const errmsg = _('这不是一个有效的 PEM 文件');

	if (!lines[0] || !lines[lines.length - 1] ||
	    !lines[0].match(beg) || !lines[lines.length - 1].match(end))
		return errmsg;

	for (let i = 1; i < lines.length - 1; i++)
		if (!base64.test(lines[i]))
			return errmsg;

	return true;
}

return network.registerProtocol('openconnect', {
	getI18n() {
		return _('OpenConnect (ZXSEC 硬件加速)');
	},

	getIfname() {
		return this._ubus('l3_device') || 'vpn-%s'.format(this.sid);
	},

	getPackageName() {
		return 'openconnect';
	},

	isFloating() {
		return true;
	},

	isVirtual() {
		return true;
	},

	getDevices() {
		return null;
	},

	containsDevice(ifname) {
		return (network.getIfnameOf(ifname) == this.getIfname());
	},

	renderFormOptions(s) {
		let certLoadPromise = null;
		let o;

		o = s.taboption('general', form.ListValue, 'vpn_protocol', _('VPN 协议'));
		o.value('', '自动（服务器探测）');
		o.value('anyconnect', 'OpenConnect / Cisco AnyConnect SSL VPN');
		o.value('nc', 'Juniper Network Connect');
		o.value('gp', 'Palo Alto Networks GlobalProtect');
		o.value('pulse', 'Pulse Connect Secure SSL VPN');
		o.value('f5', 'F5 BIG-IP SSL VPN');
		o.value('fortinet', 'Fortinet SSL VPN');
		o.value('array', 'Array Networks SSL VPN');
		o.optional = true;

		o = s.taboption('general', form.Value, 'uri', _('VPN 服务器'));
		o.placeholder = 'https://example.com:443/usergroup';
		o.validate = function(section_id, value) {
			if (!value || !value.trim())
				return _('请填写服务器地址');
			const m = String(value).match(/^(?:(\w+):\/\/|)(?:\[([0-9a-f:.]{2,45})\]|([^/:]+))(?::([0-9]{1,5}))?(?:\/.*)?$/i);

			if (!m)
				return _('无效的服务器 URL');

			if (m[1] != null) {
				if (!m[1].match(/^(?:https|socks|socks4|socks5)$/i))
					return _('不支持的协议前缀');
			}

			if (m[2] != null) {
				if (!validation.parseIPv6(m[2]))
					return _('无效的 IPv6 地址');
			}

			if (m[3] != null) {
				if (!validation.parseIPv4(m[3])) {
					if (!(m[3].length <= 253 &&
					      (m[3].match(/^[a-zA-Z0-9_]+$/) != null ||
					       (m[3].match(/^[a-zA-Z0-9_][a-zA-Z0-9_\-.]*[a-zA-Z0-9]$/) &&
					        m[3].match(/[^0-9.]/)))))
						return _('无效的主机名或 IPv4 地址');
				}
			}

			if (m[4] != null) {
				const p = +m[4];
				if (p < 1 || p > 65535)
					return _('无效端口');
			}

			return true;
		};

		o = s.taboption('general', form.Value, 'username', _('用户名'));
		o.optional = true;

		o = s.taboption('general', form.Value, 'password', _('密码'));
		o.password = true;
		o.optional = true;

		o = s.taboption('general', form.Value, 'password2', _('第二密码（双因素）'));
		o.password = true;
		o.optional = true;

		o = s.taboption('general', form.Value, 'authgroup', _('认证组（Authgroup）'));
		o.optional = true;

		o = s.taboption('general', form.Value, 'usergroup', _('用户组（URL 路径，%s）').format('https://vpn/usergroup'));
		o.optional = true;

		s.taboption('general', form.Value, 'serverhash',
			_('服务器证书 SHA1 指纹'),
			_('填写后跳过服务器证书校验（--servercert），仅用于自签名服务器'));

		o = s.taboption('general', form.Value, 'proxy', _('代理服务器'));
		o.optional = true;
		o.placeholder = 'http://host:3128';

		/* ---- 证书（存 /etc/openconnect/*-vpn-<接口名>.pem，与 proto 脚本一致） ---- */

		o = s.taboption('certificates', form.TextValue, 'usercert', _('用户证书 (PEM)'));
		o.rows = 10;
		o.monospace = true;
		o.validate = L.bind(validateCert, o, false);
		o.load = function(section_id) {
			certLoadPromise = certLoadPromise || callGetCertificates(section_id);
			return certLoadPromise.then(function(certs) { return certs.user_certificate || '' });
		};
		o.write = function(section_id, value) {
			return callSetCertificates(section_id, sanitizeCert(value), '', '');
		};

		o = s.taboption('certificates', form.TextValue, 'userkey', _('用户私钥 (PEM)'));
		o.rows = 10;
		o.monospace = true;
		o.validate = L.bind(validateCert, o, true);
		o.load = function(section_id) {
			certLoadPromise = certLoadPromise || callGetCertificates(section_id);
			return certLoadPromise.then(function(certs) { return certs.user_privatekey || '' });
		};
		o.write = function(section_id, value) {
			return callSetCertificates(section_id, '', sanitizeCert(value), '');
		};

		o = s.taboption('certificates', form.TextValue, 'ca', _('CA 证书 (PEM)；留空则首次连接后自动保存'));
		o.rows = 10;
		o.monospace = true;
		o.validate = L.bind(validateCert, o, false);
		o.load = function(section_id) {
			certLoadPromise = certLoadPromise || callGetCertificates(section_id);
			return certLoadPromise.then(function(certs) { return certs.ca_certificate || '' });
		};
		o.write = function(section_id, value) {
			return callSetCertificates(section_id, '', '', sanitizeCert(value));
		};

		/* ---- 高级 ---- */

		o = s.taboption('advanced', form.Value, 'mtu', _('MTU'));
		o.optional = true;
		o.placeholder = '1406';
		o.datatype = 'range(68, 9200)';

		o = s.taboption('advanced', form.Value, 'reconnect_timeout', _('重连超时（秒）'));
		o.optional = true;
		o.placeholder = '300';
		o.datatype = 'min(10)';

		o = s.taboption('advanced', form.ListValue, 'token_mode', _('令牌模式'));
		o.value('', '无');
		o.value('hotp', 'HOTP');
		o.value('totp', 'TOTP');
		o.value('oidc', 'OIDC');
		o.value('script', '外部脚本');
		o.optional = true;

		o = s.taboption('advanced', form.Value, 'token_secret', _('令牌种子（Base32/Hex）'));
		o.optional = true;
		o.password = true;
		o.depends('token_mode', 'hotp');
		o.depends('token_mode', 'totp');
		o.depends('token_mode', 'oidc');

		o = s.taboption('advanced', form.Value, 'token_script', _('令牌脚本路径'));
		o.optional = true;
		o.placeholder = '/usr/bin/otp.sh';
		o.depends('token_mode', 'script');

		o = s.taboption('advanced', form.ListValue, 'os', _('模拟客户端系统'));
		o.value('', '默认');
		o.value('win', 'Windows');
		o.value('mac-intel', 'macOS (Intel)');
		o.value('mac-arm64', 'macOS (ARM)');
		o.value('linux', 'Linux');
		o.value('linux-64', 'Linux (x86_64)');
		o.value('linux-arm64', 'Linux (ARM64)');
		o.value('android', 'Android');
		o.value('ios', 'Apple iOS');
		o.value('cisco', 'Cisco (AnyConnect)');
		o.optional = true;

		o = s.taboption('advanced', form.Flag, 'no_dtls', _('禁用 DTLS'), _('仅使用 TCP (CSTP) 通道；关闭后 ZXSEC 的 DTLS 硬件记录层不会生效'));
		o.default = o.disabled;
		o.optional = true;

		o = s.taboption('advanced', form.Flag, 'pfs', _('要求完美前向保密 (PFS)'));
		o.default = o.disabled;
		o.optional = true;
	}
});
