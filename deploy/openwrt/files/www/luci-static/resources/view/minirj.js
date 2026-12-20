'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require fs';
'require poll';
'require tools.widgets as widgets';

// TextEncoder is UTF-8 only. Reverse the browser's GB18030 mappings once per page.
let serviceCodes;
function fourBytes(p) {
	return [129 + Math.floor(p / 12600), 48 + Math.floor(p / 1260) % 10,
		129 + Math.floor(p / 10) % 126, 48 + p % 10];
}

function encodeService(name) {
	if (!serviceCodes) {
		const decoder = new TextDecoder('gb18030');
		const codes = new Uint32Array(65536);
		const data = new Uint8Array(39420 * 4);
		for (let i = 0; i < 39420; i++) data.set(fourBytes(i), 4 * i);
		const bmp = decoder.decode(data);
		for (let i = 0; i < bmp.length; i++) codes[bmp.charCodeAt(i)] = 65536 + i;
		let n = 0;
		for (let a = 129; a <= 254; a++) {
			for (let b = 64; b <= 254; b++) {
				if (b === 127) continue;
				data[n++] = a;
				data[n++] = b;
			}
		}
		const pairs = decoder.decode(data.subarray(0, n));
		for (let i = pairs.length - 1; i >= 0; i--)
			if (pairs[i] !== '\ufffd') codes[pairs.charCodeAt(i)] = data[2*i] * 256 + data[2*i+1];
		serviceCodes = codes;
	}
	const bytes = [];
	for (const ch of name) {
		const cp = ch.codePointAt(0), code = serviceCodes[cp];
		if (cp < 128) bytes.push(cp);
		else if (cp >= 65536) bytes.push(...fourBytes(189000 + cp - 65536));
		else if (code >= 65536) bytes.push(...fourBytes(code - 65536));
		else if (code) bytes.push(code >> 8, code & 255);
		else throw new Error('套餐名含有不支持的字符');
	}
	if (bytes.length > 32) throw new Error('套餐名过长，请缩短后再保存');
	return bytes.map(b => b.toString(16).padStart(2, '0')).join('');
}

return view.extend({
	load: function() {
		return uci.load('minirj');
	},

	refresh: function() {
		return fs.exec('/usr/share/minirj/report', []).then(function(res) {
			if (res.code) throw new Error(res.stderr || '状态读取失败');
			var data = JSON.parse(res.stdout);
			var states = ['断开', '开始认证', '等待身份请求', '等待挑战', '等待认证结果', '等待地址', '已认证', '认证失败'];
			this.status.textContent = [
				data.pid ? '运行中 · PID ' + data.pid : '未运行',
				'最近认证事件：' + (states[data.state] || '暂无记录'),
				'网络：' + data.network + ' / ' + (data.device || '—'),
				'IPv4：' + (data.address || '—')
			].join('　　');
			if (this.logs.textContent !== data.events)
				this.logs.textContent = data.events || '暂无日志';
		}.bind(this)).catch(function(err) {
			this.status.textContent = '状态不可用：' + err.message;
		}.bind(this));
	},

	service: function(action) {
		return fs.exec('/etc/init.d/minirj', [action]).then(function(res) {
			if (res.code) throw new Error(res.stderr || res.stdout || '操作失败，请检查配置及日志');
			return this.refresh();
		}.bind(this)).catch(function(err) {
			ui.addNotification(null, E('p', {}, [err.message]), 'error');
		});
	},

	render: function() {
		var m = new form.Map('minirj', 'MiniRJ', '先保存并应用配置。下方操作只控制已启用的独立服务，不管理 netifd 的 minirj 协议接口。');
		var s = m.section(form.NamedSection, 'main', 'minirj');
		s.tab('basic', '认证设置');
		s.tab('advanced', '网络与探活');
		var enabled = s.taboption('basic', form.Flag, 'enabled', '启用服务');
		enabled.rmempty = false;
		var o = s.taboption('basic', widgets.NetworkSelect, 'network', '逻辑网络', '由系统管理 IPv4。请勿与同设备上的其他认证实例同时使用。');
		o.nocreate = true;
		o.rmempty = false;
		o = s.taboption('basic', form.ListValue, 'dhcp_mode', '地址管理');
		o.value('ubus', '系统 DHCP · 认证后拉起所选 DHCP 网络');
		o.value('none', '仅认证 · 地址由外部管理');
		o.rmempty = false;
		['username', 'password'].forEach(function(key) {
			var field = s.taboption('basic', form.Value, key, key === 'username' ? '账号' : '密码');
			field.password = key === 'password';
			field.validate = function(id, value) {
				if (!value && enabled.formvalue(id) === '1') return '启用时必填';
				return !/[\r\n]/.test(value) && new TextEncoder().encode(value).length <= 64 || '须为单行，最多 64 字节';
			};
		});
		o = s.taboption('basic', form.Value, 'service_hex', '套餐名称', '直接填写学校提供的套餐名称。');
		o.default = '校外';
		o.rmempty = false;
		o.load = function(id) {
			const hex = uci.get('minirj', id, this.option);
			if (!hex) return null;
			if (!/^(?:[a-f\d]{2}){1,32}$/i.test(hex)) throw new Error('已有套餐配置格式异常');
			return new TextDecoder('gb18030', { fatal: true }).decode(Uint8Array.from(hex.match(/../g), b => parseInt(b, 16)));
		};
		o.validate = function(id, value) {
			try { encodeService(value); return true; }
			catch (err) { return err.message; }
		};
		o.write = function(id, value) { return uci.set('minirj', id, this.option, encodeService(value)); };
		['auth_device', 'l3_device'].forEach(function(key) {
			var field = s.taboption('advanced', widgets.DeviceSelect, key, key === 'auth_device' ? '二层认证设备' : 'IPv4 设备');
			field.optional = true;
			field.noaliases = true;
			field.description = '留空自动解析；二层和三层分离时请分别指定。';
		});
		o = s.taboption('advanced', form.Value, 'vlan', 'EAPOL VLAN ID', '留空不额外打标签。');
		o.datatype = 'range(0,4095)';
		o = s.taboption('advanced', form.Flag, 'health_check', '启用 TCP 探活');
		o.rmempty = false;
		o = s.taboption('advanced', form.Value, 'health_host', '探活主机');
		o.datatype = 'host';
		o.placeholder = '223.5.5.5';
		o.depends('health_check', '1');
		o = s.taboption('advanced', form.Value, 'health_port', 'TCP 端口');
		o.datatype = 'port';
		o.placeholder = '80';
		o.depends('health_check', '1');

		this.status = E('p', {}, ['正在读取状态…']);
		this.logs = E('pre', { 'style': 'max-height:20em;overflow:auto;white-space:pre-wrap' });
		var controls = E('div', { 'class': 'cbi-section' }, [this.status]);
		[['start', '启动'], ['restart', '重启'], ['stop', '停止']].forEach(function(item) {
			controls.appendChild(E('button', {
				'type': 'button', 'class': 'btn cbi-button', 'style': 'margin-right:.5em',
				'click': ui.createHandlerFn(this, 'service', item[0])
			}, [item[1]]));
		}, this);
		return m.render().then(function(node) {
			poll.add(this.refresh.bind(this), 10);
			return E('div', {}, [controls, node,
				E('details', {}, [E('summary', {}, ['最近 40 条服务日志']), this.logs])
			]);
		}.bind(this));
	}
});
