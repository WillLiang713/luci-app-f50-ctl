'use strict';
'require view';
'require rpc';
'require ui';

var callStatus = rpc.declare({ object: 'luci.f50', method: 'status', expect: {} });
var callTest = rpc.declare({ object: 'luci.f50', method: 'test', expect: {} });
var callReconnect = rpc.declare({ object: 'luci.f50', method: 'reconnect', expect: {} });
var callReboot = rpc.declare({ object: 'luci.f50', method: 'reboot', expect: {} });
var callLogs = rpc.declare({ object: 'luci.f50', method: 'logs', expect: {} });
var callClearLogs = rpc.declare({ object: 'luci.f50', method: 'clear_logs', expect: {} });
var callGetConfig = rpc.declare({ object: 'luci.f50', method: 'get_config', expect: {} });
var callSaveConfig = rpc.declare({
	object: 'luci.f50',
	method: 'save_config',
	params: ['main', 'watchdog'],
	expect: {}
});

var CYCLE_LABELS = {
	daily: '每日',
	'3days': '每 3 天',
	mon: '每周一',
	sun: '每周日'
};

var ERROR_BADGE_MAP = {
	unreachable: '连接不上',
	lcd_logged_in: '其他端已登录',
	locked: '密码错误',
	no_password: '未设密码'
};

/* Compact pure-JS SHA-256 (FIPS 180-4) so password hashing works over plain HTTP */
function sha256Upper(str) {
	function rotr(n, x) { return (x >>> n) | (x << (32 - n)); }
	var K = [
		0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
		0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
		0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
		0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
		0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
		0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
		0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
		0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
	];
	var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
	var bytes = [];
	for (var i = 0; i < str.length; i++) {
		var c = str.charCodeAt(i);
		if (c < 0x80) bytes.push(c);
		else if (c < 0x800) bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
		else if (c < 0xd800 || c >= 0xe000) bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
		else {
			i++;
			var c2 = 0x10000 + (((c & 0x3ff) << 10) | (str.charCodeAt(i) & 0x3ff));
			bytes.push(0xf0 | (c2 >> 18), 0x80 | ((c2 >> 12) & 0x3f), 0x80 | ((c2 >> 6) & 0x3f), 0x80 | (c2 & 0x3f));
		}
	}
	var bitLen = bytes.length * 8;
	bytes.push(0x80);
	while ((bytes.length % 64) !== 56) bytes.push(0);
	var hi = Math.floor(bitLen / 0x100000000);
	var lo = bitLen >>> 0;
	bytes.push((hi>>>24)&255,(hi>>>16)&255,(hi>>>8)&255,hi&255,(lo>>>24)&255,(lo>>>16)&255,(lo>>>8)&255,lo&255);
	var W = new Array(64);
	for (var off = 0; off < bytes.length; off += 64) {
		for (var t = 0; t < 16; t++) {
			W[t] = (bytes[off + t*4] << 24) | (bytes[off + t*4 + 1] << 16) | (bytes[off + t*4 + 2] << 8) | bytes[off + t*4 + 3];
		}
		for (t = 16; t < 64; t++) {
			var s0 = rotr(7, W[t-15]) ^ rotr(18, W[t-15]) ^ (W[t-15] >>> 3);
			var s1 = rotr(17, W[t-2]) ^ rotr(19, W[t-2]) ^ (W[t-2] >>> 10);
			W[t] = (W[t-16] + s0 + W[t-7] + s1) | 0;
		}
		var a=H[0],b=H[1],c0=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
		for (t = 0; t < 64; t++) {
			var S1 = rotr(6,e) ^ rotr(11,e) ^ rotr(25,e);
			var ch = (e & f) ^ ((~e) & g);
			var temp1 = (h + S1 + ch + K[t] + W[t]) | 0;
			var S0 = rotr(2,a) ^ rotr(13,a) ^ rotr(22,a);
			var maj = (a & b) ^ (a & c0) ^ (b & c0);
			var temp2 = (S0 + maj) | 0;
			h=g; g=f; f=e; e=(d + temp1) | 0; d=c0; c0=b; b=a; a=(temp1 + temp2) | 0;
		}
		H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c0)|0; H[3]=(H[3]+d)|0;
		H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
	}
	return H.map(function (v) { return ('00000000' + (v >>> 0).toString(16)).slice(-8); }).join('').toUpperCase();
}

function fmtBytes(n) {
	if (n == null || isNaN(n)) return '—';
	var units = ['B', 'KB', 'MB', 'GB', 'TB'];
	var v = Number(n);
	for (var i = 0; i < units.length; i++) {
		if (Math.abs(v) < 1024 || i === units.length - 1) return v.toFixed(2) + ' ' + units[i];
		v /= 1024;
	}
	return v.toFixed(2) + ' TB';
}

function fmtRateBps(bps) {
	if (bps == null || isNaN(bps)) return '—';
	var units = ['bps', 'Kbps', 'Mbps', 'Gbps'];
	var v = Number(bps);
	for (var i = 0; i < units.length; i++) {
		if (Math.abs(v) < 1024 || i === units.length - 1) return v.toFixed(1) + ' ' + units[i];
		v /= 1024;
	}
	return v.toFixed(1) + ' Gbps';
}

function fmtDuration(sec) {
	if (sec == null || isNaN(sec)) return '—';
	var s = Math.max(0, Math.floor(Number(sec)));
	var d = Math.floor(s / 86400); s %= 86400;
	var h = Math.floor(s / 3600); s %= 3600;
	var m = Math.floor(s / 60);
	if (d > 0) return d + ' 天 ' + h + ' 小时';
	if (h > 0) return h + ' 小时 ' + m + ' 分';
	return m + ' 分';
}

function rebootScheduleText(wd) {
	if (!wd || !wd.reboot_enabled) return '未启用';
	return (CYCLE_LABELS[wd.reboot_cycle] || wd.reboot_cycle) + ' ' + (wd.reboot_time || '04:00');
}

function watchdogStatusText(wd, ws) {
	if (!wd || !wd.enabled) return '已关闭';
	var s = ws || {};
	if (s.last_skip_reason === 'lcd_logged_in') return '已跳过（其他端已登录）';
	if (s.last_skip_reason === 'locked') return '已跳过（密码错误）';
	if (s.last_skip_reason === 'no_password') return '未设密码';
	if ((s.used_today || 0) >= (wd.daily_max || 5)) {
		return '今天已达上限 ' + (s.used_today || 0) + '/' + (wd.daily_max || 5);
	}
	if ((s.fail_count || 0) > 0) {
		return '异常 ' + s.fail_count + '/' + (wd.fail_threshold || 3);
	}
	return '正常 · 今天已重拨 ' + (s.used_today || 0) + '/' + (wd.daily_max || 5);
}

function makeBadge(text, kind) {
	return E('span', { 'class': 'f50-badge f50-badge-' + (kind || 'neutral') }, text);
}

function makeSignalBars(level, isWarn) {
	var bars = [];
	for (var i = 1; i <= 5; i++) {
		bars.push(E('i', {
			'class': i <= level ? (isWarn ? 'on warn' : 'on') : '',
			'style': 'height:' + (4 + i * 2) + 'px'
		}));
	}
	return E('span', { 'class': 'f50-sig-bars' }, bars);
}

function injectStyles() {
	if (document.getElementById('f50-style')) return;
	var css = [
		'.f50-wrap { width:100%; max-width:none; }',
		'body[data-page="admin-services-f50"] header::after { top:calc(100% - 2px) !important; height:calc(2rem + 2px) !important; }',
		'body[data-page="admin-services-f50"] header .fill { border-bottom:0 !important; box-shadow:none !important; }',
		'.f50-title-bar.cbi-section { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px 16px; padding:13px 20px !important; margin:0 0 16px !important; box-shadow:0 2px 10px rgba(136,152,170,0.14) !important; }',
		'.f50-title-bar-left { display:flex; align-items:baseline; gap:12px; flex-wrap:wrap; min-width:0; }',
		'.f50-title-bar h2 { margin:0 !important; padding:0 !important; font-size:20px; font-weight:700; line-height:1.25; border:0 !important; background:transparent !important; box-shadow:none !important; border-radius:0 !important; }',
		'.f50-title-bar-right { display:flex; align-items:center; gap:10px; font-size:12px; }',
		'.f50-status-text { font-size:13px; font-weight:600; line-height:1.25; white-space:nowrap; }',
		'.f50-status-text-success { color:#189260; }',
		'.f50-status-text-warn { color:#c95023; }',
		'.f50-status-text-danger { color:#d02446; }',
		'.f50-status-text-neutral { opacity:0.68; }',
		'@media (prefers-color-scheme: dark) { .f50-status-text-success{color:#4dd89f;} .f50-status-text-warn{color:#ff9268;} .f50-status-text-danger{color:#ff6b86;} }',
		'[data-darkmode="true"] .f50-status-text-success, [data-mode="dark"] .f50-status-text-success, body.dark .f50-status-text-success { color:#4dd89f; }',
		'[data-darkmode="true"] .f50-status-text-warn, [data-mode="dark"] .f50-status-text-warn, body.dark .f50-status-text-warn { color:#ff9268; }',
		'[data-darkmode="true"] .f50-status-text-danger, [data-mode="dark"] .f50-status-text-danger, body.dark .f50-status-text-danger { color:#ff6b86; }',
		'.f50-wrap .cbi-button { padding:5px 14px !important; font-size:12.5px !important; line-height:1.4 !important; height:auto !important; min-height:32px !important; margin:0 !important; }',
		'.f50-wrap .cbi-button.spinning { position:relative; padding-left:34px !important; }',
		'.f50-wrap .cbi-button.spinning::before { left:10px !important; width:16px !important; }',
		'.f50-wrap input[type="checkbox"] { margin:0 !important; top:0 !important; transform:none !important; vertical-align:middle !important; flex-shrink:0; }',
		'.f50-check-label { display:inline-flex !important; align-items:center !important; gap:6px !important; line-height:1.25 !important; margin:0 !important; padding:0 !important; cursor:pointer; }',
		'.f50-tabmenu { padding:0 !important; margin:0 0 16px !important; }',
		'.f50-tabmenu li { cursor:pointer; }',
		'.f50-card.cbi-section { padding:0 !important; margin:0 0 16px !important; overflow:hidden; }',
		'.f50-card-head { padding:11px 16px; border-bottom:1px solid rgba(128,128,128,0.16); display:flex; align-items:center; justify-content:space-between; gap:8px; }',
		'.f50-card-head h3 { margin:0 !important; padding:0 !important; border:0 !important; font-size:14px; font-weight:700; display:flex; align-items:center; gap:8px; }',
		'.f50-card-foot { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; padding:10px 16px; border-top:1px solid rgba(128,128,128,0.16); background:rgba(128,128,128,0.05); }',
		'.f50-foot-right { display:flex; align-items:center; gap:8px; margin-left:auto; }',
		'.f50-kv-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); }',
		'.f50-kv-row { display:flex; border-bottom:1px solid rgba(128,128,128,0.14); min-width:0; }',
		'.f50-kv-row:nth-child(odd) { border-right:1px solid rgba(128,128,128,0.14); }',
		'.f50-kv-row:nth-last-child(-n+2) { border-bottom:0; }',
		'.f50-kv-k { width:40%; padding:9px 14px; background:rgba(128,128,128,0.05); font-size:12px; font-weight:500; opacity:0.86; flex-shrink:0; }',
		'.f50-kv-v { flex:1; padding:9px 14px; font-size:12.5px; display:flex; align-items:center; flex-wrap:wrap; gap:6px; font-variant-numeric:tabular-nums; min-width:0; word-break:break-all; }',
		'.f50-badge { display:inline-flex; align-items:center; gap:4px; padding:2px 9px; border-radius:999px; font-size:11px; font-weight:600; line-height:1.4; white-space:nowrap; }',
		'.f50-badge-success { background:rgba(45,206,137,0.14); color:#189260; border:1px solid rgba(45,206,137,0.34); }',
		'.f50-badge-warn { background:rgba(251,99,64,0.14); color:#c95023; border:1px solid rgba(251,99,64,0.34); }',
		'.f50-badge-danger { background:rgba(245,54,92,0.12); color:#d02446; border:1px solid rgba(245,54,92,0.32); }',
		'.f50-badge-info { background:rgba(94,114,228,0.14); color:var(--primary,#5e72e4); border:1px solid rgba(94,114,228,0.34); }',
		'.f50-badge-neutral { background:rgba(128,128,128,0.14); color:inherit; border:1px solid rgba(128,128,128,0.28); }',
		'@media (prefers-color-scheme: dark) { .f50-badge-success{color:#4dd89f;} .f50-badge-warn{color:#ff9268;} .f50-badge-danger{color:#ff6b86;} .f50-badge-info{color:#8fa0ff;} }',
		'[data-darkmode="true"] .f50-badge-success, [data-mode="dark"] .f50-badge-success, body.dark .f50-badge-success { color:#4dd89f; }',
		'[data-darkmode="true"] .f50-badge-warn, [data-mode="dark"] .f50-badge-warn, body.dark .f50-badge-warn { color:#ff9268; }',
		'[data-darkmode="true"] .f50-badge-danger, [data-mode="dark"] .f50-badge-danger, body.dark .f50-badge-danger { color:#ff6b86; }',
		'[data-darkmode="true"] .f50-badge-info, [data-mode="dark"] .f50-badge-info, body.dark .f50-badge-info { color:#8fa0ff; }',
		'.f50-sig-bars { display:inline-flex; align-items:flex-end; gap:2px; height:13px; }',
		'.f50-sig-bars i { display:block; width:3px; border-radius:1.5px; background:rgba(128,128,128,0.30); }',
		'.f50-sig-bars i.on { background:#2dce89; }',
		'.f50-sig-bars i.on.warn { background:#fb6340; }',
		'.f50-prog { display:inline-block; width:72px; height:6px; background:rgba(128,128,128,0.22); border-radius:999px; overflow:hidden; }',
		'.f50-prog > span { display:block; height:100%; background:var(--primary,#5e72e4); border-radius:999px; }',
		'.f50-prog.warn > span { background:#fb6340; }',
		'.f50-alert.cbi-section { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; padding:11px 16px !important; margin:0 0 16px !important; border-left:4px solid !important; }',
		'.f50-alert-warn { border-left-color:#fb6340 !important; }',
		'.f50-alert-danger { border-left-color:#f5365c !important; }',
		'.f50-alert-title { font-weight:700; font-size:13px; margin-bottom:2px; }',
		'.f50-alert-body { font-size:12px; opacity:0.86; }',
		'.f50-card .cbi-value { padding:9px 16px !important; margin:0 !important; border-bottom:1px solid rgba(128,128,128,0.12); display:flex; flex-wrap:wrap; align-items:center; }',
		'.f50-card .cbi-value:last-of-type, .f50-card .cbi-value:has(+ .f50-card-foot) { border-bottom:0; }',
		'.f50-card .cbi-value-title { width:190px; padding-right:16px; text-align:right; font-weight:600; font-size:12.5px; float:none !important; margin:0 !important; }',
		'.f50-card .cbi-value-field { flex:1; min-width:200px; margin:0 !important; display:flex !important; align-items:center; flex-wrap:wrap; gap:8px; }',
		'.f50-card .cbi-value-field > .cbi-input-text, .f50-card .cbi-value-field > .cbi-input-select { margin:0 !important; }',
		'.f50-inline { display:flex !important; align-items:center; gap:8px; flex-wrap:wrap; }',
		'.f50-muted { opacity:0.70; font-size:12px; }',
		'.f50-mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }',
		'.f50-log-list { margin:0; padding:0; list-style:none; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; max-height:420px; overflow-y:auto; }',
		'.f50-log-list li { padding:8px 16px; border-bottom:1px solid rgba(128,128,128,0.14); display:flex; gap:10px; }',
		'.f50-log-list li:last-child { border-bottom:0; }',
		'.f50-log-ts { opacity:0.62; flex-shrink:0; }',
		'.f50-table-wrap { width:100%; overflow-x:auto; -webkit-overflow-scrolling:touch; }',
		'.f50-table { margin:0 !important; width:100%; border-collapse:collapse; font-size:12.5px; display:table !important; }',
		'.f50-table thead { display:table-header-group !important; }',
		'.f50-table tbody { display:table-row-group !important; }',
		'.f50-table tr { display:table-row !important; }',
		'.f50-table th, .f50-table td { display:table-cell !important; text-align:left; padding:9px 16px; border-bottom:1px solid rgba(128,128,128,0.14); }',
		'.f50-table th { background:rgba(128,128,128,0.05); font-size:11.5px; font-weight:600; opacity:0.78; }',
		'.f50-table tr:last-child td { border-bottom:0; }',
		'.f50-hidden { display:none !important; }',
		'@media (max-width:860px) { .f50-kv-grid { grid-template-columns:1fr; } .f50-kv-row:nth-child(odd) { border-right:0; } .f50-kv-row:nth-last-child(-n+2) { border-bottom:1px solid rgba(128,128,128,0.14); } .f50-kv-row:last-child { border-bottom:0; } .f50-card .cbi-value { flex-direction:column; align-items:stretch; gap:6px; } .f50-card .cbi-value-title { width:auto; text-align:left; padding-right:0; } .f50-card .cbi-value-field { min-width:0; } }',
		'@media (max-width:640px) { .f50-table { display:block !important; } .f50-table thead { display:none !important; } .f50-table tbody { display:block !important; } .f50-table tr { display:block !important; padding:8px 16px; border-bottom:1px solid rgba(128,128,128,0.14); } .f50-table tr:last-child { border-bottom:0; } .f50-table td { display:flex !important; align-items:center; justify-content:space-between; gap:12px; padding:5px 0 !important; border-bottom:0 !important; text-align:right; } .f50-table td[data-label]::before { content:attr(data-label); font-size:12px; font-weight:500; opacity:0.68; text-align:left; flex-shrink:0; } .f50-table td[colspan] { display:block !important; text-align:center; } .f50-title-bar.cbi-section { padding:12px 16px !important; } }'
	].join('\n');
	var style = document.createElement('style');
	style.id = 'f50-style';
	style.textContent = css;
	document.head.appendChild(style);
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function () {
		return Promise.all([
			callStatus().catch(function (e) { return { ok: false, error_code: 'unreachable', error: String(e) }; }),
			callGetConfig().catch(function () { return { ok: false }; })
		]);
	},

	render: function (loaded) {
		injectStyles();
		var statusRes = loaded[0] || {};
		var cfgRes = loaded[1] || {};
		var state = {
			tab: 'status',
			busy: false,
			pollTimer: null,
			status: statusRes,
			config: (statusRes.config || cfgRes.config || {
				main: { host: 'http://192.168.0.1', has_password: false, timeout: 8, reconnect_delay: 5, refresh_interval: 0 },
				watchdog: {
					enabled: true, reconnect_on_down: true, reconnect_on_4g: true,
					interval: 60, fail_threshold: 3, cooldown_minutes: 10, daily_max: 5,
					reboot_enabled: true, reboot_cycle: 'daily', reboot_time: '04:00', reboot_skip_busy: true
				}
			}),
			wdState: statusRes.watchdog_state || {},
			logs: statusRes.logs || []
		};

		/* Elements */
		var updatedEl = E('span', {}, '--:--:--');
		var bannerEl = E('div', {});
		var kvGridEl = E('div', { 'class': 'f50-kv-grid' });
		var rfGridEl = E('div', { 'class': 'f50-kv-grid' });
		var devCountEl = E('span', { 'class': 'f50-muted', 'style': 'font-weight:500' }, '0');
		var devBodyEl = E('tbody', {});
		var logCountEl = E('span', { 'class': 'f50-muted', 'style': 'font-weight:500' }, '0');
		var logListEl = E('ul', { 'class': 'f50-log-list' });
		var wdBadgeEl = makeBadge('已启用', 'success');
		var rbBadgeEl = makeBadge('每日 04:00', 'info');
		var pwBadgeEl = makeBadge('未设置', 'warn');

		var btnRefresh = E('button', { 'class': 'cbi-button cbi-button-neutral', 'type': 'button' }, '刷新');
		var btnTest = E('button', { 'class': 'cbi-button cbi-button-neutral', 'type': 'button' }, '测试连接');
		var btnReconnect = E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'button' }, '重拨');
		var btnReboot = E('button', { 'class': 'cbi-button cbi-button-reset', 'type': 'button' }, '重启');
		var btnClearLog = E('button', { 'class': 'cbi-button cbi-button-neutral', 'type': 'button' }, '清空');

		/* Watchdog form inputs */
		var inWdEn = E('input', { 'type': 'checkbox', 'id': 'f50-wd-en' });
		var inWdDown = E('input', { 'type': 'checkbox', 'id': 'f50-wd-down' });
		var inWd4g = E('input', { 'type': 'checkbox', 'id': 'f50-wd-4g' });
		var inWdInt = E('input', { 'type': 'number', 'min': 30, 'max': 600, 'class': 'cbi-input-text', 'style': 'width:90px' });
		var inWdThr = E('input', { 'type': 'number', 'min': 1, 'max': 10, 'class': 'cbi-input-text', 'style': 'width:90px' });
		var inWdCool = E('input', { 'type': 'number', 'min': 1, 'max': 120, 'class': 'cbi-input-text', 'style': 'width:90px' });
		var inWdMax = E('input', { 'type': 'number', 'min': 1, 'max': 30, 'class': 'cbi-input-text', 'style': 'width:90px' });
		var inRbEn = E('input', { 'type': 'checkbox', 'id': 'f50-rb-en' });
		var inRbCycle = E('select', { 'class': 'cbi-input-select', 'style': 'width:140px' }, [
			E('option', { 'value': 'daily' }, '每天'),
			E('option', { 'value': '3days' }, '每 3 天'),
			E('option', { 'value': 'mon' }, '每周一'),
			E('option', { 'value': 'sun' }, '每周日')
		]);
		var inRbTime = E('input', { 'type': 'time', 'class': 'cbi-input-text', 'style': 'width:130px' });
		var inRbBusy = E('input', { 'type': 'checkbox', 'id': 'f50-rb-busy' });

		/* Settings form inputs */
		var inHost = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'http://192.168.0.1', 'style': 'max-width:320px;width:100%' });
		var inPw = E('input', { 'type': 'password', 'class': 'cbi-input-text', 'placeholder': '留空保持不变', 'autocomplete': 'new-password', 'style': 'max-width:260px' });
		var btnPwVis = E('button', { 'class': 'cbi-button cbi-button-neutral', 'type': 'button' }, '显示');
		var inTimeout = E('input', { 'type': 'number', 'min': 3, 'max': 30, 'class': 'cbi-input-text', 'style': 'width:90px' });
		var inDelay = E('input', { 'type': 'number', 'min': 1, 'max': 30, 'class': 'cbi-input-text', 'style': 'width:90px' });
		var inRefresh = E('select', { 'class': 'cbi-input-select', 'style': 'width:140px' }, [
			E('option', { 'value': '0' }, '手动'),
			E('option', { 'value': '5' }, '每 5 秒'),
			E('option', { 'value': '10' }, '每 10 秒'),
			E('option', { 'value': '30' }, '每 30 秒')
		]);

		function syncForms() {
			var m = state.config.main;
			var w = state.config.watchdog;
			inHost.value = m.host || 'http://192.168.0.1';
			inTimeout.value = m.timeout || 8;
			inDelay.value = m.reconnect_delay || 5;
			inRefresh.value = String(m.refresh_interval || 0);
			pwBadgeEl.className = 'f50-badge ' + (m.has_password ? 'f50-badge-success' : 'f50-badge-warn');
			pwBadgeEl.textContent = m.has_password ? '已保存' : '未设置';

			inWdEn.checked = !!w.enabled;
			inWdDown.checked = !!w.reconnect_on_down;
			inWd4g.checked = !!w.reconnect_on_4g;
			inWdInt.value = w.interval || 60;
			inWdThr.value = w.fail_threshold || 3;
			inWdCool.value = w.cooldown_minutes || 10;
			inWdMax.value = w.daily_max || 5;
			inRbEn.checked = !!w.reboot_enabled;
			inRbCycle.value = w.reboot_cycle || 'daily';
			inRbTime.value = w.reboot_time || '04:00';
			inRbBusy.checked = !!w.reboot_skip_busy;

			wdBadgeEl.className = 'f50-badge ' + (w.enabled ? 'f50-badge-success' : 'f50-badge-neutral');
			wdBadgeEl.textContent = w.enabled ? '已启用' : '已关闭';
			var rbTxt = rebootScheduleText(w);
			rbBadgeEl.className = 'f50-badge ' + (w.reboot_enabled ? 'f50-badge-info' : 'f50-badge-neutral');
			rbBadgeEl.textContent = rbTxt;
		}

		function renderLogs() {
			logCountEl.textContent = String(state.logs.length);
			while (logListEl.firstChild) logListEl.removeChild(logListEl.firstChild);
			if (!state.logs.length) {
				logListEl.appendChild(E('li', {}, E('span', { 'class': 'f50-muted' }, '暂无记录')));
				return;
			}
			state.logs.forEach(function (it) {
				logListEl.appendChild(E('li', {}, [
					E('span', { 'class': 'f50-log-ts' }, '[' + (it.ts || '') + ']'),
					E('span', {}, String(it.msg || ''))
				]));
			});
		}

		function renderStatus() {
			var res = state.status || {};
			var ok = !!res.ok && !!res.data;
			var d = res.data || {};
			var wd = state.config.watchdog || {};
			var ws = state.wdState || {};
			var hostShort = String(state.config.main.host || '').replace(/^https?:\/\//, '');

			updatedEl.textContent = d.timestamp || new Date().toTimeString().slice(0, 8);
			while (bannerEl.firstChild) bannerEl.removeChild(bannerEl.firstChild);

			if (!ok) {
				var code = res.error_code || 'unreachable';
				bannerEl.appendChild(E('div', { 'class': 'cbi-section f50-alert f50-alert-danger' }, [
					E('div', {}, [
						E('div', { 'class': 'f50-alert-title' }, ERROR_BADGE_MAP[code] || '连接不上设备'),
						E('div', { 'class': 'f50-alert-body' }, String(res.error || '请检查设备电源与连接。'))
					]),
					E('div', { 'class': 'f50-inline' }, [
						E('button', { 'class': 'cbi-button cbi-button-neutral', 'type': 'button', 'click': function () { doRefresh(true); } }, '重试'),
						E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'button', 'click': function () { switchTab('settings'); } }, '设置')
					])
				]));
			} else if (d.network_type && d.network_type !== '5G' && wd.enabled && wd.reconnect_on_4g) {
				bannerEl.appendChild(E('div', { 'class': 'cbi-section f50-alert f50-alert-warn' }, [
					E('div', {}, [
						E('div', { 'class': 'f50-alert-title' }, '网络掉回了 ' + (d.network_label || d.network_type)),
						E('div', { 'class': 'f50-alert-body' }, '已检测 ' + (ws.fail_count || 0) + '/' + (wd.fail_threshold || 3) + ' 次，再连续异常会自动重拨。')
					]),
					E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'button', 'click': openReconnectConfirm }, '立即重拨')
				]));
			}

			var rows;
			var rfRows;
			if (!ok) {
				var errCode = res.error_code || 'unreachable';
				rows = [
					['网络', '—'], ['运营商', '—'],
					['频段', '—'], ['信号', '—'],
					['选网模式', '—'], ['网速', '—'],
					['本次在线', '—'], ['本月在线', '—'],
					['本月流量', '—'], ['剩余流量', '—'],
					['联网状态', E('span', { 'class': 'f50-status-text f50-status-text-danger' }, ERROR_BADGE_MAP[errCode] || '连接不上')], ['设备', hostShort],
					['自动重拨', watchdogStatusText(wd, ws)], ['下次重启', rebootScheduleText(wd)]
				];
				rfRows = [
					['RSRP', '—'], ['SINR', '—'],
					['PCI', '—'], ['频点', '—'],
					['小区 ID', '—'], ['APN', '—'],
					['IPv4 地址', '—'], ['IPv6 地址', '—']
				];
			} else {
				var is5g = d.network_type === '5G';
				var sigLvl = d.signalbar || 0;
				var sigText = sigLvl >= 4 ? '强' : (sigLvl === 3 ? '中' : '弱');
				var pct = d.monthly_pct || 0;
				var nr = d.nr || {};
				var flowNodes = [E('span', {}, fmtBytes(d.monthly_used_bytes))];
				if (d.monthly_limit_bytes) {
					flowNodes.push(E('span', { 'style': 'opacity:0.70' }, '/ ' + fmtBytes(d.monthly_limit_bytes) + ' (' + Math.round(pct) + '%)'));
					flowNodes.push(E('span', { 'class': 'f50-prog' + (pct >= 80 ? ' warn' : '') }, E('span', { 'style': 'width:' + pct + '%' })));
				}
				rows = [
					['网络', makeBadge(d.network_label || d.network_type || '—', is5g ? 'success' : 'warn')],
					['运营商', String(d.carrier || '—')],
					['频段', nr.band ? makeBadge(String(nr.band), 'info') : '—'],
					['信号', [makeSignalBars(sigLvl, !is5g), E('span', {}, sigText)]],
					['选网模式', String(d.net_select_label || d.net_select || '—')],
					['网速', [E('span', {}, '↓ ' + fmtRateBps(d.rx_bps)), E('span', { 'style': 'opacity:0.70' }, '↑ ' + fmtRateBps(d.tx_bps))]],
					['本次在线', fmtDuration(d.realtime_time)],
					['本月在线', fmtDuration(d.monthly_time)],
					['本月流量', flowNodes],
					['剩余流量', d.monthly_remain_bytes != null ? fmtBytes(d.monthly_remain_bytes) : '—'],
					['联网状态', E('span', { 'class': 'f50-status-text ' + (d.connected ? 'f50-status-text-success' : 'f50-status-text-warn') }, d.connected ? '已联网' : '未联网')],
					['设备', hostShort + ' · ' + (d.wifi_on ? 'Wi-Fi 开' : 'Wi-Fi 关')],
					['自动重拨', watchdogStatusText(wd, ws)],
					['下次重启', rebootScheduleText(wd)]
				];
				rfRows = [
					['RSRP', nr.rsrp !== '' && nr.rsrp != null ? String(nr.rsrp) + ' dBm' : '—'],
					['SINR', nr.sinr !== '' && nr.sinr != null ? String(nr.sinr) + ' dB' : '—'],
					['PCI', nr.pci !== '' && nr.pci != null ? String(nr.pci) : '—'],
					['频点', nr.fcn !== '' && nr.fcn != null ? String(nr.fcn) : '—'],
					['小区 ID', nr.cell_id !== '' && nr.cell_id != null ? String(nr.cell_id) : '—'],
					['APN', d.apn ? String(d.apn) : '—'],
					['IPv4 地址', d.wan_ip ? String(d.wan_ip) : '—'],
					['IPv6 地址', d.ipv6_ip ? String(d.ipv6_ip) : '—']
				];
			}

			while (kvGridEl.firstChild) kvGridEl.removeChild(kvGridEl.firstChild);
			rows.forEach(function (r) {
				kvGridEl.appendChild(E('div', { 'class': 'f50-kv-row' }, [
					E('div', { 'class': 'f50-kv-k' }, r[0]),
					E('div', { 'class': 'f50-kv-v' }, Array.isArray(r[1]) ? r[1] : r[1])
				]));
			});

			while (rfGridEl.firstChild) rfGridEl.removeChild(rfGridEl.firstChild);
			rfRows.forEach(function (r) {
				rfGridEl.appendChild(E('div', { 'class': 'f50-kv-row' }, [
					E('div', { 'class': 'f50-kv-k' }, r[0]),
					E('div', { 'class': 'f50-kv-v' }, r[1])
				]));
			});

			var devs = ok && Array.isArray(d.devices) ? d.devices : [];
			devCountEl.textContent = String(devs.length);
			while (devBodyEl.firstChild) devBodyEl.removeChild(devBodyEl.firstChild);
			if (!devs.length) {
				devBodyEl.appendChild(E('tr', {}, E('td', { 'colspan': 4, 'class': 'f50-muted', 'style': 'text-align:center;padding:16px' }, ok ? '暂无在线设备' : '暂无数据')));
			} else {
				devs.forEach(function (dev) {
					var viaKind = String(dev.via || '').indexOf('USB') >= 0 ? 'info' : 'neutral';
					devBodyEl.appendChild(E('tr', {}, [
						E('td', { 'data-label': '连接方式' }, makeBadge(dev.via || '—', viaKind)),
						E('td', { 'data-label': '设备名' }, String(dev.name || '未知设备')),
						E('td', { 'data-label': 'IP 地址', 'class': 'f50-mono' }, String(dev.ip || '—')),
						E('td', { 'data-label': 'MAC 地址', 'class': 'f50-mono' }, String(dev.mac || '—'))
					]));
				});
			}

			btnReconnect.disabled = state.busy || !ok;
			btnReboot.disabled = state.busy || !ok;
			btnRefresh.disabled = state.busy;
			syncForms();
			renderLogs();
		}

		function doRefresh(manual) {
			return callStatus().then(function (res) {
				state.status = res || {};
				if (res.config) state.config = res.config;
				if (res.watchdog_state) state.wdState = res.watchdog_state;
				if (res.logs) state.logs = res.logs;
				renderStatus();
				if (manual) ui.addNotification(null, E('p', '已刷新'), 'info');
			}).catch(function (err) {
				ui.addNotification(null, E('p', '刷新失败：' + String(err)), 'error');
			});
		}

		function applyPoll() {
			if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
			var sec = parseInt(state.config.main.refresh_interval, 10) || 0;
			if (sec > 0) {
				state.pollTimer = setInterval(function () {
					if (state.tab === 'status' && !state.busy && !document.hidden) doRefresh(false);
				}, sec * 1000);
			}
		}

		function openReconnectConfirm() {
			var delay = state.config.main.reconnect_delay || 5;
			ui.showModal('确认重拨', [
				E('p', {}, '将断开移动网络并等待 ' + delay + ' 秒后重新连接，不会重启设备。'),
				E('div', { 'class': 'right', 'style': 'margin-top:12px;display:flex;gap:8px;justify-content:flex-end' }, [
					E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, '取消'),
					E('button', { 'class': 'cbi-button cbi-button-action', 'click': function () {
						ui.hideModal();
						state.busy = true;
						renderStatus();
						callReconnect().then(function (res) {
							ui.addNotification(null, E('p', res && res.ok ? '重拨完成' : ('重拨失败：' + (res && res.error || ''))), res && res.ok ? 'info' : 'error');
						}).catch(function (e) {
							ui.addNotification(null, E('p', '重拨失败：' + String(e)), 'error');
						}).finally(function () {
							state.busy = false;
							doRefresh(false);
						});
					} }, '重拨')
				])
			]);
		}

		function openRebootConfirm() {
			var ack = E('input', { 'type': 'checkbox' });
			var confirmBtn = E('button', { 'class': 'cbi-button cbi-button-negative', 'disabled': true }, '重启');
			ack.addEventListener('change', function () { confirmBtn.disabled = !ack.checked; });
			confirmBtn.addEventListener('click', function () {
				ui.hideModal();
				state.busy = true;
				renderStatus();
				callReboot().then(function (res) {
					ui.addNotification(null, E('p', res && res.ok ? '已发送重启，预计 40–60 秒后恢复' : ('重启失败：' + (res && res.error || ''))), res && res.ok ? 'warning' : 'error');
				}).catch(function (e) {
					ui.addNotification(null, E('p', '重启失败：' + String(e)), 'error');
				}).finally(function () {
					state.busy = false;
					doRefresh(false);
				});
			});
			ui.showModal('确认重启', [
				E('p', {}, '重启期间会断网约 40–60 秒。'),
				E('label', { 'style': 'display:flex;align-items:center;gap:6px;margin-top:10px;cursor:pointer' }, [ack, '确认重启并接受短暂断网']),
				E('div', { 'class': 'right', 'style': 'margin-top:14px;display:flex;gap:8px;justify-content:flex-end' }, [
					E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': ui.hideModal }, '取消'),
					confirmBtn
				])
			]);
		}

		btnTest.addEventListener('click', function () {
			if (btnTest.disabled) return;
			btnTest.disabled = true;
			btnTest.textContent = '测试中…';
			btnTest.classList.add('spinning');
			callTest().then(function (r) {
				ui.addNotification(null, E('p', r && r.ok ? '连接正常' : ('测试失败：' + (r && r.error || '未知错误'))), r && r.ok ? 'info' : 'error');
			}).catch(function (e) {
				ui.addNotification(null, E('p', '测试失败：' + String(e)), 'error');
			}).finally(function () {
				btnTest.disabled = false;
				btnTest.textContent = '测试连接';
				btnTest.classList.remove('spinning');
			});
		});
		btnRefresh.addEventListener('click', function () { doRefresh(true); });
		btnReconnect.addEventListener('click', openReconnectConfirm);
		btnReboot.addEventListener('click', openRebootConfirm);
		btnClearLog.addEventListener('click', function () {
			callClearLogs().then(function () {
				state.logs = [];
				renderLogs();
			});
		});
		btnPwVis.addEventListener('click', function () {
			var show = inPw.type === 'password';
			inPw.type = show ? 'text' : 'password';
			btnPwVis.textContent = show ? '隐藏' : '显示';
		});

		/* Native LuCI tabs */
		var tabButtons = {};
		var tabPanels = {};
		function switchTab(name) {
			state.tab = name;
			Object.keys(tabButtons).forEach(function (k) {
				tabButtons[k].className = k === name ? 'cbi-tab' : 'cbi-tab-disabled';
				tabPanels[k].classList.toggle('f50-hidden', k !== name);
			});
			if (name === 'logs') {
				callLogs().then(function (r) {
					if (r && r.logs) { state.logs = r.logs; renderLogs(); }
				});
			}
		}
		[['status', '状态'], ['watchdog', '自动'], ['logs', '记录'], ['settings', '设置']].forEach(function (pair) {
			tabButtons[pair[0]] = E('li', {
				'class': pair[0] === 'status' ? 'cbi-tab' : 'cbi-tab-disabled',
				'click': function (e) { e.preventDefault(); switchTab(pair[0]); }
			}, E('a', { 'href': '#' }, pair[1]));
		});

		/* Panel 1: 状态 */
		tabPanels.status = E('div', {}, [
			bannerEl,
			E('div', { 'class': 'cbi-section f50-card' }, [
				E('div', { 'class': 'f50-card-head' }, E('h3', {}, '状态')),
				kvGridEl,
				E('div', { 'class': 'f50-card-foot' }, E('div', { 'class': 'f50-foot-right' }, [btnReconnect, btnReboot]))
			]),
			E('div', { 'class': 'cbi-section f50-card' }, [
				E('div', { 'class': 'f50-card-head' }, E('h3', {}, '基站与地址')),
				rfGridEl
			]),
			E('div', { 'class': 'cbi-section f50-card' }, [
				E('div', { 'class': 'f50-card-head' }, E('h3', {}, ['在线设备', devCountEl])),
				E('div', { 'class': 'f50-table-wrap' }, E('table', { 'class': 'table f50-table' }, [
					E('thead', {}, E('tr', { 'class': 'tr' }, [
						E('th', { 'class': 'th' }, '连接方式'), E('th', { 'class': 'th' }, '设备名'),
						E('th', { 'class': 'th' }, 'IP 地址'), E('th', { 'class': 'th' }, 'MAC 地址')
					])),
					devBodyEl
				]))
			])
		]);

		/* Panel 2: 自动 */
		tabPanels.watchdog = E('div', { 'class': 'f50-hidden' }, [
			E('div', { 'class': 'cbi-section f50-card' }, [
				E('div', { 'class': 'f50-card-head' }, [E('h3', {}, '自动重拨'), wdBadgeEl]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'f50-wd-en' }, '启用'),
					E('div', { 'class': 'cbi-value-field' }, inWdEn)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '何时重拨'),
					E('div', { 'class': 'cbi-value-field f50-inline', 'style': 'gap:16px' }, [
						E('label', { 'class': 'f50-check-label' }, [inWdDown, '断网时']),
						E('label', { 'class': 'f50-check-label' }, [inWd4g, '掉回 4G 时'])
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '检查间隔 (秒)'),
					E('div', { 'class': 'cbi-value-field' }, inWdInt)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '连续异常 (次)'),
					E('div', { 'class': 'cbi-value-field' }, inWdThr)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '重拨间隔 (分钟)'),
					E('div', { 'class': 'cbi-value-field' }, inWdCool)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '每日上限 (次)'),
					E('div', { 'class': 'cbi-value-field' }, inWdMax)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '自动保护'),
					E('div', { 'class': 'cbi-value-field f50-muted', 'style': 'font-size:12.5px' }, '其他端已登录或密码错误时自动暂停，防止挤掉登录或锁号。')
				])
			]),
			E('div', { 'class': 'cbi-section f50-card' }, [
				E('div', { 'class': 'f50-card-head' }, [E('h3', {}, '定时重启'), rbBadgeEl]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'f50-rb-en' }, '启用'),
					E('div', { 'class': 'cbi-value-field' }, inRbEn)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '周期'),
					E('div', { 'class': 'cbi-value-field' }, inRbCycle)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '时间'),
					E('div', { 'class': 'cbi-value-field' }, inRbTime)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'f50-rb-busy' }, '用网延后'),
					E('div', { 'class': 'cbi-value-field' }, inRbBusy)
				]),
				E('div', { 'class': 'f50-card-foot' }, E('div', { 'class': 'f50-foot-right' }, [
					E('button', { 'class': 'cbi-button cbi-button-neutral', 'type': 'button', 'click': function () { syncForms(); ui.addNotification(null, E('p', '已重置'), 'info'); } }, '重置'),
					E('button', { 'class': 'cbi-button cbi-button-save', 'type': 'button', 'click': function () {
						var wdPayload = {
							enabled: inWdEn.checked,
							reconnect_on_down: inWdDown.checked,
							reconnect_on_4g: inWd4g.checked,
							interval: parseInt(inWdInt.value, 10) || 60,
							fail_threshold: parseInt(inWdThr.value, 10) || 3,
							cooldown_minutes: parseInt(inWdCool.value, 10) || 10,
							daily_max: parseInt(inWdMax.value, 10) || 5,
							reboot_enabled: inRbEn.checked,
							reboot_cycle: inRbCycle.value,
							reboot_time: inRbTime.value || '04:00',
							reboot_skip_busy: inRbBusy.checked
						};
						callSaveConfig(undefined, wdPayload).then(function (r) {
							if (!r || !r.ok) {
								ui.addNotification(null, E('p', '保存失败：' + (r && r.error || '')), 'error');
								return;
							}
							state.config = r.config;
							renderStatus();
							ui.addNotification(null, E('p', '已保存'), 'info');
						});
					} }, '保存')
				]))
			])
		]);

		/* Panel 3: 记录 */
		tabPanels.logs = E('div', { 'class': 'f50-hidden' }, [
			E('div', { 'class': 'cbi-section f50-card' }, [
				E('div', { 'class': 'f50-card-head' }, [E('h3', {}, ['记录', logCountEl]), btnClearLog]),
				logListEl
			])
		]);

		/* Panel 4: 设置 */
		tabPanels.settings = E('div', { 'class': 'f50-hidden' }, [
			E('div', { 'class': 'cbi-section f50-card' }, [
				E('div', { 'class': 'f50-card-head' }, [E('h3', {}, '连接'), pwBadgeEl]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '设备地址'),
					E('div', { 'class': 'cbi-value-field' }, inHost)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '管理密码'),
					E('div', { 'class': 'cbi-value-field f50-inline' }, [inPw, btnPwVis])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '连接等待 (秒)'),
					E('div', { 'class': 'cbi-value-field' }, inTimeout)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '断开等待 (秒)'),
					E('div', { 'class': 'cbi-value-field' }, inDelay)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-title' }, '页面刷新'),
					E('div', { 'class': 'cbi-value-field' }, inRefresh)
				]),
				E('div', { 'class': 'f50-card-foot' }, [
					btnTest,
					E('div', { 'class': 'f50-foot-right' }, [
						E('button', { 'class': 'cbi-button cbi-button-neutral', 'type': 'button', 'click': function () {
							inPw.value = '';
							inPw.type = 'password';
							btnPwVis.textContent = '显示';
							syncForms();
							ui.addNotification(null, E('p', '已重置'), 'info');
						} }, '重置'),
						E('button', { 'class': 'cbi-button cbi-button-save', 'type': 'button', 'click': function () {
							var host = String(inHost.value || '').trim().replace(/\/+$/, '');
							if (!/^https?:\/\/[A-Za-z0-9._\-\[\]:]+$/.test(host)) {
								ui.addNotification(null, E('p', '地址格式不对，例如 http://192.168.0.1'), 'error');
								return;
							}
							var mainPayload = {
								host: host,
								timeout: parseInt(inTimeout.value, 10) || 8,
								reconnect_delay: parseInt(inDelay.value, 10) || 5,
								refresh_interval: parseInt(inRefresh.value, 10) || 0
							};
							if (inPw.value) {
								mainPayload.password_hash = sha256Upper(inPw.value);
							}
							callSaveConfig(mainPayload, undefined).then(function (r) {
								if (!r || !r.ok) {
									ui.addNotification(null, E('p', '保存失败：' + (r && r.error || '')), 'error');
									return;
								}
								inPw.value = '';
								inPw.type = 'password';
								btnPwVis.textContent = '显示';
								state.config = r.config;
								applyPoll();
								doRefresh(false);
								ui.addNotification(null, E('p', '已保存'), 'info');
							});
						} }, '保存')
					])
				])
			])
		]);

		renderStatus();
		applyPoll();

		return E('div', { 'class': 'cbi-map f50-wrap' }, [
			E('div', { 'class': 'cbi-section f50-title-bar' }, [
				E('div', { 'class': 'f50-title-bar-left' }, [
					E('h2', { 'name': 'content' }, 'F50 监控')
				]),
				E('div', { 'class': 'f50-title-bar-right' }, [
					E('span', { 'class': 'f50-muted' }, ['更新于 ', updatedEl]),
					btnRefresh
				])
			]),
			E('ul', { 'class': 'cbi-tabmenu f50-tabmenu' }, [tabButtons.status, tabButtons.watchdog, tabButtons.logs, tabButtons.settings]),
			tabPanels.status,
			tabPanels.watchdog,
			tabPanels.logs,
			tabPanels.settings
		]);
	}
});
