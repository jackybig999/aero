// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package main

import (
	"os/exec"
	"testing"
)

// 切换出站模式后中台会用只带 st 的参数重新渲染一次；这一次不能把红色降级提示清掉
// （清掉后若随后的重新加载失败，提示会一直是空的）。只有明确传入 egress 时才更新提示。
func TestAdminWarpAlertKeptWhenEgressNotProvided(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS checks")
	}
	script := `
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8');
const start = src.indexOf('function renderAeroWarpMode(');
if (start < 0) { console.error('没找到 renderAeroWarpMode'); process.exit(1); }
const end = src.indexOf('\n}\n', start);
const els = { aeroWarpMode: { value: '', title: '' }, aeroEgressAlert: { innerHTML: '' } };
const $ = (id) => els[id];
eval(src.slice(start, end + 2) + '; globalThis.render = renderAeroWarpMode;');
const st = { enabled: true, available: true };
const alertEl = els.aeroEgressAlert;
render(st, { healthy: false, degraded_since: 0 });
if (!alertEl.innerHTML.includes('出站已降级')) { console.error('降级时应显示红色提示: ' + alertEl.innerHTML); process.exit(1); }
render(st); // 不带 egress：沿用已有提示
if (!alertEl.innerHTML.includes('出站已降级')) { console.error('不带 egress 的调用不应清空提示: ' + JSON.stringify(alertEl.innerHTML)); process.exit(1); }
render(st, { healthy: true }); // 明确传入健康状态：清除
if (alertEl.innerHTML !== '') { console.error('恢复健康后应清除提示: ' + alertEl.innerHTML); process.exit(1); }
render(st, { healthy: true, config_error: 'bad' });
if (!alertEl.innerHTML.includes('出站配置文件无效')) { console.error('配置无效应显示黄色提示: ' + alertEl.innerHTML); process.exit(1); }
`
	if out, err := exec.Command(node, "-e", script, "web/admin/dist/admin.js").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
