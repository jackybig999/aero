// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// 脚本在真实 Chromium 的页面、iframe、Worker 里的行为（需要浏览器，见 desk_browser_real_test.go）。
const realScriptHTML = `<!doctype html><meta charset=utf-8><body><script>
const out = {};
function nv(g) { const n = g.navigator; return { platform: n.platform, hc: n.hardwareConcurrency, mem: n.deviceMemory }; }
function canvasHash() {
  const c = document.createElement('canvas'); c.width = 200; c.height = 60;
  const x = c.getContext('2d'); x.fillStyle = '#f60'; x.fillRect(10, 10, 100, 40); x.fillStyle = '#069'; x.font = '16px Arial'; x.fillText('Aero, 你好 1.0', 4, 30);
  const before = Array.from(x.getImageData(0, 0, 200, 60).data.slice(0, 4000)).join(',');
  const urls = []; for (let i = 0; i < 5; i++) urls.push(c.toDataURL());
  const mid = Array.from(x.getImageData(0, 0, 200, 60).data.slice(0, 4000)).join(',');
  // 一块纯色画布：不应被噪声改动得面目全非，但源画布本身必须保持不变
  // 局部读取与整幅读取一致；getImageData→putImageData 反复多次结果不变（不漂移）
  const full = x.getImageData(0, 0, 200, 60), sub = x.getImageData(50, 10, 40, 20);
  let subSame = true;
  for (let yy = 0; yy < 20 && subSame; yy++) for (let xx = 0; xx < 40; xx++) for (let k = 0; k < 4; k++)
    if (sub.data[(yy * 40 + xx) * 4 + k] !== full.data[((yy + 10) * 200 + (xx + 50)) * 4 + k]) { subSame = false; break; }
  const snap1 = Array.from(x.getImageData(0, 0, 200, 60).data).join(',');
  for (let i = 0; i < 5; i++) x.putImageData(x.getImageData(0, 0, 200, 60), 0, 0);
  const snap2 = Array.from(x.getImageData(0, 0, 200, 60).data).join(',');
  return { stable: urls.every(u => u === urls[0]), sourceUnchanged: before === mid, len: urls[0].length, subSame, noDrift: snap1 === snap2 };
}
async function audio() {
  const run = async () => {
    const ctx = new OfflineAudioContext(1, 4410, 44100); const o = ctx.createOscillator(); o.type = 'triangle'; o.frequency.value = 1000; o.connect(ctx.destination); o.start();
    const b = await ctx.startRendering(); const d = b.getChannelData(0); const again = b.getChannelData(0);
    let sum = 0; for (let i = 0; i < d.length; i++) sum += Math.abs(d[i]);
    return { sum, same: d === again };
  };
  const a = await run(), b = await run();
  // copyFromChannel 与 getChannelData 的结果一致（OfflineAudioContext 指纹不能绕开噪声）
  const ctx = new OfflineAudioContext(1, 4410, 44100); const o = ctx.createOscillator(); o.type = 'triangle'; o.connect(ctx.destination); o.start();
  const buf = await ctx.startRendering(); const viaCopy = new Float32Array(4410); buf.copyFromChannel(viaCopy, 0, 0);
  const viaGet = buf.getChannelData(0); let copyMatches = true; for (let i = 0; i < 4410; i++) if (viaCopy[i] !== viaGet[i]) { copyMatches = false; break; }
  return { first: a.sum, second: b.sum, same: a.same, copyMatches };
}
function gl(g) {
  try {
    const c = (g.document ? g.document.createElement('canvas') : new OffscreenCanvas(8, 8)); const x = c.getContext('webgl');
    if (!x) return { none: true };
    const e = x.getExtension('WEBGL_debug_renderer_info');
    return { vendor: e ? x.getParameter(e.UNMASKED_VENDOR_WEBGL) : null, renderer: e ? x.getParameter(e.UNMASKED_RENDERER_WEBGL) : null };
  } catch (err) { return { error: String(err) }; }
}
function natives() {
  const res = {};
  const d = Object.getOwnPropertyDescriptor(Navigator.prototype, 'platform');
  res.getterSrc = Function.prototype.toString.call(d.get);
  res.getterName = d.get.name;
  res.toStringSrc = Function.prototype.toString.call(Function.prototype.toString);
  res.toDataURLSrc = HTMLCanvasElement.prototype.toDataURL.toString();
  res.toDataURLName = HTMLCanvasElement.prototype.toDataURL.name;
  res.ownPlatform = Object.prototype.hasOwnProperty.call(navigator, 'platform');
  res.ownKeys = Object.getOwnPropertyNames(navigator).length;
  res.hasProto = ('prototype' in HTMLCanvasElement.prototype.toDataURL);
  try { d.get.call({}); res.illegal = 'no-throw'; } catch (e) { res.illegal = e instanceof TypeError ? 'TypeError' : String(e); }
  res.webdriver = navigator.webdriver;
  res.windowSymbols = Object.getOwnPropertySymbols(window).length;
  res.windowNames = Object.getOwnPropertyNames(window).filter(n => /aero|__fp/i.test(n)).length;
  res.toStringStr = String(Function.prototype.toString);
  return res;
}
function rects() {
  const s = document.createElement('span'); s.textContent = 'hello'; s.style.cssText = 'position:absolute;font:16px Arial'; document.body.appendChild(s);
  const a = s.getBoundingClientRect().width, b = s.getBoundingClientRect().width;
  const m1 = document.createElement('canvas').getContext('2d').measureText('abc').width;
  const hidden = document.createElement('div'); hidden.style.display = 'none'; document.body.appendChild(hidden);
  const hr = hidden.getBoundingClientRect();
  const m0 = document.createElement('canvas').getContext('2d').measureText('').width;
  return { stable: a === b, width: a, measure: m1, hiddenZero: hr.width === 0 && hr.height === 0, emptyText: m0 };
}
async function send(name, v) { await fetch('/report/' + name, { method: 'POST', body: JSON.stringify(v) }); }
(async () => {
  await send('script', { nav: nv(window), screen: { w: screen.width, h: screen.height, ah: screen.availHeight, cd: screen.colorDepth },
    gl: gl(window), canvas: canvasHash(), audio: await audio(), natives: natives(), rects: rects() });
  const f = document.createElement('iframe'); f.srcdoc = '<p>x</p>'; document.body.appendChild(f);
  await new Promise(r => f.addEventListener('load', r));
  const fw = f.contentWindow;
  await send('scriptIframe', { nav: nv(fw), screen: { w: fw.screen.width }, gl: gl(fw) });
  const src = "self.onmessage=()=>{let g=null;try{const c=new OffscreenCanvas(8,8).getContext('webgl');const e=c&&c.getExtension('WEBGL_debug_renderer_info');g=e?c.getParameter(e.UNMASKED_RENDERER_WEBGL):null}catch(x){g='err:'+x}postMessage({platform:navigator.platform,hc:navigator.hardwareConcurrency,mem:navigator.deviceMemory,gl:g,src:Object.getOwnPropertyDescriptor(WorkerNavigator.prototype,'platform').get.toString()})}";
  const w = new Worker(URL.createObjectURL(new Blob([src], { type: 'text/javascript' })));
  const wv = await new Promise((res, rej) => { w.onmessage = e => res(e.data); w.onerror = e => rej(e.message); w.postMessage(1); setTimeout(() => rej('timeout'), 15000); }).catch(e => ({ error: String(e) }));
  await send('scriptWorker', wv);
  await send('scriptDone', {});
})();
</script>`

func TestRealBrowserScriptBehaviour(t *testing.T) {
	s := newRealPageServer(t, realScriptHTML)
	fp := realFingerprint()
	fp.HardwareConcurrency, fp.DeviceMemory = 12, 16
	fp.ScreenWidth, fp.ScreenHeight, fp.ColorDepth = 1920, 1080, 24
	fp.WebGLVendor, fp.WebGLRenderer = "Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
	fp.CanvasNoise, fp.AudioNoise = -0.0005, 0.0001
	realLaunch(t, fp, s.srv.URL+"/page")
	got := s.wait(t, "script", "scriptIframe", "scriptWorker", "scriptDone")

	pg := got["script"]
	nav := pg["nav"].(map[string]any)
	if nav["platform"] != "Win32" || nav["hc"] != float64(12) || nav["mem"] != float64(16) {
		t.Errorf("navigator = %v", nav)
	}
	scr := pg["screen"].(map[string]any)
	if scr["w"] != float64(1920) || scr["h"] != float64(1080) || scr["ah"] != float64(1040) || scr["cd"] != float64(24) {
		t.Errorf("screen = %v", scr)
	}
	if g := pg["gl"].(map[string]any); g["none"] == true {
		t.Log("此环境没有 WebGL（无头且无软件渲染），跳过 WebGL 断言")
	} else if g["vendor"] != "Google Inc. (NVIDIA)" || !strings.Contains(g["renderer"].(string), "RTX 3060") {
		t.Errorf("WebGL = %v", g)
	}
	cv := pg["canvas"].(map[string]any)
	if cv["subSame"] != true || cv["noDrift"] != true {
		t.Errorf("Canvas：局部读取必须与整幅读取一致，getImageData→putImageData 反复后不得漂移: %v", cv)
	}
	if cv["stable"] != true || cv["sourceUnchanged"] != true {
		t.Errorf("Canvas：同一画布多次导出必须一致，且不能改动源画布（旧实现会累加）: %v", cv)
	}
	au := pg["audio"].(map[string]any)
	if au["copyMatches"] != true {
		t.Errorf("音频：copyFromChannel 与 getChannelData 的结果必须一致: %v", au)
	}
	if au["first"] != au["second"] || au["same"] != true {
		t.Errorf("音频：两次渲染的结果应一致且 getChannelData 返回同一数组: %v", au)
	}
	nt := pg["natives"].(map[string]any)
	if nt["getterSrc"] != "function get platform() { [native code] }" || nt["getterName"] != "get platform" {
		t.Errorf("getter 的原生外观 = %v / %v", nt["getterSrc"], nt["getterName"])
	}
	if nt["toStringSrc"] != "function toString() { [native code] }" || nt["toStringStr"] != "function toString() { [native code] }" {
		t.Errorf("toString 的原生外观 = %v / %v", nt["toStringSrc"], nt["toStringStr"])
	}
	if nt["toDataURLSrc"] != "function toDataURL() { [native code] }" || nt["toDataURLName"] != "toDataURL" || nt["hasProto"] != false {
		t.Errorf("方法的原生外观 = %v / %v / proto=%v", nt["toDataURLSrc"], nt["toDataURLName"], nt["hasProto"])
	}
	if nt["ownPlatform"] != false || nt["illegal"] != "TypeError" {
		t.Errorf("属性应在原型上且遵守原生的非法调用语义: %v", nt)
	}
	if nt["windowSymbols"] != float64(0) || nt["windowNames"] != float64(0) {
		t.Errorf("页面不应能枚举到任何注入标记: symbols=%v names=%v", nt["windowSymbols"], nt["windowNames"])
	}
	if nt["webdriver"] != false {
		t.Errorf("navigator.webdriver = %v", nt["webdriver"])
	}
	rc := pg["rects"].(map[string]any)
	if rc["hiddenZero"] != true || rc["emptyText"] != float64(0) {
		t.Errorf("零尺寸元素与空文本的度量必须保持 0: %v", rc)
	}
	if rc["stable"] != true {
		t.Errorf("几何度量必须稳定: %v", rc)
	}

	ifr := got["scriptIframe"]["nav"].(map[string]any)
	if ifr["platform"] != "Win32" || ifr["hc"] != float64(12) {
		t.Errorf("iframe navigator = %v", ifr)
	}
	w := got["scriptWorker"]
	if w["error"] != nil {
		t.Fatalf("Worker: %v", w["error"])
	}
	if w["platform"] != "Win32" || w["hc"] != float64(12) || w["mem"] != float64(16) {
		t.Errorf("Worker navigator = %v", w)
	}
	if w["src"] != "function get platform() { [native code] }" {
		t.Errorf("Worker 里 getter 的原生外观 = %v", w["src"])
	}
	if g, _ := w["gl"].(string); g != "" && !strings.Contains(g, "RTX 3060") && !strings.HasPrefix(g, "err:") {
		t.Errorf("Worker WebGL 渲染器 = %v", w["gl"])
	}
}

// 同一种子得到同样的 Canvas 输出；不同种子不同（噪声确实生效）。
func TestRealBrowserCanvasNoiseDeterministicPerSeed(t *testing.T) {
	const page = `<!doctype html><meta charset=utf-8><script>
(async()=>{const c=document.createElement('canvas');c.width=120;c.height=40;const x=c.getContext('2d');
x.fillStyle='#e91';x.fillRect(0,0,120,40);x.fillStyle='#124';x.font='14px Arial';x.fillText('seed-check',5,25);
await fetch('/report/cv',{method:'POST',body:JSON.stringify({url:c.toDataURL()})});await fetch('/report/done',{method:'POST',body:'{}'});})();
</script>`
	hash := func(seed string) string {
		s := newRealPageServer(t, page)
		fp := realFingerprint()
		fp.Seed, fp.CanvasNoise = seed, -0.0005
		realLaunch(t, fp, s.srv.URL+"/page")
		return s.wait(t, "cv", "done")["cv"]["url"].(string)
	}
	a1, a2, b := hash("seed-A"), hash("seed-A"), hash("seed-B")
	if a1 != a2 {
		t.Error("同一种子的 Canvas 输出必须一致")
	}
	if a1 == b {
		t.Error("不同种子的 Canvas 输出应不同（噪声未生效）")
	}
}

func TestBrowserBuildScriptEmbedsParamsSafely(t *testing.T) {
	js := BrowserBuildScript(BrowserScriptParams{Seed: `</script><x>"'\` + " ", Platform: "Win32", GLRenderer: `ANGLE "x"`, ScreenWidth: 1920, ScreenHeight: 1080})
	if strings.Contains(js, "__PARAMS__") || strings.Contains(js, "</script>") || strings.Contains(js, " ") {
		t.Fatal("参数嵌入不安全或未替换")
	}
	if !strings.Contains(js, `"platform":"Win32"`) || !strings.Contains(js, `"ah":1080`) {
		t.Fatalf("参数缺失: %.200s", js)
	}
}

// 回归：三种预设的环境，经真实 Chromium 加载本地自检页，页面、iframe、Worker 三处与期望值全部一致。
func TestRealBrowserLocalCheckPassesForEveryPreset(t *testing.T) {
	svc, err := StartBrowserCheckIn(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	for _, id := range []string{PresetWin, PresetMac, PresetLinux} {
		t.Run(id, func(t *testing.T) {
			fp := GenerateFingerprintForPreset("check-"+id, "JP", "chrome", "", id)
			url, token := svc.Register(fp.checkExpect())
			realLaunch(t, fp, url)
			raw, ok := svc.Wait(token, 40*time.Second)
			if !ok {
				t.Fatal("自检页没有回传报告")
			}
			var rep struct {
				Passed bool `json:"passed"`
				Total  int  `json:"total"`
				Rows   []struct {
					Name, Got, Want string
					Ok              bool
				} `json:"rows"`
			}
			if err := json.Unmarshal(raw, &rep); err != nil {
				t.Fatal(err)
			}
			if rep.Total < 20 {
				t.Errorf("检查项过少: %d", rep.Total)
			}
			for _, r := range rep.Rows {
				if !r.Ok {
					t.Errorf("不一致: %s 实际=%q 期望=%q", r.Name, r.Got, r.Want)
				}
			}
		})
	}
}
