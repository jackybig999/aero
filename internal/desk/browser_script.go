// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// 注入脚本（ADR-0020 决定 5）。同一份脚本用于页面、iframe（Page.addScriptToEvaluateOnNewDocument）
// 与 Worker（Runtime.evaluate），所以内部按全局对象是否存在来分支。
//
// 分工：时区、语言、UA、Client Hints 由 CDP 在引擎层覆写（browser_cdp.go），脚本不碰这几项；
// 脚本只处理 CDP 管不到的：navigator 硬件参数、屏幕、WebGL 厂商渲染器、Canvas 与音频噪声、几何度量噪声。
// userAgentData 只在与期望值不符（CDP 覆写没赶上首个文档）时兜底。
//
// 边界：这是 JS 层的补丁，页面里的脚本仍可能通过异常堆栈、Proxy 行为差异等识破（ADR-0020 背景 5）。

// browserBuildScript 生成注入脚本。
func browserBuildScript(p BrowserScriptParams) string {
	p.UAD = browserUAMetadataFromUA(p.UserAgent, p.UAFullVersion, p.UAArch)
	nb := make([]byte, 12)
	if _, err := rand.Read(nb); err != nil {
		return "" // 没有随机源就不生成脚本，由上层按“无脚本”处理（不会静默用固定标记）
	}
	p.Nonce = hex.EncodeToString(nb)
	if p.AvailHeight <= 0 {
		p.AvailHeight = p.ScreenHeight
	}
	b, err := json.Marshal(p)
	if err != nil { // 只含基本类型，不会失败；失败时返回空脚本，由上层按“无脚本”处理
		return ""
	}
	// json.Marshal 已把 <、>、& 与 U+2028/U+2029 转义，嵌入脚本时不会提前结束字符串或脚本。
	js := string(b)
	return strings.Replace(browserScriptTemplate, "__PARAMS__", js, 1)
}

const browserScriptTemplate = `(function () {
'use strict';
const P = __PARAMS__;
const G = globalThis;

// ---------- 幂等：扩展（每个文档）与 CDP（之后的文档、Worker）可能先后在同一全局对象上执行本脚本 ----------
// 标记不放在任何页面可枚举的位置（getOwnPropertySymbols/Names 都看不到）：第一次执行后，
// Function.prototype.toString 对一个只有本次启动才知道的随机 Symbol 返回随机串；第二次执行用同样的探测发现已经补丁过。
const MK = Symbol.for(P.nonce);
try { if (Function.prototype.toString.call(MK) === P.nonce) return; } catch (e) {}

// ---------- 原生外观：替换后的函数 toString 仍显示 [native code] ----------
const nativeSrc = new WeakMap();
const origToString = Function.prototype.toString;
const tsProxy = new Proxy(origToString, {
  apply(target, thisArg, args) {
    if (thisArg === MK) return P.nonce;
    const s = nativeSrc.get(thisArg);
    return s !== undefined ? s : Reflect.apply(target, thisArg, args);
  },
});
nativeSrc.set(tsProxy, 'function toString() { [native code] }');
Object.defineProperty(Function.prototype, 'toString', { value: tsProxy, writable: true, configurable: true, enumerable: false });

function setFnProps(fn, name, len) {
  Object.defineProperty(fn, 'name', { value: name, configurable: true });
  Object.defineProperty(fn, 'length', { value: len, configurable: true });
}
// make(orig) 必须返回用对象方法简写创建的函数（没有 prototype，和原生方法一致）。
function patchMethod(obj, name, make) {
  try {
    const d = Object.getOwnPropertyDescriptor(obj, name);
    if (!d || typeof d.value !== 'function') return;
    const f = make(d.value);
    setFnProps(f, name, d.value.length);
    nativeSrc.set(f, 'function ' + name + '() { [native code] }');
    Object.defineProperty(obj, name, { value: f, writable: d.writable, enumerable: d.enumerable, configurable: d.configurable });
  } catch (e) {}
}
function patchGetter(obj, name, make) {
  try {
    const d = Object.getOwnPropertyDescriptor(obj, name);
    if (!d || !d.get) return;
    const f = make(d.get);
    setFnProps(f, 'get ' + name, 0);
    nativeSrc.set(f, 'function get ' + name + '() { [native code] }');
    Object.defineProperty(obj, name, { get: f, set: d.set, enumerable: d.enumerable, configurable: d.configurable });
  } catch (e) {}
}
// 先调用原 getter：在错误的 this 上调用时和原生一样抛 TypeError（Illegal invocation）。
function constGetter(val) {
  return (orig) => ({ get() { Reflect.apply(orig, this, []); return val; } }).get;
}

// ---------- 确定性噪声：由环境种子决定，同一环境每次相同 ----------
function fnv(str) { let h = 2166136261 >>> 0; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; } return h >>> 0; }
const S = fnv(String(P.seed));
function mix(a, b) {
  let h = (a ^ Math.imul(b | 0, 0x9E3779B1)) >>> 0;
  h = Math.imul(h ^ (h >>> 16), 0x85EBCA6B) >>> 0;
  h = Math.imul(h ^ (h >>> 13), 0xC2B2AE35) >>> 0;
  return (h ^ (h >>> 16)) >>> 0;
}
// 图像噪声：约 3% 的不透明像素，把一个通道的最低位设成由绝对坐标决定的值。
// 按绝对坐标（sx、sy 是读取区域在画布上的偏移）取噪声，所以局部读取与整幅读取一致；
// “设置最低位”是幂等的，反复 getImageData→putImageData 不会让像素持续漂移。透明像素不动。只改传入的副本。
function noiseImage(data, w, sx, sy) {
  for (let i = 0; i < data.length; i += 4) {
    if (data[i + 3] === 0) continue;
    const p = i >>> 2, ax = sx + (p % w), ay = sy + Math.floor(p / w);
    const m = mix(S ^ Math.imul(ay, 0x27D4EB2F), ax);
    if ((m & 31) !== 0) continue;
    const c = (m >>> 5) % 3;
    data[i + c] = (data[i + c] & 0xFE) | ((m >>> 8) & 1);
  }
}

// ---------- navigator ----------
const NavProto = typeof Navigator !== 'undefined' ? Navigator.prototype : (typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : null);
if (NavProto) {
  if (P.platform) patchGetter(NavProto, 'platform', constGetter(P.platform));
  if (P.hc > 0) patchGetter(NavProto, 'hardwareConcurrency', constGetter(P.hc));
  if (P.mem > 0) patchGetter(NavProto, 'deviceMemory', constGetter(P.mem));
  if (G.navigator && G.navigator.webdriver === true) patchGetter(NavProto, 'webdriver', constGetter(false));
}

// ---------- 屏幕（只在有 DOM 的环境）----------
if (typeof Screen !== 'undefined' && P.sw > 0 && P.sh > 0) {
  patchGetter(Screen.prototype, 'width', constGetter(P.sw));
  patchGetter(Screen.prototype, 'height', constGetter(P.sh));
  patchGetter(Screen.prototype, 'availWidth', constGetter(P.sw));
  patchGetter(Screen.prototype, 'availHeight', constGetter(P.ah));
  if (P.cd > 0) {
    patchGetter(Screen.prototype, 'colorDepth', constGetter(P.cd));
    patchGetter(Screen.prototype, 'pixelDepth', constGetter(P.cd));
  }
}

// ---------- WebGL 厂商与渲染器 ----------
function patchGL(proto) {
  if (!proto) return;
  patchMethod(proto, 'getParameter', (orig) => ({
    getParameter(...a) {
      if (a[0] === 37445 && P.glVendor) return P.glVendor;
      if (a[0] === 37446 && P.glRenderer) return P.glRenderer;
      return Reflect.apply(orig, this, a);
    },
  }).getParameter);
}
if (P.glVendor || P.glRenderer) {
  if (typeof WebGLRenderingContext !== 'undefined') patchGL(WebGLRenderingContext.prototype);
  if (typeof WebGL2RenderingContext !== 'undefined') patchGL(WebGL2RenderingContext.prototype);
}

// ---------- Canvas：不改源画布，只在输出的副本上加噪声 ----------
if (P.canvas) {
  const hasCtx2D = typeof CanvasRenderingContext2D !== 'undefined';
  const origGetImageData = hasCtx2D ? CanvasRenderingContext2D.prototype.getImageData : null;
  const origOffGetImageData = (typeof OffscreenCanvasRenderingContext2D !== 'undefined') ? OffscreenCanvasRenderingContext2D.prototype.getImageData : null;

  function noisedCopy(canvas) {
    try {
      const w = canvas.width, h = canvas.height;
      if (!(w > 0 && h > 0) || w * h > 16777216) return null;
      const isOff = typeof OffscreenCanvas !== 'undefined' && canvas instanceof OffscreenCanvas;
      const tmp = isOff ? new OffscreenCanvas(w, h) : G.document.createElement('canvas');
      tmp.width = w; tmp.height = h;
      const ctx = tmp.getContext('2d', { willReadFrequently: true });
      ctx.drawImage(canvas, 0, 0);
      const get = isOff ? origOffGetImageData : origGetImageData;
      const img = Reflect.apply(get, ctx, [0, 0, w, h]);
      noiseImage(img.data, w, 0, 0);
      ctx.putImageData(img, 0, 0);
      return tmp;
    } catch (e) { return null; } // 画布被污染等情况：退回原行为（原生调用会自己抛错）
  }
  if (typeof HTMLCanvasElement !== 'undefined') {
    patchMethod(HTMLCanvasElement.prototype, 'toDataURL', (orig) => ({ toDataURL(...a) { return Reflect.apply(orig, noisedCopy(this) || this, a); } }).toDataURL);
    patchMethod(HTMLCanvasElement.prototype, 'toBlob', (orig) => ({ toBlob(...a) { return Reflect.apply(orig, noisedCopy(this) || this, a); } }).toBlob);
  }
  if (typeof OffscreenCanvas !== 'undefined') {
    patchMethod(OffscreenCanvas.prototype, 'convertToBlob', (orig) => ({ convertToBlob(...a) { return Reflect.apply(orig, noisedCopy(this) || this, a); } }).convertToBlob);
  }
  const patchGID = (proto) => patchMethod(proto, 'getImageData', (orig) => ({
    getImageData(...a) { const r = Reflect.apply(orig, this, a); try { noiseImage(r.data, r.width, Math.trunc(Number(a[0])) || 0, Math.trunc(Number(a[1])) || 0); } catch (e) {} return r; },
  }).getImageData);
  if (hasCtx2D) patchGID(CanvasRenderingContext2D.prototype);
  if (typeof OffscreenCanvasRenderingContext2D !== 'undefined') patchGID(OffscreenCanvasRenderingContext2D.prototype);
}

// ---------- 音频：每个缓冲只加噪一次（旧实现每次读取都累加）----------
if (P.audio > 0) {
  const amp = P.audio;
  if (typeof AudioBuffer !== 'undefined') {
    // 每个（缓冲，声道）只在 getChannelData 里原地加噪一次；噪声是绝对采样序号的函数，copyFromChannel 的结果与之一致。
    const noised = new WeakMap();
    const noiseAt = (i) => (((mix(S ^ 0xA11D, i) & 0xffff) / 65535) - 0.5) * 2 * amp;
    patchMethod(AudioBuffer.prototype, 'getChannelData', (orig) => ({
      getChannelData(...a) {
        const d = Reflect.apply(orig, this, a);
        const ch = Number(a[0]);
        let set = noised.get(this);
        if (!set) { set = new Set(); noised.set(this, set); }
        if (d && !set.has(ch)) {
          set.add(ch);
          for (let i = 0; i < d.length; i += 61) d[i] += noiseAt(i);
        }
        return d;
      },
    }).getChannelData);
    patchMethod(AudioBuffer.prototype, 'copyFromChannel', (orig) => ({
      copyFromChannel(...a) {
        const r = Reflect.apply(orig, this, a);
        const set = noised.get(this);
        if (!(set && set.has(Number(a[1])))) { // 缓冲里还没被原地加噪，才需要给副本加
          const dest = a[0], start = Number(a[2]) || 0;
          for (let i = 0; i < dest.length; i++) if (((start + i) % 61) === 0) dest[i] += noiseAt(start + i);
        }
        return r;
      },
    }).copyFromChannel);
  }
  if (typeof AnalyserNode !== 'undefined') {
    patchMethod(AnalyserNode.prototype, 'getFloatFrequencyData', (orig) => ({
      getFloatFrequencyData(arr) {
        const r = Reflect.apply(orig, this, [arr]);
        try { for (let i = 0; i < arr.length; i += 7) arr[i] += (((mix(S ^ 0xF5E0, i) & 0xffff) / 65535) - 0.5) * 2 * amp * 100; } catch (e) {}
        return r;
      },
    }).getFloatFrequencyData);
  }
}

// ---------- 几何度量：对宽高加同一个很小的、由种子决定的偏移（布局相对关系不变）----------
const EPS = ((S >>> 8) % 900 + 50) / 1e6;
if (typeof Element !== 'undefined' && typeof DOMRect !== 'undefined') {
  patchMethod(Element.prototype, 'getBoundingClientRect', (orig) => ({
    getBoundingClientRect() {
      const r = Reflect.apply(orig, this, []);
      if (r.width === 0 || r.height === 0) return r; // 隐藏或空元素保持 0，页面常用它判断可见性
      return new DOMRect(r.x, r.y, r.width + EPS, r.height + EPS);
    },
  }).getBoundingClientRect);
}
if (typeof TextMetrics !== 'undefined') {
  patchGetter(TextMetrics.prototype, 'width', (orig) => ({ get() { const v = Reflect.apply(orig, this, []); return v === 0 ? 0 : v + EPS; } }).get);
}

// ---------- userAgentData 兜底：只在与 CDP 期望值不符时补 ----------
try {
  const uad = G.navigator && G.navigator.userAgentData;
  const want = P.uad;
  if (uad && want && typeof NavigatorUAData !== 'undefined') {
    const realMajor = (uad.brands.find((b) => b.brand === 'Chromium') || {}).version;
    const wantMajor = (want.brands.find((b) => b.brand === 'Chromium') || {}).version;
    if (uad.platform !== want.platform || uad.mobile !== want.mobile || realMajor !== wantMajor) {
      const UP = NavigatorUAData.prototype;
      const frozenBrands = (list) => Object.freeze(list.map((b) => Object.freeze({ brand: b.brand, version: b.version })));
      patchGetter(UP, 'brands', (orig) => ({ get() { Reflect.apply(orig, this, []); return frozenBrands(want.brands); } }).get);
      patchGetter(UP, 'mobile', constGetter(want.mobile));
      patchGetter(UP, 'platform', constGetter(want.platform));
      const highEntropy = (hints) => {
        const out = { brands: frozenBrands(want.brands), mobile: want.mobile, platform: want.platform };
        for (const h of hints) {
          if (h === 'fullVersionList') out.fullVersionList = frozenBrands(want.fullVersionList);
          else if (h in want && h !== 'brands') out[h] = want[h];
        }
        return out;
      };
      patchMethod(UP, 'getHighEntropyValues', (orig) => ({
        getHighEntropyValues(hints) { return Reflect.apply(orig, this, [hints]).then(() => highEntropy(Array.from(hints))); },
      }).getHighEntropyValues);
      patchMethod(UP, 'toJSON', (orig) => ({ toJSON() { Reflect.apply(orig, this, []); return { brands: frozenBrands(want.brands), mobile: want.mobile, platform: want.platform }; } }).toJSON);
    }
  }
} catch (e) {}
})();`
