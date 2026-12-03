// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package desk

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Firefox 指纹注入（ADR-0020 补充）。
//
// 为什么不用扩展：本程序下载的 Firefox 内核（Playwright 构建）是 REQUIRE_SIGNING=true、MOZ_ALLOW_ADDON_SIDELOAD=false 的构建，
// 未签名的扩展无论放在 profile/extensions、用策略安装还是改 xpinstall.signatures.required 都不会加载，
// 旧的“指纹扩展”从来没有生效过。这里改走 autoconfig + JSWindowActor：
//
//	① 内核目录里的 autoconfig（Playwright 内核是 playwright.cfg，其它内核是 aero.cfg）在主进程启动时执行，
//	   把 <内核目录>/aero-fp 映射成 resource://aero-fp/，并注册窗口 Actor（脚本逻辑在下面的 browserFirefoxAutoconfigBlock）。
//	② 每个环境一个模块文件 aero-fp/env-<环境ID>.sys.mjs，里面内嵌该环境的注入脚本；cfg 按环境变量 AERO_FP_ID 选中它，
//	   所以多个环境同时运行互不串。模块必须放在内核目录：内容进程的沙箱读不到 profile 目录，也拿不到用户态的字符串偏好。
//	③ Actor 在页面脚本运行之前（DOMWindowCreated）用 Debugger 在页面自己的全局对象里执行脚本（与 Playwright 的 Juggler 同一手法，绕过 CSP），
//	   脚本与 Chrome 共用（browser_script.go），所以屏幕、WebGL、Canvas/音频噪声、原生外观与 Chrome 一致。
//
// 边界：Worker 里没有注入（Worker 的 UA、平台、核数、语言由偏好覆盖，时区由 TZ 环境变量覆盖）；页面脚本仍可能通过堆栈等方式识破 JS 层补丁。

const (
	browserFFBeginMark = "// ---- AERO-BEGIN（自动生成，勿手改）----"
	browserFFEndMark   = "// ---- AERO-END ----"
	browserFFModuleDir = "aero-fp"
)

// browserFirefoxAutoconfigBlock 是写进内核 autoconfig 的 Aero 代码：窗口标题 + 指纹注入 Actor 的注册。
// 任何失败都静默，不影响浏览器启动；没有 AERO_FP_ID 环境变量时（手动启动）什么也不做。
const browserFirefoxAutoconfigBlock = browserFFBeginMark + `
(function () {
  try {
    var AS = (typeof Services !== "undefined") ? Services : null;
    if (!AS) return;
    var AC = Components;
    // 窗口标题：AERO · 环境名（环境名由 AERO_ENV_NAME 传入）
    if (AS.env.exists("AERO_ENV_NAME")) {
      var prefix = "AERO · " + AS.env.get("AERO_ENV_NAME");
      AS.obs.addObserver(function (win) {
        try {
          win.addEventListener("load", function () {
            try {
              var de = win.document.documentElement;
              if (de.getAttribute("windowtype") !== "navigator:browser") return;
              de.setAttribute("data-title-default", prefix);
              de.setAttribute("data-title-private", prefix + " (隐私)");
              de.setAttribute("data-content-title-default", "CONTENT_TITLE — " + prefix);
              de.setAttribute("data-content-title-private", "CONTENT_TITLE — " + prefix + " (隐私)");
              if (win.gBrowser && win.gBrowser.updateTitlebar) win.gBrowser.updateTitlebar();
            } catch (e) {}
          }, { once: true });
        } catch (e) {}
      }, "domwindowopened");
    }
    // 指纹注入：只接受纯数字的环境 ID，避免环境变量拼出任意模块路径
    if (AS.env.exists("AERO_FP_ID")) {
      var id = AS.env.get("AERO_FP_ID");
      if (/^[0-9]{1,18}$/.test(id)) {
        var dir = AS.dirsvc.get("GreD", AC.interfaces.nsIFile);
        dir.append("` + browserFFModuleDir + `");
        var rph = AS.io.getProtocolHandler("resource").QueryInterface(AC.interfaces.nsIResProtocolHandler);
        rph.setSubstitution("aero-fp", AS.io.newFileURI(dir));
        ChromeUtils.registerWindowActor("AeroFp", {
          child: {
            esModuleURI: "resource://aero-fp/env-" + id + ".sys.mjs",
            events: { DOMWindowCreated: {}, DOMDocElementInserted: {} },
          },
          allFrames: true,
          includeChrome: false,
          safeForUntrustedWebProcess: true,
        });
      }
    }
  } catch (e) {}
})();
` + browserFFEndMark + "\n"

// browserFirefoxAutoconfigPref 在没有自带 autoconfig 的内核上启用 aero.cfg。
const browserFirefoxAutoconfigPref = `// Aero：启用 autoconfig
pref("general.config.filename", "aero.cfg");
pref("general.config.obscure_value", 0);
pref("general.config.sandbox_enabled", false);
`

// browserFirefoxActorModule 生成某个环境的 Actor 模块：内嵌注入脚本，在页面全局对象里执行。
// 脚本是幂等的（浏览器_script 里有随机标记），所以 DOMWindowCreated 与 DOMDocElementInserted 两次执行不会重复补丁。
func browserFirefoxActorModule(script string) (string, error) {
	lit, err := json.Marshal(script)
	if err != nil {
		return "", err
	}
	return "// Aero 指纹注入 Actor（自动生成）\nconst SCRIPT = " + string(lit) + ";\n" + browserFirefoxActorBody, nil
}

const browserFirefoxActorBody = `const Cu = Components.utils;
let dbg = null;
function getDebugger() {
  if (dbg) return dbg;
  let add = null;
  for (const u of ["moz-src:///devtools/platform/jsdebugger.sys.mjs", "resource://gre/modules/jsdebugger.sys.mjs"]) {
    try { add = ChromeUtils.importESModule(u).addDebuggerToGlobal; break; } catch (e) {}
  }
  if (!add) throw new Error("AERO: 没有可用的 jsdebugger 模块");
  const g = Cu.Sandbox(Services.scriptSecurityManager.getSystemPrincipal(), { freshCompartment: true });
  add(g);
  dbg = new g.Debugger();
  return dbg;
}
export class AeroFpChild extends JSWindowActorChild {
  handleEvent() {
    const win = this.contentWindow;
    if (!win) return;
    // 只处理网页：扩展、浏览器自身页面（系统主体）不动
    const href = win.location.href;
    if (/^(moz-extension|chrome|resource|view-source|about:(?!blank|srcdoc))/.test(href)) return;
    const pr = win.document.nodePrincipal;
    if (pr.isSystemPrincipal || pr.isAddonOrExpandedAddonPrincipal) return; // 扩展页里嵌的 about:blank 子框架继承扩展主体，同样排除
    const d = getDebugger();
    const dg = d.addDebuggee(win);
    try {
      const r = dg.executeInGlobal(SCRIPT, { url: "aero-fp.js", bypassCSP: true });
      if (r && "throw" in r) throw new Error("AERO: 注入脚本执行出错");
    } finally {
      d.removeDebuggee(win);
    }
  }
}
`

// browserFFMu 串行化对内核目录 autoconfig 的写入：多个环境同时启动同一个内核时不会互相踩临时文件。
var browserFFMu sync.Mutex

// browserEnsureFirefoxAutoconfig 保证内核目录的 autoconfig 里有 Aero 代码块。幂等：内容没变就不写。
// Playwright 内核在 browser/defaults/preferences/00-playwright-prefs.js 里把 general.config.filename 固定成 playwright.cfg，
// 而且应用级偏好后于 GRE 级加载，我们另起文件改不掉它，所以直接把代码块放进 playwright.cfg（只改本程序下载的内核）。
func browserEnsureFirefoxAutoconfig(appDir string) error {
	if appDir == "" {
		return nil
	}
	browserFFMu.Lock()
	defer browserFFMu.Unlock()
	cfgName := "aero.cfg"
	_, errCfg := os.Stat(filepath.Join(appDir, "playwright.cfg"))
	_, errPW := os.Stat(filepath.Join(appDir, "browser", "defaults", "preferences", "00-playwright-prefs.js"))
	if errCfg == nil || errPW == nil {
		// Playwright 内核：general.config.filename 被固定成 playwright.cfg（应用级偏好后于 GRE 级加载，另起文件改不掉）。
		// 旧版本程序曾把 playwright.cfg 删掉，这里重建它（只剩一行注释与 Aero 代码块）。
		cfgName = "playwright.cfg"
	} else {
		pd := filepath.Join(appDir, "defaults", "pref")
		if err := os.MkdirAll(pd, 0o755); err != nil {
			return err
		}
		if err := writeFileIfChanged(filepath.Join(pd, "aero-autoconfig.js"), []byte(browserFirefoxAutoconfigPref)); err != nil {
			return err
		}
	}
	path := filepath.Join(appDir, cfgName)
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	base := stripFirefoxAeroBlock(string(old))
	if base == "" {
		base = "// Aero autoconfig（第一行必须是注释）\n"
	}
	next := base
	if next != "" && !strings.HasSuffix(next, "\n") {
		next += "\n"
	}
	next += browserFirefoxAutoconfigBlock
	return writeFileIfChanged(path, []byte(next))
}

// stripFirefoxAeroBlock 去掉已有的 Aero 代码块（含标记行）。
func stripFirefoxAeroBlock(s string) string {
	i := strings.Index(s, browserFFBeginMark)
	if i < 0 {
		return s
	}
	j := strings.Index(s[i:], browserFFEndMark)
	if j < 0 {
		return s[:i] // 结束标记丢了：丢弃残缺块，重新写
	}
	rest := s[i+j+len(browserFFEndMark):]
	return s[:i] + strings.TrimPrefix(rest, "\n")
}

// writeFileIfChanged 内容相同就不写：多个环境同时启动同一个内核时避免互相覆盖，也避开 Windows 上正被读取的文件。
func writeFileIfChanged(path string, data []byte) error {
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
		return nil
	}
	tmp := path + ".aero-tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp) // 清理临时文件；失败只是留一个小文件
		return err
	}
	return nil
}

// browserWriteFirefoxInject 为一个环境写注入模块并保证 autoconfig 就绪。appDir 必须是本程序下载的内核目录。
func browserWriteFirefoxInject(appDir string, profileID int64, script string) error {
	if appDir == "" {
		return errors.New("不是本程序下载的内核目录，无法注入指纹")
	}
	if script == "" {
		return errors.New("注入脚本为空")
	}
	if err := browserEnsureFirefoxAutoconfig(appDir); err != nil {
		return fmt.Errorf("写 Firefox autoconfig 失败: %w", err)
	}
	mod, err := browserFirefoxActorModule(script)
	if err != nil {
		return err
	}
	dir := filepath.Join(appDir, browserFFModuleDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, fmt.Sprintf("env-%d.sys.mjs", profileID)), []byte(mod), 0o644)
}

// browserRemoveFirefoxInject 删除一个环境的注入模块 env-<id>.sys.mjs（环境被删除时调用）；文件不存在是正常情况。
func browserRemoveFirefoxInject(appDir string, profileID int64) {
	if appDir == "" {
		return
	}
	_ = os.Remove(filepath.Join(appDir, browserFFModuleDir, fmt.Sprintf("env-%d.sys.mjs", profileID)))
}
