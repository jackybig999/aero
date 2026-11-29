# ADR-0020 指纹浏览器模块：官方内核 + 常驻 CDP 注入 + 本地认证代理中继（路线 A）

状态：accepted（2026-11-27；路线 A 与模块布局 L2 由用户 2026-11-27 决定，B、C 后续做；决定 4 经真实浏览器实测后修订，见该条）
关系：细化 PROJECT_RULES“desk 组件”；与 ADR-0009 的关系见“模块布局”（不修订 ADR-0009）

## 背景
对照最新文档，现有 desk 浏览器模块的框架有以下差距（来源见末尾）：

1. **扩展注入失效**：Chrome 137 起正式版忽略 `--load-extension`；Chromium 与 Chrome for Testing（CfT）仍支持。现有 `LaunchChrome` 在没有下载内核时回退到本机 Chrome，此时扩展不会加载。
2. **一次性 CDP 注入失效**：`Page.addScriptToEvaluateOnNewDocument` 与 `Emulation.*` 覆写属于“某个 target 的某个会话”，会话关闭后失效；现有 `sendCDPAddScript` 连上就断开，且只覆盖启动时已有的标签页。（会话关闭后清除，依据 Chromium `InspectorPageAgent::disable` 的行为，待真机验证。）
3. **Client Hints 与 UA 不一致**：`--user-agent` 只改请求头，不改 `userAgentData` 与 `sec-ch-ua*`；须用 `Emulation.setUserAgentOverride` 带 `userAgentMetadata`，且每个 target（含 Worker）都要设。
4. **带认证的代理不可用**：Chrome 的 `--proxy-server` 不支持 SOCKS5 用户名密码，参数里写入的凭据被忽略；现有 `ChromeProxyArg` 直接丢弃凭据。
5. **能力上限**：纯 JS 注入可被 `Function.prototype.toString` 链、属性描述符、Worker 内取值、异常堆栈识别；行业前沿是引擎级补丁（Firefox 系有 Camoufox，Chromium 系为自编译补丁版）。官方内核加注入只能做到“一致、不低级穿帮”。
6. **Firefox 内核下载已坏**：`playwright.azureedge.net` 已退役（Playwright 1.50 起改用 `cdn.playwright.dev`）。

另有配置层问题（代码已核实）：UI 的“Aero 代理 / 系统代理”模式后端只认 `custom`，其余一律直连；语言默认取宿主系统语言，与出口地区矛盾；`country`、`webrtc_block` 在后端丢失；每次保存都新增一行代理；代理密码明文入库，`EncryptField` 无人调用；克隆只改噪点。

## 决定

**1. 路线与能力边界。** 先做 A：官方 CfT + 常驻 CDP 注入。B（Firefox 路线集成 Camoufox，须先按 L0 §7.6 核对许可证）与 C（自编译补丁 Chromium）后续各自写 ADR。界面与文档 **MUST NOT** 写“不可检测”“抗所有检测”；A 的定位是“环境一致、隔离、不出现低级矛盾”。

**2. 引擎抽象。** 浏览器模块对外只暴露 `Engine` 抽象（启动、停止、状态、注入健康度）。A 的实现是 `chrome`（CfT）；B、C 以后各加一个实现，不改调用方。

**3. 内核来源。** 指纹环境只使用 CfT / Chromium（下载到 `kernels/chrome_<版本>`）。**不再回退到本机安装的 Chrome**：137+ 正式版不加载扩展、更新不可控。内核列表仍可显示本机 Chrome，但标注“不支持指纹环境”。

**4. 注入机制：CDP 为主、扩展补首个文档（2026-11-27 实测后修订；原稿为“只用 CDP、移除扩展”）。**
- 原稿的前提不成立：Chromium 156 实测，用户从链接、`window.open` 或 `Target.createTarget{url}` 打开的新标签页，首个文档在会话接管（`attachedToTarget`）之前已经提交，`addScriptToEvaluateOnNewDocument` 与接管期间的 `Runtime.evaluate` 都补不上，首个文档里 `navigator` 等是真实值（同标签页随后的导航才被注入）。浏览器自己管理的扩展内容脚本（MV3，`world: MAIN`，`document_start`，`all_frames`）没有这个竞态。
- 分工：**扩展**负责页面与 iframe 的每个文档（含首个）；**CDP**负责引擎层覆写（时区、语言、UA 与 Client Hints）、Worker、以及扩展覆盖不到的页面。两处执行同一份脚本，脚本带幂等标记，同一全局对象只补丁一次。扩展只对 Chrome for Testing / Chromium 有效（见决定 3）。
- 浏览器级连接：`--remote-debugging-port=<随机端口>`、`--remote-debugging-address=127.0.0.1`，并用 `--remote-allow-origins=<专用 Origin>` 只放行本模块的连接来源（Chrome 111 起默认拒绝带 Origin 的 WebSocket）；连接与浏览器进程同生共死，断开后退避重连并对已有 target 重放。
- 在浏览器级会话发 `Target.setAutoAttach{autoAttach, waitForDebuggerOnStart, flatten, filter:[{type:tab, exclude}, {}]}`，并对页面 target 再设一次以覆盖 iframe、Worker。每个新 target 在恢复前先下发：`Page.enable`（缺它时已注册的脚本不会在新文档上执行，实测）、`Page.addScriptToEvaluateOnNewDocument`（不传 `runImmediately`，避免重连重放时补丁两次）、`Emulation.setTimezoneOverride`、`Emulation.setLocaleOverride`、`Emulation.setUserAgentOverride`（带完整 `userAgentMetadata`），最后 `Runtime.runIfWaitingForDebugger`——任何一步失败都必须恢复，否则页面永久挂起。绝不 `Page.disable`（会清空已注册脚本）。
- `userAgentData` 以 CDP 的 `userAgentMetadata` 为准；脚本只在发现与期望值不符（新标签页首个文档来不及被 CDP 覆写）时兜底，不无条件改写。
- 界面显示“注入健康”（已注入的 target 数、最近错误）。
- 桌面端退出前 **MUST** 先软关闭所有运行中的环境（保存会话），否则新开标签页会失去 CDP 覆写。
- 风险：调试端口在本机回环上对同机其他进程可连。接受此风险（同机同用户进程本来就能读环境目录），随机端口、仅回环、专用 Origin；后续评估 `--remote-debugging-pipe`。重连期间新开的 target 不会被暂停，处于未覆写状态（软性 fail-open），重连持续失败应告警或终止浏览器（待实现）。

**5. 注入脚本重写。** 原型级 getter 与统一的“伪装为原生函数”辅助；噪声由种子确定性生成，**MUST NOT** 修改画布源数据，覆盖 `toDataURL`/`toBlob`/`getImageData`/`OffscreenCanvas`；覆盖 WebGL 参数与扩展、音频、字体度量、ClientRects、屏幕与窗口度量；同一脚本经自动附加覆盖 Worker 与 iframe。

**6. 代理：每环境一个本地认证中继。**
- 中继监听 127.0.0.1 随机端口，浏览器只连中继；上游支持 http、https、socks5，含用户名密码；域名交给上游解析（不在本机解析，避免 DNS 泄漏）。
- 出站模式语义：`aero` = 上游指向本机 Aero 客户端常驻代理（地址经接口注入，浏览器模块不直接依赖网络组件）；`custom` = 用户录入的购买代理；`direct` / `system` = 不设代理，走宿主当前路由。后端对未知模式 **MUST** 拒绝，而不是静默直连。
  - 2026-11-27 补充：四种方式互相独立，**只有 `custom`（界面称“住宅 IP”）可以链式**，上一跳为 `aero`（本机 Aero 常驻代理）或 `system`（检测到的宿主静态系统代理），上一跳不可用时拒绝启动，不会改走直连。其他模式带链式设置一律报错（`DESK_EGRESS_CHAIN_INVALID`），不悄悄忽略。系统代理检测不含 Aero 自己的虚拟网卡 aero0（它单独显示，且开启时系统/直连出口会被 Aero 按分流接管）。住宅 IP 启动前先经完整链路做一次连通检查，失败即报出阶段（`DESK_EGRESS_PROBE_FAILED`）。
  - 2026-11-27 补充（外观）：不改浏览器源码，用配置与扩展给 Chrome/Firefox 套 Aero 外观——Chrome：主题扩展（强调色按环境）、Aero 新标签页（注入扩展的 chrome_url_overrides）、Windows 窗口标题前缀与图标（只改窗口，不改页面标题，网页不可见）；Firefox：profile 的 userChrome.css、本程序下载的内核目录里的 autoconfig（窗口标题）与精简偏好/策略。只写环境数据目录与自己下载的内核目录，不动宿主系统与用户自己安装的浏览器。Chrome 的三点菜单与 Firefox 的部分原生界面在不改源码时无法重做，那属于自编译路线（见 C 路线）。
- `browser` 场景在出口不可用时 fail-closed（PROJECT_RULES“流量场景”）：`aero` 与 `custom` 模式上游不可达时中继直接拒绝连接，**MUST NOT** 回落直连。
- WebRTC：保持 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`。
- 凭据落盘：代理密码加密保存（AES-256-GCM）。密钥来源：Windows 用 DPAPI（`CryptProtectData`）；其他平台用数据目录里权限 0600 的随机密钥文件。旧的明文行在首次读取时迁移，迁移前先备份数据库（沿用“破坏性变更先归档”）。

**7. 指纹模型。** `FingerprintConfig` 增加 `schema_version`、`country`、`preset`；旧配置按缺省值兼容读取，不做破坏性迁移。
- 按操作系统预设成套生成（UA、平台、GPU、分辨率、CPU、内存、字体集），预设之间不得混用（Windows 预设不出现 Apple GPU，反之亦然）。
- UA 版本取实装内核的完整版本号。
- 时区、语言、国家默认跟随代理出口 IP 的探测结果，用户可覆盖；**MUST NOT** 默认取宿主系统语言。
- 克隆 **MUST** 重新生成种子与硬件参数。

**8. 错误码与数据。** 新增 `DESK_` 前缀错误码登记到 `api/errors.yaml`。环境数据目录保持 `profiles/<id>/userdata`。环境与出口绑定的保留期沿用 PROJECT_RULES“个人信息”。

**9. 验证。**
- 本地检测页：随浏览器模块内嵌，只在回环上服务，读取全维度指纹，与该环境的期望值对比并输出 JSON；不依赖外部检测站（外部站点只作人工参考）。
- 真实浏览器集成测试：用环境变量 `AERO_REQUIRE_BROWSER=1` 强制要求浏览器可用，缺少时失败而不是跳过（沿用 `AERO_REQUIRE_NETNS` 的做法）；测试不改变生产代码分支。
- 单元测试覆盖：预设一致性、代理中继（认证、fail-closed、DNS 不在本机解析）、CDP 会话重放（用假 CDP 服务端）。

**10. 实施顺序**（每步先写 `tmp/step.md`，一步一件事，非生成文件不超过 3 个，每步跑 `bash tmp/gate.sh`）：
布局骨架与接口 → 代理中继 → 出站模式语义与凭据加密 → 常驻 CDP 会话 → 注入脚本重写 → 指纹模型与预设 → 配置回显与克隆修复 → 检测页与真实浏览器验证 → 内核来源收口。

## 模块布局（决定：L2 平铺 + 文件前缀，用户 2026-11-27 决定）
用户要求：浏览器模块独立、不与 desk 其余部分（网络桥、AI 工具、API 矩阵、审计）穿插，只留接口调用。规则现状：
- `tools/check-imports.sh` 只禁止跨组件 import；PROJECT_RULES“目录布局”写明“最多两级”（ADR-0009），所以不建 `internal/desk/browser/` 子包，也不把浏览器拆成独立组件（`cmd/desk` 不能 import 其他组件）。

做法：模块的全部文件放在 `internal/desk/`，文件名统一前缀 `browser_`（测试文件同样）。
- `browser_ports.go`：模块对外部的全部依赖（代理地址、日志、环境数据存取等），由 desk 装配时注入。
- `browser_api.go`：模块对外的唯一出口（门面）。
- 边界规则（由 `browser_boundary_test.go` 在每次 `go test` 时检查）：
  1. `browser_*` 文件 **MUST NOT** 引用 `internal/desk` 里非 `browser_*` 文件声明的任何标识符；
  2. 非 `browser_*` 文件只能引用 `browser_api.go` 声明的标识符。
- 检查用 `go/parser` + `go/types`（导入包用假导入器，只解析本包标识符），按当前 GOOS 的构建约束选文件；这是“约定加测试”级别的隔离，不是编译器保证。已有的、尚未前缀化的浏览器代码（`browser.go`、`fingerprint.go`、`proxy.go` 的浏览器部分、`fetch.go`、`kernelname.go`）按实施顺序逐步迁入 `browser_*`，迁完后旧文件删除。
- 豁免：文件名以 `_real_test.go` 结尾的真实浏览器集成测试要驱动整条启动链路，有意跨越边界，不参与边界检查。
- 以后若需要编译器级隔离，再另写 ADR 修订 ADR-0009。

## 实施状态与偏离（2026-11-27）
- 已落地：决定 1–9 的主体（代理中继、出站模式与凭据加密、常驻 CDP + 内嵌扩展、重写脚本、OS 预设与出口跟随、本地自检页、真实浏览器回归、Firefox 下载源切到 cdn.playwright.dev、DESK_ 错误码登记、桌面退出前软关闭环境）。
- 偏离：`FingerprintConfig` 及其生成/归一化仍在 `fingerprint.go`（它是 desk 各处共享的数据模型，整体迁入 `browser_*` 会让边界规则无法成立）；模块只通过 `browser_api.go` 的 `BrowserScriptParams`、`BrowserCheckExpect` 等基本类型结构体取值。
- 未做：界面“注入健康”展示（`BrowserInjectionHandle.Health` 已有数据）；重连持续失败时的告警或终止浏览器；Firefox/Safari 的 system、direct 模式细节（二者属实验，P2）；CI 里装 Chrome for Testing 并设 `AERO_REQUIRE_BROWSER=1`（真实浏览器测试只认 Chromium/CfT，没有时跳过）。

## 补充（2026-11-29）：Firefox 注入改为 autoconfig + 窗口 Actor
- 事实（真实 Firefox 160 / Playwright 构建实测）：该内核 `AppConstants` 为 `REQUIRE_SIGNING: true`、`MOZ_ALLOW_ADDON_SIDELOAD: false`。未签名扩展无论放 `profile/extensions`、走策略还是改 `xpinstall.signatures.required` 都不会加载（`extensions.json` 里没有登记）。此前的“Firefox 指纹扩展”从未生效，Firefox 环境实际只有偏好级覆盖（UA、平台、核数、语言）与 `TZ` 环境变量。该内核也没有 Marionette，旧的“Marionette 端口就绪”探测永远失败（已删）。
- 新做法：内核目录里的 autoconfig（Playwright 内核固定读 `playwright.cfg`，我们把标记包围的 Aero 代码块写进它；其它内核用 `aero.cfg`）在主进程注册窗口 Actor；每个环境一个内核目录下的模块 `aero-fp/env-<ID>.sys.mjs`（内容进程沙箱读不到 profile，也拿不到用户态字符串偏好，所以放内核目录）。Actor 在 `DOMWindowCreated` 用 Debugger 在页面全局对象里执行与 Chrome 相同的注入脚本（`bypassCSP`，与 Playwright 的 Juggler 同一手法）。脚本只补 CDP 管不到的项；时区靠 `TZ`、语言与 UA 靠偏好。
- 已验证（Linux，真实 Firefox 160，两个环境同时运行）：本地自检页全部项目一致，两个环境互不串；WebGL 因无 GPU 未验证。**未在 Windows/macOS 上验证**：`TZ` 环境变量在 Windows 上对 Firefox 是否生效、autoconfig 的 `GreD` 路径，需要真机确认（起始页的自检表会直接显示）。
- 边界：Worker 里没有脚本级注入；Firefox 核数不能高于本机核数（偏好只能调低），所以 Firefox 环境的核数限制到本机核数；`deviceMemory` 与 Client Hints 在 Firefox 上不存在，不伪造。
- 不再删除 `playwright.cfg` 与 `00-playwright-prefs.js`：删掉前者而保留后者会让 Firefox 启动时因读不到配置文件而卡住。旧版本已删过的内核，注入时会重建 `playwright.cfg`。

## 后果
- 好处：时区、UA 与 Client Hints、脚本在所有标签页与 Worker 上一致生效；带认证的购买代理可用；代理密码不再明文；换引擎只加实现。
- 代价：桌面端多了常驻 CDP 连接与每环境一个代理中继；退出桌面端要先关闭环境。
- 已知限制：官方内核加注入不能抵御引擎级与 `toString` 链类检测；这是选择 A 的前提，B、C 另行处理。
- 已知限制（真实 Chromium 156 实测，2026-11-27）：带 URL 创建的新标签页，首个导航在会话接管之前已经开始，所以该标签页**首个请求**的 `sec-ch-ua*` 仍是浏览器真实值（该文档里的 JS 层由扩展与脚本兜底）。不用 `Page.reload` 补救（会重复提交 POST，或消耗一次性链接）。对策：预设默认与宿主系统同族、UA 版本取实装内核版本，使这一次的真实 Hints 与 UA 不矛盾。
- 本 ADR 不改动 `internal/client`、`internal/edge`、`internal/sub`；对 `internal/desk` 的其余部分只留接口。

## 来源
- Chrome 137 移除 `--load-extension`（正式版）：Chromium 扩展组 PSA“Removing --load-extension flag in Chrome branded builds”；Cypress issue #31690。
- CDP `Target.setAutoAttach` 的 `waitForDebuggerOnStart`、`flatten`：Chrome DevTools Protocol, Target domain。
- 会话关闭后脚本清除：Chromium `third_party/blink/renderer/core/inspector/inspector_page_agent.cc`（`disable()` 调用 `ClearAllFields()`，来自检索摘要，待真机验证）。
- Client Hints 与 `--user-agent`：`Emulation.setUserAgentOverride` 的 `userAgentMetadata`；zendriver PR #293、Pydoll 文档。
- Chrome 不支持 SOCKS5 认证、本地中继为常规做法：Chromium 代理文档与相关指南。
- JS 注入可检测与引擎级对比：Camoufox README 与各家比较文章（多为厂商材料，可信度打折）。
- Playwright CDN 迁移：Playwright 1.50 说明与相关 issue。
