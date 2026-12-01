# AERO UI 统一规范

目标：桌面 **AERO OS**、**客户端**、**节点控制台**、**中台（管理端、用户端）** 看起来是同一个系统。以 AERO OS 桌面端（`cmd/desk/ui`）为准：墨色底、薄荷青主色、琥珀警示、红色危险，深色为默认，同时支持浅色与跟随系统。

## 1. 唯一源与同步
- 共享基座只在 **`ui/aero-ui.css`**。各组件内嵌目录里的 `aero-ui.css` 是**生成的副本，不得手改**：改了基座就运行 `bash tools/sync-ui.sh`；`tools/gate.sh` 会运行 `bash tools/sync-ui.sh check`，副本不一致门禁失败。
- 组件自己的样式文件（`style.css`、`console.css`、`styles.css`）**只放本组件专属的布局与部件**，先加载 `aero-ui.css` 再加载它。
- 执行者（agy）**不得修改 `ui/`**；基座缺部件时在 `tmp/team/<卡号>/NEED-SHARED.md` 写清要加的类与样式，由调度补进基座。

## 2. 颜色与变量
- **颜色、圆角、字体、阴影一律用变量**（`var(--mint)`、`var(--line)`、`var(--radius-md)`、`var(--font-mono)`…），不写字面颜色（`#xxxxxx`、`rgb()`、`rgba()`）。透明度变体用基座里已有的 `--mint-soft/--mint-line/--amber-soft/--red-soft…`；确需新增语义变量，写进 NEED-SHARED.md。
- 旧蓝色主题的调色板（`#3b82f6`、`#0c111c`、`#141b2d`、`#2a3548`、`#22c55e` 等）**一律清除**：`bash tools/check-ui-colors.sh <目录>` 必须通过。
- 用到的每个 `var(--x)` 必须有定义：`bash tools/check-ui-vars.sh <目录>` 必须通过（基座里有旧变量名的兼容别名：`--blue/--green/--text-main/--text-muted/--success/--warning/--danger…`，迁移时优先改成新名字：主色 `--mint`，文字 `--text/--muted/--dim`，面板 `--card`，边线 `--line`）。
- JS 渲染的标记用**类名**切换状态，不写内联颜色（`el.style.color = '#…'`、`style="color:#…"` 都不行）。

## 3. 部件词汇（基座已提供；同类元素必须用同一个类）
| 用途 | 类 |
|---|---|
| 应用外壳、侧栏、品牌、导航 | `.aero-app` `.sidebar` `.brand` `.logo` `.brand-text` `.version-tag` `.nav-list` `.nav-item(.active)` `.nav-label` `.sidebar-footer` |
| 主区域、页头 | `.main-content` `.panel-header` `.header-actions` |
| 按钮 | `.btn` `.btn-sm` `.btn-outline` `.btn-blue`（主按钮，薄荷青实心）`.btn-success` `.btn-warning` `.btn-danger` `.icon-btn` |
| 表单 | `.form-input` `.form-select` `.input-text` `.form-group` `.form-label` `.form-grid-2` `.check-row` `.switch-row` `.fold` |
| 卡片与标记 | `.card` `.card-hd` `.pill(.on/.off/.wait/.err)` `.badge(-green/-gray/-red)` `.tag(-green/-blue)` `.status-dot(.online)` |
| 弹窗 | `.modal-overlay` `.modal` `.modal-header` `.modal-title` `.modal-body` `.modal-footer` |
| 表格、提示、登录 | `.data-table-wrap` `.data-table` `.toast(.show)` `.login-card` |

## 4. 品牌
- 标志：薄荷青圆角方块里一个白线条“A”形（与桌面端相同的 SVG，见 `cmd/desk/ui/index.html` 的 `.logo`）。名称统一以 **AERO** 开头：桌面 `AERO OS`、客户端 `AERO 客户端`、节点控制台 `AERO 节点控制台`、中台管理端 `AERO 中台`、中台用户端 `AERO 用户中心`。`<title>` 与页头用同一名称。版本号保持页面里已有的字面量（`v1.8.3`），不要改成别的写法（`tools/check-version.sh` 会检查）。
- 文案用中文；保留客户端已有的 i18n 机制，不增删语言。

## 5. 主题
- `<html data-theme="dark">` 为默认；`<head>` 里放与桌面端相同的一行脚本读取 `localStorage['aero_theme']`（`dark/light/system`）。浅色与跟随系统的覆盖规则已在基座里，组件**不要**另写主题覆盖。
- 没有主题开关的组件不需要加开关，但浅色下必须可读（只要不写字面颜色就自动成立）。

## 6. 不属于统一范围
- 节点的伪装站（`internal/edge/cover.html`、`cover.css`）**不动**：它要看起来像普通网站（BASELINE #9）。
- 第三方脚本（`jsqr.js`）不动。
