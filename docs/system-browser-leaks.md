# 系统浏览器的两处泄漏边角（DoH 与 WebRTC）

适用：Windows 客户端的 TUN 模式。范围只含已核实的事实与对应的做法；没有实机验证的部分写明是推断。

## 现状（代码依据）

- Windows 的 DNS 防护（WFP，`internal/client/wfp_windows.go`）只屏蔽**远端端口 53** 的 UDP/TCP，放行 AERO 自己的程序和 TUN 网卡。
- 桌面端的指纹浏览器启动时带 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`（`internal/desk/browser.go`），WebRTC 只走代理。系统自带的 Chrome/Edge 没有这个限制。

## 边角一：系统浏览器的“安全 DNS”（DoH，端口 443）

浏览器自己用 HTTPS 向某个 DoH 服务器解析域名，请求落在 443 端口，不在 WFP 的 53 端口规则里。如果这个 DoH 服务器的 IP 被分流到“直连”（例如国内 DoH），查询会绕过 AERO 的两级 DNS，运营商或该服务商能看到你访问的域名（推断，未做实机抓包）。

**做法**：系统浏览器里关掉“使用安全 DNS”（Chrome/Edge：设置 → 隐私和安全 → 安全 DNS），或选一个会走代理的海外 DoH。需要高敏场景时直接用桌面端自带浏览器。

## 边角二：系统浏览器的 WebRTC

WebRTC 的 STUN 探测是 UDP，端口常见 3478 或 19302。若目标 STUN 服务器的 IP 落在直连网段，且浏览器没有限制 WebRTC，页面脚本可能读到本机真实出口地址（推断；宿主机普通浏览器的实测结果是没有泄漏，但这取决于所选 STUN 服务器的地址是否被分流到直连）。

**做法**：高敏场景使用桌面端自带浏览器（已限制 WebRTC）；系统浏览器可装限制 WebRTC 的扩展，或在浏览器设置里关闭 WebRTC 的非代理 UDP。

## 没有做的事

没有在客户端里加自动检测或拦截：读取各浏览器“安全 DNS”设置要解析各自的配置文件，不同浏览器、版本差异大，容易误报；拦截 STUN 端口则会影响正常的视频通话。先以文档告知，等有明确需求再决定是否做成开关。
