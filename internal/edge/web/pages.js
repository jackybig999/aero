// AERO Edge Console - 出站与路由 / 游戏与分流 / 节点设置 / 账号与安全（ADR-0031 第 6 部分）。
// 只调 C13（/admin/v1/*）；账号与改密码是 C14（/console/api/account…，属于控制台自己的会话）。
(() => {
  'use strict';
  const C = window.AeroConsole;
  const L = window.AeroLogic;
  if (!C || !L) return;
  const $ = (id) => document.getElementById(id);
  const esc = C.escapeHtml;

  const ERR_TEXT = {
    EDGE_WARP_UNAVAILABLE: '本机没有可用的 WARP 代理：先在节点上安装 WARP 官方客户端（代理模式，端口 40000）',
    EDGE_EGRESS_UNAVAILABLE: '该出站当前连不上：确认本机 WARP 客户端在 proxy 模式并已连接（节点上执行 aero egress show）',
    EDGE_RATE_LIMITED: '操作太频繁，请稍后再试',
    EDGE_UPSTREAM_FAILED: '上游全部获取失败，现有名单保持不变',
    EDGE_PAYLOAD_TOO_LARGE: '内容超过 256 KiB',
    EDGE_BAD_REQUEST: '内容不合法',
  };

  async function api(path, opts = {}) {
    const res = await C.fetch(path, opts);
    const ct = res.headers.get('Content-Type') || '';
    const data = ct.includes('json') ? await res.json().catch(() => null) : null;
    if (!res.ok) {
      const err = new Error(ERR_TEXT[data && data.code] || (data && (data.title || data.error)) || `请求失败 (${res.status})`);
      err.status = res.status;
      err.code = data && data.code;
      err.retryAfter = res.headers.get('Retry-After');
      throw err;
    }
    return data;
  }
  const fmtTime = (ts) => (ts > 0 ? new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false }) : '—');
  const busy = (btn, on, label) => { btn.disabled = on; if (label) btn.dataset.label = btn.dataset.label || btn.textContent; btn.textContent = on && label ? label : (btn.dataset.label || btn.textContent); };

  function confirmDialog(title, body, okText, danger) {
    return new Promise((resolve) => {
      $('cfTitle').textContent = title;
      $('cfBody').textContent = body;
      const ok = $('cfOk');
      ok.textContent = okText || '确定';
      ok.className = `btn btn-sm ${danger ? 'btn-danger' : 'btn-primary'}`;
      const m = $('confirmModal');
      const opener = document.activeElement;
      const done = (v) => { m.classList.add('hidden'); ok.onclick = null; $('cfCancel').onclick = null; if (opener && opener.focus) opener.focus(); resolve(v); };
      ok.onclick = () => done(true);
      $('cfCancel').onclick = () => done(false);
      m.classList.remove('hidden');
      $('cfCancel').focus();
    });
  }

  // ── 出站与路由 ─────────────────────────────────────────────────────────
  const egress = {
    async load() {
      await Promise.all([this.loadWarp(), this.loadHop(), this.loadPurity(false)]);
    },
    async loadWarp() {
      try {
        const st = await api('/admin/v1/status');
        this.egress = st.egress || null;
        this.renderWarp(st.egress, st.warp);
      } catch (e) { $('warpStatusBadge').textContent = '读取失败'; }
    },
    // e = status.egress（2.2.0）；w = status.warp（兼容旧节点：没有 egress 时退回它）
    renderWarp(e, w) {
      const badge = $('warpStatusBadge');
      const banner = $('egressBanner');
      const available = !!(w && w.available);
      const take = e ? (e.outbounds.find((o) => o.tag === e.final) || {}).type === 'socks' : !!(w && w.enabled);
      let text;
      let cls;
      if (e && take && !e.healthy) { text = '已降级：WARP 不通，正在用 VPS 的 IP 直连'; cls = 'badge-danger'; }
      else if (take) { text = '接管：全部流量经 WARP'; cls = 'badge-success'; }
      else { text = '关闭：VPS 的 IP 直连'; cls = available ? 'badge-warning' : ''; }
      badge.textContent = text;
      badge.className = `badge ${cls}`;
      const lines = [];
      if (e && take && !e.healthy) {
        const since = e.degraded_since > 0 ? `，已持续 ${window.AeroLogic.fmtDuration(Math.floor(Date.now() / 1000) - e.degraded_since)}` : '';
        lines.push(`出站已降级${since}：默认出站“${e.final}”不通（${e.last_error || '未知原因'}），新连接正在用这台 VPS 自己的 IP 出去，目标站点能看到数据中心 IP。请检查 WARP 客户端（节点上执行 aero egress show）；恢复后会自动切回。`);
      }
      if (e && e.config_error) lines.push(`出站配置文件 egress.json 无效，节点沿用上一份可用配置：${e.config_error}`);
      banner.hidden = lines.length === 0;
      $('egressBannerText').textContent = lines.join(' ');
      const sel = $('warpToggle');
      if (document.activeElement !== sel) sel.value = take ? 'all' : 'off';
      sel.querySelectorAll('option').forEach((o) => { o.disabled = o.value === 'all' && !take && !available; });
      $('warpHint').textContent = available
        ? 'WARP 是插件：edge 只使用本机已安装的官方客户端（proxy 模式 127.0.0.1:40000），不安装、不配置它。'
        : '本机没有检测到可用的 WARP 代理：先在节点上装好 Cloudflare WARP 官方客户端（代理模式，端口 40000），这里才能开启。';
    },
    async setWarp() {
      const mode = $('warpToggle').value;
      const e = this.egress;
      const json = { method: 'PUT', headers: { 'Content-Type': 'application/json' } };
      try {
        const direct = e && (e.outbounds.find((o) => o.type === 'direct') || {}).tag;
        const socks = e && (e.outbounds.find((o) => o.type === 'socks') || {}).tag;
        if (e && (mode === 'off' ? direct : socks)) {
          await api('/admin/v1/egress', { ...json, body: JSON.stringify({ final: mode === 'off' ? direct : socks }) });
        } else { // 还没有代理出站：用兼容接口按官方默认地址新增
          await api('/admin/v1/warp', { ...json, body: JSON.stringify({ enabled: mode !== 'off', all: mode === 'all' }) });
        }
        C.showToast(mode === 'off' ? '出站已设为关闭（VPS 的 IP 直连）' : '出站已设为接管（全部流量经 WARP）');
        await this.loadWarp();
        document.dispatchEvent(new CustomEvent('aero:refresh-overview'));
      } catch (err) {
        C.showToast(err.message);
        this.loadWarp();
      }
    },
    async loadHop() {
      try {
        const n = await api('/admin/v1/node');
        const multi = n.role !== 'single';
        $('hopRole').textContent = { single: '单节点（直接出口）', ingress: '入口（转给下一跳）', egress: '出口（接收上一跳）' }[n.role] || n.role;
        $('hopNext').textContent = n.next_hop_addr || '—';
        $('hopBadge').textContent = multi ? '多跳' : '直出';
        $('hopBadge').className = `badge ${multi ? 'badge-info' : ''}`;
      } catch (e) { $('hopBadge').textContent = '读取失败'; }
    },
    purityBusy: false,
    async loadPurity(refresh) {
      if (this.purityBusy) return; // 探测可能要十几秒：进行中不叠加请求，也不让先返回的一次提前恢复按钮
      this.purityBusy = true;
      const btn = $('btnRefreshPurity');
      busy(btn, true, '体检中…');
      try {
        const p = await api(`/admin/v1/purity${refresh ? '?refresh=true' : ''}`);
        this.renderPurity(p.results || {}, p.checked_at);
      } catch (e) {
        $('purityNote').textContent = `体检失败：${e.message}`;
      } finally {
        busy(btn, false);
        this.purityBusy = false;
      }
    },
    renderPurity(r, checkedAt) {
      const score = r.score || 0;
      $('purityScore').textContent = score;
      const sc = $('scoreCircle');
      sc.classList.remove('score-good', 'score-warn', 'score-bad');
      sc.classList.add(score >= 90 ? 'score-good' : score >= 60 ? 'score-warn' : 'score-bad');
      const set = (id, good, text) => {
        const item = $(id);
        item.querySelector('.badge-dot').className = `badge-dot ${good ? 'good' : 'bad'}`;
        item.querySelector('span:last-child').textContent = text;
      };
      set('badgeEgress', true, `物理出口: ${r.ip_country || '未知'}`);
      const yt = r.youtube_loc;
      const ytOK = !!yt && yt !== 'CN';
      set('badgeYT', ytOK, `YouTube: ${ytOK ? `[${yt} 原生]` : (yt === 'CN' ? '[送中 CN]' : '未检出')}`);
      set('badgeGoogle', r.google_clean && !r.google_hk_redirect, `Google: ${r.google_hk_redirect ? '[重定向 HK]' : (r.google_clean ? '[洁净正常]' : '[拦截/验证码]')}`);
      set('badgeGemini', r.gemini_ok, `Gemini AI: ${r.gemini_ok ? (r.native_gemini_ok ? '[原生解锁]' : '[WARP 解锁]') : '[区域封锁]'}`);
      // 只是说明当前出口；关闭（VPS 直连）是默认且正常的，不该显示红点
      set('badgeWarpRescue', true, `WARP 出口: ${r.is_warp_egress ? '[当前出口是 WARP]' : '[当前出口是 VPS 自己的 IP]'}`);
      $('purityNote').textContent = r.probe_error ? `上次体检出错：${r.probe_error}` : `上次体检：${fmtTime(checkedAt)}。“重新体检”每 10 分钟至多触发一次真实探测。`;
    },
  };

  // ── 游戏与分流 ─────────────────────────────────────────────────────────
  const rules = {
    gameOriginal: '',
    isDirty() { return $('gameText').value !== this.gameOriginal; },
    // 每次进入本页都会调用：有未保存的修改就只刷新状态，不覆盖编辑框（否则切走再回来修改就丢了）
    async load() { await Promise.all([this.loadGeo(), this.loadGame(this.isDirty())]); },
    async loadGeo() {
      try {
        const g = await api('/admin/v1/geodata');
        $('geodataRulesCount').textContent = `${g.rules_count} 条`;
        $('geodataLastUpdated').textContent = g.last_updated > 0 ? fmtTime(g.last_updated) : '尚未同步成功';
        $('geodataEtag').textContent = g.etag || '—';
        const stale = g.last_updated === 0 || Date.now() / 1000 - g.last_updated > 7 * 86400;
        $('geodataStatusBadge').textContent = g.last_updated === 0 ? '未同步' : (stale ? '已过期' : '正常');
        $('geodataStatusBadge').className = `badge ${stale ? 'badge-warning' : 'badge-success'}`;
      } catch (e) { $('geodataStatusBadge').textContent = '读取失败'; }
    },
    async syncGeo() {
      const btn = $('btnUpdateGeoData');
      busy(btn, true, '同步中…');
      try {
        const g = await api('/admin/v1/geodata/update', { method: 'POST' });
        C.showToast(`直连名单已同步（${g.rules_count} 条）`);
        await this.loadGeo();
        document.dispatchEvent(new CustomEvent('aero:refresh-overview'));
      } catch (e) {
        C.showToast(e.status === 429 && e.retryAfter ? `刚同步过，请 ${e.retryAfter} 秒后再试` : e.message);
      } finally { busy(btn, false); }
    },
    async loadGame(keepEdits) {
      try {
        const v = await api('/admin/v1/gamedata?text=true');
        this.renderGameStatus(v);
        if (!keepEdits) { $('gameText').value = v.text || ''; this.gameOriginal = v.text || ''; this.updateStats(); }
      } catch (e) {
        $('gameBadge').textContent = '读取失败';
        $('gameText').placeholder = e.message;
        if (!keepEdits) { $('gameText').value = ''; this.gameOriginal = ''; this.updateStats(); } // 不留旧内容冒充“当前生效”
      }
    },
    renderGameStatus(v) {
      $('gameBadge').textContent = v.source === 'override' ? '自定义名单' : '内置名单';
      $('gameBadge').className = `badge ${v.source === 'override' ? 'badge-info' : ''}`;
      $('gameSummary').textContent = `当前生效：${v.source === 'override' ? `自定义（修改于 ${fmtTime(v.updated_at)}）` : '内置默认'}；${v.rules} 条有效规则${v.ignored_lines ? `，${v.ignored_lines} 行无效被忽略` : ''}；${L.fmtBytes(v.bytes)}。`;
    },
    updateStats() {
      const s = L.gameTextStats($('gameText').value);
      const dirty = $('gameText').value !== this.gameOriginal;
      $('gameStats').textContent = `${s.lines} 行 · ${s.candidates} 条非注释行 · ${L.fmtBytes(s.bytes)} / 256 KB${dirty ? ' · 有未保存的修改' : ''}`;
      $('gameStats').classList.toggle('over', s.overLimit);
      $('btnGameSave').disabled = !dirty || s.overLimit || s.candidates === 0;
    },
    async saveGame() {
      $('gameErr').textContent = '';
      const btn = $('btnGameSave');
      const snapshot = $('gameText').value; // 保存的就是这一刻的内容；保存期间编辑框只读，避免请求期间输入的字被当成“已保存”
      $('gameText').readOnly = true;
      busy(btn, true, '保存中…');
      try {
        const v = await api('/admin/v1/gamedata', { method: 'PUT', headers: { 'Content-Type': 'text/plain; charset=utf-8' }, body: snapshot });
        this.renderGameStatus(v);
        this.gameOriginal = snapshot;
        C.showToast(`已保存并生效：${v.rules} 条有效规则${v.ignored_lines ? `（忽略 ${v.ignored_lines} 行无效）` : ''}`);
      } catch (e) {
        $('gameErr').textContent = e.status === 400 ? '没有任何有效规则或不是 UTF-8 文本，未保存。请检查格式说明。' : e.message;
      } finally { $('gameText').readOnly = false; busy(btn, false); this.updateStats(); }
    },
    async resetGame() {
      if (!(await confirmDialog('恢复内置名单', '删除自定义的游戏名单，改回内置默认名单（立即生效）？你写的内容会丢失。', '恢复', true))) return;
      try {
        await api('/admin/v1/gamedata', { method: 'DELETE' });
        C.showToast('已恢复内置名单');
        await this.loadGame(false);
      } catch (e) { C.showToast(e.message); }
    },
  };

  // ── 节点设置 ───────────────────────────────────────────────────────────
  const settings = {
    async load() { await Promise.all([this.loadNode(), this.loadDefaults(), this.loadCert()]); },
    row(k, v, hint) { return `<div class="kv-row"><dt>${esc(k)}</dt><dd>${v}${hint ? `<span class="kv-hint">${esc(hint)}</span>` : ''}</dd></div>`; },
    async loadNode() {
      try {
        const [n, st] = await Promise.all([api('/admin/v1/node'), api('/admin/v1/status')]);
        const yn = (b) => (b ? '开启' : '关闭');
        const r = (k, v, hint) => this.row(k, esc(String(v)), hint);
        $('setBasic').innerHTML = [
          r('版本', `${n.version}（${n.protocol}，API ${n.api_level}）`),
          r('域名', n.domain || '—'),
          r('订阅写入的主机', n.advertise_host || '（同域名）'),
          r('监听', `${n.listen}${st.listen_ports && st.listen_ports.length > 1 ? `（实际端口：${st.listen_ports.join('、')}）` : ''}`),
          r('角色', { single: '单节点', ingress: '入口', egress: '出口' }[n.role] || n.role),
          r('档位', n.profile || '默认'),
        ].join('');
        $('setPerf').innerHTML = [
          r('出口带宽', n.bw_total_mbps > 0 ? `${n.bw_total_mbps} Mbit/s` : '未设置', n.bw_total_mbps > 0 ? '用户少时不限速，拥塞时按用户公平分配' : '没设置就不做自适应公平限速'),
          r('拥塞控制', n.congestion_control, 'bbr：为长距离丢包线路优化（默认）；cubic：回退到传统算法'),
          r('全局并发隧道上限', n.max_conn),
          r('每用户并发上限', n.max_conn_user > 0 ? n.max_conn_user : '档位默认'),
          r('每 IP 新连接速率', n.rate_ip > 0 ? `${n.rate_ip}/秒` : '档位默认'),
        ].join('');
        $('setFeat').innerHTML = [
          r('IP 隧道（CONNECT-IP）', yn(n.connect_ip)),
          r('AI 可靠会话数', n.connect_ip_r_sessions),
          r('ECH（加密 ClientHello）', yn(n.ech_enabled)),
          r('签名 token（中台签发）', yn(n.auth_signed_token)),
          r('管理密钥入口（中台/脚本）', yn(n.remote_admin_v1), '关闭后只有控制台能管理'),
          r('中台账户同步', n.feed_host ? `${n.feed_host}${st.feed_enabled ? (st.feed_last_ok > 0 ? `（最近成功 ${fmtTime(st.feed_last_ok)}）` : '（还没成功过）') : ''}` : '未配置'),
          r('下一跳', n.next_hop_addr || '—'),
          r('本地用户数', n.local_user_count),
        ].join('');
      } catch (e) {
        ['setBasic', 'setPerf', 'setFeat'].forEach((id) => { $(id).innerHTML = `<div class="kv-row"><dd>读取失败：${esc(e.message)}</dd></div>`; });
      }
    },
    async loadCert() {
      try {
        const st = await api('/admin/v1/status');
        const c = st.cert || {};
        $('certDomain').textContent = c.domain || '—';
        $('certIssuer').textContent = c.issuer || '—';
        $('certExpires').textContent = c.not_after > 0 ? fmtTime(c.not_after) : '—';
        const days = c.not_after > 0 ? c.days_left : null;
        $('certDaysBadge').textContent = days === null ? '无证书' : `${days} 天后到期`;
        $('certDaysBadge').className = `badge ${days === null ? 'badge-danger' : days > 14 ? 'badge-success' : days > 3 ? 'badge-warning' : 'badge-danger'}`;
      } catch (e) { $('certDaysBadge').textContent = '读取失败'; }
    },
    async reloadCert() {
      const btn = $('btnCertReload');
      busy(btn, true, '加载中…');
      try {
        await api('/admin/v1/cert/reload', { method: 'POST' });
        C.showToast('证书已重新加载');
        await this.loadCert();
        document.dispatchEvent(new CustomEvent('aero:refresh-overview'));
      } catch (e) { C.showToast(e.message); } finally { busy(btn, false); }
    },
    async loadDefaults() {
      try {
        const d = await api('/admin/v1/user-defaults');
        const f = L.defaultsToForm(d);
        $('dfExpire').value = f.expireDays; $('dfLimit').value = f.limit; $('dfDevices').value = f.devices; $('dfSoonDays').value = f.soonDays; $('dfPercent').value = f.percent;
        $('defaultsBadge').textContent = `${d.expire_days > 0 ? `${d.expire_days} 天` : '不限期'} · ${d.traffic_limit_bytes > 0 ? L.fmtBytes(d.traffic_limit_bytes) : '不限量'} · ${d.max_devices} 台`;
      } catch (e) { $('defaultsBadge').textContent = '读取失败'; }
    },
    async saveDefaults(ev) {
      ev.preventDefault();
      $('dfErr').textContent = '';
      let body;
      try {
        body = L.parseDefaultsForm({ expireDays: $('dfExpire').value, limit: $('dfLimit').value, devices: $('dfDevices').value, soonDays: $('dfSoonDays').value, percent: $('dfPercent').value });
      } catch (e) { $('dfErr').textContent = e.message; return; }
      const btn = $('dfSave');
      busy(btn, true);
      try {
        await api('/admin/v1/user-defaults', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        C.showToast('已保存，新建用户立即按新缺省值');
        await this.loadDefaults();
        document.dispatchEvent(new CustomEvent('aero:defaults-changed'));
      } catch (e) { $('dfErr').textContent = e.message; } finally { busy(btn, false); }
    },
  };

  // ── 账号与安全 ─────────────────────────────────────────────────────────
  const account = {
    async load() {
      try {
        const res = await C.fetch('/console/api/account');
        const a = res.ok ? await res.json() : {};
        $('acctName').textContent = a.username || '—';
        if (a.username) { const b = $('adminUsername'); b.textContent = a.username; b.classList.remove('hidden'); $('btnLogout').classList.remove('hidden'); }
      } catch (e) { $('acctName').textContent = '读取失败'; }
      const exp = C.sessionExpiry();
      $('acctExpiry').textContent = exp > 0 ? fmtTime(exp) : '—';
      try {
        const [n, st] = await Promise.all([api('/admin/v1/node'), api('/admin/v1/status')]);
        $('secList').innerHTML = [
          settings.row('管理密钥入口（中台、脚本）', n.remote_admin_v1 ? '开启' : '关闭', n.remote_admin_v1 ? '' : '只有控制台能管理本节点'),
          settings.row('计量接口（中台拉用量）', st.usage_api ? '开启' : '关闭'),
          settings.row('签名 token（中台签发）', n.auth_signed_token ? '开启' : '关闭'),
          settings.row('信任的中台签名密钥', st.issuer_kids && st.issuer_kids.length ? esc(st.issuer_kids.join('、')) : '无'),
          settings.row('节点标识', `<span class="mono small">${esc(st.instance_id || '—')}</span>`, '删除数据目录重装会变，中台据此发现'),
        ].join('');
      } catch (e) { $('secList').innerHTML = '<div class="kv-row"><dd>读取失败</dd></div>'; }
    },
    async changeUsername(ev) {
      ev.preventDefault();
      $('nameErr').textContent = '';
      const username = $('newName').value.trim();
      if (!/^[a-z0-9]{3,32}$/.test(username)) { $('nameErr').textContent = '用户名须是 3–32 位小写字母或数字'; return; }
      const btn = $('nameSave');
      busy(btn, true);
      try {
        // 与改密码一样走原始 fetch：成功后旧 token 立即失效
        const res = await window.fetch('/console/api/account/username', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${C.getToken()}` },
          body: JSON.stringify({ password: $('namePwd').value, username }),
        });
        if (res.status === 401 || (res.headers.get('Content-Type') || '').startsWith('text/html')) { C.logout(); return; }
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.ok && data.token) {
          C.setSessionToken(data.token);
          $('nameForm').reset();
          C.showToast('用户名已更新，管理员订阅链接已更换');
          account.load();
        } else {
          $('nameErr').textContent = res.status === 403 ? '当前密码不正确' : (data.error || `修改失败 (${res.status})`);
        }
      } catch (e) { $('nameErr').textContent = `请求失败：${e.message}`; } finally { busy(btn, false); }
    },
    async changePassword(ev) {
      ev.preventDefault();
      $('pwdErr').textContent = '';
      const oldPassword = $('oldPwd').value, newPassword = $('newPwd').value;
      if (newPassword !== $('newPwd2').value) { $('pwdErr').textContent = '两次输入的新密码不一致'; return; }
      const pwBytes = new TextEncoder().encode(newPassword).length; // 服务端按字节算（中文一个字约 3 字节）
      if (pwBytes < 10 || pwBytes > 128) { $('pwdErr').textContent = '新密码长度须是 10–128 字节（英文数字符号 1 字节一个，中文约 3 字节一个）'; return; }
      const btn = $('pwdSave');
      busy(btn, true);
      try {
        // 改密码走原始 fetch：成功后旧 token 立即失效，不能让外壳把 401 当成登录过期而重载
        const res = await window.fetch('/console/api/account/password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${C.getToken()}` },
          body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }),
        });
        if (res.status === 401 || (res.headers.get('Content-Type') || '').startsWith('text/html')) { C.logout(); return; }
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.ok && data.token) {
          C.setSessionToken(data.token);
          $('pwdForm').reset();
          C.showToast('密码已更新，其他设备上的登录已失效');
          $('acctExpiry').textContent = fmtTime(C.sessionExpiry());
        } else {
          $('pwdErr').textContent = data.error === 'invalid credentials' || res.status === 403 ? '当前密码不正确' : (data.error || `修改失败 (${res.status})`);
        }
      } catch (e) { $('pwdErr').textContent = `请求失败：${e.message}`; } finally { busy(btn, false); }
    },
  };

  // ── 接线 ──────────────────────────────────────────────────────────────
  $('warpToggle').addEventListener('change', () => egress.setWarp());
  $('btnRefreshPurity').addEventListener('click', () => egress.loadPurity(true));
  $('btnUpdateGeoData').addEventListener('click', () => rules.syncGeo());
  $('gameText').addEventListener('input', () => rules.updateStats());
  $('btnGameSave').addEventListener('click', () => rules.saveGame());
  $('btnGameReload').addEventListener('click', async () => {
    if ($('gameText').value !== rules.gameOriginal && !(await confirmDialog('放弃修改', '重新载入会丢掉编辑框里还没保存的修改，继续？', '重新载入', true))) return;
    rules.loadGame(false);
  });
  $('btnGameReset').addEventListener('click', () => rules.resetGame());
  $('btnCertReload').addEventListener('click', () => settings.reloadCert());
  $('defaultsForm').addEventListener('submit', (ev) => settings.saveDefaults(ev));
  $('pwdForm').addEventListener('submit', (ev) => account.changePassword(ev));
  $('nameForm').addEventListener('submit', (ev) => account.changeUsername(ev));

  window.addEventListener('beforeunload', (ev) => { // 游戏名单有未保存的修改时，关闭/刷新页面先提醒
    if (rules.isDirty()) { ev.preventDefault(); ev.returnValue = ''; }
  });

  const loaders = { egress, rules, settings, account };
  document.addEventListener('aero:page', (ev) => { if (loaders[ev.detail]) loaders[ev.detail].load(); });
  const cur = C.currentPage();
  if (loaders[cur]) loaders[cur].load();
  if (cur !== 'account') account.load(); // 侧栏要显示管理员名与退出按钮（任何页面都要）；当前页就是 account 时上面已经加载过
  window.AeroPages = { egress, rules, settings, account };
})();
