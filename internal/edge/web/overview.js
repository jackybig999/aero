// AERO Edge Console - 总览（ADR-0031 第 6 部分）。只调 C13：/admin/v1/status、/node、/users?limit=1、/geodata、/purity。
(() => {
  'use strict';
  const C = window.AeroConsole;
  const L = window.AeroLogic;
  if (!C || !L) return;
  const $ = (id) => document.getElementById(id);
  const esc = C.escapeHtml;

  const data = { status: null, node: null, geodata: null, purity: null, usersSummary: null };

  async function getJSON(path) {
    const res = await C.fetch(path);
    if (!res.ok) throw new Error(`${path}: ${res.status}`);
    return res.json();
  }
  const now = () => Math.floor(Date.now() / 1000);

  function setBar(bar, pct) {
    bar.style.width = `${Math.max(0, Math.min(100, pct)).toFixed(1)}%`;
    bar.classList.toggle('warn', pct >= 80 && pct < 92);
    bar.classList.toggle('bad', pct >= 92);
  }

  function renderStatus(st) {
    $('appVersion').textContent = `v${st.version}${data.node ? ` • ${data.node.protocol}` : ''}`;
    $('nodeStatus').textContent = st.ready ? '运行正常' : '尚未就绪';
    $('nodeDot').classList.toggle('bad', !st.ready);
    $('ovOnline').textContent = st.sessions.active;
    $('ovTunnels').textContent = st.sessions.tunnels;
    $('ovUptime').textContent = L.fmtDuration(st.uptime_sec);
    $('vpsUptime').textContent = `运行 ${L.fmtDuration(st.uptime_sec)}`;
    const days = st.cert && st.cert.not_after > 0 ? st.cert.days_left : null;
    $('ovCert').textContent = days === null ? '无' : String(days);
    $('ovCert').parentElement.classList.toggle('tile-bad', days !== null && days <= 3);
    $('ovCert').parentElement.classList.toggle('tile-warn', days !== null && days > 3 && days <= 14);
    const h = st.host || {};
    $('cpuPct').textContent = `${(h.cpu_percent || 0).toFixed(1)}%`;
    setBar($('cpuBar'), h.cpu_percent || 0);
    const memPct = h.mem_total > 0 ? (h.mem_used / h.mem_total) * 100 : 0;
    $('memDetail').textContent = `${L.fmtBytes(h.mem_used)} / ${L.fmtBytes(h.mem_total)}（${memPct.toFixed(0)}%）`;
    setBar($('memBar'), memPct);
    const diskPct = h.disk_total > 0 ? (h.disk_used / h.disk_total) * 100 : 0;
    $('diskDetail').textContent = `${L.fmtBytes(h.disk_used)} / ${L.fmtBytes(h.disk_total)}（${diskPct.toFixed(0)}%）`;
    setBar($('diskBar'), diskPct);
    $('netRxRate').textContent = L.fmtRate(h.net_rx_bps || 0);
    $('netTxRate').textContent = L.fmtRate(h.net_tx_bps || 0);
    $('netTotal').textContent = `${L.fmtBytes(h.net_rx_total || 0)} / ${L.fmtBytes(h.net_tx_total || 0)}`;
    $('loadAvg').textContent = [h.load1, h.load5, h.load15].map((v) => (v || 0).toFixed(2)).join(' / ');
  }

  function renderNode(n) {
    $('nodeDomain').textContent = n.domain || '—';
    $('adminSubUrl').textContent = n.admin_subscription_url || '尚未初始化管理员账号（在节点上执行 aero admin init）';
    if (data.status) $('appVersion').textContent = `v${data.status.version} • ${n.protocol}`;
  }

  function renderUsers(sm) {
    $('ovUsers').textContent = sm.total;
    $('ovUsersOnline').textContent = sm.online;
  }

  function renderAlerts() {
    const list = L.collectAlerts({ ...data, now: now() });
    const ul = $('ovAlerts');
    const badge = $('ovAlertsBadge');
    if (!data.status) return;
    if (!list.length) {
      ul.innerHTML = '<li class="alert-item ok">一切正常：证书、出站、名单同步和用户状态都没有需要处理的事。</li>';
      badge.textContent = '正常';
      badge.className = 'badge badge-success';
      return;
    }
    ul.innerHTML = list.map((a) => `<li class="alert-item ${a.level}"><span>${esc(a.text)}</span>${a.goto ? `<button class="btn btn-sm btn-outline" type="button" data-goto="${esc(a.goto)}">去处理</button>` : ''}</li>`).join('');
    const worst = list[0].level;
    badge.textContent = `${list.length} 项`;
    badge.className = `badge ${worst === 'bad' ? 'badge-danger' : worst === 'warn' ? 'badge-warning' : ''}`;
  }

  let statusBusy = false, slowBusy = false, purityDone = false;
  async function pollStatus() {
    if (statusBusy) return; // 上一次还没回来（网络慢）就不叠加请求
    statusBusy = true;
    try {
      data.status = await getJSON('/admin/v1/status');
      renderStatus(data.status);
      renderAlerts();
    } catch (e) {
      $('nodeStatus').textContent = '无法读取状态';
    } finally {
      statusBusy = false;
    }
  }
  async function pollSlow() {
    if (slowBusy) return;
    slowBusy = true;
    // 出口体检只在首屏取一次：服务端缓存 5 分钟，过期后的 GET 会触发真实出站探测，总览开着不能让 VPS 每 5 分钟去探一次 Google/YouTube/Gemini
    const jobs = [
      ['node', '/admin/v1/node', renderNode],
      ['geodata', '/admin/v1/geodata', null],
      ['usersSummary', '/admin/v1/users?limit=1', renderUsers],
    ];
    if (!purityDone) { purityDone = true; jobs.push(['purity', '/admin/v1/purity', null]); }
    await Promise.all(jobs.map(async ([key, path, render]) => {
      try {
        const v = await getJSON(path);
        data[key] = key === 'usersSummary' ? v.summary : v;
        if (render) render(data[key]);
        renderAlerts(); // 每项取到就刷新：体检探测可能要十几秒，不能让它拖住其他项
      } catch (e) { /* 取不到就不报这一项（collectAlerts 会跳过缺失的块） */ }
    }));
    slowBusy = false;
  }

  $('btnCopyAdminSub').addEventListener('click', () => {
    const t = $('adminSubUrl').textContent.trim();
    if (t.startsWith('http')) C.copyText(t);
  });

  pollStatus();
  pollSlow();
  setInterval(() => { if (!document.hidden) pollStatus(); }, 3000);
  setInterval(() => { if (!document.hidden) pollSlow(); }, 30000);
  // 其他页改了会影响总览的数据（名单同步、缺省值等）后可以请求立即刷新
  document.addEventListener('aero:refresh-overview', pollSlow);
  window.AeroOverview = { data };
})();
