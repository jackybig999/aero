// ==============================================================================
// AERO VPN Middle-Platform Administration Console (Pure Go Native Micro-Frontend)
// 100% Full Restoration to Yesterday's Final Version (5c82197)
// ==============================================================================

const $ = (id) => document.getElementById(id);
const TOKEN_KEY = 'vpn_admin_token';
const USER_KEY = 'vpn_admin_user';

let currentTab = 'dashboard';
let cachedVpsList = [];
let autoProbeTimer = null;
let cfReady = false;

// ------------------------------------------------------------------------------
// Screen-Centered Modal Dialogs (Zero Top-Banner Popups)
// ------------------------------------------------------------------------------
let alertResolve = null;
function modalAlert(msg, title = '系统提示') {
  return new Promise((resolve) => {
    alertResolve = resolve;
    const modal = $('centerAlertModal');
    const titleEl = $('centerAlertTitleText');
    const bodyEl = $('centerAlertBody');
    if (!modal) {
      return resolve();
    }
    if (titleEl) titleEl.textContent = title;
    if (bodyEl) bodyEl.textContent = String(msg || '');
    modal.classList.add('active');
  });
}

function closeAlertModal() {
  const modal = $('centerAlertModal');
  if (modal) modal.classList.remove('active');
  if (alertResolve) {
    const fn = alertResolve;
    alertResolve = null;
    fn();
  }
}

let confirmResolve = null;
function modalConfirm(msg, title = '操作确认') {
  return new Promise((resolve) => {
    confirmResolve = resolve;
    const modal = $('centerConfirmModal');
    const titleEl = $('centerConfirmTitleText');
    const bodyEl = $('centerConfirmBody');
    if (!modal) {
      return resolve(false);
    }
    if (titleEl) titleEl.textContent = title;
    if (bodyEl) bodyEl.textContent = String(msg || '');
    modal.classList.add('active');
  });
}

function resolveConfirm(result) {
  const modal = $('centerConfirmModal');
  if (modal) modal.classList.remove('active');
  if (confirmResolve) {
    const fn = confirmResolve;
    confirmResolve = null;
    fn(result);
  }
}

// Override native alert so zero top-banner browser prompts appear!
window.alert = function(msg) {
  modalAlert(msg);
};

// ------------------------------------------------------------------------------
// Utility Helpers
// ------------------------------------------------------------------------------
function escapeHtml(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function fmtNum(n, d = 0) {
  if (n == null || isNaN(n)) return '0';
  return Number(n).toFixed(d);
}

function fmtDate(t) {
  if (!t) return '—';
  try {
    const d = new Date(t);
    if (isNaN(d.getTime())) return String(t);
    return d.toLocaleString('zh-CN', { hour12: false });
  } catch {
    return String(t);
  }
}

function fmtUptime(sec) {
  const s = Number(sec) || 0;
  if (s <= 0) return '—';
  if (s < 60) return s + '秒';
  if (s < 3600) return Math.floor(s / 60) + '分';
  if (s < 86400) return Math.floor(s / 3600) + '时' + Math.floor((s % 3600) / 60) + '分';
  return Math.floor(s / 86400) + '天' + Math.floor((s % 86400) / 3600) + '时';
}

function clampPct(n) {
  const x = Number(n) || 0;
  return Math.max(0, Math.min(100, Math.round(x)));
}

// ------------------------------------------------------------------------------
// API Client
// ------------------------------------------------------------------------------
async function apiCall(endpoint, options = {}) {
  const token = localStorage.getItem(TOKEN_KEY);
  const headers = Object.assign({}, options.headers || {});
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  if (!headers['Content-Type'] && options.body && typeof options.body === 'string') {
    headers['Content-Type'] = 'application/json';
  }

  const url = endpoint.startsWith('http') ? endpoint : `/api/v1${endpoint}`;
  const res = await fetch(url, Object.assign({}, options, { headers }));

  if (res.status === 401 && !url.includes('/auth/login')) {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    showLogin(true);
    throw new Error('鉴权失效，请重新登录');
  }

  const data = await res.json().catch(() => ({}));
  if (data && typeof data === 'object' && 'code' in data && data.code !== 0) {
    throw new Error(data.message || `API 错误 (code ${data.code})`);
  }
  return data.data !== undefined ? data.data : data;
}

// ------------------------------------------------------------------------------
// Lifecycle & Navigation
// ------------------------------------------------------------------------------
window.addEventListener('DOMContentLoaded', () => {
  checkAuth();
  initEvents();
});

function updateTopUser() {
  let name = '';
  try {
    const raw = localStorage.getItem(USER_KEY);
    if (raw) {
      const obj = JSON.parse(raw);
      name = obj.username || (obj.user && obj.user.username);
    }
  } catch {}
  if (!name) name = localStorage.getItem('last_admin_username') || 'admin';
  const el = $('topUser');
  if (el) el.textContent = name;
}

async function fetchCurrentUserFromDb() {
  try {
    const res = await apiCall('/auth/me');
    if (res && res.username) {
      localStorage.setItem('last_admin_username', res.username);
      localStorage.setItem(USER_KEY, JSON.stringify(res));
      const el = $('topUser');
      if (el) el.textContent = res.username;
    }
  } catch (_) {}
}

function checkAuth() {
  const token = localStorage.getItem(TOKEN_KEY);
  if (!token) {
    showLogin(true);
  } else {
    showLogin(false);
    updateTopUser();
    fetchCurrentUserFromDb();
    loadCurrentTab();
  }
}

function showLogin(show) {
  $('loginWrap').style.display = show ? 'grid' : 'none';
  $('appLayout').style.display = show ? 'none' : 'flex';
}

function switchTab(tabId) {
  currentTab = tabId;
  document.querySelectorAll('.menu-item').forEach(b => {
    b.classList.toggle('active', b.getAttribute('data-tab') === tabId);
  });
  document.querySelectorAll('.content-pane').forEach(p => {
    p.classList.toggle('active', p.id === `pane-${tabId}`);
  });
  
  const titles = {
    dashboard: '总览',
    users: '用户',
    vps: 'VPS',
    aero: 'AERO',
    ledger: '账本',
    subs: '订阅设置',
  };
  $('pageTitle').textContent = titles[tabId] || '管理后台';
  loadCurrentTab();
}

async function loadCurrentTab() {
  if (currentTab === 'dashboard') return await loadDashboard();
  else if (currentTab === 'users') return await loadUsers();
  else if (currentTab === 'vps') return await loadVPS();
  else if (currentTab === 'aero') return await loadAERO();
  else if (currentTab === 'ledger') return await loadLedger();
  else if (currentTab === 'subs') return await loadSubs();
}

// ------------------------------------------------------------------------------
// Event Listeners
// ------------------------------------------------------------------------------
function initEvents() {
  // Login
  $('btnLogin')?.addEventListener('click', async () => {
    const u = $('loginUser').value.trim();
    const p = $('loginPass').value;
    const errP = $('loginErr');
    errP.style.display = 'none';
    try {
      const res = await apiCall('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username: u, password: p })
      });
      if (!res.account.admin) throw new Error('该账号不是管理员');
      localStorage.setItem(TOKEN_KEY, res.token);
      localStorage.setItem(USER_KEY, JSON.stringify(res.account));
      localStorage.setItem('last_admin_username', res.account.username);
      showLogin(false);
      updateTopUser();
      loadCurrentTab();
    } catch (e) {
      errP.textContent = `登录失败: ${e.message}`;
      errP.style.display = 'block';
    }
  });

  // Logout
  $('btnLogout')?.addEventListener('click', () => {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    showLogin(true);
  });

  // Sidebar Menu Clicks
  document.querySelectorAll('.menu-item').forEach(btn => {
    btn.addEventListener('click', () => {
      switchTab(btn.getAttribute('data-tab'));
    });
  });

  // Sidebar Collapse Toggle
  $('btnToggleSidebar')?.addEventListener('click', () => {
    const sb = document.querySelector('.sidebar');
    if (!sb) return;
    sb.classList.toggle('collapsed');
    const isCollapsed = sb.classList.contains('collapsed');
    const icon = $('collapseIcon');
    if (icon) icon.textContent = isCollapsed ? '▶' : '◀';
    localStorage.setItem('admin_sidebar_collapsed', isCollapsed ? '1' : '0');
  });

  // Restore Sidebar Collapse State
  if (localStorage.getItem('admin_sidebar_collapsed') === '1') {
    document.querySelector('.sidebar')?.classList.add('collapsed');
    const icon = $('collapseIcon');
    if (icon) icon.textContent = '▶';
  }

  // Top Refresh with visual loading state
  $('btnTopRefresh')?.addEventListener('click', async () => {
    const btn = $('btnTopRefresh');
    if (!btn || btn.disabled) return;
    const oldText = btn.textContent;
    btn.disabled = true;
    btn.textContent = '🔄 刷新中...';
    try {
      await Promise.allSettled([
        loadCurrentTab(),
        fetchCurrentUserFromDb()
      ]);
    } finally {
      setTimeout(() => {
        btn.disabled = false;
        btn.textContent = oldText;
      }, 400);
    }
  });

  // VPS Modals & Actions
  $('btnOpenAddVPS')?.addEventListener('click', () => $('addVpsModal').classList.add('active'));
  $('btnCancelVPS')?.addEventListener('click', () => $('addVpsModal').classList.remove('active'));
  $('btnSaveVPS')?.addEventListener('click', saveVPS);
  $('btnRefreshProbeAll')?.addEventListener('click', () => refreshVpsAll());
  $('btnVerifyAllDomains')?.addEventListener('click', () => verifyAllDomains());
  $('btnUpgradeAll')?.addEventListener('click', () => upgradeAllNodes());

  $('vpsSelectAll')?.addEventListener('change', (e) => {
    const on = e.target.checked;
    document.querySelectorAll('.vps-checkbox').forEach(cb => { cb.checked = on; });
    updateVpsSelectedCount();
  });

  // Cert Modal Listeners
  $('btnCloseCertModal')?.addEventListener('click', () => $('certModal')?.classList.remove('active'));
  $('btnCancelCertModal')?.addEventListener('click', () => $('certModal')?.classList.remove('active'));
  $('btnRefreshCert')?.addEventListener('click', () => {
    if (currentCertVpsId) refreshCertModal(currentCertVpsId);
  });
  $('btnRenewCertNormal')?.addEventListener('click', () => renewVpsCert(false));
  $('btnRenewCertForce')?.addEventListener('click', () => renewVpsCert(true));

  // VPS Detail Modal Listeners
  $('btnCloseVpsDetailModal')?.addEventListener('click', () => $('vpsDetailModal')?.classList.remove('active'));
  $('btnCancelVpsDetail')?.addEventListener('click', () => $('vpsDetailModal')?.classList.remove('active'));
  $('btnProbeFromDetail')?.addEventListener('click', async () => {
    if (!currentDetailVpsId) return;
    await probeVPS(currentDetailVpsId);
    const v = cachedVpsList.find(x => x.id === currentDetailVpsId);
    if (v) renderVpsDetailContent(v);
  });

  // Edit Domain Modal
  $('btnCancelEditDomain')?.addEventListener('click', () => $('editDomainModal').classList.remove('active'));
  $('btnSaveEditDomain')?.addEventListener('click', saveEditDomain);

  // Edit Password Modal
  $('btnCancelEditPass')?.addEventListener('click', () => $('editPassModal').classList.remove('active'));
  $('btnSaveEditPass')?.addEventListener('click', saveEditPass);

  // Centered Alert & Confirm Modals
  $('btnCenterAlertOk')?.addEventListener('click', closeAlertModal);
  $('btnCenterAlertClose')?.addEventListener('click', closeAlertModal);
  $('btnCenterConfirmOk')?.addEventListener('click', () => resolveConfirm(true));
  $('btnCenterConfirmCancel')?.addEventListener('click', () => resolveConfirm(false));
  $('btnCenterConfirmClose')?.addEventListener('click', () => resolveConfirm(false));
}

// ------------------------------------------------------------------------------
// Pane 3: VPS (VPS 资产与域名绑定 - 紧凑网格与实时指标)
// ------------------------------------------------------------------------------
let currentCertVpsId = null;
let currentDetailVpsId = null;
const vpsCertCache = {};

async function loadVPS() {
  try {
    // 1. Check CF status
    const cf = await apiCall('/vps/cf-dns/status/').catch(() => null);
    cfReady = !!(cf && cf.configured);
    const badge = $('cfStatusTag');
    if (badge) {
      badge.textContent = cfReady ? '🟢 Cloudflare 灰云自动化: 已就绪' : '⚪ Cloudflare: 未配置 Token (仅公网DNS)';
      badge.className = `tag ${cfReady ? 'tag-green' : 'tag-blue'}`;
    }

    // 2. Fetch VPS List
    const res = await apiCall('/vps/');
    cachedVpsList = (res && res.results) || (Array.isArray(res) ? res : []);
    renderVPS();

    // 自动对已绑定域名的节点异步获取统一 TLS 证书状态，杜绝待检测或脏缓存
    cachedVpsList.forEach(v => {
      if (v.domain) {
        apiCall(`/vps/${v.id}/diagnose/`).then(d => {
          if (d && d.cert) {
            vpsCertCache[v.id] = d.cert;
            renderVPS();
          }
        }).catch(() => {});
      }
    });
  } catch (e) {
    console.warn('loadVPS error', e);
  }
}

function updateVpsSelectedCount() {
  const all = document.querySelectorAll('.vps-checkbox');
  const checked = document.querySelectorAll('.vps-checkbox:checked');
  const countText = $('vpsCountText');
  if (countText) {
    countText.textContent = `共 ${all.length} 台 VPS 节点 · 已选中 ${checked.length} 台`;
  }
}
window.updateVpsSelectedCount = updateVpsSelectedCount;

function getSelectedVpsIds() {
  const checked = document.querySelectorAll('.vps-checkbox:checked');
  return Array.from(checked).map(cb => parseInt(cb.value, 10)).filter(Boolean);
}

function renderVPS() {
  const tbody = $('vpsTableBody');
  if (!tbody) return;
  tbody.innerHTML = '';

  if (cachedVpsList.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;padding:24px;color:var(--muted)">尚未登记 VPS 节点</td></tr>';
    updateVpsSelectedCount();
    return;
  }

  cachedVpsList.forEach(v => {
    const tr = document.createElement('tr');
    const isOnline = v.status === 'online';
    const statusTag = `<span class="tag ${isOnline ? 'tag-green' : 'tag-amber'}">${isOnline ? '正常' : (v.status || '离线')}</span>`;

    // DNS Tag
    let dnsTag = '<span class="tag tag-amber">⚪ 待复核</span>';
    const d = v.dns_status;
    if (d) {
      if (typeof d === 'object') {
        if (d.is_cf_proxy) dnsTag = '<span class="tag tag-red">⚠️ 开启了CF代理(橙云)</span>';
        else if (d.matched) dnsTag = '<span class="tag tag-green">🟢 灰云直连正常</span>';
        else dnsTag = '<span class="tag tag-red">🔴 IP不匹配</span>';
      } else if (d === 'ok') {
        dnsTag = '<span class="tag tag-green">🟢 DNS正常</span>';
      }
    }

    // TLS Cert Tag
    const cert = vpsCertCache[v.id] || (v.metrics && v.metrics.cert);
    let certTag = '<span class="tag tag-blue">⚪ 待检测</span>';
    if (cert) {
      if (cert.ok) {
        const days = cert.days_left != null ? `${cert.days_left}天` : '有效';
        certTag = `<span class="tag tag-green" title="${escapeHtml(cert.detail || '')}">🟢 有效 (${days})</span>`;
      } else {
        certTag = `<span class="tag tag-red" title="${escapeHtml(cert.detail || '')}">🔴 异常 / 待签发</span>`;
      }
    }

    // Latency / Health Tag
    const m = v.metrics;
    let latencyTag = '<span class="tag tag-blue">⚪ 待探测</span>';
    if (m && m.probe_ok) {
      const ms = m.latency_ms;
      if (ms != null) {
        if (ms < 100) latencyTag = `<span class="tag tag-green">🟢 极速 (${ms}ms)</span>`;
        else if (ms < 250) latencyTag = `<span class="tag tag-blue">🔵 良好 (${ms}ms)</span>`;
        else latencyTag = `<span class="tag tag-amber">🟡 延迟 (${ms}ms)</span>`;
      } else {
        latencyTag = '<span class="tag tag-green">🟢 运行正常</span>';
      }
    } else if (v.status === 'offline') {
      latencyTag = '<span class="tag tag-red">🔴 离线</span>';
    }

    tr.innerHTML = `
      <td style="text-align:center"><input type="checkbox" class="vps-checkbox" value="${v.id}" onchange="updateVpsSelectedCount()" /></td>
      <td>
        <div style="display:flex;align-items:center;gap:6px">
          <span class="tag tag-blue">${escapeHtml(v.role || 'node')}</span>
          <b style="font-size:13px">${escapeHtml(v.name)}</b>
          ${statusTag}
        </div>
      </td>
      <td><span class="mono">${escapeHtml(v.ip)}:${v.ssh_port}</span></td>
      <td>
        <div style="display:flex;align-items:center;gap:6px">
          <span class="mono" style="font-weight:500">${escapeHtml(v.domain || '（未绑定）')}</span>
          ${dnsTag}
        </div>
      </td>
      <td>
        <div style="display:flex;align-items:center;gap:6px">
          ${certTag}
          <button class="btn btn-sm btn-blue" onclick="openCertModal(${v.id})">管理</button>
        </div>
      </td>
      <td>
        <div style="display:flex;align-items:center;gap:6px">
          ${latencyTag}
          <button class="btn btn-sm" onclick="openVpsDetailModal(${v.id})">详情</button>
        </div>
      </td>
      <td style="text-align:right">
        <div class="vps-row-actions">
          <button class="btn btn-sm" onclick="probeVPS(${v.id})">探测</button>
          <button class="btn btn-sm btn-blue" onclick="verifyDomainVPS(${v.id})">复核/CF</button>
          <button class="btn btn-sm" onclick="openEditDomain(${v.id})">改域名</button>
          <button class="btn btn-sm" onclick="openEditPass(${v.id})">改密码</button>
          <button class="btn btn-sm btn-danger" onclick="delVPS(${v.id})">删除</button>
        </div>
      </td>
    `;
    tbody.appendChild(tr);
  });

  updateVpsSelectedCount();
}

window.openCertModal = async (id) => {
  const v = cachedVpsList.find(x => x.id === id);
  if (!v) return;
  currentCertVpsId = id;
  $('certModalTitle').innerHTML = `<span>🔒 TLS 证书管理 · ${escapeHtml(v.name)} (${escapeHtml(v.domain || v.ip)})</span>`;
  $('certDomainText').textContent = v.domain || '未绑定域名';
  $('certModal')?.classList.add('active');
  await refreshCertModal(id);
};

async function refreshCertModal(id) {
  const v = cachedVpsList.find(x => x.id === id);
  try {
    $('certStatusTag').innerHTML = '<span class="tag tag-blue">正在进行 443 原生 TLS 探测...</span>';
    const diag = await apiCall(`/vps/${id}/diagnose/`);
    if (diag && diag.cert) {
      vpsCertCache[id] = diag.cert;
      const c = diag.cert;
      $('certModeText').textContent = c.mode || 'autocert (Let\'s Encrypt ECC-256)';
      $('certDomainText').textContent = c.domain || (v?.domain || '—');
      $('certStatusTag').innerHTML = c.ok
        ? `<span class="tag tag-green">🟢 有效正常 (${escapeHtml(c.detail || '')})</span>`
        : `<span class="tag tag-red">🔴 异常 / 待签发 (${escapeHtml(c.detail || '')})</span>`;
      $('certExpiryText').textContent = c.not_after || '—';
      $('certDaysLeftText').textContent = c.days_left != null ? `${c.days_left} 天` : '—';
      $('certDirText').textContent = `${c.file_count || 1} 个证书文件 · ${c.dir || '/var/lib/aero/certs'}`;
    } else {
      $('certStatusTag').innerHTML = '<span class="tag tag-amber">未检测到有效证书</span>';
    }
    renderVPS();
  } catch (e) {
    $('certStatusTag').innerHTML = `<span class="tag tag-red">探测失败: ${escapeHtml(e.message)}</span>`;
  }
}

async function renewVpsCert(force) {
  if (!currentCertVpsId) return;
  const btn = force ? $('btnRenewCertForce') : $('btnRenewCertNormal');
  const oldText = btn.textContent;
  btn.textContent = '执行中...';
  btn.disabled = true;
  try {
    const res = await apiCall(`/vps/${currentCertVpsId}/cert/renew/`, {
      method: 'POST',
      body: JSON.stringify({ force })
    });
    alert(res.message || '证书签发/续签流程执行完毕，已通知服务重载');
    await refreshCertModal(currentCertVpsId);
  } catch (e) {
    alert(`证书操作失败: ${e.message}`);
  } finally {
    btn.textContent = oldText;
    btn.disabled = false;
  }
}

window.openVpsDetailModal = (id) => {
  const v = cachedVpsList.find(x => x.id === id);
  if (!v) return;
  currentDetailVpsId = id;
  $('vpsDetailTitle').innerHTML = `<span>🖥️ [${escapeHtml(v.name)}] 节点硬件与系统底层明细</span>`;
  renderVpsDetailContent(v);
  $('vpsDetailModal')?.classList.add('active');
};

function renderVpsDetailContent(v) {
  const m = v.metrics || {};
  const container = $('vpsDetailContent');
  if (!container) return;

  container.innerHTML = `
    <div class="detail-grid-item">
      <span class="k">操作系统 / 架构</span>
      <span class="v">${escapeHtml(m.os || 'Linux')} / ${escapeHtml(m.arch || 'x86_64')}</span>
    </div>
    <div class="detail-grid-item">
      <span class="k">系统负载 (1m / 5m / 15m)</span>
      <span class="v">${fmtNum(m.load_1, 2)} / ${fmtNum(m.load_5, 2)} / ${fmtNum(m.load_15, 2)}</span>
    </div>
    <div class="detail-grid-item">
      <span class="k">实时网络带宽</span>
      <span class="v">↓ ${fmtNum(m.net_rx_mbps, 1)} Mbps · ↑ ${fmtNum(m.net_tx_mbps, 1)} Mbps</span>
    </div>
    <div class="detail-grid-item">
      <span class="k">系统运行时间</span>
      <span class="v">${fmtUptime(m.uptime_sec)}</span>
    </div>
    <div class="detail-grid-item">
      <span class="k">物理内存使用</span>
      <span class="v">${fmtNum(m.mem_used_mb)} MB / ${fmtNum(m.mem_total_mb)} MB (${fmtNum(m.mem_percent)}%)</span>
    </div>
    <div class="detail-grid-item">
      <span class="k">磁盘存储使用</span>
      <span class="v">${fmtNum(m.disk_used_gb)} GB / ${fmtNum(m.disk_total_gb)} GB (${fmtNum(m.disk_percent)}%)</span>
    </div>
    <div class="detail-grid-item">
      <span class="k">SSH 凭证与端点</span>
      <span class="v mono">${escapeHtml(v.ssh_username)}@${escapeHtml(v.ip)}:${v.ssh_port}</span>
    </div>
    <div class="detail-grid-item" style="grid-column: 1 / -1; display:flex; justify-content:space-between; align-items:center; background:var(--bg-2); padding:10px 14px; border:1px solid var(--line); border-radius:6px">
      <div>
        <div style="font-weight:600; font-size:13px; color:var(--text); margin-bottom:4px">
          🛡️ 出口 IP 纯净度评测: 
          <span style="color:${(v.purity_score >= 90) ? 'var(--green)' : ((v.purity_score >= 40) ? 'var(--blue)' : 'var(--amber)')}; font-size:15px; font-weight:700">
            ${(v.purity_score !== undefined && v.purity_score !== null && v.purity_score > 0) ? (v.purity_score + ' 分') : (v.last_purity_probe_at ? (v.purity_score + ' 分') : '待打靶 (Google/CF)')}
          </span>
        </div>
        <div style="font-size:11px; color:var(--muted); display:flex; gap:12px; flex-wrap:wrap">
          <span>Google: <b style="color:${v.google_clean ? 'var(--green)' : 'var(--amber)'}">${v.google_clean ? '🟢 畅通 (+60分)' : '🔴 拦截/未测'}</b></span>
          <span>Cloudflare: <b style="color:${v.cf_clean ? 'var(--green)' : 'var(--amber)'}">${v.cf_clean ? '🟢 畅通 (+40分)' : '🔴 拦截/未测'}</b></span>
          <span>AI 平台: <b style="color:${!v.ai_blocked ? 'var(--green)' : 'var(--red)'}">${!v.ai_blocked ? '🟢 未封锁' : '🔴 触发拦截'}</b></span>
          <span>出口状态: <b style="color:var(--muted)">${v.is_warp_egress ? 'WARP 外挂' : '双栈原生出口'}</b></span>
        </div>
      </div>
      <button class="btn btn-sm btn-blue" id="btnDetailPurityProbe" onclick="probeVpsPurityDetail(${v.id})" style="white-space:nowrap">
        🎯 立即打靶检测
      </button>
    </div>
  `;
}

window.probeVpsPurityDetail = async (id) => {
  const btn = $('btnDetailPurityProbe');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '🎯 正在打靶 (Google/CF/AI)...';
  }
  try {
    const res = await apiCall(`/vps/${id}/purity-probe/`, { method: 'POST' });
    alert(`打靶完成！评分: ${res.purity_score || 0}分 · Google: ${res.google_clean ? '畅通' : '拦截'} · CF: ${res.cf_clean ? '畅通' : '拦截'}`);
    const vpsRes = await apiCall('/vps/').catch(() => []);
    cachedVpsList = (vpsRes && vpsRes.results) || (Array.isArray(vpsRes) ? vpsRes : []);
    const updated = cachedVpsList.find(x => x.id === id);
    if (updated) renderVpsDetailContent(updated);
    renderVPS();
  } catch (e) {
    alert(`打靶检测失败: ${e.message}`);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = '🎯 重新打靶';
    }
  }
};

async function saveVPS() {
  const name = $('vpsName').value.trim();
  const role = $('vpsRole').value;
  const ip = $('vpsIp').value.trim();
  const ssh_port = parseInt($('vpsSshPort').value, 10) || 22;
  const ssh_username = $('vpsSshUser').value.trim() || 'root';
  const ssh_password = $('vpsSshPass').value.trim();
  const domain = $('vpsDomain').value.trim();
  const remark = $('vpsRemark').value.trim();

  if (!name || !ip) return alert('名称和 IP 必填');
  if (!domain) return alert('节点域名为必填项：严禁未绑定域名的 VPS 接入，杜绝裸 IP 泄露！');
  if (!domain.includes('.') || /^(\d{1,3}\.){3}\d{1,3}$/.test(domain)) {
    return alert('请输入有效的公网域名格式（严禁填写纯 IP）！');
  }
  if (!ssh_password) return alert('请填写 SSH 密码（服务端 AES 加密存储，永不回显）');

  try {
    await apiCall('/vps/', {
      method: 'POST',
      body: JSON.stringify({ name, role, ip, ssh_port, ssh_username, ssh_password, domain, remark })
    });
    alert('VPS 节点已登记（密码 AES 加密存储），正在自动安装。进度与失败原因在 AERO 部署页的任务列表查看。');
    $('addVpsModal').classList.remove('active');
    $('vpsSshPass').value = '';
    loadVPS();
    loadDashboard();
  } catch (e) {
    alert(`登记失败: ${e.message}`);
  }
}

window.probeVPS = async (id) => {
  try {
    const res = await apiCall(`/vps/${id}/probe/`, { method: 'POST' });
    alert(`探测成功: 延迟 ${res.latency_ms || 0}ms · CPU ${res.cpu_percent || 0}%`);
    loadVPS();
  } catch (e) {
    alert(`探测异常: ${e.message}`);
  }
};

window.verifyDomainVPS = async (id) => {
  try {
    const res = await apiCall(`/vps/${id}/verify-domain/`, { method: 'POST' });
    const ipStr = (res.resolved_ips && res.resolved_ips.length > 0) ? res.resolved_ips.join(', ') : '无有效公网解析';
    const tag = res.matched ? '✅ 匹配成功' : (res.is_cf_proxy ? '☁️ Cloudflare 代理' : '⚠️ 不匹配');
    alert(`【DNS 复核完成 · ${tag}】\n\n判定状态: ${res.status_text || '正常'}\n公网解析 IP: ${ipStr}\nVPS 节点 IP: ${res.vps_ip || '—'}`);
    loadVPS();
  } catch (e) {
    alert(`复核失败: ${e.message}`);
  }
};

window.openEditDomain = (id) => {
  const v = cachedVpsList.find(x => x.id === id);
  if (!v) return;
  $('editDomainVpsId').value = v.id;
  $('editDomainVpsIp').value = v.ip;
  $('editDomainVal').value = v.domain || '';
  $('editDomainModalTitle').textContent = `修改 VPS [${v.name}] 域名与 CF 绑定`;
  $('editDomainModal').classList.add('active');
};

async function saveEditDomain() {
  const id = $('editDomainVpsId').value;
  const domain = $('editDomainVal').value.trim();
  if (!domain || !domain.includes('.')) return alert('请输入有效的域名');
  try {
    await apiCall(`/vps/${id}/`, {
      method: 'PATCH',
      body: JSON.stringify({ domain })
    });
    alert('域名已更新并触发 DNS 复核');
    $('editDomainModal').classList.remove('active');
    loadVPS();
  } catch (e) {
    alert(`更新失败: ${e.message}`);
  }
}

window.openEditPass = (id) => {
  const v = cachedVpsList.find(x => x.id === id);
  if (!v) return;
  $('editPassVpsId').value = v.id;
  $('editPassVpsAddr').value = `${v.name} (${v.ssh_username}@${v.ip}:${v.ssh_port})`;
  $('editPassVal').value = '';
  $('editPassModal').classList.add('active');
};

async function saveEditPass() {
  const id = $('editPassVpsId').value;
  const ssh_password = $('editPassVal').value.trim();
  if (!ssh_password) return alert('新密码不能为空');
  try {
    await apiCall(`/vps/${id}/`, {
      method: 'PATCH',
      body: JSON.stringify({ ssh_password })
    });
    alert('SSH 凭据已加密更新');
    $('editPassModal').classList.remove('active');
  } catch (e) {
    alert(`修改失败: ${e.message}`);
  }
}

window.delVPS = async (id) => {
  if (!await modalConfirm(`确认从中台删除 VPS #${id}？只删除中台登记（节点记录、SSH 凭据），节点上的 edge 继续运行；需要卸载请先执行“卸载”。`, '删除 VPS')) return;
  try {
    await apiCall(`/vps/${id}/`, { method: 'DELETE' });
    alert('已删除');
    loadVPS();
    loadDashboard();
  } catch (e) {
    alert(`删除失败: ${e.message}`);
  }
};

async function refreshVpsAll() {
  const selected = getSelectedVpsIds();
  const targets = selected.length ? cachedVpsList.filter(v => selected.includes(v.id)) : cachedVpsList;
  const btn = $('btnRefreshProbeAll');
  const oldText = btn ? btn.textContent : '';
  if (btn) { btn.textContent = `探测中 (${targets.length})...`; btn.disabled = true; }
  for (const v of targets) {
    await apiCall(`/vps/${v.id}/probe/`, { method: 'POST' }).catch(() => null);
  }
  if (btn) { btn.textContent = oldText; btn.disabled = false; }
  loadVPS();
}

async function upgradeAllNodes() {
  if (!await modalConfirm('把版本与中台不同的节点逐台升级到中台版本？升级时该节点会短暂重启；任一台失败即停止。', '逐台升级节点')) return;
  try {
    const resp = await apiCall('/aero/upgrade-all/', { method: 'POST' });
    const nodes = (resp && resp.data && resp.data.nodes) || (resp && resp.nodes) || [];
    modalAlert(nodes.length
      ? `开始升级 ${nodes.length} 台：${nodes.map(n => n.name).join('、')}。进度见 AERO 运维页的任务列表。`
      : '所有节点都已是中台版本。');
  } catch (err) {
    modalAlert(`批量升级没有开始: ${err.message}`);
  }
}

async function verifyAllDomains() {
  const selected = getSelectedVpsIds();
  const targets = selected.length ? cachedVpsList.filter(v => selected.includes(v.id)) : cachedVpsList;
  const btn = $('btnVerifyAllDomains');
  const oldText = btn ? btn.textContent : '';
  if (btn) { btn.textContent = `复核中 (${targets.length})...`; btn.disabled = true; }
  for (const v of targets) {
    await apiCall(`/vps/${v.id}/verify-domain/`, { method: 'POST' }).catch(() => null);
  }
  if (btn) { btn.textContent = oldText; btn.disabled = false; }
  alert('批量复核域名与 Cloudflare 完成');
  loadVPS();
}

// ------------------------------------------------------------------------------
// Pane 4: AERO (AERO 原生运维控制台，零 iframe 嵌套，单端口一体化)
// ------------------------------------------------------------------------------
let currentAeroVpsId = '';
let activeAeroTaskId = null;
let aeroTaskPollTimer = null;
let aeroEventsInitialized = false;
let latestAeroDiagnose = null;
let latestAeroSourceStatus = null;
let preflightPendingAction = null;
let preflightCustomPort = 443;

async function loadAERO() {
  if (!aeroEventsInitialized) {
    initAeroEvents();
    aeroEventsInitialized = true;
  }
  await Promise.all([
    loadAeroSourceStatus(),
    loadAeroVpsList(),
    loadAeroTasks()
  ]);
  if (currentAeroVpsId) {
    await loadAeroDiagnose(currentAeroVpsId);
  }
}

async function loadAeroSourceStatus() {
  try {
    const st = await apiCall('/aero/source-status/');
    latestAeroSourceStatus = st;
    const alertBox = $('aeroSourceAlert');
    if (alertBox) {
      if (st && st.status === 'warning') {
        alertBox.style.display = 'flex';
        $('aeroSourceAlertText').textContent = st.message || '检测到官方 Release 包未发布。';
      } else {
        alertBox.style.display = 'none';
      }
    }
  } catch (e) {
    console.warn('loadAeroSourceStatus error', e);
  }
}

function formatVpsLabel(v) {
  if (!v) return '';
  const ipDomain = v.ip ? (v.ip + (v.domain ? ' · ' + v.domain : '')) : (v.domain || '无IP');
  return `#${v.id} · ${v.name || 'VPS'} (${ipDomain})`;
}

function getSelectedAeroVpsLabel() {
  const sel = $('aeroVpsSelect');
  if (sel && sel.selectedIndex >= 0 && sel.options[sel.selectedIndex]) {
    const text = sel.options[sel.selectedIndex].text.trim();
    if (text) return text;
  }
  return `VPS #${currentAeroVpsId}`;
}

async function loadAeroVpsList() {
  const sel = $('aeroVpsSelect');
  if (!sel) return;
  try {
    const list = await apiCall('/aero/vps-options/').catch(() => []);
    const items = (list && list.results) || (Array.isArray(list) ? list : []);
    if (!items.length) {
      sel.innerHTML = '<option value="">暂无已登记的 VPS 主机</option>';
      currentAeroVpsId = '';
      return;
    }
    sel.innerHTML = items.map(v => `
      <option value="${v.id}" ${String(v.id) === String(currentAeroVpsId) ? 'selected' : ''}>
        ${escapeHtml(formatVpsLabel(v))}
      </option>
    `).join('');
    if (!currentAeroVpsId || !items.find(x => String(x.id) === String(currentAeroVpsId))) {
      currentAeroVpsId = String(items[0].id);
    }
  } catch (e) {
    sel.innerHTML = `<option value="">加载失败: ${escapeHtml(e.message)}</option>`;
  }
}

async function loadAeroDiagnose(vpsId, force = false) {
  if (!vpsId) return;
  const statusEl = $('aeroDeployStatus');
  if (statusEl) statusEl.textContent = `正在全面诊断 VPS #${vpsId}...`;

  try {
    const url = `/aero/vps/${vpsId}/diagnose/${force ? '?force=true' : ''}`;
    const diag = await apiCall(url);
    latestAeroDiagnose = diag;
    if (statusEl) statusEl.textContent = `探测响应完成 (${diag.via || '本地'})`;

    // 1. Overall & Service KPI（双向防御性容错，彻底消灭 undefined 误判）
    const isInstalled = diag.installed !== undefined ? diag.installed : (diag.service && diag.service.status !== 'uninstalled');
    const svcActive = diag.service && (diag.service.active || diag.service.status === 'active');
    const isOk = diag.ok !== undefined ? diag.ok : (isInstalled && svcActive);
    $('aeroKpiOverall').innerHTML = `<span class="tag ${isOk ? 'tag-green' : (isInstalled ? 'tag-amber' : 'tag-red')}">${isOk ? '正常在线' : (isInstalled ? '异常待排查' : '未安装')}</span>`;
    
    $('aeroKpiService').innerHTML = `<span class="tag ${svcActive ? 'tag-green' : 'tag-red'}">${svcActive ? 'RUNNING' : 'STOPPED'}</span>`;

    // 2. Port 443 / Listening Port
    const p443 = diag.ports && diag.ports.find(p => p.port === 443 && p.listen);
    const anyListen = diag.ports && diag.ports.find(p => p.listen);
    const portTitleEl = $('aeroKpiPortTitle');
    const portEl = $('aeroKpiPort443');
    const portSubEl = $('aeroKpiPortSub');
    if (p443) {
      if (portTitleEl) portTitleEl.textContent = '443 协议监听';
      if (portEl) portEl.innerHTML = '<span class="tag tag-green">已监听</span>';
      if (portSubEl) portSubEl.style.display = 'none';
    } else if (anyListen) {
      if (portTitleEl) portTitleEl.textContent = `${anyListen.port} 协议监听`;
      if (portEl) portEl.innerHTML = '<span class="tag tag-green">已监听</span>';
      if (portSubEl) {
        portSubEl.style.display = 'block';
        portSubEl.textContent = `端口转发: ${anyListen.port} (详见下方)`;
      }
    } else {
      if (portTitleEl) portTitleEl.textContent = '443 协议监听';
      if (portEl) portEl.innerHTML = '<span class="tag tag-amber">未监听</span>';
      if (portSubEl) portSubEl.style.display = 'none';
    }

    // 3. Cert
    const cert = diag.cert || {};
    $('aeroKpiCert').innerHTML = `<span class="tag ${cert.ok ? 'tag-green' : 'tag-amber'}">${cert.ok ? '证书正常' : '待配置'}</span>`;

    // 4. Sub Local & Public
    const sub = diag.subscription || {};
    $('aeroKpiSubLocal').innerHTML = `<span class="tag ${sub.local_ok ? 'tag-green' : 'tag-amber'}">${sub.local_ok ? 'OK (内核畅通)' : '异常'}</span>`;
    $('aeroKpiSubPublic').innerHTML = `<span class="tag ${sub.public_ok ? 'tag-green' : 'tag-amber'}">${sub.public_ok ? '直连畅通' : '未就绪'}</span>`;

    // 5. Nodes Table
    const tbody = $('aeroNodesTableBody');
    if (tbody) {
      const nodes = diag.nodes || [];
      if (!nodes.length) {
        tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:14px">暂无协议节点</td></tr>';
      } else {
        tbody.innerHTML = nodes.map(n => `
          <tr>
            <td><span class="tag ${n.online ? 'tag-green' : 'tag-red'}">${n.online ? '在线' : '离线'}</span></td>
            <td><b>${escapeHtml(n.name || 'AERO H3/QUIC')}</b></td>
            <td><span class="tag tag-blue">${escapeHtml(n.kind || 'aero')}</span></td>
            <td class="mono">${escapeHtml(n.target || '—')}</td>
          </tr>
        `).join('');
      }
    }

    // 6. Ports Row
    const portsRow = $('aeroPortsRow');
    if (portsRow) {
      const ports = diag.ports || [];
      portsRow.innerHTML = ports.map(p => `
        <span class="tag ${p.listen ? 'tag-green' : 'tag-muted'}" style="font-size:11px">
          ${p.proto} / ${p.port} (${p.role}) ${p.listen ? 'LISTEN' : 'CLOSED'}
        </span>
      `).join('');
    }

    // 7. Log Box
    const logBox = $('aeroLogBox');
    if (logBox) {
      logBox.textContent = diag.log_tail || '暂无内核输出';
    }

    // 8. Sub Box（ADR-0021：节点管理员订阅只在节点上用 aero info 查看，中台不显示地址）
    $('aeroSubAdminKeyStatus').textContent = sub.admin_key_set === true ? '已登记' : '未登记';
    $('aeroSubLocalStatus').innerHTML = `<span class="tag ${sub.local_ok ? 'tag-green' : 'tag-amber'}">${sub.local_ok ? 'OK' : 'FAIL'}</span>`;
    $('aeroSubPublicStatus').innerHTML = `<span class="tag ${sub.public_ok ? 'tag-green' : 'tag-amber'}">${sub.public_ok ? 'OK (直连畅通)' : '不可达'}</span>`;

    // 9. IP Purity & WARP Protection
    renderPurityInfo(diag.purity);
    renderAeroWarpMode(diag.warp, diag.egress || null); // 旧节点没有 egress：明确传 null 以清除上一台 VPS 留下的提示
  } catch (e) {
    if (statusEl) statusEl.textContent = `诊断失败: ${e.message}`;
  }
}

function renderPurityInfo(purity) {
  const pTag = $('aeroPurityTag');
  const wTag = $('aeroWarpTag');
  const pDetails = $('aeroPurityDetails');
  if (!pTag || !wTag || !pDetails) return;

  if (!purity) {
    pTag.innerHTML = '<span class="tag tag-muted">未探测</span>';
    wTag.innerHTML = '<span class="tag tag-muted">WARP 状态未知</span>';
    pDetails.textContent = '点击右侧【🔄 IP 送中检测】开始';
    return;
  }

  // 1. 维度一：真实源 IP 原生体质判定 (如实暴露，绝不因套 WARP 而掩盖)
  const ipCountry = purity.ip_country ? escapeHtml(purity.ip_country) : '';
  const ytLoc = purity.youtube_loc ? escapeHtml(purity.youtube_loc) : '';

  if (purity.is_cn_marked) {
    if (purity.youtube_loc === 'CN' && !purity.native_gemini_ok) {
      pTag.innerHTML = '<span class="tag tag-red">🔴 源 IP 送中 (油管标记 CN · Gemini 阻断)</span>';
    } else if (purity.youtube_loc === 'CN') {
      pTag.innerHTML = '<span class="tag tag-red">🔴 源 IP 送中 (YouTube 标记 CN)</span>';
    } else if (!purity.native_gemini_ok) {
      pTag.innerHTML = '<span class="tag tag-red">🔴 源 IP 送中 (原生 Gemini 拒绝对话)</span>';
    } else {
      pTag.innerHTML = '<span class="tag tag-red">🔴 源 IP 异常 / 送中受限</span>';
    }
  } else if (purity.is_region_mismatched) {
    pTag.innerHTML = `<span class="tag tag-amber">⚠️ 地区漂移 (IP: ${ipCountry || '源'} · 油管: ${ytLoc || '未知'})</span>`;
  } else if (purity.native_gemini_ok) {
    pTag.innerHTML = '<span class="tag tag-green">🟢 原生 IP 纯净 (未送中 · 直连正常)</span>';
  } else {
    pTag.innerHTML = '<span class="tag tag-amber">🟡 IP 待检测评估</span>';
  }

  // 2. 维度二：WARP 救援与接管层状态 (清晰标明是否完成挽救)
  if (purity.warp_running && purity.warp_gemini_ok) {
    pTag.title = '源 IP 原生状态见标签；经由 WARP 隧道已成功挽救解锁 AI 业务';
    wTag.innerHTML = '<span class="tag tag-green">🛡️ WARP 已救援接管 (Gemini 已解锁)</span>';
  } else if (purity.warp_running) {
    wTag.innerHTML = '<span class="tag tag-green">🛡️ WARP :40000 活跃 (运行中)</span>';
  } else if (purity.warp_installed) {
    wTag.innerHTML = '<span class="tag tag-amber">⚠️ WARP 已安装未启动 (端口 40000 离线)</span>';
  } else if (purity.is_cn_marked) {
    wTag.innerHTML = '<span class="tag tag-red">⚠️ 未配置 WARP（可在节点上执行 aero warp install）</span>';
  } else {
    wTag.innerHTML = '<span class="tag tag-muted">WARP 未安装</span>';
  }

  // 3. 详细明细数据
  const ytStr = ytLoc ? `油管归属: ${ytLoc}` : '油管: 未知';
  const ipCountryStr = ipCountry ? `源 IP: ${ipCountry}` : '源 IP: —';
  const nativeGemStr = purity.native_gemini_ok ? '原生Gemini: 畅通' : '原生Gemini: 403阻断';
  const warpGemStr = purity.warp_running ? (purity.warp_gemini_ok ? 'WARP出口: 200解锁' : 'WARP出口: 活跃运行中') : (purity.warp_installed ? 'WARP: 已安装未启动' : 'WARP: 未安装');
  const mismatchStr = purity.is_region_mismatched ? ' · ⚠️ 地区不一致' : '';
  pDetails.textContent = `${ipCountryStr} · ${ytStr}${mismatchStr} · ${nativeGemStr} · ${warpGemStr}`;
}

// 出站模式开关（C13 PUT /admin/v1/warp，2.2.0 起是兼容别名）：off=VPS 的 IP 直连，all=接管（全部流量经 WARP）。
// WARP 客户端在节点上用 `aero warp install` 安装，中台不安装。
async function setAeroWarpMode(mode) {
  if (!currentAeroVpsId) return alert('请先在上方下拉框选择目标 VPS 主机！');
  try {
    const st = await apiCall(`/aero/vps/${currentAeroVpsId}/warp/`, { method: 'PUT', body: JSON.stringify({ mode }) });
    alert(`出站模式已设为：${({off:'关闭（VPS 的 IP 直连）',all:'接管（全部流量经 WARP）'})[mode]}`);
    renderAeroWarpMode(st);
    loadAeroDiagnose(currentAeroVpsId);
  } catch (e) {
    alert(`切换失败: ${e.message}`);
    loadAeroDiagnose(currentAeroVpsId);
  }
}

// st = C13 的 warp 状态（enabled 即“当前是接管”）；egress = 2.2.0 起节点才有的出站状态（只读显示）。
function renderAeroWarpMode(st, egress) {
  const sel = $('aeroWarpMode');
  if (sel && st) {
    sel.value = st.enabled ? 'all' : 'off';
    sel.title = st.available ? '节点 WARP 代理可用' : '节点未检测到 WARP 代理：请在节点上执行 aero warp install';
  }
  const alertEl = $('aeroEgressAlert');
  if (!alertEl || egress === undefined) return; // 没传 egress（切换模式后的即时渲染）：沿用已有提示，等重新加载再更新
  if (egress && egress.healthy === false) {
    const mins = egress.degraded_since > 0 ? Math.max(0, Math.floor((Date.now() / 1000 - egress.degraded_since) / 60)) : 0;
    alertEl.innerHTML = `<span class="tag tag-red" title="节点日志里有 [EGRESS] degraded；节点上执行 aero warp status 查看">⚠ 出站已降级：WARP 不通，节点正在用 VPS 自己的 IP 直连${mins > 0 ? `（已 ${mins} 分钟）` : ''}</span>`;
  } else if (egress && egress.config_error) {
    alertEl.innerHTML = '<span class="tag tag-amber" title="节点上的 egress.json 无效，沿用上一份可用配置">⚠ 出站配置文件无效</span>';
  } else {
    alertEl.innerHTML = '';
  }
}

async function checkAeroPurity() {
  if (!currentAeroVpsId) return alert('请先在上方下拉框选择目标 VPS 主机！');
  const pTag = $('aeroPurityTag');
  if (pTag) pTag.innerHTML = '<span class="tag tag-blue">正在远程探测 YouTube 与 Gemini 出口...</span>';
  try {
    const res = await apiCall(`/aero/vps/${currentAeroVpsId}/purity/check/`, {
      method: 'POST'
    });
    const data = res.data || res;
    renderPurityInfo(data);
  } catch (e) {
    alert(`探测失败: ${e.message}`);
    loadAeroDiagnose(currentAeroVpsId);
  }
}

async function deployAero(action, customPort = 0) {
  if (!currentAeroVpsId) return alert('请先选择目标 VPS 主机！');
  try {
    const payload = { vps_id: Number(currentAeroVpsId) };
    if (action === 'install' && customPort > 0) {
      payload.port = customPort;
    }
    const res = await apiCall(`/aero/${action}/`, {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    const taskId = res.id || res.task_id || (res.data && (res.data.id || res.data.task_id));
    if (taskId) {
      openAeroTaskDrawer(taskId, action);
    } else {
      alert(`调度指令已下发 (${action})`);
      loadAERO();
    }
  } catch (e) {
    alert(`调度指令下发失败: ${e.message}`);
    const confirmBtn = $('btnConfirmAeroTaskPreflight');
    const cancelBtn = $('btnCancelAeroTaskPreflight');
    if (confirmBtn) {
      confirmBtn.disabled = false;
      confirmBtn.textContent = '重试操作';
    }
    if (cancelBtn) {
      cancelBtn.disabled = false;
    }
  }
}

async function openAeroPreflightDrawer(action, customPort = 0) {
  if (!currentAeroVpsId) return alert('请先在上方下拉框选择目标 VPS 主机！');

  preflightPendingAction = action;
  preflightCustomPort = customPort;
  activeAeroTaskId = null;
  if (aeroTaskPollTimer) {
    clearInterval(aeroTaskPollTimer);
    aeroTaskPollTimer = null;
  }

  // 保证具备最新诊断数据
  if (!latestAeroDiagnose && currentAeroVpsId) {
    try {
      await loadAeroDiagnose(currentAeroVpsId);
    } catch (_) {}
  }

  const vpsLabel = getSelectedAeroVpsLabel();
  const noticeBox = $('aeroTaskNoticeBox');
  const actionBar = $('aeroTaskPreflightActionBar');
  const tipEl = $('aeroTaskPreflightTip');
  const confirmBtn = $('btnConfirmAeroTaskPreflight');
  const cancelBtn = $('btnCancelAeroTaskPreflight');

  $('aeroTaskProgressBar').style.width = '0%';
  $('aeroTaskProgressPercent').textContent = '0%';
  $('aeroTaskDrawerModal').classList.add('active');

  if (actionBar) actionBar.style.display = 'flex';
  if (confirmBtn) {
    confirmBtn.disabled = false;
  }
  if (cancelBtn) {
    cancelBtn.disabled = false;
  }

  if (action === 'uninstall') {
    // ------------------------------------------------------------------------
    // 卸载操作：红色高危警告与显式二次确认按钮
    // ------------------------------------------------------------------------
    $('aeroTaskModalTitle').innerHTML = `<span>⚠️ 深度卸载 AERO Edge 节点</span> <span class="tag tag-red" id="aeroTaskModalStatusTag">高危待确认</span>`;
    $('aeroTaskModalSub').textContent = `目标主机: ${vpsLabel} · 待管理员二次确认`;

    if (noticeBox) {
      noticeBox.style.display = 'block';
      noticeBox.style.background = 'var(--red-soft)';
      noticeBox.style.border = '1px solid var(--red-line)';
      noticeBox.style.color = 'var(--red)';
      noticeBox.innerHTML = `
        <div style="font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:6px;color:var(--red)">
          <span>⚠️</span> 危险操作执行警告（彻底清理与注销节点）：
        </div>
        <div style="font-size:12px;line-height:1.6">
          1. 停止并禁用远端系统服务 <code>aero-edge.service</code><br/>
          2. 终结运行中的 aero-edge 进程并释放网络端口<br/>
          3. 清理 <code>/usr/local/bin/aero-edge</code> 二进制与全部配置文件<br/>
          4. 联动彻底从中台节点池中注销该节点并恢复网络规则
        </div>
      `;
    }

    if (tipEl) {
      tipEl.innerHTML = `<span style="color:var(--red);font-weight:700">高危警告：</span> 卸载将停止服务并删除所有二进制与配置，不可逆！`;
    }
    if (confirmBtn) {
      confirmBtn.className = 'btn btn-sm btn-danger';
      confirmBtn.textContent = '🔥 确认彻底卸载该节点';
    }
    if (cancelBtn) {
      cancelBtn.className = 'btn btn-sm';
      cancelBtn.textContent = '取消 / 返回';
    }

    $('aeroTaskProgressStage').textContent = '阶段：等待用户确认卸载操作';
    $('aeroTaskLogBox').textContent = `[待确认] 目标主机: ${vpsLabel}\n[风险警告] 深度卸载将停止远端守护进程并注销节点！\n[等待确认] 请在上方操作栏点击【🔥 确认彻底卸载该节点】以执行，或点击【取消 / 返回】安全退出。`;

    const stepper = $('aeroTaskStepper');
    if (stepper) {
      stepper.innerHTML = `
        <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
          <span>1. SSH 连通目标节点</span>
          <span class="tag tag-muted">等待确认</span>
        </div>
        <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
          <span>2. 停止并禁用服务 (aero-edge.service)</span>
          <span class="tag tag-muted">等待确认</span>
        </div>
        <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
          <span>3. 清理二进制与配置 (/usr/local/bin/aero-edge)</span>
          <span class="tag tag-muted">等待确认</span>
        </div>
        <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
          <span>4. 卸载验收与节点注销</span>
          <span class="tag tag-muted">等待确认</span>
        </div>
      `;
    }
  } else if (action === 'install') {
    // ------------------------------------------------------------------------
    // 安装 / 升级：前置检测已安装状态与最新版本比对
    // ------------------------------------------------------------------------
    const diag = latestAeroDiagnose;
    const isInstalled = diag && diag.installed;
    const isOk = diag && diag.ok;
    const installedVer = (diag && (diag.version || (diag.service && diag.service.version))) || '';
    const src = latestAeroSourceStatus;
    const releaseTag = (src && src.release_tag) || 'v2.3.0';

    if (isInstalled && isOk) {
      // 场景 1：目标主机已安装且正常在线（防重复安装拦截）
      $('aeroTaskModalTitle').innerHTML = `<span>💡 AERO Edge 节点安装检测</span> <span class="tag tag-amber" id="aeroTaskModalStatusTag">已安装·无需重复</span>`;
      $('aeroTaskModalSub').textContent = `目标主机: ${vpsLabel} · 服务正常运行中`;

      if (noticeBox) {
        noticeBox.style.display = 'block';
        noticeBox.style.background = 'var(--amber-soft)';
        noticeBox.style.border = '1px solid var(--amber-line)';
        noticeBox.style.color = 'var(--amber)';
        noticeBox.innerHTML = `
          <div style="font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:6px;color:var(--amber)">
            <span>💡</span> 节点已安装检测提醒（无需重复安装）：
          </div>
          <div style="font-size:12px;line-height:1.6">
            1. 目标主机当前<strong>已安装 AERO Edge 且服务正常运行中</strong>（状态: 正常在线 · 监听端口: 443）<br/>
            2. 当前节点已处于就绪状态，<strong>无需重复安装</strong>！建议直接通过中台订阅链接分发使用。<br/>
            3. 若因网络规则被封或组件异常需要重建，可点击下方【强制覆盖安装】进行重构。
          </div>
        `;
      }

      if (tipEl) {
        tipEl.innerHTML = `<span style="color:var(--amber);font-weight:700">检测提醒：</span> 该节点已正常运行，建议直接使用，请勿重复安装。`;
      }
      if (confirmBtn) {
        confirmBtn.className = 'btn btn-sm btn-amber';
        confirmBtn.textContent = '⚠️ 强制覆盖安装 / 重建';
      }
      if (cancelBtn) {
        cancelBtn.className = 'btn btn-sm btn-blue';
        cancelBtn.textContent = '无需重复安装 (取消返回)';
      }

      $('aeroTaskProgressStage').textContent = '阶段：检测到服务正常在线 (无需重复安装)';
      $('aeroTaskLogBox').textContent = `[检测结果] 目标主机 ${vpsLabel} 已经安装 AERO Edge 并且正在健康运行中。\n[建议] 无需重复安装，建议点击【无需重复安装 (取消返回)】退出。\n[特殊场景] 仅在远端文件损坏或网络规则失效时，才使用【强制覆盖安装】。`;

      const stepper = $('aeroTaskStepper');
      if (stepper) {
        stepper.innerHTML = `
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>1. 目标主机状态检测</span>
            <span class="tag tag-green">已安装在线</span>
          </div>
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>2. 官方 Release 资产比对</span>
            <span class="tag tag-green">${releaseTag} (最新版)</span>
          </div>
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>3. 重复安装防护检查</span>
            <span class="tag tag-amber">已拦截防重复</span>
          </div>
        `;
      }
    } else if (isInstalled && installedVer && releaseTag && installedVer !== releaseTag) {
      // 场景 2：已安装但有新版本（升级提醒）
      $('aeroTaskModalTitle').innerHTML = `<span>🚀 AERO Edge 版本升级检测</span> <span class="tag tag-green" id="aeroTaskModalStatusTag">检测到新版本</span>`;
      $('aeroTaskModalSub').textContent = `目标主机: ${vpsLabel} · 可升级至 ${releaseTag}`;

      if (noticeBox) {
        noticeBox.style.display = 'block';
        noticeBox.style.background = 'var(--mint-soft)';
        noticeBox.style.border = '1px solid var(--mint-line)';
        noticeBox.style.color = 'var(--mint)';
        noticeBox.innerHTML = `
          <div style="font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:6px;color:var(--mint)">
            <span>🚀</span> 官方源最新版本升级检测：
          </div>
          <div style="font-size:12px;line-height:1.6">
            1. 当前运行版本: <code>${escapeHtml(installedVer)}</code> -> 官方最新发布: <code>${escapeHtml(releaseTag)}</code><br/>
            2. 升级将无缝热重载边缘服务，<strong>绝不丢失已配置的 Token 凭据与用户订阅</strong><br/>
            3. 点击下方【确认升级至最新版本】开始执行热重载流水线。
          </div>
        `;
      }

      if (tipEl) {
        tipEl.innerHTML = `<span style="color:var(--mint);font-weight:700">可升级：</span> 官方源有新版本 (${releaseTag})，是否立即执行无感热升级？`;
      }
      if (confirmBtn) {
        confirmBtn.className = 'btn btn-sm btn-green';
        confirmBtn.textContent = `🚀 确认升级至最新版 (${releaseTag})`;
      }
      if (cancelBtn) {
        cancelBtn.className = 'btn btn-sm';
        cancelBtn.textContent = '暂不升级';
      }

      $('aeroTaskProgressStage').textContent = '阶段：等待用户确认升级操作';
      $('aeroTaskLogBox').textContent = `[版本检测] 目标主机运行版本: ${installedVer}，官方最新版本: ${releaseTag}。\n等待管理员点击确认升级...`;

      const stepper = $('aeroTaskStepper');
      if (stepper) {
        stepper.innerHTML = `
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>1. 目标主机当前版本</span>
            <span class="tag tag-blue">${escapeHtml(installedVer || '旧版本')}</span>
          </div>
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>2. 官方 Release 最新版本</span>
            <span class="tag tag-green">${releaseTag} (最新)</span>
          </div>
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>3. 无缝热重载准备</span>
            <span class="tag tag-muted">等待确认</span>
          </div>
        `;
      }
    } else {
      // 场景 3：全新节点未安装
      $('aeroTaskModalTitle').innerHTML = `<span>📦 安装 AERO Edge 节点</span> <span class="tag tag-blue" id="aeroTaskModalStatusTag">未安装·待部署</span>`;
      $('aeroTaskModalSub').textContent = `目标主机: ${vpsLabel} · 官方源极速安装`;

      if (noticeBox) {
        noticeBox.style.display = 'block';
        noticeBox.style.background = 'var(--mint-soft)';
        noticeBox.style.border = '1px solid var(--mint-line)';
        noticeBox.style.color = 'var(--mint)';
        noticeBox.innerHTML = `
          <div style="font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:6px;color:var(--mint)">
            <span>📦</span> 官方源极速安装流水线：
          </div>
          <div style="font-size:12px;line-height:1.6">
            1. 目标主机当前尚未部署 AERO Edge 组件<br/>
            2. 将从 GitHub Release 官方源拉取最新稳定版 (${releaseTag}) 并校验哈希完整性<br/>
            3. 自动配置 systemd 进程守护、UDP 443 标准监听与 ACME 自动化证书<br/>
            4. 自动向中台同步节点并生成默认订阅
          </div>
        `;
      }

      if (tipEl) {
        tipEl.innerHTML = `<span style="color:var(--mint);font-weight:700">部署前置确认：</span> 目标主机待部署，是否确认开始官方源极速安装？`;
      }
      if (confirmBtn) {
        confirmBtn.className = 'btn btn-sm btn-blue';
        confirmBtn.textContent = '🚀 确认开始极速安装';
      }
      if (cancelBtn) {
        cancelBtn.className = 'btn btn-sm';
        cancelBtn.textContent = '取消';
      }

      $('aeroTaskProgressStage').textContent = '阶段：等待确认开始部署';
      $('aeroTaskLogBox').textContent = `[准备就绪] 目标主机待安装。\n点击上方【🚀 确认开始极速安装】按钮开始执行部署流水线...`;

      const stepper = $('aeroTaskStepper');
      if (stepper) {
        stepper.innerHTML = `
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>1. 官方源前置检测 (${releaseTag} 资产校验)</span>
            <span class="tag tag-muted">等待确认</span>
          </div>
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>2. SSH 连通与 Linux 运行环境探测</span>
            <span class="tag tag-muted">等待确认</span>
          </div>
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>3. 远端 VPS 执行官方 Release 组件拉取</span>
            <span class="tag tag-muted">等待确认</span>
          </div>
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>4. 配置 systemd 进程守护与 TLS 证书</span>
            <span class="tag tag-muted">等待确认</span>
          </div>
          <div class="step-item" style="display:flex;justify-content:space-between;padding:6px 10px;background:var(--bg);border-radius:4px;font-size:12px;border:1px solid var(--line)">
            <span>5. 服务启动与 443 / 订阅健康验收</span>
            <span class="tag tag-muted">等待确认</span>
          </div>
        `;
      }
    }
  }
}

function openAeroTaskDrawer(taskId, action = 'task') {
  activeAeroTaskId = taskId;
  preflightPendingAction = null;
  const actionBar = $('aeroTaskPreflightActionBar');
  if (actionBar) actionBar.style.display = 'none';

  $('aeroTaskModalTitle').innerHTML = `<span>🚀 调度流水线详情 #${taskId}</span> <span class="tag tag-blue" id="aeroTaskModalStatusTag">RUNNING</span>`;
  const actName = action === 'install' ? '安装 / 升级 Edge' : (action === 'uninstall' ? '深度卸载 Edge' : `${action.toUpperCase()} Edge`);
  const vpsLabel = getSelectedAeroVpsLabel();
  $('aeroTaskModalSub').textContent = `任务 #${taskId} · ${actName} · ${vpsLabel}`;

  // 抽屉面板内嵌警示/说明提示框（彻底替代弹窗确认，单步直达明细面板）
  const noticeBox = $('aeroTaskNoticeBox');
  if (noticeBox) {
    if (action === 'uninstall') {
      noticeBox.style.display = 'block';
      noticeBox.style.background = 'var(--red-soft)';
      noticeBox.style.border = '1px solid var(--red-line)';
      noticeBox.style.color = 'var(--red)';
      noticeBox.innerHTML = `
        <div style="font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:6px;color:var(--red)">
          <span>⚠️</span> 危险操作执行警告（彻底清理与注销节点）：
        </div>
        <div style="font-size:12px;line-height:1.6">
          1. 停止并禁用远端系统服务 <code>aero-edge.service</code><br/>
          2. 终结运行中的 aero-edge 进程并释放网络端口<br/>
          3. 清理 <code>/usr/local/bin/aero-edge</code> 二进制与全部配置文件<br/>
          4. 联动彻底从中台节点池中注销该节点并恢复网络规则
        </div>
      `;
    } else if (action === 'install') {
      noticeBox.style.display = 'block';
      noticeBox.style.background = 'var(--mint-soft)';
      noticeBox.style.border = '1px solid var(--mint-line)';
      noticeBox.style.color = 'var(--mint)';
      noticeBox.innerHTML = `
        <div style="font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:6px;color:var(--mint)">
          <span>🚀</span> 官方源极速流水线（最新版本校验中）：
        </div>
        <div style="font-size:12px;line-height:1.6">
          1. 自动请求 GitHub Release 官方源校验并比对最新版本号<br/>
          2. 若远端 Edge 内核已是最新版本，将智能跳过重复构建与多余传输，瞬间就绪<br/>
          3. 若非最新版，将彻底拉取最新官方包执行无缝热升级并重载守护进程<br/>
          4. 自动检测宿主网络环境，配置 UDP 443 标准监听与 2083 端口复用
        </div>
      `;
    } else {
      noticeBox.style.display = 'none';
    }
  }

  $('aeroTaskDrawerModal').classList.add('active');
  $('aeroTaskProgressBar').style.width = '10%';
  $('aeroTaskProgressPercent').textContent = '10%';
  $('aeroTaskProgressStage').textContent = '阶段：正在初始化...';
  $('aeroTaskLogBox').textContent = '正在等待远端输出...';

  if (aeroTaskPollTimer) clearInterval(aeroTaskPollTimer);
  aeroTaskPollTimer = setInterval(() => pollAeroTask(taskId), 1500);
}

async function pollAeroTask(taskId) {
  try {
    const task = await apiCall(`/aero/tasks/${taskId}/`);
    if (!task) return;

    const percent = Math.min(100, Math.max(10, task.progress || 10));
    $('aeroTaskProgressBar').style.width = `${percent}%`;
    $('aeroTaskProgressPercent').textContent = `${percent}%`;
    $('aeroTaskProgressStage').textContent = `阶段: ${task.stage || task.action || task.kind || '执行中'}`;
    $('aeroTaskModalStatusTag').textContent = (task.status || 'RUNNING').toUpperCase();
    $('aeroTaskModalStatusTag').className = `tag ${task.status === 'success' ? 'tag-green' : (task.status === 'failed' ? 'tag-red' : 'tag-blue')}`;

    // 动态渲染任务各步骤状态，彻底消除步骤冻结在“等待中”
    if (task.steps && task.steps.length > 0) {
      const stepper = $('aeroTaskStepper');
      if (stepper) {
        stepper.innerHTML = task.steps.map((s, idx) => {
          let tagClass = 'tag-blue';
          let tagText = '等待中';
          let icon = '⚪';
          if (s.status === 'running') {
            tagClass = 'tag-blue';
            tagText = '执行中...';
            icon = '🔄';
          } else if (s.status === 'success') {
            tagClass = 'tag-green';
            tagText = '已完成';
            icon = '✅';
          } else if (s.status === 'failed') {
            tagClass = 'tag-red';
            tagText = '失败';
            icon = '❌';
          } else if (s.status === 'skipped') {
            tagClass = 'tag-amber';
            tagText = '已跳过';
            icon = '⏭️';
          }
          return `
            <div class="step-item" style="display:flex;justify-content:space-between;align-items:center;padding:8px 12px;background:var(--bg);border-radius:6px;font-size:12px;border:1px solid var(--line)">
              <div style="display:flex;align-items:center;gap:8px">
                <span>${icon}</span>
                <span style="font-weight:600">${idx + 1}. ${escapeHtml(s.title || s.key)}</span>
                ${s.detail ? `<span style="color:var(--muted);font-size:11px">(${escapeHtml(s.detail)})</span>` : ''}
              </div>
              <span class="tag ${tagClass}">${tagText}</span>
            </div>
          `;
        }).join('');
      }
    }

    if (task.logs && task.logs.length) {
      $('aeroTaskLogBox').textContent = task.logs.join('\n');
      $('aeroTaskLogBox').scrollTop = $('aeroTaskLogBox').scrollHeight;
    }

    if (task.status === 'success' || task.status === 'failed') {
      clearInterval(aeroTaskPollTimer);
      aeroTaskPollTimer = null;
      loadAeroTasks();
      loadDashboard();
      if (currentAeroVpsId) {
        loadAeroDiagnose(currentAeroVpsId);
      }
    }
  } catch (e) {
    console.warn('pollAeroTask error', e);
  }
}

// 安装失败后处理掉原因再重试：就是对同一台主机重新跑一次安装。
function retryAeroInstall(vpsId) {
  currentAeroVpsId = String(vpsId);
  const sel = $('aeroVpsSelect');
  if (sel) sel.value = currentAeroVpsId;
  deployAero('install');
}

async function loadAeroTasks() {
  const wrap = $('aeroTasksWrap');
  const tbody = $('aeroTasksTableBody');
  if (!wrap || !tbody) return;
  try {
    const list = await apiCall('/aero/tasks/').catch(() => []);
    const items = (list && list.results) || (Array.isArray(list) ? list : []);
    if (!items.length) {
      wrap.style.display = 'none';
      return;
    }
    wrap.style.display = 'block';
    tbody.innerHTML = items.slice(0, 5).map(t => {
      const actKey = String(t.kind || t.action || 'install').toLowerCase();
      let tagHtml = '<span class="tag tag-blue">安装 / 升级</span>';
      if (actKey.includes('uninstall') || actKey.includes('卸载')) {
        tagHtml = '<span class="tag tag-red">深度卸载</span>';
      } else if (actKey.includes('restart') || actKey.includes('重启')) {
        tagHtml = '<span class="tag tag-amber">服务重启</span>';
      }
      return `
        <tr>
          <td>#${t.id}</td>
          <td>${tagHtml}</td>
          <td>#${t.vps_id}</td>
          <td>
            <div style="background:var(--line);border-radius:2px;height:4px;width:100%;overflow:hidden">
              <div style="width:${t.progress || 0}%;height:100%;background:var(--blue)"></div>
            </div>
          </td>
          <td>${escapeHtml(t.stage || '—')}</td>
          <td><span class="tag ${t.status === 'success' ? 'tag-green' : (t.status === 'failed' ? 'tag-red' : 'tag-blue')}">${t.status}</span></td>
          <td>
            <button class="btn btn-sm" onclick="openAeroTaskDrawer(${t.id}, '${escapeHtml(actKey)}')">查看</button>
            ${actKey === 'install' && t.status === 'failed' ? `<button class="btn btn-sm" onclick="retryAeroInstall(${Number(t.vps_id)})">重试</button>` : ''}
          </td>
        </tr>
      `;
    }).join('');
  } catch (_) {}
}

function initAeroEvents() {
  $('btnAeroRefresh')?.addEventListener('click', () => {
    if (currentAeroVpsId) loadAeroDiagnose(currentAeroVpsId, true);
  });
  $('btnAeroTestConn')?.addEventListener('click', () => {
    if (currentAeroVpsId) loadAeroDiagnose(currentAeroVpsId, true);
  });
  $('aeroVpsSelect')?.addEventListener('change', (e) => {
    currentAeroVpsId = e.target.value;
    if (currentAeroVpsId) loadAeroDiagnose(currentAeroVpsId);
  });
  $('btnAeroRestart')?.addEventListener('click', () => deployAero('restart'));

  // 安装 / 升级 Edge 节点（单步直达任务抽屉流水线，带已安装检测与防重复提醒）
  $('btnAeroInstall')?.addEventListener('click', () => {
    if (!currentAeroVpsId) return alert('请先在上方下拉框选择目标 VPS 主机！');
    openAeroPreflightDrawer('install', 0);
  });

  // 深度卸载 Edge 节点（单步直达任务抽屉流水线，抽屉内嵌高危删除二次确认）
  $('btnAeroUninstall')?.addEventListener('click', () => {
    if (!currentAeroVpsId) return alert('请先在上方下拉框选择目标 VPS 主机！');
    openAeroPreflightDrawer('uninstall');
  });

  $('aeroWarpMode')?.addEventListener('change', (e) => setAeroWarpMode(e.target.value));

  // 重新检测 VPS 出口纯净度与 YouTube/Gemini 送中状态
  $('btnAeroCheckPurity')?.addEventListener('click', () => checkAeroPurity());

  // 抽屉内二次确认按钮
  $('btnConfirmAeroTaskPreflight')?.addEventListener('click', async () => {
    if (!preflightPendingAction) return;
    const action = preflightPendingAction;
    const port = preflightCustomPort;
    const confirmBtn = $('btnConfirmAeroTaskPreflight');
    const cancelBtn = $('btnCancelAeroTaskPreflight');
    if (confirmBtn) {
      confirmBtn.disabled = true;
      confirmBtn.textContent = '正在下发指令...';
    }
    if (cancelBtn) {
      cancelBtn.disabled = true;
    }
    await deployAero(action, port);
  });

  // 抽屉内取消按钮
  $('btnCancelAeroTaskPreflight')?.addEventListener('click', () => {
    $('aeroTaskDrawerModal').classList.remove('active');
    preflightPendingAction = null;
  });
  
  $('btnCloseAeroTaskDrawer')?.addEventListener('click', () => {
    $('aeroTaskDrawerModal').classList.remove('active');
    preflightPendingAction = null;
    if (aeroTaskPollTimer) {
      clearInterval(aeroTaskPollTimer);
      aeroTaskPollTimer = null;
    }
  });
}

