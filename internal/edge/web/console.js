// AERO Edge Console - Vanilla ES6 Frontend
(() => {
  'use strict';

  // 1. Auth & State
  // 清理历史 sessionStorage 管理密钥；仅使用 localStorage 中的会话 token，不读取 URL #k=。
  sessionStorage.removeItem('aero_admin_key');
  const SESSION_KEY = 'aero_console_session';
  let sessionToken = localStorage.getItem(SESSION_KEY) || '';
  if (!sessionToken) {
    const app = document.querySelector('.app-container');
    if (app) app.classList.add('hidden');
    const box = document.createElement('form');
    box.className = 'login-box';
    const title = document.createElement('h2');
    title.textContent = 'AERO 节点控制台登录';
    const uIn = document.createElement('input');
    uIn.type = 'text'; uIn.placeholder = '管理员用户名'; uIn.required = true; uIn.autocomplete = 'username';
    const pIn = document.createElement('input');
    pIn.type = 'password'; pIn.placeholder = '管理员密码'; pIn.required = true; pIn.autocomplete = 'current-password';
    const errEl = document.createElement('div');
    errEl.className = 'desc-text'; errEl.style.color = 'var(--red)'; errEl.style.minHeight = '18px';
    const btn = document.createElement('button');
    btn.type = 'submit'; btn.className = 'btn btn-primary'; btn.style.width = '100%'; btn.textContent = '登录';
    box.append(title, uIn, pIn, errEl, btn);
    box.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errEl.textContent = '';
      btn.disabled = true;
      try {
        const loginUrl = window.location.pathname.replace(/\/+$/, '') + '/login';
        const res = await window.fetch(loginUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: uIn.value.trim(), password: pIn.value }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.ok && data.token) {
          localStorage.setItem(SESSION_KEY, data.token);
          window.location.reload();
          return;
        }
        errEl.textContent = data.error || `登录失败 (${res.status})`;
      } catch (e) {
        errEl.textContent = `请求失败: ${e.message}`;
      } finally {
        btn.disabled = false;
      }
    });
    document.body.appendChild(box);
    return;
  }

  function getApiUrl(path) {
    return path;
  }

  let authResetting = false;
  // 在本作用域内遮蔽 fetch：自动携带会话 Bearer 头、处理滑动续期与 401/403 退回登录页。
  const fetch = async (url, opts = {}) => {
    // 记下发起请求时用的 token：改密后旧轮询请求带旧 token 得到 401，不能把新 token 清掉
    const sentToken = sessionToken;
    const res = await window.fetch(url, {
      ...opts,
      headers: { ...(opts.headers || {}), ...(sentToken ? { Authorization: `Bearer ${sentToken}` } : {}) },
    });
    const renewed = res.headers.get('X-Aero-Session');
    // 只接受当前 token 的续期：改密前发出的旧请求晚到时带回旧 epoch 的续期 token，不能覆盖新 token
    if (renewed && sentToken === sessionToken) {
      sessionToken = renewed;
      localStorage.setItem(SESSION_KEY, renewed);
    }
    // 401/403，或收到伪装站网页（令牌无效时服务端不暴露接口）：回到登录页
    const ct = res.headers.get('Content-Type') || '';
    // 403 若是业务错误（application/problem+json，如 EDGE_USER_NOT_OWNED、EDGE_SESSION_SCOPE）不是登录失效，不能把人踢回登录页
    const isProblem = ct.startsWith('application/problem+json');
    if ((res.status === 401 || (res.status === 403 && !isProblem) || ct.startsWith('text/html')) && !authResetting && sentToken === sessionToken) {
      authResetting = true;
      localStorage.removeItem(SESSION_KEY);
      window.location.reload();
    }
    return res;
  };

  // 2. DOM Elements
  const el = {
    appVersion: document.getElementById('appVersion'),
    nodeStatus: document.getElementById('nodeStatus'),
    nodeDomain: document.getElementById('nodeDomain'),
    nodeListen: document.getElementById('nodeListen'),
    vpsUptime: document.getElementById('vpsUptime'),
    cpuPct: document.getElementById('cpuPct'),
    cpuBar: document.getElementById('cpuBar'),
    memDetail: document.getElementById('memDetail'),
    memBar: document.getElementById('memBar'),
    diskDetail: document.getElementById('diskDetail'),
    diskBar: document.getElementById('diskBar'),
    netRxRate: document.getElementById('netRxRate'),
    netTxRate: document.getElementById('netTxRate'),
    netTotal: document.getElementById('netTotal'),
    loadAvg: document.getElementById('loadAvg'),

    // Purity
    scoreCircle: document.getElementById('scoreCircle'),
    purityScore: document.getElementById('purityScore'),
    badgeEgress: document.getElementById('badgeEgress'),
    badgeYT: document.getElementById('badgeYT'),
    badgeGoogle: document.getElementById('badgeGoogle'),
    badgeGemini: document.getElementById('badgeGemini'),
    badgeWarpRescue: document.getElementById('badgeWarpRescue'),
    btnRefreshPurity: document.getElementById('btnRefreshPurity'),

    // WARP
    warpStatusBadge: document.getElementById('warpStatusBadge'),
    warpToggle: document.getElementById('warpToggle'),

    // GeoData
    geodataRulesCount: document.getElementById('geodataRulesCount'),
    geodataLastUpdated: document.getElementById('geodataLastUpdated'),
    geodataEtag: document.getElementById('geodataEtag'),
    geodataStatusBadge: document.getElementById('geodataStatusBadge'),
    btnUpdateGeoData: document.getElementById('btnUpdateGeoData'),

    // Cert
    certDomain: document.getElementById('certDomain'),
    certExpires: document.getElementById('certExpires'),
    certDaysBadge: document.getElementById('certDaysBadge'),

    // Subs
    adminSubUrl: document.getElementById('adminSubUrl'),
    btnCopyAdminSub: document.getElementById('btnCopyAdminSub'),

    // Modal

    toast: document.getElementById('toast'),
  };

  // Toast Utility：新提示取消旧定时器（否则旧定时器会提前收起新提示）；长文本停留更久
  let toastTimer = 0;
  function showToast(msg) {
    if (!el.toast) return;
    el.toast.textContent = msg;
    el.toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      el.toast.classList.remove('show');
    }, Math.min(9000, Math.max(2400, String(msg).length * 130)));
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        showToast('已复制到剪贴板！');
      }).catch(() => {
        fallbackCopy(text);
      });
    } else {
      fallbackCopy(text);
    }
  }

  function fallbackCopy(text) {
    const input = document.createElement('input');
    input.value = text;
    document.body.appendChild(input);
    input.select();
    try {
      document.execCommand('copy');
      showToast('已复制到剪贴板！');
    } catch (e) {
      prompt('请手动复制链接:', text);
    }
    document.body.removeChild(input);
  }

  // 3. API Fetchers

  async function fetchStatus() {
    try {
      const res = await fetch(getApiUrl('/console/api/status'));
      if (!res.ok) {
        if (res.status === 403) el.nodeStatus.textContent = '鉴权失败 (Key无效)';
        return;
      }
      const data = await res.json();
      updateStatusUI(data);
    } catch (e) {
      console.warn('Status poll error:', e);
    }
  }

  function updateStatusUI(data) {
    if (data.version) {
      el.appVersion.textContent = `v${data.version} • ${data.protocol || 'aero/3.0'}`;
    }
    if (data.domain) {
      el.nodeDomain.textContent = data.domain;
    }
    if (data.listen) {
      el.nodeListen.textContent = data.listen;
    }

    // VPS Metrics (support vps or system keys)
    const v = data.vps || data.system;
    if (v) {
      const cpu = (v.cpu_usage_pct !== undefined ? v.cpu_usage_pct : v.cpu_usage_percent) || 0;
      el.cpuPct.textContent = `${cpu.toFixed(1)}%`;
      el.cpuBar.style.width = `${Math.min(cpu, 100)}%`;

      const memTotal = v.memory_total_mb || v.mem_total_mb || 0;
      const memUsed = v.memory_used_mb || v.mem_used_mb || 0;
      const memPct = (v.memory_usage_pct !== undefined ? v.memory_usage_pct : v.mem_usage_percent) || (memTotal ? (memUsed / memTotal * 100) : 0);
      el.memDetail.textContent = `${memUsed} / ${memTotal} MB (${memPct.toFixed(1)}%)`;
      el.memBar.style.width = `${Math.min(memPct, 100)}%`;

      const diskTotal = v.disk_total_gb || 0;
      const diskUsed = v.disk_used_gb || 0;
      const diskPct = (v.disk_usage_pct !== undefined ? v.disk_usage_pct : v.disk_usage_percent) || (diskTotal ? (diskUsed / diskTotal * 100) : 0);
      el.diskDetail.textContent = `${diskUsed.toFixed(1)} / ${diskTotal.toFixed(1)} GB (${diskPct.toFixed(1)}%)`;
      el.diskBar.style.width = `${Math.min(diskPct, 100)}%`;

      const rxRate = v.net_rx_rate_kbps || 0;
      const txRate = v.net_tx_rate_kbps || 0;
      el.netRxRate.textContent = `${rxRate.toFixed(1)} KB/s`;
      el.netTxRate.textContent = `${txRate.toFixed(1)} KB/s`;

      const totalRx = v.net_total_rx_mb || (v.net_rx_bytes ? (v.net_rx_bytes / 1048576) : 0);
      const totalTx = v.net_total_tx_mb || (v.net_tx_bytes ? (v.net_tx_bytes / 1048576) : 0);
      el.netTotal.textContent = `${(totalRx + totalTx).toFixed(1)} MB`;

      if (v.load_average && v.load_average.length >= 3) {
        el.loadAvg.textContent = `${v.load_average[0].toFixed(2)} / ${v.load_average[1].toFixed(2)} / ${v.load_average[2].toFixed(2)}`;
      }
      if (v.uptime_formatted) {
        el.vpsUptime.textContent = `Uptime: ${v.uptime_formatted}`;
      } else if (v.uptime_seconds) {
        const d = Math.floor(v.uptime_seconds / 86400);
        const h = Math.floor((v.uptime_seconds % 86400) / 3600);
        const m = Math.floor((v.uptime_seconds % 3600) / 60);
        el.vpsUptime.textContent = `Uptime: ${d}d ${h}h ${m}m`;
      }
    }

    // Cert
    if (data.cert) {
      el.certDomain.textContent = data.cert.domain || '--';
      const days = data.cert.days_remaining != null ? data.cert.days_remaining : data.cert.days_left;
      if (days != null && !Number.isNaN(Number(days))) {
        el.certDaysBadge.textContent = `${days} 天到期`;
        el.certDaysBadge.className = 'badge ' + (days > 30 ? 'badge-success' : (days > 7 ? 'badge-warning' : 'badge-danger'));
      } else {
        el.certDaysBadge.textContent = data.cert.status === 'none' ? '无证书' : '未知';
        el.certDaysBadge.className = 'badge badge-warning';
      }
      if (data.cert.not_after || data.cert.expires_at) {
        const expStr = data.cert.not_after || new Date(data.cert.expires_at * 1000).toISOString();
        el.certExpires.textContent = expStr.replace('T', ' ').substring(0, 19);
      } else {
        el.certExpires.textContent = '--';
      }
    }

    // Admin Sub URL
    if (data.admin_sub && data.admin_sub.url) {
      el.adminSubUrl.textContent = data.admin_sub.url;
    } else if (data.admin_sub_url) {
      el.adminSubUrl.textContent = data.admin_sub_url;
    }

    // WARP
    if (data.warp) {
      const running = !!(data.warp.running || data.warp.active);
      const installed = !!(data.warp.installed || running);
      el.warpStatusBadge.textContent = running ? '已接管出站 (SOCKS5 40000)' : (installed ? '可用，未开启' : '未检测到本机 WARP 代理');
      el.warpStatusBadge.className = 'badge ' + (running ? 'badge-success' : (installed ? 'badge-warning' : 'badge-danger'));

      if (!document.activeElement || document.activeElement !== el.warpToggle) {
        el.warpToggle.value = !running ? 'off' : (data.warp.warp_all ? 'all' : 'ai');
      }
    }

    // GeoData
    if (data.geodata) {
      if (el.geodataRulesCount) {
        el.geodataRulesCount.textContent = (data.geodata.rules_count || 0) + ' 条';
      }
      if (el.geodataLastUpdated) {
        const ts = data.geodata.last_updated;
        if (ts && ts > 0) {
          el.geodataLastUpdated.textContent = new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
        } else {
          el.geodataLastUpdated.textContent = '初始化完成';
        }
      }
      if (el.geodataEtag) {
        el.geodataEtag.textContent = data.geodata.etag || '--';
      }
    }
  }

  async function fetchPurity(force = false) {
    try {
      el.btnRefreshPurity.disabled = true;
      el.btnRefreshPurity.textContent = '体检中...';
      const url = getApiUrl(`/console/api/purity${force ? '?force=1' : ''}`);
      const res = await fetch(url);
      if (res.ok) {
        const data = await res.json();
        updatePurityUI(data);
      }
    } catch (e) {
      console.warn('Purity fetch error:', e);
    } finally {
      el.btnRefreshPurity.disabled = false;
      el.btnRefreshPurity.textContent = '重新体检';
    }
  }

  function updatePurityUI(p) {
    const score = p.score !== undefined ? p.score : (p.purityScore || 0);
    el.purityScore.textContent = score;
    el.scoreCircle.classList.remove('score-good', 'score-warn', 'score-bad');
    if (score >= 90) {
      el.scoreCircle.classList.add('score-good');
    } else if (score >= 60) {
      el.scoreCircle.classList.add('score-warn');
    } else {
      el.scoreCircle.classList.add('score-bad');
    }

    // Egress
    const ctry = p.ip_country || p.ipCountry || '未知';
    setBadge(el.badgeEgress, true, `物理出口: ${ctry}`);

    // YouTube
    const ytLoc = p.youtube_loc || p.youtubeLoc;
    const isYTOK = ytLoc && ytLoc !== 'CN';
    setBadge(el.badgeYT, isYTOK, `YouTube: ${isYTOK ? `[${ytLoc} 原生]` : (ytLoc === 'CN' ? '[送中 CN]' : '未检出')}`);

    // Google
    const gClean = p.google_clean !== undefined ? p.google_clean : p.googleClean;
    const gHK = p.google_hk_redirect !== undefined ? p.google_hk_redirect : p.googleHkRedirect;
    setBadge(el.badgeGoogle, gClean && !gHK, `Google: ${gHK ? '[重定向 HK]' : (gClean ? '[洁净正常]' : '[拦截/验证码]')}`);

    // Gemini
    const gemOK = p.gemini_ok !== undefined ? p.gemini_ok : (p.geminiOk !== undefined ? p.geminiOk : p.native_gemini_ok);
    const nativeGem = p.native_gemini_ok !== undefined ? p.native_gemini_ok : p.nativeGeminiOk;
    setBadge(el.badgeGemini, gemOK, `Gemini AI: ${gemOK ? (nativeGem ? '[原生解锁]' : '[WARP 解锁]') : '[区域封锁]'}`);

    // WARP Rescue
    const isWarp = p.is_warp_egress || p.isWarpEgress || (p.warp_running && p.warp_gemini_ok);
    setBadge(el.badgeWarpRescue, isWarp, `WARP 接管: ${isWarp ? '[已激活保障 AI]' : '[未激活]'}`);
  }

  function setBadge(item, isGood, text) {
    if (!item) return;
    const dot = item.querySelector('.badge-dot');
    const label = item.querySelector('span:last-child');
    if (dot) dot.className = `badge-dot ${isGood ? 'good' : 'bad'}`;
    if (label) label.textContent = text;
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  // 5. Event Listeners
  if (el.btnCopyAdminSub) {
    el.btnCopyAdminSub.addEventListener('click', () => {
      copyText(el.adminSubUrl.textContent.trim());
    });
  }

  if (el.btnRefreshPurity) {
    el.btnRefreshPurity.addEventListener('click', () => {
      fetchPurity(true);
    });
  }

  // WARP Toggles
  async function updateWarpToggle() {
    const mode = el.warpToggle.value;
    try {
      const res = await fetch(getApiUrl('/console/api/warp/toggle'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: mode !== 'off', warp_all: mode === 'all' })
      });
      const data = await res.json();
      if (!res.ok) {
        alert(data.error || '切换失败');
        fetchStatus();
      } else {
        showToast({ off: 'WARP 接管已关闭（直连）', ai: 'WARP 接管：仅 AI 场景', all: 'WARP 接管：全部流量' }[mode]);
      }
    } catch (e) {
      alert(`WARP 设置失败: ${e.message}`);
      fetchStatus();
    }
  }

  if (el.warpToggle) el.warpToggle.addEventListener('change', updateWarpToggle);

  // GeoData Sync Handler
  if (el.btnUpdateGeoData) {
    el.btnUpdateGeoData.addEventListener('click', async () => {
      try {
        el.btnUpdateGeoData.disabled = true;
        el.btnUpdateGeoData.textContent = '同步中...';
        const res = await fetch(getApiUrl('/console/api/geodata/update'), { method: 'POST' });
        const data = await res.json();
        if (res.ok && data.ok) {
          showToast(`GeoData 同步成功 (${data.rules_count} 条规则)`);
          fetchStatus();
        } else {
          alert(`同步失败: ${data.error || '未知错误'}`);
        }
      } catch (e) {
        alert(`请求异常: ${e.message}`);
      } finally {
        el.btnUpdateGeoData.disabled = false;
        el.btnUpdateGeoData.textContent = '立即同步上游规则';
      }
    });
  }

  // 6. Account & Initialization
  const adminUserEl = document.getElementById('adminUsername');
  const btnChangePwd = document.getElementById('btnChangePwd');
  const btnLogout = document.getElementById('btnLogout');
  const pwdModal = document.getElementById('pwdModal');
  const pwdForm = document.getElementById('pwdForm');
  const pwdErr = document.getElementById('pwdErr');
  const btnCancelPwd = document.getElementById('btnCancelPwd');

  async function fetchAccount() {
    try {
      const res = await fetch(getApiUrl('/console/api/account'));
      if (!res.ok) return;
      const data = await res.json();
      if (adminUserEl && data.username) {
        adminUserEl.textContent = data.username;
        adminUserEl.classList.remove('hidden');
      }
      if (btnChangePwd) btnChangePwd.classList.remove('hidden');
      if (btnLogout) btnLogout.classList.remove('hidden');
    } catch (e) {
      console.warn('Account fetch error:', e);
    }
  }
  if (btnLogout) {
    btnLogout.addEventListener('click', () => {
      localStorage.removeItem(SESSION_KEY);
      window.location.reload();
    });
  }
  if (btnChangePwd && pwdModal) {
    btnChangePwd.addEventListener('click', () => {
      if (pwdErr) pwdErr.textContent = '';
      pwdModal.classList.remove('hidden');
    });
  }
  if (btnCancelPwd && pwdModal) {
    btnCancelPwd.addEventListener('click', () => pwdModal.classList.add('hidden'));
  }
  if (pwdForm && pwdModal) {
    pwdForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (pwdErr) pwdErr.textContent = '';
      const oldPassword = document.getElementById('oldPwd').value;
      const newPassword = document.getElementById('newPwd').value;
      try {
        const res = await window.fetch(getApiUrl('/console/api/account/password'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
          body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }),
        });
        // 会话过期（401 session expired）或收到伪装站网页：回到登录页（旧密码错是 403 JSON，不登出）
        if (res.status === 401 || (res.headers.get('Content-Type') || '').startsWith('text/html')) {
          localStorage.removeItem(SESSION_KEY);
          window.location.reload();
          return;
        }
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.ok && data.token) {
          sessionToken = data.token;
          localStorage.setItem(SESSION_KEY, data.token);
          pwdForm.reset();
          pwdModal.classList.add('hidden');
          showToast('管理员密码已更新');
          return;
        }
        if (pwdErr) pwdErr.textContent = data.error || `修改失败 (${res.status})`;
      } catch (e) {
        if (pwdErr) pwdErr.textContent = `请求失败: ${e.message}`;
      }
    });
  }

  fetchAccount();
  fetchStatus();
  fetchPurity();

  setInterval(fetchStatus, 2000);

  // 7. 页面切换（侧栏）与给其他脚本（users.js）的桥
  const pages = Array.from(document.querySelectorAll('.view-panel[data-page]'));
  const navItems = Array.from(document.querySelectorAll('.nav-item[data-page]'));
  function showPage(name, push) {
    if (!pages.some((p) => p.dataset.page === name)) name = 'overview';
    pages.forEach((p) => p.classList.toggle('active', p.dataset.page === name));
    navItems.forEach((n) => n.classList.toggle('active', n.dataset.page === name));
    if (push) history.replaceState(null, '', name === 'overview' ? location.pathname : `#${name}`);
    document.dispatchEvent(new CustomEvent('aero:page', { detail: name }));
  }
  navItems.forEach((n) => n.addEventListener('click', () => showPage(n.dataset.page, true)));
  window.addEventListener('hashchange', () => showPage(location.hash.slice(1), false));
  window.AeroConsole = { fetch, showToast, copyText, escapeHtml, showPage, currentPage: () => (pages.find((p) => p.classList.contains('active')) || {}).dataset.page };
  showPage(location.hash.slice(1), false);
})();
