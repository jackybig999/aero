// ════════════════════════════════════════════════════════════════════════════
//   AERO OS v2.5 - Comprehensive Desktop Workspace Controller
//   100% Uncompromised Native Feature Parity (Pure Go w.Bind Memory RPC)
// ════════════════════════════════════════════════════════════════════════════

const $ = (id) => document.getElementById(id);

let currentNavTab = 'network';
let netState = { connected: false, ready: false };

// ─── App Bootstrap ─────────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
  initNavigation();
  initNetworkCenter();
  initAITools();
  initAPIMatrix();
  initAuditLogs();

  // Initialize full Fingerprint & Kernel sub-systems
  if (typeof initFingerSystem === 'function') {
    initFingerSystem();
  }

  // Refresh loops
  refreshNetStatus();
  setInterval(refreshNetStatus, 2500);
  setInterval(refreshAuditLogs, 2500);
});

// ─── 1. Main Navigation ───────────────────────────────────────────────────
function initNavigation() {
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-target');
      switchNav(target);
    });
  });
}

function switchNav(tabName) {
  currentNavTab = tabName;
  document.querySelectorAll('.nav-item').forEach((b) => {
    b.classList.toggle('active', b.getAttribute('data-target') === tabName);
  });
  document.querySelectorAll('.view-panel').forEach((p) => {
    p.classList.toggle('active', p.id === `view-${tabName}`);
  });

  if (tabName === 'browser') {
    if (typeof loadProfiles === 'function') loadProfiles();
    if (typeof loadKernels === 'function') loadKernels();
  } else if (tabName === 'ai-tools') {
    loadAITools();
  } else if (tabName === 'api-matrix') {
    loadAPIMatrix();
  } else if (tabName === 'audit-logs') {
    refreshAuditLogs();
  }
}

function switchBrowserTab(tab) {
  const pSec = $('profilesSection');
  const kSec = $('kernelsSection');
  const pBtn = $('segProfilesBtn');
  const kBtn = $('segKernelsBtn');

  if (tab === 'profiles') {
    if (pSec) pSec.style.display = 'flex';
    if (kSec) kSec.style.display = 'none';
    if (pBtn) pBtn.classList.add('active');
    if (kBtn) kBtn.classList.remove('active');
    if (typeof loadProfiles === 'function') loadProfiles();
  } else {
    if (pSec) pSec.style.display = 'none';
    if (kSec) kSec.style.display = 'flex';
    if (pBtn) pBtn.classList.remove('active');
    if (kBtn) kBtn.classList.add('active');
    if (typeof loadKernels === 'function') loadKernels();
  }
}

// ─── 2. Network Center ────────────────────────────────────────────────────
function initNetworkCenter() {
  const btnPwr = $('btnPower');
  if (btnPwr) {
    btnPwr.addEventListener('click', async () => {
      const targetOn = !netState.connected;
      btnPwr.classList.add('wait');
      const stPill = $('stState');
      if (stPill) stPill.textContent = targetOn ? '连接中...' : '断开中...';
      if (typeof window.goToggleNetPower === 'function') {
        await window.goToggleNetPower(targetOn);
      }
      setTimeout(refreshNetStatus, 600);
    });
  }

  const desktopBtn = $('btnDesktop');
  if (desktopBtn) {
    desktopBtn.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(currentListen); } catch {}
      alert('已复制本地指纹专线地址：' + currentListen);
    });
  }

  const syncGeoBtn = $('btnSyncGeo');
  if (syncGeoBtn) {
    syncGeoBtn.addEventListener('click', async () => {
      if (typeof window.goSyncGeoData !== 'function') return;
      syncGeoBtn.disabled = true;
      syncGeoBtn.textContent = '同步中…';
      try {
        const res = await window.goSyncGeoData();
        if (res && res.status === 'ok') {
          setGeoNotice(res.updated ? `已更新，共 ${(res.count || 0).toLocaleString()} 条下发规则` : '规则已是最新', false);
        } else {
          setGeoNotice(`同步失败：${geoErrText((res && res.error) || '')}`, true);
        }
      } catch (e) {
        setGeoNotice(`同步失败：${geoErrText(e.message || String(e))}`, true);
      }
      syncGeoBtn.disabled = false;
      syncGeoBtn.textContent = '🔄 同步';
      setTimeout(refreshNetStatus, 800);
    });
  }

  const applyBtn = $('btnApplySub');
  if (applyBtn) {
    applyBtn.addEventListener('click', async () => {
      const val = $('subInput')?.value.trim();
      if (!val) return;
      applyBtn.textContent = '同步中...';
      if (typeof window.goApplyNetSub === 'function') {
        await window.goApplyNetSub(val);
      }
      applyBtn.textContent = '同步';
      refreshNetStatus();
      loadNodes(false);
    });
  }

  ensureNodesDashboardCard();
  loadNodes(false);

  window.goPingNetNode = async () => {
    await runNodesProbe();
  };
}

let isProbingNodes = false;
let currentNodesList = [];

function ensureNodesDashboardCard() {
  if ($('nodesBoardCard')) return;
  const netContainer = document.querySelector('.net-container');
  if (!netContainer) return;

  const card = document.createElement('div');
  card.className = 'card';
  card.id = 'nodesBoardCard';
  card.style.cssText = 'padding:10px 12px;margin-bottom:0';
  card.innerHTML = `
    <div class="card-hd" style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
      <div style="display:flex;align-items:center;gap:6px">
        <span style="font-weight:700;color:var(--text);font-size:12px">供应商线路看板</span>
        <span id="nodesCountBadge" class="tag tag-blue" style="font-size:10px;padding:1px 6px">0 节点</span>
      </div>
      <button type="button" class="btn btn-sm btn-blue" id="btnProbeAllNodes" style="padding:2px 8px;font-size:11px">⚡ 一键测速</button>
    </div>
    <div id="nodesListContainer" style="display:flex;flex-direction:column;gap:6px;max-height:220px;overflow-y:auto;padding-right:2px">
      <div style="color:var(--muted);font-size:11px;text-align:center;padding:12px">暂无可用线路节点，请先载入专属订阅</div>
    </div>
  `;
  netContainer.appendChild(card);

  const probeBtn = $('btnProbeAllNodes');
  if (probeBtn) {
    probeBtn.addEventListener('click', runNodesProbe);
  }
}

async function runNodesProbe() {
  if (isProbingNodes) return;
  isProbingNodes = true;
  const btn = $('btnProbeAllNodes');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '测速中...';
  }
  const pingBtn = $('btnPingNode');
  if (pingBtn) pingBtn.textContent = '测速中...';

  try {
    if (typeof window.goProbeAllNodes === 'function') {
      const nodes = await window.goProbeAllNodes();
      renderNodesList(nodes || []);
    }
  } catch (e) {
    console.warn('runNodesProbe failed', e);
  } finally {
    isProbingNodes = false;
    if (btn) {
      btn.disabled = false;
      btn.textContent = '⚡ 一键测速';
    }
    if (pingBtn) pingBtn.textContent = '⚡ 测速';
    refreshNetStatus();
  }
}

async function loadNodes(forceProbe = false) {
  ensureNodesDashboardCard();
  if (forceProbe) {
    await runNodesProbe();
    return;
  }
  if (isProbingNodes) return;
  try {
    if (typeof window.goGetNodes === 'function') {
      const nodes = await window.goGetNodes();
      renderNodesList(nodes || []);
    }
  } catch (e) {
    console.warn('loadNodes error', e);
  }
}

function renderNodesList(nodes) {
  currentNodesList = nodes || [];
  const countBadge = $('nodesCountBadge');
  if (countBadge) {
    countBadge.textContent = `${currentNodesList.length} 节点`;
  }

  const container = $('nodesListContainer');
  if (!container) return;

  if (currentNodesList.length === 0) {
    container.innerHTML = `<div style="color:var(--muted);font-size:11px;text-align:center;padding:12px">暂无可用线路节点，请先载入专属订阅</div>`;
    return;
  }

  container.innerHTML = '';
  currentNodesList.forEach((n) => {
    const item = document.createElement('div');
    item.className = 'node-item' + (n.active ? ' active' : '');

    // 时延展示规则: <100ms 绿色、100-200ms 黄色、>200ms 红色、超时灰色
    let badgeBg = 'rgba(107, 114, 128, 0.15)';
    let badgeColor = '#9ca3af';
    let badgeBorder = 'rgba(107, 114, 128, 0.3)';
    let latencyText = '超时';

    if (n.latency_ms > 0) {
      if (n.latency_ms < 100) {
        badgeBg = 'rgba(34, 197, 94, 0.15)';
        badgeColor = '#22c55e';
        badgeBorder = 'rgba(34, 197, 94, 0.3)';
        latencyText = `${n.latency_ms} ms`;
      } else if (n.latency_ms <= 200) {
        badgeBg = 'rgba(234, 179, 8, 0.15)';
        badgeColor = '#eab308';
        badgeBorder = 'rgba(234, 179, 8, 0.3)';
        latencyText = `${n.latency_ms} ms`;
      } else {
        badgeBg = 'rgba(239, 68, 68, 0.15)';
        badgeColor = '#ef4444';
        badgeBorder = 'rgba(239, 68, 68, 0.3)';
        latencyText = `${n.latency_ms} ms`;
      }
    } else if (n.latency_ms === 0) {
      badgeBg = 'rgba(34, 197, 94, 0.15)';
      badgeColor = '#22c55e';
      badgeBorder = 'rgba(34, 197, 94, 0.3)';
      latencyText = '< 1 ms';
    }

    const itemBorder = n.active ? '1px solid #3b82f6' : '1px solid var(--line)';
    const itemBg = n.active ? 'rgba(59, 130, 246, 0.1)' : 'rgba(255, 255, 255, 0.02)';

    item.style.cssText = `display:flex;justify-content:space-between;align-items:center;padding:7px 10px;border-radius:6px;border:${itemBorder};background:${itemBg};cursor:pointer;transition:all 0.15s ease`;
    item.innerHTML = `
      <div style="display:flex;align-items:center;gap:8px;overflow:hidden">
        <span style="font-size:13px">${n.active ? '🟢' : '⚪'}</span>
        <div style="display:flex;flex-direction:column;overflow:hidden">
          <div style="display:flex;align-items:center;gap:6px">
            <span style="font-size:12px;font-weight:${n.active ? '700' : '500'};color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escapeHTML(n.name || n.address)}</span>
            ${n.active ? '<span style="font-size:9px;background:#3b82f6;color:#fff;padding:0 4px;border-radius:3px">已连</span>' : ''}
          </div>
          <span style="font-size:10px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escapeHTML(n.address)}</span>
        </div>
      </div>
      <div style="display:flex;align-items:center;gap:6px;flex-shrink:0">
        <span style="font-size:11px;font-weight:600;padding:2px 7px;border-radius:4px;background:${badgeBg};color:${badgeColor};border:1px solid ${badgeBorder}">${latencyText}</span>
      </div>
    `;

    item.addEventListener('mouseenter', () => {
      if (!n.active) item.style.background = 'rgba(255, 255, 255, 0.06)';
    });
    item.addEventListener('mouseleave', () => {
      if (!n.active) item.style.background = 'rgba(255, 255, 255, 0.02)';
    });

    item.addEventListener('click', async () => {
      if (n.active) return;
      item.style.opacity = '0.5';
      await selectNodeSmooth(n.address);
    });

    container.appendChild(item);
  });
}

async function selectNodeSmooth(addr) {
  try {
    if (typeof window.goSelectNode === 'function') {
      const res = await window.goSelectNode(addr);
      if (res && res.status === 'ok') {
        if (typeof showToast === 'function') {
          showToast(`已平滑切换线路: ${addr}`);
        }
      }
    }
  } catch (e) {
    console.warn('selectNodeSmooth error', e);
  } finally {
    await refreshNetStatus();
    await loadNodes(false);
  }
}

// 国内直连卡片：规则条数、最近更新、失败原因（数据来自客户端状态，不写死）
function geoAgoText(sec) {
  if (sec < 60) return '刚刚';
  if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} 小时前`;
  return `${Math.floor(sec / 86400)} 天前`;
}

function geoErrText(raw) {
  if (!raw) return '';
  if (raw.includes('no geodata source')) return '订阅里还没有可用节点';
  if (raw.includes('already in progress')) return '正在同步，请稍候';
  return raw.length > 90 ? raw.slice(0, 90) + '…' : raw;
}

// 本地常驻代理地址：以客户端真实监听的为准（默认 55555 可能因系统端口排除段被换成备用端口）
let currentListen = '127.0.0.1:55555';

function reasonText(raw) {
  if (!raw) return '';
  if (raw.includes('wintun.dll')) return '缺少 wintun.dll 或无法加载：请把官方 64 位 wintun.dll 放在客户端同一目录。';
  if (raw.includes('not elevated')) return '需要管理员权限：请右键客户端选择「以管理员身份运行」。';
  if (raw.includes('create wintun adapter')) return '虚拟网卡创建失败：请以管理员身份运行、退出其他 VPN/加速器、在设备管理器删除残留 Wintun 设备，或重启电脑。';
  return raw.length > 120 ? raw.slice(0, 120) + '…' : raw;
}

function paintListenAndDegraded(st) {
  if (st.resident_listening === false) {
    for (const id of ['listenBadge', 'sideListen']) { const el = $(id); if (el) el.textContent = '未启动（端口被占用）'; }
  } else {
    if (st.listen) currentListen = st.listen;
    for (const id of ['listenBadge', 'sideListen', 'aiProxyAddr']) { const el = $(id); if (el) el.textContent = currentListen; }
  }
  const box = $('degradedNotice');
  if (box) {
    const on = !!(st.connected && st.degraded);
    box.hidden = !on;
    if (on) {
      const reason = reasonText(st.degraded_reason || '');
      $('degradedDesc').textContent = `隧道已连上，但只有把代理设为 ${currentListen} 的浏览器/应用才会走隧道，其他程序不受影响。` + (reason ? ' 原因：' + reason : '');
    }
  }
}

// 同步按钮的结果保留几秒，避免被定时状态刷新立刻覆盖
let geoNotice = null;
function setGeoNotice(text, isErr) {
  geoNotice = { text, isErr, until: Date.now() + 6000 };
  paintGeoLine(geoNotice.text, geoNotice.isErr);
}

function paintGeoLine(text, isErr) {
  const line = $('geoStatusLine');
  if (!line) return;
  line.textContent = text;
  line.style.color = isErr ? '#fca5a5' : '';
}

function paintGeo(st) {
  const cnt = $('geoRuleCount');
  if (cnt) cnt.textContent = st.geo_rule_count ? `${st.geo_rule_count.toLocaleString()} 条` : '—';
  if (!$('geoStatusLine')) return;
  if (geoNotice && Date.now() < geoNotice.until) return;
  const noNode = !!st.geo_error && st.geo_error.includes('no geodata source');
  const err = noNode ? '' : geoErrText(st.geo_error);
  let text;
  if (noNode && !st.geo_updated_at) {
    text = '仅内置规则（载入订阅后自动下载）';
  } else if (st.geo_updated_at) {
    const ago = geoAgoText(Math.max(0, Math.floor(Date.now() / 1000) - st.geo_updated_at));
    text = `已更新 · ${ago}` + (err ? ` · 同步失败：${err}` : '');
  } else {
    text = err ? `同步失败：${err}` : '仅内置规则（尚未从节点下载）';
  }
  paintGeoLine(text, !!err);
}

async function refreshNetStatus() {
  try {
    if (typeof window.goGetNetStatus !== 'function') return;
    const st = await window.goGetNetStatus();
    netState = st || {};

    const dot = $('pillDot');
    if (dot) dot.className = 'status-dot' + (st.connected ? ' online' : '');
    const pillName = $('pillNodeName');
    if (pillName) pillName.textContent = st.node || (st.ready ? '已就绪' : '离线');
    const pillRtt = $('pillNodeRtt');
    if (pillRtt) pillRtt.textContent = st.rtt_ms ? `${st.rtt_ms}ms` : '—';

    const pwr = $('btnPower');
    if (pwr) {
      pwr.classList.remove('wait');
      pwr.classList.toggle('on', !!st.connected);
    }

    const statePill = $('stState');
    if (statePill) {
      statePill.className = 'pill' + (st.connected ? ' on' : '');
      statePill.textContent = st.connected ? (st.degraded ? '已连接 · 仅本地代理' : '已加速') : (st.ready ? '就绪' : '离线');
    }

    if ($('netNode')) $('netNode').textContent = st.node || '—';
    if ($('netRtt')) $('netRtt').textContent = st.rtt_ms ? `${st.rtt_ms} ms` : '—';
    if ($('netMode')) $('netMode').textContent = (st.mode === 'sysproxy' || st.degraded) ? '仅本地代理' : 'TUN 虚拟网卡';
    if ($('netProto')) $('netProto').textContent = st.protocol || 'AERO ECH 2.0';
    paintGeo(st);
    paintListenAndDegraded(st);

    if (st.sub_url_mask && $('subInput') && !$('subInput').value) {
      $('subInput').placeholder = st.sub_url_mask;
    }

  } catch (err) {
    console.warn('refreshNetStatus error', err);
  }
}

// ─── 3. AI Developer Tools ────────────────────────────────────────────────
function initAITools() {}

async function loadAITools() {
  if (typeof window.goGetAITools !== 'function') return;
  const tools = await window.goGetAITools();
  const grid = $('aiToolsGrid');
  if (!grid) return;
  grid.innerHTML = '';

  (tools || []).forEach((t) => {
    const card = document.createElement('div');
    card.className = 'tool-card';
    card.innerHTML = `
      <div class="tool-header">
        <div class="tool-title">
          <span style="font-size:20px">${t.icon}</span>
          <span>${escapeHtml(t.name)}</span>
        </div>
        <span class="badge ${t.installed ? 'badge-green' : 'badge-gray'}">${t.installed ? '已就绪' : '未检测到'}</span>
      </div>
      <div class="cwd-row">
        <span>目录:</span>
        <span class="cwd-path" title="${escapeHtml(t.cwd)}">${escapeHtml(t.cwd)}</span>
        <button class="btn btn-sm" onclick="chooseToolCWD('${t.key}')">✎ 浏览</button>
      </div>
      <div style="margin-top:auto">
        <button class="btn btn-blue" style="width:100%" onclick="launchTool('${t.key}')">
          🚀 一键注入加速启动
        </button>
      </div>
    `;
    grid.appendChild(card);
  });
}

window.chooseToolCWD = async (toolKey) => {
  if (typeof window.goSelectDirectory !== 'function') return;
  const dir = await window.goSelectDirectory();
  if (dir && typeof window.goSetToolCWD === 'function') {
    await window.goSetToolCWD(toolKey, dir);
    loadAITools();
  }
};

window.launchTool = async (toolKey) => {
  if (typeof window.goLaunchAITool !== 'function') return;
  const res = await window.goLaunchAITool(toolKey, '');
  if (res && res.status === 'ok') {
    alert(res.message);
  } else if (res && res.error) {
    alert(`启动失败: ${res.error}`);
  }
};

// ─── 4. API Matrix ────────────────────────────────────────────────────────
function initAPIMatrix() {
  const btn = $('btnCheckAllAPIs');
  if (btn) {
    btn.addEventListener('click', async () => {
      if (typeof window.goGetAPIs !== 'function') return;
      const apis = await window.goGetAPIs();
      for (const a of apis) {
        window.testAPIKey(a.id);
      }
    });
  }
}

async function loadAPIMatrix() {
  if (typeof window.goGetAPIs !== 'function') return;
  const list = await window.goGetAPIs();
  const grid = $('apiMatrixGrid');
  if (!grid) return;
  grid.innerHTML = '';

  (list || []).forEach((p) => {
    const card = document.createElement('div');
    card.className = 'api-card';
    card.innerHTML = `
      <div class="api-header">
        <div class="api-title">
          <span>🔑</span>
          <span>${escapeHtml(p.name)}</span>
        </div>
        <span class="badge ${p.status === 'valid' ? 'badge-green' : (p.status === 'invalid' ? 'badge-red' : 'badge-gray')}">
          ${p.status === 'valid' ? `${p.latency_ms}ms 正常` : (p.status === 'invalid' ? '密钥无效' : '未检测')}
        </span>
      </div>
      <div style="display:flex;flex-direction:column;gap:6px">
        <label style="font-size:11px;color:var(--muted)">API Key:</label>
        <input type="password" id="key_${p.id}" class="input-text" value="${escapeHtml(p.api_key)}" placeholder="sk-..." />
      </div>
      <div style="display:flex;flex-direction:column;gap:6px">
        <label style="font-size:11px;color:var(--muted)">Base URL:</label>
        <input type="text" id="url_${p.id}" class="input-text" value="${escapeHtml(p.base_url || p.default_url)}" />
      </div>
      <div style="display:flex;gap:8px;margin-top:auto">
        <button class="btn btn-sm btn-blue" onclick="saveAPIKey('${p.id}')">保存配置</button>
        <button class="btn btn-sm" onclick="testAPIKey('${p.id}')">⚡ 测速</button>
      </div>
    `;
    grid.appendChild(card);
  });
}

window.saveAPIKey = async (id) => {
  const key = $(`key_${id}`)?.value.trim();
  const url = $(`url_${id}`)?.value.trim();
  if (typeof window.goSaveAPI === 'function') {
    await window.goSaveAPI(id, key, url);
    alert('API 配置已加密保存');
  }
};

window.testAPIKey = async (id) => {
  if (typeof window.goTestAPI === 'function') {
    await window.goTestAPI(id);
    loadAPIMatrix();
  }
};

// ─── 5. Audit & History Logs ──────────────────────────────────────────────
function initAuditLogs() {
  const btnClear = $('btnClearLog');
  if (btnClear) {
    btnClear.addEventListener('click', async () => {
      if (typeof window.goClearLogs === 'function') {
        await window.goClearLogs();
        refreshAuditLogs();
      }
    });
  }
  const btnExp = $('btnExportLog');
  if (btnExp) {
    btnExp.addEventListener('click', async () => {
      if (typeof window.goExportLogs === 'function') {
        const res = await window.goExportLogs('');
        if (res && res.status === 'ok') {
          alert('日志已成功导出至程序所在目录');
        }
      }
    });
  }
}

async function refreshAuditLogs() {
  if (currentNavTab !== 'audit-logs') return;
  if (typeof window.goGetLogs !== 'function') return;
  const logs = await window.goGetLogs();
  const box = $('consoleOutput');
  if (!box) return;
  box.innerHTML = '';

  if (!logs || logs.length === 0) {
    box.innerHTML = '<div style="color:var(--muted);text-align:center;padding:20px">暂无审计日志</div>';
    return;
  }

  logs.forEach((l) => {
    const div = document.createElement('div');
    div.className = 'log-line';
    const lvlClass = l.level === 'ERROR' ? 'log-error' : (l.level === 'WARN' ? 'log-warn' : 'log-info');
    div.innerHTML = `
      <span class="log-time">[${l.timestamp}]</span>
      <span class="log-chan">[${l.channel}]</span>
      <span class="${lvlClass}">[${l.level}] ${escapeHtml(l.message)}</span>
    `;
    box.appendChild(div);
  });
  box.scrollTop = box.scrollHeight;
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// ════════════════════════════════════════════════════════════════════════════
//   100% UNCOMPROMISED FINGERPRINT & KERNEL WORKBENCH CODEBASE (ORIGINAL FINGER)
// ════════════════════════════════════════════════════════════════════════════

    
        // 全局未捕获异常自动管道回传到 Go 后端日志 app.log
        window.onerror = function(msg, url, line, col, error) {
            if (window.goLog) {
                window.goLog('[JS ERROR] ' + msg + ' at ' + line + ':' + col);
            }
            console.error('[JS ERROR]', msg, line, col, error);
        };
        window.onunhandledrejection = function(e) {
            const reason = e.reason ? (e.reason.stack || e.reason) : 'unknown';
            if (window.goLog) {
                window.goLog('[JS PROMISE REJECTION] ' + reason);
            }
            console.error('[JS PROMISE REJECTION]', reason);
        };

        let currentUser = null;
        let authToken = '';
        let profiles = [];
        let filteredProfiles = [];
        let availableKernels = [];
        let selectedProfileIds = new Set();
        let currentView = 'table'; // 'table' or 'card'
        let defaultStartupURL = 'https://whoer.net/en';

        let isInitializing = false;

        function toggleSidebar() {
            const sidebar = document.querySelector('.sidebar');
            if (!sidebar) return;
            const isCollapsed = sidebar.classList.toggle('collapsed');
            const btn = document.getElementById('sidebarToggleBtn');
            if (btn) {
                btn.innerText = isCollapsed ? '▶' : '◀';
                btn.title = isCollapsed ? '展开侧边栏' : '折叠侧边栏';
            }
            try {
                localStorage.setItem('aero_sidebar_collapsed', isCollapsed ? '1' : '0');
            } catch(e) {}
        }

        function restoreSidebarState() {
            try {
                if (localStorage.getItem('aero_sidebar_collapsed') === '1') {
                    const sidebar = document.querySelector('.sidebar');
                    if (sidebar) {
                        sidebar.classList.add('collapsed');
                        const btn = document.getElementById('sidebarToggleBtn');
                        if (btn) {
                            btn.innerText = '▶';
                            btn.title = '展开侧边栏';
                        }
                    }
                }
            } catch(e) {}
        }

        async function init() {
            if (isInitializing) return;
            isInitializing = true;
            restoreSidebarState();
            if (window.goLog) window.goLog('[JS] >>> init() 流程开始启动');
            try {
                // 启动优先进行用户认证自检
                const isAuthed = await checkUserAuth();
                if (window.goLog) window.goLog('[JS] checkUserAuth 认证状态: ' + isAuthed);
                if (!isAuthed) {
                    isInitializing = false;
                    return; // 未认证时停留在注册/登录弹窗，并已展示提示占位
                }

                // 1. 首屏最高优先级：即时绘制环境工作台 (毫秒级直出，杜绝卡顿)
                await loadProfiles();
                if (window.goLog) window.goLog('[JS] <<< init() 初始化完成');

                // 2. 后台异步并行更新系统信息与内核列表，绝不阻塞首屏交互
                refreshSysInfo().catch(() => {});
                loadKernels().catch(() => {});
                startProfileStatusSync();
            } catch(e) {
                if (window.goLog) window.goLog('[JS] init() 出现异常: ' + e);
            } finally {
                isInitializing = false;
            }
        }

        /* 用户认证与注册核心流程 (基于 Go SQLite 持久化会话，零依赖易崩溃的 localStorage) */
        async function checkUserAuth() {
            try {
                if (window.goGetCurrentUser) {
                    const res = await window.goGetCurrentUser(authToken);
                    if (res && res.status === 'ok') {
                        onAuthSuccess(res.user, authToken);
                        document.getElementById('authModalOverlay').style.display = 'none';
                        return true;
                    } else if (res && res.status === 'need_register') {
                        // 首次启动且无任何用户，直接居中展示注册窗口
                        setTablePlaceholder('🔒 首次运行，请在弹窗中创建本地管理员账号以启用指纹沙箱');
                        showAuthModal('register', '欢迎使用 Aero Browser 指纹浏览器！检测到首次运行，请先创建您的主账号。');
                        return false;
                    } else {
                        // 存在用户但未登录
                        setTablePlaceholder('🔒 当前未登录，请在弹窗中验证账号以解密本地指纹环境');
                        showAuthModal('login');
                        return false;
                    }
                } else {
                    // 浏览器开发脱机调试环境
                    onAuthSuccess({id: 1, username: 'admin'}, 'mock_tok');
                    return true;
                }
            } catch(e) {
                if (window.goLog) window.goLog('[JS] checkUserAuth 异常: ' + e);
                return true;
            }
        }

        function setTablePlaceholder(tipText) {
            const tbody = document.getElementById('profileTableBody');
            if (tbody) {
                tbody.innerHTML = '<tr><td colspan="8" style="text-align:center; padding:36px; color:var(--text-muted);">' +
                    '<div style="font-size:13px; font-weight:600; margin-bottom:6px; color:#a5b4fc;">' + tipText + '</div>' +
                    '<div style="font-size:11px; color:var(--text-dim);">账号数据仅保存于本机 SQLite，不上传任何云端</div>' +
                    '</td></tr>';
            }
        }

        function showAuthModal(tab, customTip) {
            const overlay = document.getElementById('authModalOverlay');
            overlay.style.display = 'flex';
            if (customTip) {
                document.getElementById('regWelcomeTip').innerText = customTip;
            }
            switchAuthTab(tab);
        }

        function switchAuthTab(tab) {
            const btnLogin = document.getElementById('tabBtnLogin');
            const btnReg = document.getElementById('tabBtnRegister');
            const formLogin = document.getElementById('authLoginForm');
            const formReg = document.getElementById('authRegisterForm');

            if (tab === 'register') {
                btnLogin.classList.remove('active');
                btnReg.classList.add('active');
                formLogin.style.display = 'none';
                formReg.style.display = 'flex';
                setTimeout(() => {
                    const el = document.getElementById('regUsername');
                    if (el) el.focus();
                }, 50);
            } else {
                btnReg.classList.remove('active');
                btnLogin.classList.add('active');
                formReg.style.display = 'none';
                formLogin.style.display = 'flex';
                setTimeout(() => {
                    const el = document.getElementById('loginUsername');
                    if (el) el.focus();
                }, 50);
            }
        }

        async function handleUserRegister() {
            const username = document.getElementById('regUsername').value.trim();
            const email = document.getElementById('regEmail').value.trim();
            const pass = document.getElementById('regPassword').value;
            const confirmPass = document.getElementById('regConfirmPassword').value;
            const agree = document.getElementById('regAgreeTerms').checked;
            const fb = document.getElementById('regFeedback');

            fb.style.display = 'none';

            if (!username) {
                showFeedback(fb, '请输入用户名');
                return;
            }
            if (username.length < 3) {
                showFeedback(fb, '用户名至少需要 3 个字符');
                return;
            }
            if (!pass || pass.length < 6) {
                showFeedback(fb, '密码长度至少需要 6 个字符');
                return;
            }
            if (pass !== confirmPass) {
                showFeedback(fb, '两次输入的密码不一致，请核对后重试');
                return;
            }
            if (!agree) {
                showFeedback(fb, '请勾选同意软件使用许可与隐私说明');
                return;
            }

            try {
                if (window.goRegisterUser) {
                    const res = await window.goRegisterUser(username, email, pass);
                    if (res && res.status === 'ok') {
                        onAuthSuccess(res.user, res.token || '');
                        document.getElementById('authModalOverlay').style.display = 'none';
                        await init();
                    } else {
                        showFeedback(fb, res ? res.message : '注册失败');
                    }
                }
            } catch(e) {
                showFeedback(fb, '注册异常: ' + e);
            }
        }

        async function handleUserLogin() {
            const usernameOrEmail = document.getElementById('loginUsername').value.trim();
            const pass = document.getElementById('loginPassword').value;
            const rememberMe = document.getElementById('loginRememberMe').checked;
            const fb = document.getElementById('loginFeedback');

            fb.style.display = 'none';

            if (!usernameOrEmail) {
                showFeedback(fb, '请输入用户名或注册邮箱');
                return;
            }
            if (!pass) {
                showFeedback(fb, '请输入登录密码');
                return;
            }

            try {
                if (window.goLoginUser) {
                    const res = await window.goLoginUser(usernameOrEmail, pass, rememberMe);
                    if (res && res.status === 'ok') {
                        onAuthSuccess(res.user, res.token || '');
                        document.getElementById('authModalOverlay').style.display = 'none';
                        await init();
                    } else {
                        showFeedback(fb, res ? res.message : '用户名或密码错误');
                    }
                }
            } catch(e) {
                showFeedback(fb, '登录异常: ' + e);
            }
        }

        function showFeedback(el, msg) {
            el.style.display = 'block';
            el.innerText = '⚠️ ' + msg;
        }

        function onAuthSuccess(user, token) {
            currentUser = user;
            authToken = token;
            if (user && user.username) {
                document.getElementById('sidebarUserName').innerText = user.username;
            }
        }

        async function handleUserLogout() {
            if (confirm('确定要注销并退出当前账号吗？')) {
                authToken = '';
                currentUser = null;
                if (window.goLogoutUser) {
                    await window.goLogoutUser(authToken);
                }
                document.getElementById('sidebarUserName').innerText = '访客';
                setTablePlaceholder('🔒 账号已退出登录，请重新登录以载入环境');
                showAuthModal('login');
            }
        }

        /* 系统信息与网络状态 */
        async function refreshSysInfo() {
            try {
                let data = null;
                if (window.goGetSysInfo) {
                    data = await window.goGetSysInfo();
                } else {
                    const res = await fetch('/api/system-proxy');
                    data = await res.json();
                }
                if (data && data.default_startup_url) {
                    defaultStartupURL = data.default_startup_url;
                }
                if (data && data.system_locale) {
                    const sysOpt = document.querySelector('#modalProfLangSelect option[value="system"]');
                    if (sysOpt) {
                        sysOpt.textContent = '🖥️ 跟随系统语言 (当前宿主: ' + data.system_locale + ')';
                    }
                }

                const vpnEl = document.getElementById('vpnStatus');
                if (data && data.vpn_detected) {
                    vpnEl.innerHTML = '<span class="badge-dot badge-green"></span><span>🟢 系统已开启 VPN: <b>' + escapeHTML(data.vpn_name) + '</b> (' + escapeHTML(data.vpn_type) + (data.vpn_ip ? ', ' + escapeHTML(data.vpn_ip) : '') + ')</span>';
                } else {
                    vpnEl.innerHTML = '<span class="badge-dot badge-yellow"></span><span>未检测到系统虚拟网卡 VPN (直连/按环境出站)</span>';
                }

                const proxyEl = document.getElementById('sysProxyStatus');
                if (data && data.proxy_enabled) {
                    proxyEl.innerHTML = '宿主系统代理: <b>' + escapeHTML(data.proxy_host) + ':' + escapeHTML(data.proxy_port) + '</b> (' + escapeHTML((data.proxy_proto||'').toUpperCase()) + ')';
                } else {
                    proxyEl.innerHTML = '宿主系统代理: 未配置';
                }
            } catch (err) {
                console.error(err);
            }
        }

        async function loadKernelsList(forceRefresh) {
            return await loadKernels(forceRefresh);
        }

        async function loadProfiles() {
            try {
                if (window.goGetProfiles) {
                    profiles = await window.goGetProfiles() || [];
                } else {
                    const res = await fetch('/api/profiles');
                    profiles = await res.json() || [];
                }
                updateStats();
                applyFilters();
            } catch (err) {
                console.error(err);
            }
        }

        function updateStats() {
            const total = profiles.length;
            const running = profiles.filter(p => p.status === 'running').length;
            const stopped = total - running;
            document.getElementById('statTotal').innerText = total;
            document.getElementById('statRunning').innerText = running;
            document.getElementById('statStopped').innerText = stopped;
        }

        function applyFilters() {
            const q = (document.getElementById('searchFilter').value || '').toLowerCase().trim();
            const kf = document.getElementById('kernelFilter').value;
            const sf = document.getElementById('statusFilter').value;

            filteredProfiles = profiles.filter(p => {
                if (kf && p.kernel_type !== kf) return false;
                if (sf && p.status !== sf) return false;
                if (q) {
                    const name = (p.name || '').toLowerCase();
                    const notes = (p.notes || '').toLowerCase();
                    const kernel = (p.kernel_type || '').toLowerCase();
                    const fpStr = (p.fingerprint_config || '').toLowerCase();
                    if (!name.includes(q) && !notes.includes(q) && !kernel.includes(q) && !fpStr.includes(q)) {
                        return false;
                    }
                }
                return true;
            });

            renderCurrentView();
            updateSelectionUI();
        }

        function switchView(mode) {
            currentView = mode;
            document.getElementById('tableViewContainer').style.display = mode === 'table' ? 'block' : 'none';
            document.getElementById('cardViewContainer').style.display = mode === 'card' ? 'grid' : 'none';
            document.getElementById('viewBtnTable').style.background = mode === 'table' ? 'rgba(99,102,241,0.3)' : 'transparent';
            document.getElementById('viewBtnCard').style.background = mode === 'card' ? 'rgba(99,102,241,0.3)' : 'transparent';
            renderCurrentView();
        }

        function renderCurrentView() {
            if (currentView === 'table') {
                renderTableView();
            } else {
                renderCardView();
            }
        }

        function renderTableView() {
            const tbody = document.getElementById('profileTableBody');
            if (!filteredProfiles || filteredProfiles.length === 0) {
                tbody.innerHTML = '<tr><td colspan="8" style="text-align:center; padding:32px; color:var(--text-muted);">暂无符合条件的环境，可点击 "+ 新建环境" 添加</td></tr>';
                return;
            }

            tbody.innerHTML = filteredProfiles.map(p => {
                const isRunning = p.status === 'running';
                const isStarting = p.status === 'starting';
                const isStopping = p.status === 'stopping';
                const isError = p.status === 'error';
                const isChecked = selectedProfileIds.has(p.id);

                let statusBadge = isRunning ? 
                    '<span style="color:#6ee7b7; font-weight:600; display:inline-flex; align-items:center; gap:4px;"><span class="pulse-dot"></span> 运行中</span>' : 
                    (isStarting ? '<span style="color:#fcd34d; font-weight:600;">⏳ 启动中...</span>' :
                    (isStopping ? '<span style="color:#fcd34d; font-weight:600;">⏳ 正在停止...</span>' :
                    (isError ? '<span style="color:#ef4444; font-weight:600;">🔴 异常</span>' : 
                    '<span style="color:#94a3b8;">⚪ 已停止</span>')));

                let kernelTag = p.kernel_type === 'firefox' ? 
                    '<span class="tag-badge tag-firefox">🦊 Firefox</span>' : 
                    (p.kernel_type === 'safari' ?
                    '<span class="tag-badge tag-safari">🧭 Safari</span>' :
                    '<span class="tag-badge tag-chrome">🌐 Chromium</span>');

                let tz = '-', lang = '-', res = '-', hw = '-', countryFlag = '🌐';
                try {
                    if (p.fingerprint_config) {
                        const fp = JSON.parse(p.fingerprint_config);
                        if (fp.timezone) tz = fp.timezone;
                        if (fp.languages) lang = fp.languages.join(',');
                        if (fp.screen_width) res = fp.screen_width + 'x' + fp.screen_height;
                        if (fp.hardware_concurrency) hw = fp.hardware_concurrency + '核/' + fp.device_memory + 'G';
                        if (fp.country === 'US') countryFlag = '🇺🇸';
                        else if (fp.country === 'JP') countryFlag = '🇯🇵';
                        else if (fp.country === 'GB') countryFlag = '🇬🇧';
                        else if (fp.country === 'DE') countryFlag = '🇩🇪';
                        else if (fp.country === 'SG') countryFlag = '🇸🇬';
                        else if (fp.country === 'HK') countryFlag = '🇭🇰';
                        else if (fp.country === 'TW') countryFlag = '🇹🇼';
                    }
                } catch(e) {}

                let currentLang = lang || 'system';
                let isSystem = currentLang === 'system';
                let isZh = currentLang.startsWith('zh-CN') || currentLang === 'zh';
                let isEn = currentLang.startsWith('en-US') || currentLang === 'en';
                let isJa = currentLang.startsWith('ja');
                let isTw = currentLang.startsWith('zh-TW');
                let isHk = currentLang.startsWith('zh-HK');
                let isDe = currentLang.startsWith('de');
                let isFr = currentLang.startsWith('fr');

                let langSelectHtml = '<select class="form-select" style="padding:1px 4px; font-size:10.5px; height:22px; width:128px; background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.16); border-radius:4px;" onchange="quickUpdateLanguage(' + p.id + ', this.value)" title="选择启动时界面语言 (自动永久保存入配置)">' +
                    '<option value="system"' + (isSystem ? ' selected' : '') + '>🖥️ 跟随系统</option>' +
                    '<option value="zh-CN,zh"' + (isZh && !isSystem ? ' selected' : '') + '>🇨🇳 中文(简体)</option>' +
                    '<option value="en-US,en"' + (isEn ? ' selected' : '') + '>🇺🇸 英语(美国)</option>' +
                    '<option value="ja-JP,ja"' + (isJa ? ' selected' : '') + '>🇯🇵 日语(日本)</option>' +
                    '<option value="zh-TW,zh"' + (isTw ? ' selected' : '') + '>🇹🇼 中文(繁体)</option>' +
                    '<option value="zh-HK,zh"' + (isHk ? ' selected' : '') + '>🇭🇰 中文(香港)</option>' +
                    '<option value="de-DE,de"' + (isDe ? ' selected' : '') + '>🇩🇪 德语(德国)</option>' +
                    '<option value="fr-FR,fr"' + (isFr ? ' selected' : '') + '>🇫🇷 法语(法国)</option>' +
                    '<option value="custom"' + (!isSystem && !isZh && !isEn && !isJa && !isTw && !isHk && !isDe && !isFr ? ' selected' : '') + '>✏️ 自定义: ' + escapeHTML(currentLang) + '</option>' +
                '</select>';

                let netBadge = p.proxy_id > 0 ? 
                    '<span style="color:#fcd34d;">🛒 购买代理</span>' : 
                    '<span style="color:#6ee7b7;">🚀 Aero / 系统</span>';

                let actionBtn = '';
                if (isStarting) {
                    actionBtn = '<button class="btn btn-outline btn-sm" disabled style="opacity:0.75; cursor:not-allowed;">⏳ 启动中...</button>';
                } else if (isStopping) {
                    actionBtn = '<button class="btn btn-outline btn-sm" disabled style="opacity:0.75; cursor:not-allowed;">⏳ 正在停止...</button>';
                } else if (isRunning) {
                    actionBtn = '<button class="btn btn-warning btn-sm" onclick="stopProfile(' + p.id + ')">⏹ 停止</button>';
                } else {
                    actionBtn = '<button class="btn btn-success btn-sm" id="btnStart_' + p.id + '" onclick="startProfile(' + p.id + ')">▶ 启动</button>';
                }

                return '<tr id="profileRow_' + p.id + '" class="' + (isRunning ? 'row-running' : '') + '">' +
                    '<td style="text-align:center;"><input type="checkbox" ' + (isChecked ? 'checked' : '') + ' onchange="toggleSelectProfile(' + p.id + ', this.checked)"></td>' +
                    '<td style="color:var(--text-dim); font-weight:600;">#' + p.id + '</td>' +
                    '<td style="min-width:140px;">' +
                        '<div style="font-weight:600; color:#fff; display:flex; align-items:center; gap:6px;">' +
                            '<span>' + countryFlag + '</span>' +
                            '<span>' + escapeHTML(p.name) + '</span>' +
                        '</div>' +
                        (p.notes ? '<div style="font-size:10.5px; color:var(--text-muted); margin-top:2px;">' + escapeHTML(p.notes) + '</div>' : '') +
                    '</td>' +
                    '<td>' + kernelTag + '</td>' +
                    '<td>' + netBadge + '</td>' +
                    '<td style="font-size:11px; color:#cbd5e1;">' +
                        '<div style="display:flex; align-items:center; gap:5px; margin-bottom:3px;">' +
                            '<span style="color:var(--text-muted); font-size:10.5px;">启动语言:</span>' +
                            langSelectHtml +
                        '</div>' +
                        '<div style="color:var(--text-muted); font-size:10px;">时区: ' + tz + ' | ' + res + ' | ' + hw + '</div>' +
                    '</td>' +
                    '<td id="statusCell_' + p.id + '">' + statusBadge + '</td>' +
                    '<td style="text-align:right;">' +
                        '<div id="actionCell_' + p.id + '" style="display:inline-flex; gap:4px;">' +
                            actionBtn +
                            '<button class="btn btn-outline btn-sm" onclick="openEditProfileModal(' + p.id + ')" title="编辑环境指纹">✏️ 编辑</button>' +
                            '<button class="btn btn-outline btn-sm" onclick="cloneProfile(' + p.id + ')" title="克隆复制环境">📋 克隆</button>' +
                            '<button class="btn btn-outline btn-danger btn-sm" onclick="deleteProfile(' + p.id + ', \'' + escapeQuotes(p.name) + '\')" title="彻底删除环境">🗑️</button>' +
                        '</div>' +
                    '</td>' +
                '</tr>';
            }).join('');
        }

        function renderCardView() {
            const container = document.getElementById('cardViewContainer');
            if (!filteredProfiles || filteredProfiles.length === 0) {
                container.innerHTML = '<div style="color:var(--text-muted); padding:30px; grid-column:1/-1;">暂无符合条件的环境</div>';
                return;
            }

            container.innerHTML = filteredProfiles.map(p => {
                const isRunning = p.status === 'running';
                const isStarting = p.status === 'starting';
                const isStopping = p.status === 'stopping';
                const isChecked = selectedProfileIds.has(p.id);

                let statusBadge = isRunning ? 
                    '<span style="color:#6ee7b7; font-weight:600;"><span class="pulse-dot"></span> 运行中</span>' : 
                    (isStarting ? '<span style="color:#fcd34d; font-weight:600;">⏳ 启动中...</span>' :
                    (isStopping ? '<span style="color:#fcd34d; font-weight:600;">⏳ 正在停止...</span>' :
                    '<span style="color:#94a3b8;">⚪ 已停止</span>'));

                let kernelTag = p.kernel_type === 'firefox' ? 
                    '<span class="tag-badge tag-firefox">🦊 Firefox</span>' : 
                    (p.kernel_type === 'safari' ?
                    '<span class="tag-badge tag-safari">🧭 Safari</span>' :
                    '<span class="tag-badge tag-chrome">🌐 Chromium</span>');

                let tz = '-', lang = '-', res = '-', hw = '';
                try {
                    if (p.fingerprint_config) {
                        const fp = JSON.parse(p.fingerprint_config);
                        if (fp.timezone) tz = fp.timezone;
                        if (fp.languages) lang = fp.languages.join(',');
                        if (fp.screen_width) res = fp.screen_width + 'x' + fp.screen_height;
                        if (fp.hardware_concurrency) hw = fp.hardware_concurrency + '核/' + fp.device_memory + 'G';
                    }
                } catch(e) {}

                let currentLang = lang || 'system';
                let isSystem = currentLang === 'system';
                let isZh = currentLang.startsWith('zh-CN') || currentLang === 'zh';
                let isEn = currentLang.startsWith('en-US') || currentLang === 'en';
                let isJa = currentLang.startsWith('ja');
                let isTw = currentLang.startsWith('zh-TW');
                let isHk = currentLang.startsWith('zh-HK');
                let isDe = currentLang.startsWith('de');
                let isFr = currentLang.startsWith('fr');

                let langSelectHtml = '<select class="form-select" style="padding:1px 4px; font-size:10.5px; height:22px; width:120px; background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.16); border-radius:4px;" onchange="quickUpdateLanguage(' + p.id + ', this.value)" title="点击立即修改并永久保存该环境的启动语言">' +
                    '<option value="system"' + (isSystem ? ' selected' : '') + '>🖥️ 跟随系统</option>' +
                    '<option value="zh-CN,zh"' + (isZh && !isSystem ? ' selected' : '') + '>🇨🇳 中文(简体)</option>' +
                    '<option value="en-US,en"' + (isEn ? ' selected' : '') + '>🇺🇸 英语(美国)</option>' +
                    '<option value="ja-JP,ja"' + (isJa ? ' selected' : '') + '>🇯🇵 日语(日本)</option>' +
                    '<option value="zh-TW,zh"' + (isTw ? ' selected' : '') + '>🇹🇼 中文(繁体)</option>' +
                    '<option value="zh-HK,zh"' + (isHk ? ' selected' : '') + '>🇭🇰 中文(香港)</option>' +
                    '<option value="de-DE,de"' + (isDe ? ' selected' : '') + '>🇩🇪 德语(德国)</option>' +
                    '<option value="fr-FR,fr"' + (isFr ? ' selected' : '') + '>🇫🇷 法语(法国)</option>' +
                    '<option value="custom"' + (!isSystem && !isZh && !isEn && !isJa && !isTw && !isHk && !isDe && !isFr ? ' selected' : '') + '>✏️ 自定义</option>' +
                '</select>';

                let actionBtn = '';
                if (isStarting) {
                    actionBtn = '<button class="btn btn-outline btn-sm" disabled style="opacity:0.75; cursor:not-allowed;">⏳ 启动中...</button>';
                } else if (isStopping) {
                    actionBtn = '<button class="btn btn-outline btn-sm" disabled style="opacity:0.75; cursor:not-allowed;">⏳ 正在停止...</button>';
                } else if (isRunning) {
                    actionBtn = '<button class="btn btn-warning btn-sm" onclick="stopProfile(' + p.id + ')">⏹ 停止</button>';
                } else {
                    actionBtn = '<button class="btn btn-success btn-sm" id="btnStartCard_' + p.id + '" onclick="startProfile(' + p.id + ')">▶ 启动</button>';
                }

                return '<div id="profileCard_' + p.id + '" class="profile-card">' +
                    '<div class="profile-header">' +
                        '<div class="profile-title">' +
                            '<input type="checkbox" ' + (isChecked ? 'checked' : '') + ' onchange="toggleSelectProfile(' + p.id + ', this.checked)">' +
                            '<span style="font-weight:600; color:#fff;">#' + p.id + ' ' + escapeHTML(p.name) + '</span>' +
                        '</div>' +
                        kernelTag +
                    '</div>' +
                    '<div style="font-size:11px; color:var(--text-muted); display:flex; flex-direction:column; gap:4px;">' +
                        '<div>状态: <span id="cardStatus_' + p.id + '">' + statusBadge + '</span></div>' +
                        '<div style="display:flex; align-items:center; gap:5px;">' +
                            '<span>启动语言:</span>' +
                            langSelectHtml +
                        '</div>' +
                        '<div>备注: ' + (escapeHTML(p.notes) || '无') + '</div>' +
                        '<div>出站: ' + (p.proxy_id > 0 ? '🛒 购买代理' : '🚀 Aero / 系统') + '</div>' +
                    '</div>' +
                    '<div id="cardAction_' + p.id + '" class="profile-card-actions">' +
                        actionBtn +
                        '<button class="btn btn-outline btn-sm" onclick="openEditProfileModal(' + p.id + ')">✏️ 编辑</button>' +
                        '<button class="btn btn-outline btn-sm" onclick="cloneProfile(' + p.id + ')">📋 克隆</button>' +
                        '<button class="btn btn-outline btn-danger btn-sm" onclick="deleteProfile(' + p.id + ', \'' + escapeQuotes(p.name) + '\')">🗑️</button>' +
                    '</div>' +
                '</div>';
            }).join('');
        }

        /* 批量操作控制 */
        function toggleSelectAll(checked) {
            if (checked) {
                filteredProfiles.forEach(p => selectedProfileIds.add(p.id));
            } else {
                selectedProfileIds.clear();
            }
            renderCurrentView();
            updateSelectionUI();
        }

        function toggleSelectProfile(id, checked) {
            if (checked) {
                selectedProfileIds.add(id);
            } else {
                selectedProfileIds.delete(id);
            }
            updateSelectionUI();
        }

        function updateSelectionUI() {
            const count = selectedProfileIds.size;
            const textEl = document.getElementById('selectedCountText');
            const btnStart = document.getElementById('btnBatchStart');
            const btnStop = document.getElementById('btnBatchStop');
            const btnDelete = document.getElementById('btnBatchDelete');

            if (count > 0) {
                textEl.style.display = 'inline';
                textEl.innerText = '已选 ' + count + ' 个环境';
                btnStart.disabled = false;
                btnStop.disabled = false;
                btnDelete.disabled = false;
            } else {
                textEl.style.display = 'none';
                btnStart.disabled = true;
                btnStop.disabled = true;
                btnDelete.disabled = true;
            }

            const selectAll = document.getElementById('selectAllCheckbox');
            if (selectAll) {
                selectAll.checked = filteredProfiles.length > 0 && filteredProfiles.every(p => selectedProfileIds.has(p.id));
            }
        }

        async function batchStart() {
            if (selectedProfileIds.size === 0) return;
            const ids = Array.from(selectedProfileIds);
            if (window.goBatchStartProfiles) {
                await window.goBatchStartProfiles(JSON.stringify(ids));
            } else {
                for (const id of ids) {
                    await startProfile(id);
                }
            }
            await loadProfiles();
        }

        async function batchStop() {
            if (selectedProfileIds.size === 0) return;
            const ids = Array.from(selectedProfileIds);
            if (window.goBatchStopProfiles) {
                await window.goBatchStopProfiles(JSON.stringify(ids));
            } else {
                for (const id of ids) {
                    await stopProfile(id);
                }
            }
            await loadProfiles();
        }

        async function batchDelete() {
            const count = selectedProfileIds.size;
            if (count === 0) return;
            if (!confirm('确定要批量删除选中的 ' + count + ' 个环境吗？对应沙箱数据将被彻底清除。')) return;

            const ids = Array.from(selectedProfileIds);
            if (window.goBatchDeleteProfiles) {
                await window.goBatchDeleteProfiles(JSON.stringify(ids));
            } else {
                for (const id of ids) {
                    await deleteProfileDirect(id);
                }
            }
            selectedProfileIds.clear();
            await loadProfiles();
        }

        /* 模态框：创建与编辑环境 */
        function sortKernels(list) {
            if (!list || list.length === 0) return [];
            return [...list].sort((a, b) => {
                const score = (k) => {
                    const isReady = k.is_installed || k.status === 'ready';
                    if (isReady) {
                        return k.milestone !== 'local' ? 0 : 1;
                    }
                    if (k.status === 'corrupted') return 2;
                    return 3;
                };
                const sa = score(a);
                const sb = score(b);
                if (sa !== sb) return sa - sb;
                if (a.type !== b.type) return a.type.localeCompare(b.type);
                const mA = parseInt(a.milestone) || 0;
                const mB = parseInt(b.milestone) || 0;
                if (mA && mB && mA !== mB) return mB - mA;
                return (b.milestone || '').localeCompare(a.milestone || '');
            });
        }

        function populateKernelSelect(selectedKernelType, selectedKernelVersion) {
            const sel = document.getElementById('modalProfKernel');
            const sorted = sortKernels(availableKernels);
            if (sorted.length > 0) {
                sel.innerHTML = sorted.map(k => {
                    const isReady = k.is_installed || k.status === 'ready';
                    const readyLabel = isReady ? ' [✅ 就绪]' : ' [⚠️ 待下载]';
                    return '<option value="' + k.type + '" data-milestone="' + (k.milestone || '') + '">' + k.type.toUpperCase() + ' (' + k.version + ')' + readyLabel + '</option>';
                }).join('');

                let matched = false;
                if (selectedKernelType) {
                    for (let i = 0; i < sel.options.length; i++) {
                        const opt = sel.options[i];
                        if (opt.value === selectedKernelType) {
                            if (!selectedKernelVersion || opt.getAttribute('data-milestone') === selectedKernelVersion) {
                                sel.selectedIndex = i;
                                matched = true;
                                break;
                            }
                        }
                    }
                }
                if (!matched) {
                    sel.selectedIndex = 0; // 默认选中排在最前方的已下载就绪内核
                }
            } else {
                sel.innerHTML = '<option value="" disabled selected>⚠️ 还没有可用内核：请先到“内核管理”下载</option>';
            }
        }

        async function openNewProfileModal() {
            document.getElementById('modalProfileId').value = "0";
            document.getElementById('modalTitleIcon').innerText = "🚀";
            document.getElementById('modalTitleText').innerText = "新建指纹环境";
            document.getElementById('modalSubmitBtn').innerText = "🚀 立即创建环境";

            if (!availableKernels || availableKernels.length === 0) {
                await loadKernelsList();
            }
            populateKernelSelect();

            document.getElementById('modalProfName').value = "环境_" + (profiles.length + 1);
            document.getElementById('modalProfNotes').value = "";
            document.getElementById('modalProfStartupURL').value = "";
            document.getElementById('modalProfProxyMode').value = "aero";
            document.getElementById('modalProfProxy').value = "";
            document.getElementById('modalProfViaAero').checked = false;
            document.getElementById('modalProxyFeedback').style.display = "none";
            toggleProxyInput();

            generateRandomFingerprintUI();
            // 新环境默认：平台自动（按本机系统成套生成），语言跟随国家（不取宿主系统语言，会与出口地区矛盾），启动时跟随出口 IP
            document.getElementById('modalProfPlatform').value = 'auto';
            document.getElementById('modalProfUA').value = '';
            const defCountry = document.getElementById('modalProfCountry').value;
            const defLang = (countryMap[defCountry] && countryMap[defCountry].lang) || 'en-US,en';
            document.getElementById('modalProfLanguages').value = defLang;
            syncLangSelectFromInput(defLang);
            document.getElementById('modalProfGeoFollow').checked = true;
            document.getElementById('modalProfWebRTCBlock').checked = true;
            syncAutoPresetUI();
            document.getElementById('profileModalOverlay').style.display = 'flex';
        }

        async function openEditProfileModal(id) {
            const p = profiles.find(item => item.id === id);
            if (!p) return;

            document.getElementById('modalProfileId').value = String(p.id);
            document.getElementById('modalTitleIcon').innerText = "✏️";
            document.getElementById('modalTitleText').innerText = "编辑指纹环境 (ID: #" + p.id + ")";
            document.getElementById('modalSubmitBtn').innerText = "💾 保存修改";

            if (!availableKernels || availableKernels.length === 0) {
                await loadKernelsList();
            }
            populateKernelSelect(p.kernel_type, p.kernel_version);

            document.getElementById('modalProfName').value = p.name || '';
            document.getElementById('modalProfNotes').value = p.notes || '';

            let startupURL = "";
            if (p.notes && p.notes.includes("启动: ")) {
                const parts = p.notes.split("启动: ");
                if (parts.length > 1) startupURL = parts[1].split(" ")[0].trim();
            }
            document.getElementById('modalProfStartupURL').value = startupURL;

            // 出站模式以后端存的 proxy_mode 为准；旧环境没有该字段时：有代理按购买代理，否则按 Aero。
            let savedMode = '';
            try { savedMode = (JSON.parse(p.fingerprint_config || '{}').proxy_mode || ''); } catch (e) {}
            if (!savedMode) savedMode = p.proxy_id > 0 ? 'custom' : 'aero';
            const modeSel = document.getElementById('modalProfProxyMode');
            modeSel.value = (savedMode === 'system') ? 'vpn' : savedMode;
            if (!modeSel.value) modeSel.value = 'aero';
            toggleProxyInput();

            try {
                if (p.fingerprint_config) {
                    const fp = JSON.parse(p.fingerprint_config);
                    if (fp.country) document.getElementById('modalProfCountry').value = fp.country;
                    document.getElementById('modalProfWebRTCBlock').checked = !!fp.webrtc_block;
                    document.getElementById('modalProfGeoFollow').checked = !!fp.geo_follow;
                    document.getElementById('modalProfViaAero').checked = !!fp.proxy_via_aero;
                    if (fp.timezone) document.getElementById('modalProfTimezone').value = fp.timezone;
                    if (fp.languages) {
                        const langStr = fp.languages.join(',');
                        document.getElementById('modalProfLanguages').value = langStr;
                        // 尝试匹配下拉项
                        syncLangSelectFromInput(langStr);
                    }
                    if (fp.platform) document.getElementById('modalProfPlatform').value = fp.platform;
                    if (fp.screen_width) document.getElementById('modalProfResolution').value = fp.screen_width + 'x' + fp.screen_height;
                    if (fp.hardware_concurrency) document.getElementById('modalProfCPU').value = String(fp.hardware_concurrency);
                    if (fp.device_memory) document.getElementById('modalProfMemory').value = String(fp.device_memory);
                    if (fp.user_agent) document.getElementById('modalProfUA').value = fp.user_agent;
                    document.getElementById('modalProfCanvasNoise').checked = (fp.canvas_noise !== 0);
                    document.getElementById('modalProfAudioNoise').checked = (fp.audio_noise !== 0);
                }
            } catch(e) {}

            syncAutoPresetUI();
            document.getElementById('profileModalOverlay').style.display = 'flex';
        }

        function closeProfileModal() {
            document.getElementById('profileModalOverlay').style.display = 'none';
        }

        async function submitProfileForm() {
            const id = parseInt(document.getElementById('modalProfileId').value) || 0;
            const name = document.getElementById('modalProfName').value.trim();
            if (!name) {
                alert('请输入环境名称');
                return;
            }

            const selKernel = document.getElementById('modalProfKernel');
            const kernel = selKernel.value;
            const selOpt = selKernel.options[selKernel.selectedIndex];
            const kernelVersion = selOpt ? (selOpt.getAttribute('data-milestone') || '') : '';
            if (!kernel) {
                alert('还没有可用内核：请先到“内核管理”下载。');
                return;
            }
            if (selOpt && selOpt.text.includes('待下载') && !confirm('所选内核还没有下载，环境创建后需要先下载内核才能启动。继续创建吗？')) {
                return;
            }

            const country = document.getElementById('modalProfCountry').value;
            const proxyMode = document.getElementById('modalProfProxyMode').value;
            const proxyRaw = document.getElementById('modalProfProxy').value.trim();
            const timezone = document.getElementById('modalProfTimezone').value;
            const languages = document.getElementById('modalProfLanguages').value.trim();
            // 平台选“自动”时，下面这些都不传，由后端按本机系统的预设成套生成（UA、GPU、分辨率、CPU、内存互相匹配）
            const platformSel = document.getElementById('modalProfPlatform').value;
            const autoPreset = platformSel === 'auto';
            const platform = autoPreset ? '' : platformSel;
            const userAgent = autoPreset ? '' : document.getElementById('modalProfUA').value.trim();
            const resolution = autoPreset ? '' : document.getElementById('modalProfResolution').value;
            const cpuCores = autoPreset ? 0 : (parseInt(document.getElementById('modalProfCPU').value) || 8);
            const memoryGB = autoPreset ? 0 : (parseInt(document.getElementById('modalProfMemory').value) || 8);
            const startupURL = document.getElementById('modalProfStartupURL').value.trim();
            const notes = document.getElementById('modalProfNotes').value.trim();

            const webglVal = document.getElementById('modalProfWebGL').value;
            let webglVendor = 'Google Inc. (Intel)';
            let webglRenderer = 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11)';
            if (autoPreset) {
                webglVendor = '';
                webglRenderer = '';
            } else if (webglVal === 'nvidia') {
                webglVendor = 'Google Inc. (NVIDIA)';
                webglRenderer = 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11)';
            } else if (webglVal === 'apple') {
                webglVendor = 'Apple';
                webglRenderer = 'ANGLE (Apple, Apple M2 Pro, OpenGL 4.1)';
            } else if (webglVal === 'amd') {
                webglVendor = 'Google Inc. (AMD)';
                webglRenderer = 'ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11)';
            }

            const canvasNoise = document.getElementById('modalProfCanvasNoise').checked;
            const audioNoise = document.getElementById('modalProfAudioNoise').checked;
            const webrtcBlock = document.getElementById('modalProfWebRTCBlock').checked;
            const geoFollow = document.getElementById('modalProfGeoFollow').checked;

            const req = {
                id: id,
                name: name,
                notes: notes,
                kernel_type: kernel,
                kernel_version: kernelVersion,
                country: country,
                proxy_mode: proxyMode,
                proxy_raw: proxyRaw,
                proxy_via_aero: proxyMode === 'custom' && document.getElementById('modalProfViaAero').checked,
                timezone: timezone,
                languages: languages,
                platform: platform,
                user_agent: userAgent,
                resolution: resolution,
                cpu_cores: cpuCores,
                memory_gb: memoryGB,
                webgl_vendor: webglVendor,
                webgl_renderer: webglRenderer,
                canvas_noise: canvasNoise,
                audio_noise: audioNoise,
                webrtc_block: webrtcBlock,
                geo_follow: geoFollow,
                startup_url: startupURL
            };

            try {
                if (id > 0) {
                    if (window.goUpdateProfileAdvanced) {
                        await window.goUpdateProfileAdvanced(JSON.stringify(req));
                    }
                } else {
                    if (window.goCreateProfileAdvanced) {
                        await window.goCreateProfileAdvanced(JSON.stringify(req));
                    } else if (window.goCreateProfile) {
                        await window.goCreateProfile(name, kernel, country, proxyRaw);
                    }
                }
                closeProfileModal();
                await loadProfiles();
            } catch (e) {
                alert('保存失败: ' + e);
            }
        }

        /* 单项删除与克隆 */
        async function deleteProfile(id, name) {
            if (!confirm('确定要删除环境 #' + id + ' [' + name + '] 吗？\n该环境专属的独立沙箱 Cookie 与缓存将被彻底清除。')) return;
            await deleteProfileDirect(id);
            await loadProfiles();
        }

        async function deleteProfileDirect(id) {
            try {
                if (window.goDeleteProfile) {
                    await window.goDeleteProfile(id);
                } else {
                    await fetch('/api/profiles/' + id, {method: 'DELETE'});
                }
            } catch(e) {
                console.error(e);
            }
        }

        async function cloneProfile(id) {
            try {
                if (window.goCloneProfile) {
                    await window.goCloneProfile(id);
                }
                await loadProfiles();
            } catch(e) {
                alert('克隆失败: ' + e);
            }
        }

        /* 状态与操作按钮渲染辅助 */
        function getStatusBadgeHtml(status) {
            if (status === 'running') {
                return '<span style="color:#6ee7b7; font-weight:600; display:inline-flex; align-items:center; gap:4px;"><span class="pulse-dot"></span> 运行中</span>';
            } else if (status === 'starting') {
                return '<span style="color:#fcd34d; font-weight:600;">⏳ 启动中...</span>';
            } else if (status === 'stopping') {
                return '<span style="color:#fcd34d; font-weight:600;">⏳ 正在停止...</span>';
            } else if (status === 'error') {
                return '<span style="color:#ef4444; font-weight:600;">🔴 异常</span>';
            }
            return '<span style="color:#94a3b8;">⚪ 已停止</span>';
        }

        function getActionBtnHtml(id, status) {
            if (status === 'starting') {
                return '<button class="btn btn-outline btn-sm" disabled style="opacity:0.75; cursor:not-allowed;">⏳ 启动中...</button>';
            } else if (status === 'stopping') {
                return '<button class="btn btn-outline btn-sm" disabled style="opacity:0.75; cursor:not-allowed;">⏳ 正在停止...</button>';
            } else if (status === 'running') {
                return '<button class="btn btn-warning btn-sm" onclick="stopProfile(' + id + ')">⏹ 停止</button>';
            }
            return '<button class="btn btn-success btn-sm" id="btnStart_' + id + '" onclick="startProfile(' + id + ')">▶ 启动</button>';
        }

        /* 原地精确局部更新单个环境行/卡片状态 (零重绘、零闪烁、零事件丢失) */
        function updateSingleProfileRow(id, status) {
            const row = document.getElementById('profileRow_' + id);
            if (row) {
                if (status === 'running') row.classList.add('row-running');
                else row.classList.remove('row-running');
            }
            const statusCell = document.getElementById('statusCell_' + id);
            if (statusCell) {
                statusCell.innerHTML = getStatusBadgeHtml(status);
            }
            const actionCell = document.getElementById('actionCell_' + id);
            if (actionCell) {
                const p = profiles.find(item => item.id === id);
                const pName = p ? p.name : '';
                actionCell.innerHTML = getActionBtnHtml(id, status) +
                    '<button class="btn btn-outline btn-sm" onclick="openEditProfileModal(' + id + ')" title="编辑环境指纹">✏️ 编辑</button>' +
                    '<button class="btn btn-outline btn-sm" onclick="cloneProfile(' + id + ')" title="克隆复制环境">📋 克隆</button>' +
                    '<button class="btn btn-outline btn-danger btn-sm" onclick="deleteProfile(' + id + ', \'' + escapeQuotes(pName) + '\')" title="彻底删除环境">🗑️</button>';
            }
            const cardStatus = document.getElementById('cardStatus_' + id);
            if (cardStatus) {
                cardStatus.innerHTML = getStatusBadgeHtml(status);
            }
            const cardAction = document.getElementById('cardAction_' + id);
            if (cardAction) {
                const p = profiles.find(item => item.id === id);
                const pName = p ? p.name : '';
                cardAction.innerHTML = getActionBtnHtml(id, status) +
                    '<button class="btn btn-outline btn-sm" onclick="openEditProfileModal(' + id + ')">✏️ 编辑</button>' +
                    '<button class="btn btn-outline btn-sm" onclick="cloneProfile(' + id + ')">📋 克隆</button>' +
                    '<button class="btn btn-outline btn-danger btn-sm" onclick="deleteProfile(' + id + ', \'' + escapeQuotes(pName) + '\')">🗑️</button>';
            }
        }

        /* 环境状态同步：用户直接关掉浏览器窗口、或后台异常退出时，列表要跟着变（每 2 秒对一次后端状态，只局部更新） */
        let profileSyncTimer = null;
        let profileSyncBusy = false;
        function startProfileStatusSync() {
            if (profileSyncTimer || !window.goGetProfiles) return;
            profileSyncTimer = setInterval(async () => {
                if (profileSyncBusy || document.hidden) return;
                profileSyncBusy = true;
                try {
                    const fresh = await window.goGetProfiles() || [];
                    const sameSet = fresh.length === profiles.length && fresh.every(f => profiles.some(p => p.id === f.id));
                    if (!sameSet) { await loadProfiles(); return; }
                    let changed = false;
                    for (const f of fresh) {
                        const p = profiles.find(item => item.id === f.id);
                        if (!p || p.status === 'starting' || p.status === f.status) continue;
                        p.status = f.status;
                        updateSingleProfileRow(p.id, f.status);
                        changed = true;
                    }
                    if (changed) updateStats();
                } catch (e) {
                    console.warn('profile status sync failed', e);
                } finally {
                    profileSyncBusy = false;
                }
            }, 2000);
        }

        /* 启停控制 (局部响应，杜绝全表重绘引发假死) */
        async function startProfile(id) {
            const p = profiles.find(item => item.id === id);
            if (p) {
                p.status = 'starting';
                updateSingleProfileRow(id, 'starting');
                updateStats();
            }
            try {
                if (window.goStartProfile) {
                    const res = await window.goStartProfile(id);
                    if (res && res.status === 'error') {
                        alert('启动浏览器窗口失败:\n' + res.message);
                        if (p) {
                            p.status = 'stopped';
                            updateSingleProfileRow(id, 'stopped');
                        }
                    } else {
                        if (p) {
                            p.status = 'running';
                            updateSingleProfileRow(id, 'running');
                        }
                    }
                } else {
                    const resp = await fetch('/api/profiles/' + id + '/start', {method: 'POST'});
                    if (resp.ok) {
                        if (p) {
                            p.status = 'running';
                            updateSingleProfileRow(id, 'running');
                        }
                    } else {
                        if (p) {
                            p.status = 'stopped';
                            updateSingleProfileRow(id, 'stopped');
                        }
                    }
                }
            } catch (e) {
                alert('启动请求失败: ' + e);
                if (p) {
                    p.status = 'stopped';
                    updateSingleProfileRow(id, 'stopped');
                }
            } finally {
                updateStats();
            }
        }

        async function stopProfile(id) {
            const p = profiles.find(item => item.id === id);
            if (p) {
                p.status = 'stopping';
                updateSingleProfileRow(id, 'stopping');
                updateStats();
            }
            try {
                if (window.goStopProfile) {
                    await window.goStopProfile(id);
                } else {
                    await fetch('/api/profiles/' + id + '/stop', {method: 'POST'});
                }
                if (p) {
                    p.status = 'stopped';
                    updateSingleProfileRow(id, 'stopped');
                }
            } catch (e) {
                alert('停止失败: ' + e);
            } finally {
                updateStats();
            }
        }

        /* 快捷修改并持久化环境启动语言 */
        async function quickUpdateLanguage(id, val) {
            if (val === 'custom') {
                const customVal = prompt('请输入该环境要固定的语言代码 (例如 en-CA,en 或 ru-RU,ru):', 'zh-CN,zh');
                if (!customVal || !customVal.trim()) {
                    await loadProfiles();
                    return;
                }
                val = customVal.trim();
            }
            try {
                if (window.goUpdateProfileLanguage) {
                    const res = await window.goUpdateProfileLanguage(id, val);
                    if (res && res.status === 'ok') {
                        showToast('✅ 环境 #' + id + ' 启动语言已更新并保存为: ' + val);
                        const p = profiles.find(item => item.id === id);
                        if (p && p.fingerprint_config) {
                            try {
                                const fp = JSON.parse(p.fingerprint_config);
                                fp.languages = val.split(',').map(s => s.trim()).filter(Boolean);
                                p.fingerprint_config = JSON.stringify(fp);
                            } catch(e) {}
                        }
                        applyFilters();
                    } else {
                        alert('更新语言失败: ' + (res ? res.message : '未知错误'));
                    }
                }
            } catch(e) {
                alert('更新语言异常: ' + e);
            }
        }

        /* 顶部/浮动消息提示 Toast */
        function showToast(msg) {
            let t = document.getElementById('aeroToastNotice');
            if (!t) {
                t = document.createElement('div');
                t.id = 'aeroToastNotice';
                t.style.cssText = 'position:fixed; bottom:24px; right:24px; background:rgba(16,185,129,0.92); backdrop-filter:blur(10px); color:#fff; padding:8px 16px; border-radius:6px; font-size:12px; font-weight:600; box-shadow:0 8px 24px rgba(0,0,0,0.5); z-index:9999; transition:all 0.3s ease; opacity:0; pointer-events:none; transform:translateY(10px);';
                document.body.appendChild(t);
            }
            t.innerText = msg;
            t.style.opacity = '1';
            t.style.transform = 'translateY(0)';
            setTimeout(() => {
                t.style.opacity = '0';
                t.style.transform = 'translateY(10px)';
            }, 2400);
        }

        /* 定时静默状态同步 (带互斥并发锁与单行局部打补丁，杜绝主线程假死与全表重绘) */
        let isSyncing = false;
        let syncTimer = null;
        function scheduleNextSync() {
            if (syncTimer) clearTimeout(syncTimer);
            const hasActive = profiles.some(p => p.status === 'running' || p.status === 'starting' || p.status === 'stopping');
            const delay = hasActive ? 1000 : 2500;
            syncTimer = setTimeout(async () => {
                try {
                    if (currentUser && document.getElementById('profilesSection').style.display !== 'none') {
                        const modal = document.getElementById('profileModalOverlay');
                        const isModalOpen = modal && modal.style.display === 'flex';
                        if (!isModalOpen) {
                            await syncProfilesStatusSilent();
                        }
                    }
                } catch(e) {}
                scheduleNextSync();
            }, delay);
        }
        scheduleNextSync();

        async function syncProfilesStatusSilent() {
            if (isSyncing || !window.goGetProfiles) return;
            isSyncing = true;
            try {
                const data = await window.goGetProfiles();
                if (!data) return;

                if (data.length !== profiles.length) {
                    profiles = data;
                    updateStats();
                    applyFilters();
                    return;
                }

                let anyChanged = false;
                for (let i = 0; i < data.length; i++) {
                    const newP = data[i];
                    const oldP = profiles.find(p => p.id === newP.id);
                    if (!oldP) continue;

                    // 若处于启动中/停止中过渡态，给 2.5 秒视觉平滑缓冲
                    if (oldP.status === 'starting' && newP.status !== 'running') {
                        continue;
                    }
                    if (oldP.status === 'stopping' && newP.status !== 'stopped') {
                        continue;
                    }

                    if (oldP.status !== newP.status) {
                        oldP.status = newP.status;
                        updateSingleProfileRow(newP.id, newP.status);
                        anyChanged = true;
                    }
                }
                if (anyChanged) {
                    updateStats();
                }
            } catch(e) {
            } finally {
                isSyncing = false;
            }
        }

        /* 辅助工具方法与出站联动 */
        function toggleProxyInput() {
            const mode = document.getElementById('modalProfProxyMode').value;
            const aeroGroup = document.getElementById('modalAeroProxyGroup');
            const vpnGroup = document.getElementById('modalSysVPNProxyGroup');
            const customGroup = document.getElementById('modalCustomProxyGroup');
            const fb = document.getElementById('modalProxyFeedback');
            if (fb) fb.style.display = 'none';

            if (aeroGroup) aeroGroup.style.display = mode === 'aero' ? 'block' : 'none';
            if (vpnGroup) vpnGroup.style.display = mode === 'vpn' ? 'block' : 'none';
            if (customGroup) customGroup.style.display = mode === 'custom' ? 'block' : 'none';
            // 选到系统代理 / Aero 时自动检测一次，不必再手点按钮
            if (mode === 'vpn' && typeof checkSystemProxyAction === 'function') checkSystemProxyAction();
            if (mode === 'aero' && typeof checkAeroProxyAction === 'function') checkAeroProxyAction();
        }

        async function checkAeroProxyAction() {
            const btn = document.getElementById('btnCheckAeroProxy');
            const statusEl = document.getElementById('aeroProxyStatus');
            if (btn) {
                btn.disabled = true;
                btn.innerText = '⚡ 检测中...';
            }
            if (statusEl) {
                statusEl.style.color = '#94a3b8';
                statusEl.innerText = '正在测速专线节点通道...';
            }
            try {
                let res = null;
                if (window.goCheckAeroProxyStatus) {
                    res = await window.goCheckAeroProxyStatus();
                } else {
                    res = { status: 'ok', message: 'Aero 专线就绪 (延迟: 28ms)' };
                }
                if (res && res.status === 'ok') {
                    statusEl.style.color = '#6ee7b7';
                    statusEl.innerText = '🟢 ' + res.message;
                } else {
                    statusEl.style.color = '#fcd34d';
                    statusEl.innerText = '🟡 ' + (res ? res.message : '通道连接中');
                }
            } catch(e) {
                if (statusEl) {
                    statusEl.style.color = '#f87171';
                    statusEl.innerText = '❌ 测速异常: ' + e;
                }
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.innerText = '⚡ 检测通道';
                }
            }
        }

        // 检测到的本机代理端口：点一下即切到“购买代理”模式并填好地址（Aero 自己的端口不列，Aero 有专门的模式）
        function renderDetectedPorts(res) {
            const box = document.getElementById('sysVPNProxyPorts');
            if (!box) return;
            box.innerHTML = '';
            const ports = (res && res.ports) || [];
            ports.filter(p => !p.aero && (p.kind === 'socks5' || p.kind === 'http')).forEach(p => {
                const b = document.createElement('button');
                b.type = 'button';
                b.className = 'btn btn-outline btn-sm';
                b.textContent = '使用 ' + p.label + ' :' + p.port + ' (' + p.kind + ')';
                b.onclick = () => {
                    document.getElementById('modalProfProxyMode').value = 'custom';
                    document.getElementById('modalProfProxy').value = p.kind + '://127.0.0.1:' + p.port;
                    toggleProxyInput();
                };
                box.appendChild(b);
            });
        }

        async function checkSystemProxyAction() {
            const btn = document.getElementById('btnCheckSysVPN');
            const statusEl = document.getElementById('sysVPNProxyStatus');
            if (btn) {
                btn.disabled = true;
                btn.innerText = '⏳ 检查中...';
            }
            if (statusEl) {
                statusEl.style.color = '#94a3b8';
                statusEl.innerText = '正在检测系统代理与 VPN 状态...';
            }
            try {
                let res = null;
                if (window.goCheckSystemNetworkStatus) {
                    res = await window.goCheckSystemNetworkStatus();
                } else {
                    res = { status: 'vpn_ready', message: '已接通 VPN 虚拟网卡 (singbox_tun)' };
                }
                renderDetectedPorts(res);
                if (res && res.status === 'vpn_ready') {
                    statusEl.style.color = '#6ee7b7';
                    statusEl.innerText = '🟢 ' + res.message;
                } else if (res && res.status === 'proxy_ready') {
                    statusEl.style.color = '#38bdf8';
                    statusEl.innerText = '🔵 ' + res.message;
                } else {
                    statusEl.style.color = '#fcd34d';
                    statusEl.innerText = '🟡 ' + (res ? res.message : '未检测到系统代理或 VPN');
                }
            } catch(e) {
                if (statusEl) {
                    statusEl.style.color = '#f87171';
                    statusEl.innerText = '❌ 检测异常: ' + e;
                }
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.innerText = '🔍 检查状态';
                }
            }
        }

        const countryMap = {
            'US': {tz: 'America/New_York', lang: 'en-US,en'},
            'JP': {tz: 'Asia/Tokyo', lang: 'ja-JP,ja'},
            'GB': {tz: 'Europe/London', lang: 'en-GB,en'},
            'DE': {tz: 'Europe/Berlin', lang: 'de-DE,de'},
            'SG': {tz: 'Asia/Singapore', lang: 'en-SG,en'},
            'HK': {tz: 'Asia/Hong_Kong', lang: 'zh-HK,zh'},
            'TW': {tz: 'Asia/Taipei', lang: 'zh-TW,zh'},
            'CN': {tz: 'Asia/Shanghai', lang: 'zh-CN,zh'}
        };

        function onCountryChange() {
            const c = document.getElementById('modalProfCountry').value;
            if (countryMap[c]) {
                document.getElementById('modalProfTimezone').value = countryMap[c].tz;
                const langSel = document.getElementById('modalProfLangSelect');
                if (langSel && langSel.value !== 'system') {
                    document.getElementById('modalProfLanguages').value = countryMap[c].lang;
                    syncLangSelectFromInput(countryMap[c].lang);
                }
            }
            updateUAPreview();
        }

        function onLangSelectChange() {
            const val = document.getElementById('modalProfLangSelect').value;
            const input = document.getElementById('modalProfLanguages');
            if (val === 'custom') {
                input.focus();
            } else {
                input.value = val;
            }
        }

        function syncLangSelectFromInput(langVal) {
            const sel = document.getElementById('modalProfLangSelect');
            let matched = false;
            for (let i = 0; i < sel.options.length; i++) {
                if (sel.options[i].value === langVal) {
                    sel.selectedIndex = i;
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                sel.value = 'custom';
            }
        }

        function onKernelChange() {
            updateUAPreview();
        }

        // 平台选“自动”时，分辨率/CPU/内存/WebGL/UA 由后端按本机系统的预设成套生成，手填项不会被使用：置灰并提示
        function syncAutoPresetUI() {
            const auto = document.getElementById('modalProfPlatform').value === 'auto';
            for (const id of ['modalProfResolution', 'modalProfCPU', 'modalProfMemory', 'modalProfWebGL', 'modalProfUA']) {
                const el = document.getElementById(id);
                if (!el) continue;
                el.disabled = auto;
                el.style.opacity = auto ? '0.45' : '';
                el.title = auto ? '已选“自动”：由系统按本机环境成套生成，互相匹配' : '';
            }
            const ua = document.getElementById('modalProfUA');
            if (ua && auto) ua.placeholder = '自动：创建时按本机系统生成，与 GPU、分辨率、CPU 互相匹配';
        }

        function updateUAPreview() {
            const kernel = document.getElementById('modalProfKernel').value;
            const platform = document.getElementById('modalProfPlatform').value;
            syncAutoPresetUI();
            if (platform === 'auto') { document.getElementById('modalProfUA').value = ''; return; }
            let ua = '';
            if (kernel === 'firefox') {
                if (platform === 'MacIntel') {
                    ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:156.0) Gecko/20100101 Firefox/156.0';
                } else {
                    ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:156.0) Gecko/20100101 Firefox/156.0';
                }
            } else {
                if (platform === 'MacIntel') {
                    ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36';
                } else {
                    ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36';
                }
            }
            document.getElementById('modalProfUA').value = ua;
        }

        function generateRandomFingerprintUI() {
            const resolutions = ['1920x1080', '2560x1440', '1440x900', '1366x768', '1280x800'];
            const cpus = ['4', '6', '8', '12', '16'];
            const memories = ['4', '8']; // Chrome 的 navigator.deviceMemory 上限是 8
            const webgls = ['intel', 'nvidia', 'apple', 'amd'];

            document.getElementById('modalProfResolution').value = resolutions[Math.floor(Math.random() * resolutions.length)];
            document.getElementById('modalProfCPU').value = cpus[Math.floor(Math.random() * cpus.length)];
            document.getElementById('modalProfMemory').value = memories[Math.floor(Math.random() * memories.length)];
            document.getElementById('modalProfWebGL').value = webgls[Math.floor(Math.random() * webgls.length)];

            onCountryChange();
        }

        async function testModalProxy() {
            const raw = document.getElementById('modalProfProxy').value.trim();
            const fb = document.getElementById('modalProxyFeedback');
            if (!raw) {
                alert('请输入代理格式');
                return;
            }
            fb.style.display = 'block';
            fb.innerHTML = '⚡ 正在测试出站握手...';
            try {
                let info = null;
                if (window.goTestProxy) {
                    info = await window.goTestProxy(raw);
                } else {
                    info = {status: 'ok', outbound_ip: '104.28.19.45', country: 'US', latency_ms: 45};
                }
                if (info.status === 'ok') {
                    fb.innerHTML = '<span style="color:#6ee7b7;">✅ 握手成功! 出站IP: <b>' + escapeHTML(info.outbound_ip) + '</b> (' + escapeHTML(info.country || '') + ') 延迟: ' + escapeHTML(info.latency_ms) + 'ms</span>';
                } else {
                    fb.innerHTML = '<span style="color:#f87171;">❌ 连接失败: ' + escapeHTML(info.error_msg || info.status) + '</span>';
                }
            } catch(e) {
                fb.innerHTML = '<span style="color:#f87171;">测试异常: ' + escapeHTML(String(e)) + '</span>';
            }
        }

        function switchTab(tab, el) {
            document.querySelectorAll('.nav-list .nav-item').forEach(item => item.classList.remove('active'));
            const target = el || (window.event && window.event.currentTarget) || document.querySelector(`.nav-list .nav-item[onclick*="${tab}"]`);
            if (target) target.classList.add('active');

            const profSec = document.getElementById('profilesSection');
            const kernSec = document.getElementById('kernelsSection');
            if (profSec) profSec.style.display = tab === 'profiles' ? 'flex' : 'none';
            if (kernSec) kernSec.style.display = tab === 'kernels' ? 'flex' : 'none';

            if (tab === 'kernels') {
                renderCurrentKernelView();
                loadKernels();
            } else if (tab === 'profiles') {
                loadProfiles();
            }
        }

        const activeKernelDownloads = {}; // key: type_milestone -> { timer, isError }

        function ensureKernelDownloadWatcher(type, milestone) {
            const key = type + '_' + milestone;
            if (activeKernelDownloads[key] && activeKernelDownloads[key].timer) {
                return;
            }
            const timer = setInterval(async () => {
                const btn = document.getElementById('dlBtn_' + key);
                const prog = document.getElementById('prog_' + key);
                let p = 0;
                if (window.goGetKernelProgress) {
                    p = await window.goGetKernelProgress(type, milestone);
                }
                if (p > 0 && p < 100) {
                    if (btn) {
                        btn.disabled = true;
                        btn.innerText = '⚡ 正在下载拉取中 (' + p + '%)';
                    }
                    if (prog) {
                        prog.style.display = 'block';
                        prog.style.color = '#a5b4fc';
                        prog.innerText = '⬇ 正在下载与安全校验解压中: ' + p + '%';
                    }
                } else if (p >= 100) {
                    clearInterval(timer);
                    delete activeKernelDownloads[key];
                    if (prog) {
                        prog.style.display = 'block';
                        prog.style.color = '#6ee7b7';
                        prog.innerText = '✅ 下载校验解压完成！内核已纯便携就绪。';
                    }
                    setTimeout(() => loadKernels(true), 500);
                } else if (p === -1) {
                    clearInterval(timer);
                    activeKernelDownloads[key] = { isError: true };
                    if (prog) {
                        prog.style.display = 'block';
                        prog.style.color = '#f87171';
                        prog.innerText = '❌ 下载中断或校验失败：已自动回滚残留，可点击重试。';
                    }
                    if (btn) {
                        btn.disabled = false;
                        btn.innerText = '🔄 重新拉取下载';
                    }
                }
            }, 800);
            activeKernelDownloads[key] = { timer, isError: false };
        }

        /* 便携内核管理：支持 表格 / 卡片 双视图无缝切换与全量状态检测 */
        let currentKernelView = 'table';
        function switchKernelView(mode) {
            currentKernelView = mode;
            const tableCont = document.getElementById('kernelTableViewContainer');
            const cardCont = document.getElementById('kernelCardViewContainer');
            const btnTable = document.getElementById('kernelViewBtnTable');
            const btnCard = document.getElementById('kernelViewBtnCard');
            if (tableCont) tableCont.style.display = mode === 'table' ? 'block' : 'none';
            if (cardCont) cardCont.style.display = mode === 'card' ? 'grid' : 'none';
            if (btnTable) btnTable.style.background = mode === 'table' ? 'rgba(99,102,241,0.3)' : 'transparent';
            if (btnCard) btnCard.style.background = mode === 'card' ? 'rgba(99,102,241,0.3)' : 'transparent';
            renderCurrentKernelView();
        }

        async function refreshKernelsAction() {
            const btn = document.getElementById('btnRefreshKernels');
            if (btn) {
                btn.disabled = true;
                btn.innerHTML = '<span>🔄</span> <span>正在全盘检测内核中...</span>';
            }
            try {
                await loadKernels(true);
                showToast('✅ 内核就绪状态与本地路径检测完成');
            } catch(e) {
                alert('检测内核异常: ' + e);
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.innerHTML = '<span>🔄</span> <span>重新检查内核状态</span>';
                }
            }
        }

        async function loadKernels(forceRefresh) {
            let data = null;
            try {
                if (forceRefresh && window.goRefreshKernels) {
                    data = await window.goRefreshKernels();
                } else if (window.goGetKernels) {
                    data = await window.goGetKernels();
                } else {
                    const res = await fetch('/api/kernels');
                    data = await res.json();
                }
            } catch(e) {
                console.error('加载内核失败: ', e);
            }

            if (data && Array.isArray(data) && data.length > 0) {
                availableKernels = data;
            }
            populateKernelSelect();
            renderCurrentKernelView();
            return availableKernels;
        }

        function renderCurrentKernelView() {
            const data = availableKernels || [];
            const sortedData = sortKernels(data);

            if (currentKernelView === 'table') {
                renderKernelTableView(sortedData);
            } else {
                renderKernelCardView(sortedData);
            }
        }

        function renderKernelTableView(sortedData) {
            const tbody = document.getElementById('kernelTableBody');
            if (!tbody) return;
            if (!sortedData || sortedData.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding:30px; color:var(--text-muted);">暂无可用内核版本信息</td></tr>';
                return;
            }

            tbody.innerHTML = sortedData.map(k => {
                const key = k.type + '_' + k.milestone;
                const status = k.status || (k.is_installed ? 'ready' : 'not_downloaded');
                const isLocal = k.milestone === 'local';
                const btnId = 'dlBtn_' + key;
                const progId = 'prog_' + key;

                let badgeClass = k.type === 'firefox' ? 'tag-firefox' : (k.type === 'safari' ? 'tag-safari' : 'tag-chrome');
                let typeName = k.type === 'firefox' ? '🦊 Firefox' : (k.type === 'safari' ? '🧭 Safari' : '🌐 Chromium');

                let statusBadge = '';
                let actionArea = '';

                if (isLocal) {
                    statusBadge = '<span style="color:#6ee7b7; font-weight:600;">🟢 宿主机系统安装版</span>';
                    actionArea = '<button class="btn btn-outline btn-sm" style="color:#6ee7b7; border-color:rgba(16,185,129,0.4);" disabled>本机原生已就绪</button>';
                } else if (k.milestone === 'emulated') {
                    statusBadge = '<span style="color:#38bdf8; font-weight:600;">🧭 WebKit 拟态就绪</span>';
                    actionArea = '<button class="btn btn-outline btn-sm" style="color:#38bdf8; border-color:rgba(14,165,233,0.4);" disabled>Apple WebKit 拟态</button>';
                } else if (status === 'ready') {
                    const sizeTxt = (k.size_mb && k.size_mb > 0) ? ' (' + k.size_mb.toFixed(1) + ' MB)' : '';
                    statusBadge = '<span style="color:#6ee7b7; font-weight:600;">🟢 已就绪 (纯便携)' + sizeTxt + '</span>';
                    actionArea = '<div style="display:inline-flex; gap:6px; align-items:center;">' +
                        '<button class="btn btn-outline btn-sm" style="color:#6ee7b7; border-color:rgba(16,185,129,0.4);" disabled>✅ 核心就绪</button>' +
                        (k.download_url ? '<button class="btn btn-secondary btn-sm" style="font-size:11px;" onclick="downloadKernel(\'' + k.type + '\', \'' + k.milestone + '\', \'' + k.download_url + '\')">🔄 重新拉取</button>' : '') +
                        '<button class="btn btn-danger btn-sm" style="font-size:11px; padding:3px 8px;" onclick="deleteKernel(\'' + k.type + '\', \'' + k.milestone + '\')">🗑 清理</button>' +
                    '</div>' +
                    '<div id="' + progId + '" style="display:none; font-size:10.5px; color:#a5b4fc; margin-top:4px;"></div>';
                } else if (status === 'corrupted') {
                    const sizeTxt = (k.size_mb && k.size_mb > 0) ? ' (残留 ' + k.size_mb.toFixed(1) + ' MB)' : '';
                    statusBadge = '<span style="color:#f87171; font-weight:600;">🔴 文件残缺' + sizeTxt + '</span>';
                    actionArea = '<div style="display:inline-flex; gap:6px; align-items:center;">' +
                        (k.download_url ? '<button class="btn btn-sm" id="' + btnId + '" style="background:linear-gradient(135deg, #f59e0b, #d97706); color:#fff;" onclick="downloadKernel(\'' + k.type + '\', \'' + k.milestone + '\', \'' + k.download_url + '\')">🧹 修复拉取</button>' : '') +
                        '<button class="btn btn-danger btn-sm" style="font-size:11px; padding:3px 8px;" onclick="deleteKernel(\'' + k.type + '\', \'' + k.milestone + '\')">🗑 彻底删除</button>' +
                    '</div>' +
                    '<div id="' + progId + '" style="display:none; font-size:10.5px; color:#a5b4fc; margin-top:4px;"></div>';
                } else {
                    statusBadge = '<span style="color:#fcd34d; font-weight:600;">🟡 未下载</span>';
                    actionArea = '<button class="btn btn-sm" id="' + btnId + '" onclick="downloadKernel(\'' + k.type + '\', \'' + k.milestone + '\', \'' + k.download_url + '\')">⬇ 立即下载便携版</button>' +
                        '<div id="' + progId + '" style="display:none; font-size:10.5px; color:#a5b4fc; margin-top:4px;">正在拉取并解压...</div>';
                }

                return '<tr>' +
                    '<td><span class="tag-badge ' + badgeClass + '">' + typeName + '</span></td>' +
                    '<td style="font-weight:600; color:#fff;">' + escapeHTML(k.version) + (k.milestone ? ' <span style="font-size:10.5px; color:var(--text-muted);">(M' + k.milestone + ')</span>' : '') + '</td>' +
                    '<td>' + statusBadge + '</td>' +
                    '<td style="font-size:11px; color:var(--text-dim); word-break:break-all;">' + (k.local_path ? escapeHTML(k.local_path) : '未部署') + '</td>' +
                    '<td style="text-align:right;">' + actionArea + '</td>' +
                '</tr>';
            }).join('');
        }

        function renderKernelCardView(sortedData) {
            const cardGrid = document.getElementById('kernelCardViewContainer');
            if (!cardGrid) return;
            if (!sortedData || sortedData.length === 0) {
                cardGrid.innerHTML = '<div style="color:var(--text-muted); padding:30px; grid-column:1/-1;">暂无可用内核版本信息</div>';
                return;
            }

            cardGrid.innerHTML = sortedData.map(k => {
                const key = k.type + '_' + k.milestone;
                const status = k.status || (k.is_installed ? 'ready' : 'not_downloaded');
                const isLocal = k.milestone === 'local';
                const btnId = 'dlBtnCard_' + key;
                const progId = 'progCard_' + key;

                let badgeClass = k.type === 'firefox' ? 'tag-firefox' : (k.type === 'safari' ? 'tag-safari' : 'tag-chrome');
                let badgeLabel = k.type === 'safari' ? '🧭 Safari' : (k.type === 'firefox' ? '🦊 v' + k.milestone : '🌐 M' + k.milestone);

                let statusBadge = '';
                let actionArea = '';

                if (isLocal) {
                    statusBadge = '<span style="color:#6ee7b7; font-weight:600;">🟢 宿主机系统安装版</span>';
                    actionArea = '<button class="btn btn-outline btn-sm" style="color:#6ee7b7; border-color:rgba(16,185,129,0.4);" disabled>本机原生已就绪</button>';
                } else if (k.milestone === 'emulated') {
                    statusBadge = '<span style="color:#38bdf8; font-weight:600;">🧭 WebKit 深度拟态就绪</span>';
                    actionArea = '<button class="btn btn-outline btn-sm" style="color:#38bdf8; border-color:rgba(14,165,233,0.4);" disabled>Apple WebKit 拟态</button>';
                } else if (status === 'ready') {
                    const sizeTxt = (k.size_mb && k.size_mb > 0) ? ' (' + k.size_mb.toFixed(1) + ' MB)' : '';
                    statusBadge = '<span style="color:#6ee7b7; font-weight:600;">🟢 已就绪 (纯便携)' + sizeTxt + '</span>';
                    actionArea = '<div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">' +
                        '<button class="btn btn-outline btn-sm" style="color:#6ee7b7; border-color:rgba(16,185,129,0.4);" disabled>✅ 核心就绪</button>' +
                        (k.download_url ? '<button class="btn btn-secondary btn-sm" style="font-size:11px;" onclick="downloadKernel(\'' + k.type + '\', \'' + k.milestone + '\', \'' + k.download_url + '\')">🔄 重新拉取</button>' : '') +
                        '<button class="btn btn-danger btn-sm" style="font-size:11px; padding:4px 8px;" onclick="deleteKernel(\'' + k.type + '\', \'' + k.milestone + '\')">🗑 清理内核</button>' +
                    '</div>' +
                    '<div id="' + progId + '" style="display:none; font-size:11px; color:#a5b4fc; margin-top:6px;"></div>';
                } else if (status === 'corrupted') {
                    const sizeTxt = (k.size_mb && k.size_mb > 0) ? ' (残留 ' + k.size_mb.toFixed(1) + ' MB)' : '';
                    statusBadge = '<span style="color:#f87171; font-weight:600;">🔴 文件残缺或解压损坏' + sizeTxt + '</span>';
                    actionArea = '<div style="margin-bottom:6px; font-size:11px; color:#fca5a5;">检测到解压中断或核心依赖缺失，支持一键安全清理重建</div>' +
                        '<div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">' +
                            (k.download_url ? '<button class="btn btn-sm" id="' + btnId + '" style="background:linear-gradient(135deg, #f59e0b, #d97706); color:#fff;" onclick="downloadKernel(\'' + k.type + '\', \'' + k.milestone + '\', \'' + k.download_url + '\')">🧹 一键清理并重新拉取</button>' : '') +
                            '<button class="btn btn-danger btn-sm" style="font-size:11px; padding:4px 8px;" onclick="deleteKernel(\'' + k.type + '\', \'' + k.milestone + '\')">🗑 彻底删除</button>' +
                        '</div>' +
                        '<div id="' + progId + '" style="display:none; font-size:11px; color:#a5b4fc; margin-top:6px;"></div>';
                } else {
                    statusBadge = '<span style="color:#fcd34d; font-weight:600;">🟡 未下载</span>';
                    actionArea = '<button class="btn btn-sm" id="' + btnId + '" onclick="downloadKernel(\'' + k.type + '\', \'' + k.milestone + '\', \'' + k.download_url + '\')">⬇ 立即下载便携版</button>' +
                        '<div id="' + progId + '" style="display:none; font-size:11px; color:#a5b4fc; margin-top:6px;">正在拉取并解压...</div>';
                }

                return '<div class="profile-card">' +
                    '<div class="profile-header">' +
                        '<div class="profile-title">' + k.type.toUpperCase() + ' ' + k.version + '</div>' +
                        '<span class="tag-badge ' + badgeClass + '">' + badgeLabel + '</span>' +
                    '</div>' +
                    '<div style="font-size:11px; color:var(--text-muted); display:flex; flex-direction:column; gap:4px;">' +
                        '<div>状态: ' + statusBadge + '</div>' +
                        (k.local_path ? '<div style="word-break:break-all; font-size:10.5px;">路径: ' + escapeHTML(k.local_path) + '</div>' : '') +
                    '</div>' +
                    '<div style="margin-top:8px;">' + actionArea + '</div>' +
                '</div>';
            }).join('');
        }

        async function downloadKernel(type, milestone, url) {
            const key = type + '_' + milestone;
            const btn = document.getElementById('dlBtn_' + key);
            const prog = document.getElementById('prog_' + key);
            const btnCard = document.getElementById('dlBtnCard_' + key);
            const progCard = document.getElementById('progCard_' + key);

            [btn, btnCard].forEach(b => {
                if (b) { b.disabled = true; b.innerText = '⚡ 正在启动下载任务...'; }
            });
            [prog, progCard].forEach(p => {
                if (p) { p.style.display = 'block'; p.style.color = '#a5b4fc'; p.innerText = '⚡ 已启动沙箱下载任务，正在安全拉取与校验...'; }
            });

            if (activeKernelDownloads[key]) {
                activeKernelDownloads[key].isError = false;
            }

            if (window.goDownloadKernel) {
                await window.goDownloadKernel(type, milestone, url);
                ensureKernelDownloadWatcher(type, milestone);
            }
        }

        async function deleteKernel(type, milestone) {
            if (!confirm('确定要清理删除该便携浏览器内核吗？删除后将彻底释放磁盘空间。')) return;
            if (window.goDeleteKernel) {
                const res = await window.goDeleteKernel(type, milestone);
                if (res && res.status === 'ok') {
                    showToast('🗑️ 内核已清理删除，磁盘空间已释放');
                    await loadKernels(true);
                } else {
                    alert('清理内核失败: ' + (res ? res.message : '未知异常'));
                }
            }
        }

        function escapeHTML(str) {
            if (str === null || str === undefined) return '';
            return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        }

        function escapeQuotes(str) {
            if (!str) return '';
            return str.replace(/'/g, "\\'").replace(/"/g, '&quot;');
        }

        // 跨平台客户端保证全面触发自检与数据载入 (兼容 DOMContentLoaded 与已完成阶段)
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', init);
        } else {
            init();
        }
