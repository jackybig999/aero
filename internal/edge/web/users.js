// AERO Edge Console - 用户页（ADR-0031 第 5 部分）。只调 C13 /admin/v1/users…，与中台调用的是同一批接口。
(() => {
  'use strict';
  const C = window.AeroConsole;
  if (!C) return; // 未登录时 console.js 不导出桥

  const $ = (id) => document.getElementById(id);
  const esc = C.escapeHtml;
  const GB = 1024 * 1024 * 1024;
  const PAGE_SIZE = 50;
  const POLL_MS = 5000; // 与服务端速率采样间隔一致

  const CLASSES = [['default', '默认'], ['ai', 'AI'], ['browser', '浏览器'], ['game', '游戏']];
  const ERR_TEXT = {
    EDGE_USER_NOT_OWNED: '中台账户由中台管理，节点不能修改',
    EDGE_USER_CENTER_MANAGED: '该用户由中台推送维护，请在中台操作',
    EDGE_USER_NOT_FOUND: '用户不存在（可能已被删除）',
    EDGE_USER_EXISTS: '用户名已存在',
    EDGE_PRECONDITION_FAILED: '该用户刚被别处修改过',
    EDGE_BAD_REQUEST: '请求不合法',
    EDGE_SESSION_EXPIRED: '登录已过期，请重新登录',
  };

  // ── 状态 ──────────────────────────────────────────────────────────────
  const st = {
    tile: '', offset: 0, total: 0, items: [], summary: null, defaults: null,
    selected: new Set(), seq: 0, timer: 0, loading: false,
  };
  const dr = { uid: '', user: null, etag: '', busy: false };

  // ── 工具 ──────────────────────────────────────────────────────────────
  async function api(path, opts = {}) {
    const headers = { ...(opts.body ? { 'Content-Type': 'application/json' } : {}), ...(opts.headers || {}) };
    const res = await C.fetch(path, { ...opts, headers });
    const ct = res.headers.get('Content-Type') || '';
    const data = ct.includes('json') ? await res.json().catch(() => null) : null;
    if (!res.ok) {
      const code = data && data.code;
      const err = new Error(ERR_TEXT[code] || (data && data.title) || `请求失败 (${res.status})`);
      err.status = res.status;
      err.code = code;
      throw err;
    }
    return { data, etag: res.headers.get('ETag') || '' };
  }

  function fmtBytes(n) {
    if (!(n > 0)) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n >= 100 || i === 0 ? n.toFixed(0) : n.toFixed(n >= 10 ? 1 : 2)} ${u[i]}`;
  }
  const fmtRate = (n) => `${fmtBytes(n)}/s`;
  const pad = (n) => String(n).padStart(2, '0');
  function dateInput(ts) { const d = new Date(ts * 1000); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; }
  const fmtDate = (ts) => (ts > 0 ? dateInput(ts) : '不限期');
  const fmtDateTime = (ts) => (ts > 0 ? `${dateInput(ts)} ${pad(new Date(ts * 1000).getHours())}:${pad(new Date(ts * 1000).getMinutes())}` : '—');
  function ago(ts) {
    const s = Math.max(0, Math.floor(Date.now() / 1000) - ts);
    if (s < 60) return '刚刚';
    if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
    if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
    return `${Math.floor(s / 86400)} 天前`;
  }
  const daysLeft = (ts) => Math.ceil((ts - Date.now() / 1000) / 86400);
  const pct = (u) => (u.traffic_limit_bytes > 0 && typeof u.traffic_used_bytes === 'number' ? (u.traffic_used_bytes / u.traffic_limit_bytes) * 100 : -1);
  const displayName = (u) => u.username || u.uid;

  // 状态胶囊 + 一句原因（用户行直接写原因，不让人自己读数字）
  function statusInfo(u) {
    const p = pct(u);
    switch (u.status) {
      case 'disabled': return { cls: 'off', label: '已停用', reason: '', rc: '' };
      case 'expired': {
        const ago = u.expire_at > 0 ? -daysLeft(u.expire_at) : 0;
        return { cls: 'err', label: '已到期', reason: u.expire_at > 0 ? (ago >= 1 ? `${ago} 天前到期` : '今天到期') : '', rc: 'bad' };
      }
      case 'quota_exceeded': return { cls: 'err', label: '流量用尽', reason: '本周期流量已用完，连接已被拒绝', rc: 'bad' };
    }
    if (u.expiring_soon) {
      const parts = [];
      const d = st.defaults;
      if (u.expire_at > 0 && (!d || daysLeft(u.expire_at) <= d.expiring_days)) parts.push(`${Math.max(0, daysLeft(u.expire_at))} 天后到期`);
      if (p >= 0 && (!d || p >= d.exhausting_percent)) parts.push(`流量已用 ${p.toFixed(0)}%`);
      return { cls: 'wait', label: '即将耗尽', reason: parts.join('，'), rc: 'warn' };
    }
    return { cls: 'on', label: '正常', reason: '', rc: '' };
  }

  function trafficCell(u) {
    const limit = u.traffic_limit_bytes > 0 ? fmtBytes(u.traffic_limit_bytes) : '不限量';
    if (typeof u.traffic_used_bytes !== 'number') return `<span class="dim">未计量</span> / ${limit}`;
    const p = pct(u);
    const bar = p >= 0 ? `<div class="progress-bar"><div class="progress-fill ${p >= 100 ? 'bad' : p >= (st.defaults ? st.defaults.exhausting_percent : 80) ? 'warn' : ''}" style="width:${Math.min(p, 100).toFixed(1)}%"></div></div>` : '';
    return `${fmtBytes(u.traffic_used_bytes)} / ${limit}${p >= 0 ? ` <span class="dim">(${p.toFixed(0)}%)</span>` : ''}${bar}`;
  }

  function liveCell(u) {
    const online = u.online_sessions > 0;
    const sess = online ? `<span class="status-dot online"></span>${u.online_sessions} 个连接` : '<span class="status-dot"></span><span class="dim">离线</span>';
    const rates = online ? `<div><span class="rate-down">↓ ${fmtRate(u.rate_down_bps)}</span> <span class="rate-up">↑ ${fmtRate(u.rate_up_bps)}</span></div>` : '';
    return `<span class="sess">${sess}</span>${rates}`;
  }
  const lastSeenText = (u) => (u.online_sessions > 0 ? '在线' : u.last_seen > 0 ? ago(u.last_seen) : '<span class="dim">暂无记录</span>');

  // ── 列表 ──────────────────────────────────────────────────────────────
  function buildQuery() {
    const p = new URLSearchParams();
    const q = $('fQ').value.trim();
    if (q) p.set('q', q);
    if ($('fOwner').value) p.set('owner', $('fOwner').value);
    if ($('fStatus').value) p.set('status', $('fStatus').value);
    if (st.tile === 'online') p.set('online', 'true');
    if (st.tile === 'expiring_soon') p.set('expiring_soon', 'true');
    if (st.tile === 'exhausted') p.set('exhausted', 'true');
    if (st.tile === 'disabled') p.set('status', 'disabled');
    const [sort, order] = $('fSort').value.split(':');
    p.set('sort', sort);
    p.set('order', order);
    p.set('limit', String(PAGE_SIZE));
    p.set('offset', String(st.offset));
    return p.toString();
  }

  const TILE_NAMES = { online: '在线', expiring_soon: '即将耗尽', exhausted: '已耗尽（到期或流量用尽）', disabled: '已停用' };

  async function loadList() {
    const seq = ++st.seq;
    try {
      const { data } = await api(`/admin/v1/users?${buildQuery()}`);
      if (seq !== st.seq) return; // 有更新的请求，丢弃过期响应
      st.items = data.items || [];
      st.total = data.total || 0;
      st.summary = data.summary;
      if (st.offset > 0 && st.items.length === 0 && st.total > 0) { // 删除后当前页已空：退回上一页
        st.offset = Math.max(0, st.offset - PAGE_SIZE);
        return loadList();
      }
      renderSummary();
      renderTable();
      syncDrawerLive();
    } catch (e) {
      if (seq !== st.seq) return;
      $('usersBody').innerHTML = `<tr><td colspan="7" class="empty-row">加载失败：${esc(e.message)}</td></tr>`;
    }
  }

  function renderSummary() {
    const s = st.summary;
    if (!s) return;
    $('stTotal').textContent = s.total;
    $('stEnabled').textContent = s.enabled;
    $('stOnline').textContent = s.online;
    $('stSoon').textContent = s.expiring_soon;
    $('stExhausted').textContent = s.exhausted;
    $('stDisabled').textContent = s.disabled;
    const nc = $('navUserCount');
    nc.textContent = s.total;
    nc.classList.toggle('hidden', !s.total);
    document.querySelectorAll('#userStats .stat-tile[data-stat]').forEach((b) => {
      const k = b.dataset.stat;
      b.classList.toggle('on', k === st.tile || (k === 'total' && !st.tile));
    });
    const af = $('activeFilter');
    af.classList.toggle('hidden', !st.tile);
    $('activeFilterText').textContent = st.tile ? `正在筛选：${TILE_NAMES[st.tile]}` : '';
  }

  function renderTable() {
    const body = $('usersBody');
    if (!st.items.length) {
      const filtered = $('fQ').value || $('fOwner').value || $('fStatus').value || st.tile;
      body.innerHTML = `<tr><td colspan="7" class="empty-row">${filtered ? '没有符合条件的用户' : '还没有用户。在上方输入用户名，回车即可创建。'}</td></tr>`;
    } else {
      body.innerHTML = st.items.map((u) => {
        const si = statusInfo(u);
        const sel = st.selected.has(u.uid);
        const tags = (u.owner === 'sub' ? '<span class="tag tag-owner">中台账户</span>' : '')
          + (u.center_managed ? '<span class="tag tag-center">中台管理</span>' : '')
          + (u.token_conflict ? '<span class="tag tag-center">token 冲突</span>' : '');
        return `<tr data-uid="${esc(u.uid)}"${sel ? ' class="sel"' : ''}>
          <td class="col-check"><input type="checkbox" data-sel aria-label="选择"${sel ? ' checked' : ''}${u.owner === 'sub' ? ' disabled title="中台账户不能批量操作"' : ''}></td>
          <td><div class="u-name">${esc(displayName(u))}${tags}</div>${u.username ? `<div class="u-sub">${esc(u.uid)}</div>` : ''}</td>
          <td><span class="pill ${si.cls}">${si.label}</span>${si.reason ? `<span class="reason ${si.rc}">${esc(si.reason)}</span>` : ''}</td>
          <td class="traffic-cell">${trafficCell(u)}</td>
          <td>${fmtDate(u.expire_at)}</td>
          <td>${liveCell(u)}</td>
          <td>${lastSeenText(u)}</td>
        </tr>`;
      }).join('');
    }
    const from = st.total ? st.offset + 1 : 0;
    const to = Math.min(st.offset + PAGE_SIZE, st.total);
    $('pagerInfo').textContent = st.total ? `第 ${from}–${to} 项，共 ${st.total} 项` : '';
    $('pgPrev').disabled = st.offset <= 0;
    $('pgNext').disabled = st.offset + PAGE_SIZE >= st.total;
    updateBatchBar();
  }

  function updateBatchBar() {
    const n = st.selected.size;
    $('batchBar').classList.toggle('hidden', n === 0);
    $('batchCount').textContent = `已选 ${n} 项`;
    const selectable = st.items.filter((u) => u.owner === 'local');
    const all = $('chkAll');
    all.checked = selectable.length > 0 && selectable.every((u) => st.selected.has(u.uid));
    all.indeterminate = !all.checked && selectable.some((u) => st.selected.has(u.uid));
  }

  // ── 对话框 ────────────────────────────────────────────────────────────
  function ask(title, body, okText = '确定', danger = false) {
    const opener = document.activeElement;
    return new Promise((resolve) => {
      $('cfTitle').textContent = title;
      $('cfBody').textContent = body;
      const ok = $('cfOk');
      ok.textContent = okText;
      ok.className = `btn btn-sm ${danger ? 'btn-danger' : 'btn-primary'}`;
      const m = $('confirmModal');
      const done = (v) => {
        m.classList.add('hidden'); ok.onclick = null; $('cfCancel').onclick = null;
        if (opener && opener.focus && document.contains(opener)) opener.focus(); // 关闭后焦点回到触发处
        resolve(v);
      };
      ok.onclick = () => done(true);
      $('cfCancel').onclick = () => done(false);
      m.classList.remove('hidden');
      $('cfCancel').focus();
    });
  }

  // ── 抽屉 ──────────────────────────────────────────────────────────────
  const drawerOpen = () => !$('userDrawer').classList.contains('hidden');

  let drawerOpener = null;
  function closeDrawer() {
    const was = drawerOpen();
    $('userDrawer').classList.add('hidden');
    $('drawerMask').classList.add('hidden');
    dr.uid = ''; dr.user = null;
    if (was && drawerOpener && document.contains(drawerOpener)) drawerOpener.focus();
    drawerOpener = null;
  }

  async function openDrawer(uid) {
    if (!drawerOpen()) drawerOpener = document.activeElement;
    dr.uid = uid;
    $('userDrawer').classList.remove('hidden');
    $('drawerMask').classList.remove('hidden');
    $('drTitle').textContent = '加载中…';
    $('drSub').textContent = uid;
    $('drBody').innerHTML = '';
    $('drClose').focus();
    try {
      const { data, etag } = await api(`/admin/v1/users/${encodeURIComponent(uid)}`);
      if (dr.uid !== uid) return;
      dr.user = data;
      dr.etag = etag;
      renderDrawer();
    } catch (e) {
      if (dr.uid !== uid) return;
      $('drTitle').textContent = '无法读取该用户';
      $('drBody').innerHTML = `<div class="dr-notice">${esc(e.message)}</div>`;
    }
  }

  function kvHtml(u) {
    const si = statusInfo(u);
    const used = typeof u.traffic_used_bytes === 'number' ? fmtBytes(u.traffic_used_bytes) : '未计量';
    const rows = [
      ['状态', `${si.label}${si.reason ? `（${esc(si.reason)}）` : ''}`],
      ['已用流量', `${used} / ${u.traffic_limit_bytes > 0 ? fmtBytes(u.traffic_limit_bytes) : '不限量'}`],
      ['在线连接', u.online_sessions > 0 ? `${u.online_sessions} 个 · <span class="nw">↓${fmtRate(u.rate_down_bps)}</span> <span class="nw">↑${fmtRate(u.rate_up_bps)}</span>` : '离线'],
      ['最近在线', u.online_sessions > 0 ? '在线' : u.last_seen > 0 ? ago(u.last_seen) : '暂无记录'],
      ['到期', fmtDate(u.expire_at)],
      ['流量周期起点', u.period_start > 0 ? fmtDateTime(u.period_start) : ''],
      ['设备上限', u.max_devices ? `${u.max_devices} 台` : ''],
      ['创建时间', u.created_at > 0 ? fmtDateTime(u.created_at) : ''],
    ].filter((r) => r[1] !== ''); // 中台账户没有的字段不显示
    if (u.owner === 'sub' && typeof u.used_elsewhere_bytes === 'number') rows.splice(2, 0, ['其他节点已用', fmtBytes(u.used_elsewhere_bytes)]);
    return rows.map(([k, v]) => `<div>${k}<b>${v}</b></div>`).join('');
  }

  function renderDrawer() {
    const u = dr.user;
    const local = u.owner === 'local';
    const locked = !local || u.center_managed; // 中台拥有的字段：用户名、到期、流量上限
    $('drTitle').textContent = displayName(u);
    $('drSub').textContent = u.uid;
    const notices = [];
    if (!local) notices.push('<div class="dr-notice info">这是中台账户，节点只读：到期、流量、启停都由中台决定。这里可以看用量，也可以踢下线（只断开当前连接，账户状态不变）。</div>');
    if (u.center_managed) notices.push('<div class="dr-notice">此用户由<b>中台推送</b>维护：用户名、到期、流量上限以中台为准（在这里改会被下次推送还原），换订阅码也请在中台操作。启停、设备数、场景等节点自己的设置仍可修改。</div>');
    if (u.token_conflict) notices.push('<div class="dr-notice">此用户的 token 与节点主人 token 是同一串字符（主人优先），所以该用户实际连不上。请换订阅码。</div>');

    let html = notices.join('') + `<div class="dr-kv" id="drKV">${kvHtml(u)}</div>`;

    if (local) {
      const lim = u.traffic_limit_bytes > 0 ? String(+(u.traffic_limit_bytes / GB).toFixed(2)) : '';
      const dis = locked ? ' disabled' : '';
      const cls = new Set(u.classes || []);
      const tiers = ['', 'admin'];
      if (u.tier && !tiers.includes(u.tier)) tiers.push(u.tier);
      html += `
      <div class="dr-group">
        <h4>设置</h4>
        <div class="form-group"><label class="form-label" for="dName">用户名</label><input class="form-input" id="dName" value="${esc(u.username)}" maxlength="64"${dis}></div>
        <label class="switch-row"><input type="checkbox" id="dEnabled"${u.enabled ? ' checked' : ''}><span><b>启用</b><em>关闭后新连接被拒绝，在线连接 5 秒内断开</em></span></label>
        <div class="form-group"><label class="form-label" for="dExpire">到期日（含当天）</label>
          <div class="dr-row"><input class="form-input" type="date" id="dExpire" value="${u.expire_at > 0 ? dateInput(u.expire_at) : ''}"${u.expire_at > 0 ? '' : ' disabled'}${locked ? ' disabled' : ''}>
          <label class="check-row" style="margin:0"><input type="checkbox" id="dNoExpire"${u.expire_at > 0 ? '' : ' checked'}${dis}> 不限期</label></div>
          <div class="dr-row"><button class="btn btn-sm" type="button" data-addday="30"${dis}>+30 天</button><button class="btn btn-sm" type="button" data-addday="90"${dis}>+90 天</button><button class="btn btn-sm" type="button" data-addday="365"${dis}>+365 天</button></div></div>
        <div class="form-grid-2">
          <div class="form-group"><label class="form-label" for="dLimit">流量上限（GB，留空不限）</label><input class="form-input" type="number" id="dLimit" min="0" step="0.1" value="${lim}" placeholder="不限量"${dis}></div>
          <div class="form-group"><label class="form-label" for="dDevices">设备上限（台）</label><input class="form-input" type="number" id="dDevices" min="1" max="64" step="1" value="${u.max_devices || 3}"></div>
        </div>
        <details class="fold"><summary>高级<em>场景白名单、档位</em></summary><div class="fold-body">
          <div class="form-group"><span class="form-label">允许的场景（都不勾 = 不限制）</span><div class="class-grid">${CLASSES.map(([k, n]) => `<label><input type="checkbox" data-class="${k}"${cls.has(k) ? ' checked' : ''}> ${n}</label>`).join('')}</div></div>
          <div class="form-group"><label class="form-label" for="dTier">档位</label><select class="form-select" id="dTier">${tiers.map((t) => `<option value="${esc(t)}"${t === (u.tier || '') ? ' selected' : ''}>${t === '' ? '普通' : t === 'admin' ? 'admin（不受带宽公平分配约束）' : esc(t)}</option>`).join('')}</select></div>
        </div></details>
        <div class="dr-err" id="drErr"></div>
        <div class="dr-save"><button class="btn btn-blue" type="button" id="drSave">保存修改</button><span class="hint">只提交改过的字段</span></div>
      </div>
      <div class="dr-group">
        <h4>订阅链接</h4>
        <div class="sub-link-row"><input class="form-input" id="dSubUrl" readonly value="${esc(u.sub_url || '')}" aria-label="订阅链接"><button class="btn btn-sm" type="button" id="drCopy">复制</button></div>
        <div class="qr-box" id="drQR" title="用客户端扫码导入"></div>
        <span class="hint">订阅链接含订阅码，等同密码，只发给本人。</span>
      </div>`;
    }
    html += `<div class="dr-group"><h4>操作</h4><div class="dr-actions">
      ${local ? '<button class="btn btn-sm" type="button" data-act="reset">重置流量</button>' : ''}
      <button class="btn btn-sm" type="button" data-act="kick">踢下线</button>
      ${local ? `<button class="btn btn-sm" type="button" data-act="rotate"${u.center_managed ? ' disabled title="中台推送来的用户请在中台操作"' : ''}>换订阅码</button>` : ''}
      ${local ? '<button class="btn btn-sm btn-danger" type="button" data-act="delete">删除用户</button>' : ''}
    </div>${local ? '<span class="hint">换订阅码会同时换 token：旧链接立即失效，该用户所有设备需要重新取订阅。</span>' : ''}</div>`;
    $('drBody').innerHTML = html;
    if (local) renderQR(u.sub_url);
  }

  function renderQR(url) {
    const box = $('drQR');
    if (!box) return;
    const svg = window.AeroQR && url ? window.AeroQR.svg(url) : '';
    if (svg) box.innerHTML = svg;
    else box.innerHTML = '<span class="hint" style="padding:6px;display:block">链接过长，无法生成二维码</span>';
  }

  // 列表轮询时只刷新抽屉里的实时数字，不动表单（避免打断编辑）
  function syncDrawerLive() {
    if (!drawerOpen() || !dr.user) return;
    const fresh = st.items.find((x) => x.uid === dr.uid);
    const kv = $('drKV');
    if (fresh && kv) {
      dr.user = { ...dr.user, ...fresh, sub_url: dr.user.sub_url, slug: dr.user.slug };
      kv.innerHTML = kvHtml(dr.user);
    }
  }

  // buildPatch 是纯函数（不碰 DOM，便于测试）：user 是服务端返回的用户，form 是表单当前值，返回只含改过字段的 PATCH 体。
  // center_managed 用户不发中台拥有的字段（用户名、到期、流量上限）；流量上限留空 = 不限量，填了必须 > 0（0 或舍入成 0 字节会变成“不限量”，与管理员意图相反）。
  function buildPatch(u, form) {
    const p = {};
    if (!u.center_managed) {
      const name = String(form.name).trim();
      if (name !== u.username) p.username = name;
      if (form.noExpire) {
        if (u.expire_at !== 0) p.expire_at = 0;
      } else {
        if (!form.expire) throw new Error('请选择到期日，或勾选“不限期”');
        if (u.expire_at === 0 || form.expire !== dateInput(u.expire_at)) {
          const [y, m, d] = form.expire.split('-').map(Number);
          p.expire_at = Math.floor(new Date(y, m - 1, d, 23, 59, 59).getTime() / 1000);
        }
      }
      const limRaw = String(form.limit).trim();
      const limOrig = u.traffic_limit_bytes > 0 ? String(+(u.traffic_limit_bytes / GB).toFixed(2)) : '';
      if (limRaw !== limOrig) {
        if (limRaw === '') {
          p.traffic_limit_bytes = 0;
        } else {
          const gb = Number(limRaw);
          if (!Number.isFinite(gb) || gb <= 0) throw new Error('流量上限须大于 0（想不限量请清空输入框）');
          if (gb > 1e6) throw new Error('流量上限不能超过 1000000 GB（想不限量请清空输入框）');
          p.traffic_limit_bytes = Math.max(1, Math.round(gb * GB));
        }
      }
    }
    if (form.enabled !== u.enabled) p.enabled = form.enabled;
    const dev = Number(form.devices);
    if (dev !== (u.max_devices || 3)) {
      if (!Number.isInteger(dev) || dev < 1 || dev > 64) throw new Error('设备上限须是 1–64 的整数');
      p.max_devices = dev;
    }
    const clsOrig = (u.classes || []).slice().sort().join(',');
    if (form.classes.slice().sort().join(',') !== clsOrig) p.classes = form.classes;
    if (form.tier !== (u.tier || '')) p.tier = form.tier;
    return p;
  }

  function readForm() {
    const u = dr.user;
    return {
      name: u.center_managed ? u.username : $('dName').value,
      noExpire: u.center_managed ? u.expire_at === 0 : $('dNoExpire').checked,
      expire: u.center_managed ? '' : $('dExpire').value,
      limit: u.center_managed ? '' : $('dLimit').value,
      enabled: $('dEnabled').checked,
      devices: $('dDevices').value,
      classes: Array.from(document.querySelectorAll('#drBody [data-class]')).filter((x) => x.checked).map((x) => x.dataset.class),
      tier: $('dTier').value,
    };
  }

  const diffPatch = () => buildPatch(dr.user, readForm());

  async function saveDrawer() {
    if (dr.busy) return;
    $('drErr').textContent = '';
    let patch;
    try { patch = diffPatch(); } catch (e) { $('drErr').textContent = e.message; return; }
    if (!Object.keys(patch).length) { C.showToast('没有修改'); return; }
    if (!dr.etag) { $('drErr').textContent = '缺少版本信息，已重新载入，请再试一次'; openDrawer(dr.uid); return; } // 不发 If-Match: *，那会绕过并发检查
    dr.busy = true;
    $('drSave').disabled = true;
    try {
      await api(`/admin/v1/users/${encodeURIComponent(dr.uid)}`, { method: 'PATCH', headers: { 'If-Match': dr.etag }, body: JSON.stringify(patch) });
      C.showToast('已保存');
      await Promise.all([openDrawer(dr.uid), loadList()]);
    } catch (e) {
      $('drErr').textContent = e.message;
      if (e.status === 412) { C.showToast('该用户刚被别处修改，已重新载入'); openDrawer(dr.uid); }
    } finally {
      dr.busy = false;
      const b = $('drSave');
      if (b) b.disabled = false;
    }
  }

  async function drawerAction(act) {
    const u = dr.user;
    const uid = dr.uid;
    const base = `/admin/v1/users/${encodeURIComponent(uid)}`;
    try {
      if (act === 'reset') {
        if (!(await ask('重置流量', `把「${displayName(u)}」本周期已用流量清零（历史计量记录保留）？`))) return;
        await api(`${base}/reset-traffic`, { method: 'POST' });
        C.showToast('流量已重置');
      } else if (act === 'kick') {
        const { data } = await api(`${base}/kick`, { method: 'POST' });
        C.showToast(data && data.kicked ? `已断开 ${data.kicked} 个连接` : '该用户当前没有在线连接');
      } else if (act === 'rotate') {
        if (!(await ask('换订阅码', `「${displayName(u)}」的旧订阅链接与旧 token 会立即失效，在线连接被断开。\n该用户的所有设备都需要重新获取订阅（客户端会提示重新导入）。\n\n确定要换吗？`, '换订阅码', true))) return;
        await api(`${base}/rotate-link`, { method: 'POST' });
        C.showToast('已换订阅码；请把新链接发给用户');
      } else if (act === 'delete') {
        if (!(await ask('删除用户', `删除「${displayName(u)}」？订阅链接立即失效，在线连接被断开。历史计量记录保留。${u.center_managed ? '\n\n注意：该用户由中台推送维护，中台下次推送会把它重新建出来；要永久移除请在中台删除。' : ''}`, '删除', true))) return;
        await api(base, { method: 'DELETE' });
        C.showToast('用户已删除');
        st.selected.delete(uid);
        closeDrawer();
        await loadList();
        return;
      }
      await Promise.all([openDrawer(uid), loadList()]);
    } catch (e) {
      C.showToast(e.message);
      if (e.status === 404) { closeDrawer(); loadList(); }
    }
  }

  // ── 创建、批量 ────────────────────────────────────────────────────────
  async function loadDefaults() {
    try {
      const { data } = await api('/admin/v1/user-defaults');
      st.defaults = data;
      const d = data;
      $('qcHint').textContent = `缺省：${d.expire_days > 0 ? `${d.expire_days} 天有效` : '不限期'} · ${d.traffic_limit_bytes > 0 ? fmtBytes(d.traffic_limit_bytes) : '不限量'} · ${d.max_devices} 台设备；创建后可在抽屉里调整`;
    } catch (e) {
      $('qcHint').textContent = '';
    }
  }

  async function quickCreate(ev) {
    ev.preventDefault();
    const name = $('qcName').value.trim();
    if (!name) return;
    const btn = $('qcBtn');
    btn.disabled = true;
    try {
      const { data } = await api('/admin/v1/users', { method: 'POST', body: JSON.stringify({ username: name }) });
      $('qcName').value = '';
      C.showToast(`已创建「${data.username}」`);
      await loadList();
      dr.uid = data.uid;
      await openDrawer(data.uid); // 链接与二维码创建后立即展示
    } catch (e) {
      C.showToast(e.message);
    } finally {
      btn.disabled = false;
    }
  }

  const BATCH_NAMES = { enable: '启用', disable: '停用', extend: '延期', 'reset-traffic': '重置流量', delete: '删除' };
  async function runBatch(op) {
    const uids = Array.from(st.selected);
    if (!uids.length) return;
    const body = { op, uids };
    if (op === 'extend') {
      const days = Number($('batchDays').value);
      if (!Number.isInteger(days) || days < 1 || days > 3650) { C.showToast('延期天数须是 1–3650 的整数'); return; }
      body.days = days;
    }
    if (op === 'delete') {
      const offPage = uids.filter((u) => !st.items.some((x) => x.uid === u)).length; // 勾选跨页、跨筛选保留：当前看不见的也会被删
      const managed = st.items.filter((x) => st.selected.has(x.uid) && x.center_managed).length;
      const text = `删除选中的 ${uids.length} 个用户？订阅链接立即失效，在线连接被断开。`
        + (offPage ? `\n\n其中 ${offPage} 个不在当前页（之前翻页或筛选时勾选的）。` : '')
        + (managed ? `\n\n其中 ${managed} 个由中台推送维护，中台下次推送会把它们重新建出来；要永久移除请在中台删除。` : '');
      if (!(await ask('批量删除', text, '删除', true))) return;
    }
    if (op === 'reset-traffic' && !(await ask('批量重置流量', `把选中的 ${uids.length} 个用户本周期已用流量清零？`))) return;
    try {
      const { data } = await api('/admin/v1/users/batch', { method: 'POST', body: JSON.stringify(body) });
      const fails = (data.results || []).filter((r) => !r.ok);
      (data.results || []).filter((r) => r.ok).forEach((r) => st.selected.delete(r.uid));
      const why = {};
      fails.forEach((r) => { const t = r.code === 'EDGE_BAD_REQUEST' && op === 'extend' ? '不限期的用户没有可顺延的到期时间' : (ERR_TEXT[r.code] || r.code); why[t] = (why[t] || 0) + 1; });
      const detail = Object.entries(why).map(([t, n]) => `${n} 项：${t}`).join('；');
      C.showToast(fails.length ? `${BATCH_NAMES[op]}：成功 ${uids.length - fails.length}，失败 ${fails.length}（${detail}）` : `${BATCH_NAMES[op]}完成（${uids.length} 项）`);
      if (drawerOpen() && op === 'delete' && (data.results || []).some((r) => r.ok && r.uid === dr.uid)) closeDrawer();
      await loadList();
    } catch (e) {
      C.showToast(e.message);
    }
  }

  // ── 事件与轮询 ────────────────────────────────────────────────────────
  function debounce(fn, ms) { let t = 0; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
  const reload = (resetPage = true) => { if (resetPage) st.offset = 0; return loadList(); };

  $('quickCreate').addEventListener('submit', quickCreate);
  $('btnUsersRefresh').addEventListener('click', () => loadList());
  $('fQ').addEventListener('input', debounce(() => reload(), 250));
  ['fOwner', 'fStatus', 'fSort'].forEach((id) => $(id).addEventListener('change', () => { if (id === 'fStatus' && st.tile === 'disabled') st.tile = ''; reload(); }));
  $('btnClearFilter').addEventListener('click', () => { st.tile = ''; reload(); });
  $('userStats').addEventListener('click', (ev) => {
    const b = ev.target.closest('.stat-tile[data-stat]');
    if (!b) return;
    const k = b.dataset.stat;
    st.tile = k === 'total' || k === st.tile ? '' : k;
    if (st.tile === 'disabled') $('fStatus').value = '';
    reload();
  });
  $('pgPrev').addEventListener('click', () => { st.offset = Math.max(0, st.offset - PAGE_SIZE); loadList(); });
  $('pgNext').addEventListener('click', () => { st.offset += PAGE_SIZE; loadList(); });

  $('usersBody').addEventListener('click', (ev) => {
    const tr = ev.target.closest('tr[data-uid]');
    if (!tr) return;
    const uid = tr.dataset.uid;
    if (ev.target.closest('input[data-sel]')) {
      if (ev.target.checked) st.selected.add(uid); else st.selected.delete(uid);
      tr.classList.toggle('sel', ev.target.checked);
      updateBatchBar();
      return;
    }
    if (ev.target.closest('.col-check')) return;
    openDrawer(uid);
  });
  $('chkAll').addEventListener('change', (ev) => {
    st.items.filter((u) => u.owner === 'local').forEach((u) => { if (ev.target.checked) st.selected.add(u.uid); else st.selected.delete(u.uid); });
    renderTable();
  });
  $('batchBar').addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-batch]');
    if (b) runBatch(b.dataset.batch);
  });
  $('batchClear').addEventListener('click', () => { st.selected.clear(); renderTable(); });

  $('drClose').addEventListener('click', closeDrawer);
  $('drawerMask').addEventListener('click', closeDrawer);
  // 简单的焦点陷阱：确认框或抽屉打开时 Tab 不跑到背后的页面
  document.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Tab') return;
    const box = !$('confirmModal').classList.contains('hidden') ? $('confirmModal') : drawerOpen() ? $('userDrawer') : null;
    if (!box) return;
    const f = Array.from(box.querySelectorAll('button, input, select, textarea, summary, [tabindex]')).filter((x) => !x.disabled && x.offsetParent !== null);
    if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (!box.contains(document.activeElement)) { ev.preventDefault(); first.focus(); }
    else if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
    else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Escape') return;
    if (!$('confirmModal').classList.contains('hidden')) { $('cfCancel').click(); return; }
    if (drawerOpen()) closeDrawer();
  });
  $('drBody').addEventListener('click', (ev) => {
    const t = ev.target;
    if (t.closest('#drSave')) return saveDrawer();
    if (t.closest('#drCopy')) return C.copyText($('dSubUrl').value);
    const act = t.closest('[data-act]');
    if (act) return drawerAction(act.dataset.act);
    const add = t.closest('[data-addday]');
    if (add) {
      const exp = $('dExpire');
      const base = exp.value && !exp.disabled ? new Date(`${exp.value}T00:00:00`) : new Date();
      if (base < new Date()) base.setTime(Date.now()); // 已过期的从今天算
      base.setDate(base.getDate() + Number(add.dataset.addday));
      $('dNoExpire').checked = false;
      exp.disabled = false;
      exp.value = dateInput(Math.floor(base.getTime() / 1000));
    }
  });
  $('drBody').addEventListener('change', (ev) => {
    if (ev.target.id === 'dNoExpire') {
      const exp = $('dExpire');
      exp.disabled = ev.target.checked;
      if (!ev.target.checked && !exp.value) exp.value = dateInput(Math.floor(Date.now() / 1000) + 30 * 86400);
    }
  });

  document.addEventListener('aero:defaults-changed', loadDefaults); // “节点设置”页改了缺省值：创建框旁的提示与阈值立即更新
  window.AeroUsersLogic = { buildPatch };

  function startPolling() {
    stopPolling();
    st.timer = setInterval(() => { if (!document.hidden) loadList(); }, POLL_MS);
  }
  function stopPolling() { clearInterval(st.timer); st.timer = 0; }

  document.addEventListener('aero:page', (ev) => {
    if (ev.detail === 'users') {
      loadDefaults();
      loadList();
      startPolling();
    } else {
      stopPolling();
      closeDrawer();
    }
  });
  // 侧栏的用户数在任何页面都要有：不在用户页时低频取一次汇总（limit=1）
  async function refreshNavCount() {
    if (C.currentPage() === 'users' || document.hidden) return;
    try {
      const { data } = await api('/admin/v1/users?limit=1');
      const nc = $('navUserCount');
      nc.textContent = data.summary.total;
      nc.classList.toggle('hidden', !data.summary.total);
    } catch (e) { /* 汇总只是装饰，失败不打扰 */ }
  }
  refreshNavCount();
  setInterval(refreshNavCount, 30000);
  if (C.currentPage() === 'users') { loadDefaults(); loadList(); startPolling(); }
})();
