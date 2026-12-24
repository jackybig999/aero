// 总览、用户、账本（订单/流水/收款渠道）、套餐四页：账号与账务接口（/api/v1/admin/*，ADR-0035）。
// 依赖 admin.js 里的 $、apiCall、escapeHtml、modalAlert、modalConfirm。

const UNLIMITED = -1;
const GIB = 1024 ** 3;
const PAGE = 200; // 接口单页上限

const money = (cents, currency) => `${(cents / 100).toFixed(2)} ${currency}`;
const day = (sec) => (sec ? new Date(sec * 1000).toLocaleDateString('zh-CN') : '—');
const moment = (sec) => (sec ? new Date(sec * 1000).toLocaleString('zh-CN', { hour12: false }) : '—');
const traffic = (n) => (n === UNLIMITED ? '不限量' : `${+(n / GIB).toFixed(1)} GB`);
const toCents = (text) => Math.round(Number(text) * 100);

const ACCOUNT_STATUS = { active: ['正常', 'tag-green'], disabled: ['已停用', 'tag-amber'], closed: ['已注销', 'tag-muted'] };
const ORDER_STATUS = {
  pending: ['待付款', 'tag-muted'], paid: ['已付款', 'tag-green'], failed: ['付款失败', 'tag-red'],
  review: ['待人工处理', 'tag-amber'], refunded: ['已退款', 'tag-muted'],
  partial_refund: ['部分退款', 'tag-amber'], disputed: ['拒付', 'tag-red'],
};
const RENEW_STATUS = { active: '自动续费中', past_due: '扣款失败重试中', cancel_pending: '取消中' };
const tag = (map, key) => {
  const [text, cls] = map[key] || [key, 'tag-muted'];
  return `<span class="tag ${cls}">${escapeHtml(text)}</span>`;
};
const button = (act, id, text, extra = '') =>
  `<button class="btn btn-sm ${extra}" data-act="${act}" data-id="${escapeHtml(id)}">${text}</button>`;
const emptyRow = (cols, text) => `<tr><td colspan="${cols}" style="text-align:center;padding:16px;color:var(--muted)">${escapeHtml(text)}</td></tr>`;

const post = (path, body) => apiCall(path, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) });
const put = (path, body) => apiCall(path, { method: 'PUT', body: JSON.stringify(body) });

// 取全部分页。
async function fetchAll(path) {
  const out = [];
  for (let offset = 0; ; offset += PAGE) {
    const page = await apiCall(`${path}${path.includes('?') ? '&' : '?'}limit=${PAGE}&offset=${offset}`);
    out.push(...page);
    if (page.length < PAGE) return out;
  }
}

// ------------------------------------------------------------------ 通用表单弹窗
// fields: {name, label, type: text|password|number|select|checkbox|textarea, value, options: [[值, 文字]]}
let formResolve = null;
function openForm(title, fields, note = '') {
  $('formModalTitle').textContent = title;
  $('formModalNote').textContent = note;
  $('formModalFields').innerHTML = fields.map((f) => {
    const id = `ff_${f.name}`;
    let control;
    if (f.type === 'select') {
      control = `<select id="${id}" class="input-text" style="width:100%">${f.options.map(([v, t]) =>
        `<option value="${escapeHtml(v)}" ${String(v) === String(f.value) ? 'selected' : ''}>${escapeHtml(t)}</option>`).join('')}</select>`;
    } else if (f.type === 'textarea') {
      control = `<textarea id="${id}" class="input-text" style="width:100%" rows="4">${escapeHtml(f.value || '')}</textarea>`;
    } else if (f.type === 'checkbox') {
      control = `<input type="checkbox" id="${id}" ${f.value ? 'checked' : ''} />`;
    } else {
      control = `<input type="${f.type || 'text'}" id="${id}" class="input-text" style="width:100%" value="${escapeHtml(String(f.value ?? ''))}" />`;
    }
    return `<div><label style="font-size:11px;color:var(--muted);display:block;margin-bottom:4px" for="${id}">${escapeHtml(f.label)}</label>${control}</div>`;
  }).join('');
  $('formModal').classList.add('active');
  return new Promise((resolve) => {
    formResolve = (ok) => {
      formResolve = null;
      $('formModal').classList.remove('active');
      if (!ok) { $('formModalFields').innerHTML = ''; return resolve(null); }
      const values = {};
      for (const f of fields) {
        const el = $(`ff_${f.name}`);
        values[f.name] = f.type === 'checkbox' ? el.checked : f.type === 'password' ? el.value : el.value.trim();
      }
      $('formModalFields').innerHTML = ''; // 弹窗里可能有密码，取完即清
      resolve(values);
    };
  });
}

// 执行一个写操作，出错弹窗；成功后刷新当前页。
async function act(fn) {
  try {
    const res = await fn();
    if (res && res.auto_renew === 'cancel_pending') await modalAlert('已生效；渠道侧的取消扣款暂未成功，系统会自动重试。');
    await loadCurrentTab();
  } catch (e) {
    await modalAlert(e.message);
  }
}

// 修改自己的用户名：要求当前密码。登录状态保留。
async function changeMyUsername() {
  let note = '新用户名 3–32 位小写字母、数字或下划线，之后用它登录。';
  for (;;) {
    const v = await openForm('修改用户名', [
      { name: 'username', label: '新用户名', type: 'text' },
      { name: 'password', label: '当前密码', type: 'password' },
    ], note);
    if (!v) return;
    try {
      await post('/auth/username', { password: v.password, username: v.username });
    } catch (e) {
      if (!localStorage.getItem(TOKEN_KEY)) return; // 会话已失效，界面已回到登录页
      if (/password is wrong/.test(e.message)) note = '当前密码不对。';
      else if (/conflict|exists|taken/i.test(e.message)) note = '这个用户名已被占用。';
      else if (/username/.test(e.message)) note = '用户名须是 3–32 位小写字母、数字或下划线。';
      else note = e.message;
      continue;
    }
    await fetchCurrentUserFromDb();
    await modalAlert('用户名已修改。');
    await loadCurrentTab();
    return;
  }
}

// 修改自己的登录密码：要求当前密码，新密码输两次。改完全部登录失效，回到登录页。
async function changeMyPassword() {
  let note = '新密码至少 8 位，含字母和数字。改完需要用新密码重新登录。';
  for (;;) {
    const v = await openForm('修改密码', [
      { name: 'old', label: '当前密码', type: 'password' },
      { name: 'next', label: '新密码', type: 'password' },
      { name: 'again', label: '再输入一次新密码', type: 'password' },
    ], note);
    if (!v) return;
    if (v.next !== v.again) { note = '两次输入的新密码不一致。'; continue; }
    try {
      await post('/auth/password', { old_password: v.old, new_password: v.next });
    } catch (e) {
      if (!localStorage.getItem(TOKEN_KEY)) return; // 会话已失效，界面已回到登录页
      if (/old password/.test(e.message)) note = '当前密码不对。';
      else if (/password/.test(e.message)) note = '新密码不符合要求：至少 8 位，含字母和数字。';
      else note = e.message;
      continue;
    }
    await modalAlert('密码已修改，请用新密码重新登录。');
    $('btnLogout').click();
    return;
  }
}

// ------------------------------------------------------------------ 总览
async function loadDashboard() {
  try {
    const [hosts, accounts, books, review] = await Promise.all([
      apiCall('/vps/'), fetchAll('/admin/accounts'), apiCall(`/admin/ledger?limit=${PAGE}`), fetchAll('/admin/orders?status=review'),
    ]);
    const list = hosts.results || hosts.items || hosts || [];
    $('kpiActiveNodes').textContent = `${list.filter((h) => h.status === 'online').length}/${list.length}`;
    $('kpiUserCount').textContent = `${accounts.filter((a) => a.status !== 'closed').length}人`;
    $('kpiReview').textContent = `${review.length} 单`;
    const midnight = new Date().setHours(0, 0, 0, 0) / 1000;
    const today = books.entries.filter((e) => e.at >= midnight);
    const sum = (kind) => {
      const byCurrency = {};
      for (const e of today.filter((x) => x.kind === kind)) byCurrency[e.currency] = (byCurrency[e.currency] || 0) + e.amount_cents;
      return Object.entries(byCurrency).map(([c, v]) => money(v, c)).join(' + ') || '0.00';
    };
    $('kpiIncome').textContent = sum('income');
    $('dashLedgerIn').textContent = sum('income');
    $('dashLedgerOut').textContent = sum('refund');
    // 流水按时间倒序，最多取一页：当天超过一页时笔数只是下限。
    $('dashLedgerCount').textContent = `${today.length}${today.length === PAGE ? '+' : ''} 笔`;
  } catch (e) {
    console.error('dashboard:', e);
  }
}

// ------------------------------------------------------------------ 用户
let accountRows = [];

async function loadUsers() {
  const body = $('usersTableBody');
  try {
    accountRows = await fetchAll('/admin/accounts');
  } catch (e) {
    body.innerHTML = emptyRow(8, `加载失败：${e.message}`);
    return;
  }
  renderUsers();
}

function renderUsers() {
  const q = $('userSearch').value.trim().toLowerCase();
  const rows = accountRows.filter((a) => !q || [a.username, a.email, a.phone].join(' ').toLowerCase().includes(q));
  $('usersTableBody').innerHTML = rows.map((a) => `<tr>
    <td>${escapeHtml(a.username || '（已注销）')}${a.admin ? ' <span class="tag tag-blue">管理员</span>' : ''}</td>
    <td>${escapeHtml(a.email || '—')}</td>
    <td>${escapeHtml(a.phone || '—')}</td>
    <td>${escapeHtml(a.plan_code || '—')}<div style="font-size:10px;color:var(--muted)">${escapeHtml(RENEW_STATUS[a.auto_renew] || '')}</div></td>
    <td>${day(a.paid_until)}</td>
    <td>${a.paid_until ? `${traffic(a.traffic_limit)} · ${a.max_devices} 台` : '—'}</td>
    <td>${tag(ACCOUNT_STATUS, a.status)}</td>
    <td>${a.status === 'closed' ? '' : button('detail', a.uid, '管理', 'btn-blue')}</td>
  </tr>`).join('') || emptyRow(8, '没有账号');
}

async function showAccount(uid) {
  let d, nodes;
  try {
    [d, nodes] = await Promise.all([apiCall(`/admin/accounts/${uid}`), apiCall('/admin/nodes')]);
  } catch (e) {
    return modalAlert(e.message);
  }
  const a = d.account;
  const nodeName = (id) => (nodes.find((n) => n.id === id) || {}).domain || (id ? `节点 ${id}` : '未分配');
  $('accountModalTitle').textContent = `账号 ${a.username}`;
  $('accountModalBody').innerHTML = `
    <div>订阅链接：<span class="mono" style="word-break:break-all">${escapeHtml(d.url || '无（没有可用套餐或还没分到节点）')}</span></div>
    <div>主节点：${escapeHtml(nodeName(d.primary))} · 备用：${escapeHtml((d.standby || []).map(nodeName).join('、') || '无')}</div>
    <table class="data-table" style="margin-top:8px"><thead><tr><th>订单</th><th>套餐</th><th>金额</th><th>状态</th><th>时间</th></tr></thead>
      <tbody>${d.orders.map((o) => `<tr><td class="mono">${escapeHtml(o.order_no)}</td><td>${escapeHtml(o.plan_code)}</td>
        <td>${money(o.amount_cents, o.currency)}</td><td>${tag(ORDER_STATUS, o.status)}</td><td>${moment(o.created_at)}</td></tr>`).join('') || emptyRow(5, '没有订单')}</tbody></table>`;
  // 管理员账号不能停用或注销（账务层拒绝），不给按钮。
  $('accountModalActions').innerHTML = [
    button('grant', uid, '赠送套餐', 'btn-blue'),
    button('nodes', uid, '换节点'),
    button('reset-link', uid, '重置订阅链接'),
    button('password', uid, '改密码'),
    a.auto_renew ? button('cancel-renew', uid, '取消自动续费') : '',
    a.auto_renew === 'cancel_pending' ? button('force-canceled', uid, '确认已在渠道侧终止') : '',
    a.admin ? '' : button(a.status === 'disabled' ? 'enable' : 'disable', uid, a.status === 'disabled' ? '恢复' : '停用'),
    a.admin ? '' : button('close', uid, '注销', 'btn-danger'),
  ].join(' ');
  $('accountModal').classList.add('active');
}

const accountActions = {
  async grant(uid) {
    // 内置的管理员套餐（10 年不限量、0 元，送出去收不回）不在可赠送之列
    const plans = (await apiCall('/admin/plans')).filter((p) => p.code !== 'admin');
    if (!plans.length) return modalAlert('还没有套餐');
    const v = await openForm('赠送套餐', [{ name: 'plan', label: '套餐', type: 'select', options: plans.map((p) => [p.code, p.name]) }]);
    if (v) await act(() => post(`/admin/accounts/${uid}/grant`, { plan_code: v.plan }));
  },
  async nodes(uid) {
    const [d, nodes] = await Promise.all([apiCall(`/admin/accounts/${uid}`), apiCall('/admin/nodes')]);
    if (!nodes.length) return modalAlert('没有可分配的节点（节点须已安装、用域名访问并配置了账户下发）');
    const options = nodes.map((n) => [n.id, n.domain]);
    const v = await openForm('换节点', [
      { name: 'primary', label: '主节点', type: 'select', options, value: d.primary },
      { name: 'standby', label: '备用节点（不选由系统分配）', type: 'select', options: [[0, '系统分配'], ...options], value: (d.standby || [])[0] || 0 },
    ], '换节点后，该账号在新节点上的已用流量从 0 计量。');
    if (!v) return;
    const standby = Number(v.standby);
    await act(() => put(`/admin/accounts/${uid}/nodes`, { primary: Number(v.primary), standby: standby ? [standby] : [] }));
  },
  async 'reset-link'(uid) {
    if (!await modalConfirm('重置后旧订阅链接立即失效，用户须重新导入。继续？')) return;
    await act(() => post(`/admin/accounts/${uid}/reset-link`));
  },
  async password(uid) {
    const v = await openForm('改密码', [{ name: 'password', label: '新密码（至少 8 位，含字母和数字）', type: 'password' }],
      '改密码后该账号的所有登录立即失效。');
    if (v) await act(() => post(`/admin/accounts/${uid}/password`, { password: v.password }));
  },
  async 'cancel-renew'(uid) {
    if (await modalConfirm('取消该账号的自动续费？')) await act(() => post(`/admin/accounts/${uid}/cancel-autorenew`));
  },
  async 'force-canceled'(uid) {
    if (await modalConfirm('确认渠道侧已经终止扣款授权？本地将直接记为已取消。')) await act(() => post(`/admin/accounts/${uid}/force-canceled`));
  },
  async disable(uid) {
    if (await modalConfirm('停用后节点立即断开该账号，并取消自动续费。继续？')) await act(() => post(`/admin/accounts/${uid}/disabled`, { disabled: true }));
  },
  async enable(uid) {
    await act(() => post(`/admin/accounts/${uid}/disabled`, { disabled: false }));
  },
  async close(uid) {
    if (await modalConfirm('注销不可恢复：账号资料清除，订阅失效。继续？')) await act(() => post(`/admin/accounts/${uid}/close`));
  },
};

async function addUser() {
  const v = await openForm('新增用户', [
    { name: 'username', label: '用户名（3-32 位小写字母、数字、下划线）' },
    { name: 'email', label: '邮箱' },
    { name: 'password', label: '初始密码（至少 8 位，含字母和数字）', type: 'password' },
  ]);
  if (v) await act(async () => { await post('/auth/register', v); });
}

// ------------------------------------------------------------------ 账本：订单、流水、收款渠道
let orderRows = [];
let channelRows = [];

async function loadLedger() {
  try {
    const status = $('orderStatus').value;
    const [orders, books, channels, accounts] = await Promise.all([
      apiCall(`/admin/orders?limit=${PAGE}${status ? `&status=${status}` : ''}`), apiCall(`/admin/ledger?limit=${PAGE}`),
      apiCall('/admin/channels'), fetchAll('/admin/accounts'),
    ]);
    orderRows = orders;
    channelRows = channels;
    const names = Object.fromEntries(accounts.map((a) => [a.uid, a.username || '（已注销）']));
    renderOrders(names);
    renderChannels();
    $('ledgerTableBody').innerHTML = books.entries.map((e) => `<tr>
      <td>${moment(e.at)}</td><td>${escapeHtml(e.kind)}</td><td>${money(e.amount_cents, e.currency)}</td><td>${escapeHtml(e.channel || '—')}</td>
      <td class="mono">${escapeHtml(e.order_no || '—')}</td><td class="mono">${escapeHtml(e.ref || '—')}</td><td>${escapeHtml(e.operator || '—')}</td>
    </tr>`).join('') || emptyRow(7, '暂无流水');
    $('ledgerSummary').textContent = books.summary.map((s) => `${s.kind} ${money(s.amount_cents, s.currency)}（${s.count} 笔）`).join(' · ');
  } catch (e) {
    $('ordersTableBody').innerHTML = emptyRow(7, `加载失败：${e.message}`);
  }
}

function renderOrders(names) {
  $('ordersTableBody').innerHTML = orderRows.map((o) => {
    const actions = [];
    if (o.channel === 'manual' && (o.status === 'pending' || o.status === 'failed')) actions.push(button('confirm', o.order_no, '确认收款', 'btn-blue'));
    if (o.status === 'review') actions.push(button('approve', o.order_no, '通过', 'btn-blue'));
    if (o.amount_cents > 0 && ['paid', 'partial_refund', 'review'].includes(o.status)) {
      actions.push(o.channel === 'manual' ? button('record-refund', o.order_no, '登记退款') : button('refund', o.order_no, '原路退款'),
        o.channel === 'manual' ? '' : button('record-refund', o.order_no, '登记退款'));
    }
    return `<tr><td class="mono">${escapeHtml(o.order_no)}</td><td>${escapeHtml(names[o.uid] || o.uid)}</td>
      <td>${escapeHtml(o.plan_code)}${o.renewal ? '（续费）' : ''}</td><td>${money(o.amount_cents, o.currency)}${o.refunded_cents ? `<div style="font-size:10px;color:var(--muted)">已退 ${money(o.refunded_cents, o.currency)}</div>` : ''}</td>
      <td>${escapeHtml(o.channel)}</td><td>${tag(ORDER_STATUS, o.status)}<div style="font-size:10px;color:var(--muted)">${moment(o.created_at)}</div></td>
      <td>${actions.join(' ')}</td></tr>`;
  }).join('') || emptyRow(7, '没有订单');
}

function renderChannels() {
  $('channelsTableBody').innerHTML = channelRows.map((c) => `<tr>
    <td>${escapeHtml(c.name)}</td><td><span class="tag ${c.enabled ? 'tag-green' : 'tag-muted'}">${c.enabled ? '启用' : '停用'}</span></td>
    <td>${c.auto_renew ? '支持' : '不支持'}</td><td style="white-space:pre-wrap">${escapeHtml(c.instructions || '—')}</td>
    <td>${button('channel', c.name, '设置')}</td></tr>`).join('') || emptyRow(5, '没有收款渠道');
}

const orderActions = {
  async confirm(no) {
    const o = orderRows.find((x) => x.order_no === no);
    const v = await openForm('确认收款', [
      { name: 'ref', label: '外部流水号（转账单号等，不可重复）' },
      { name: 'amount', label: `实收金额（${o.currency}）`, type: 'number', value: (o.amount_cents / 100).toFixed(2) },
    ], '金额与订单不一致时转为待人工处理，不开通。');
    if (v) await act(() => post(`/admin/orders/${no}/confirm`, { external_ref: v.ref, amount_cents: toCents(v.amount), currency: o.currency }));
  },
  async approve(no) {
    if (await modalConfirm('确认通过这笔订单并开通套餐？')) await act(() => post(`/admin/orders/${no}/approve`));
  },
  async refund(no) {
    const o = orderRows.find((x) => x.order_no === no);
    const v = await openForm('原路退款', [{ name: 'amount', label: `退款金额（${o.currency}）`, type: 'number', value: ((o.amount_cents - o.refunded_cents) / 100).toFixed(2) }],
      '款项经渠道退回付款人。');
    if (v) await act(() => post(`/admin/orders/${no}/refund`, { refunded_before: o.refunded_cents, amount_cents: toCents(v.amount) }));
  },
  async 'record-refund'(no) {
    const o = orderRows.find((x) => x.order_no === no);
    const v = await openForm('登记退款', [
      { name: 'ref', label: '外部流水号（不可重复）' },
      // 待处理单的实收可能不等于标价：不预填，按实际退款额填（账本只追加，填错改不回）
      { name: 'amount', label: `已退金额（${o.currency}）`, type: 'number', value: o.status === 'review' ? '' : ((o.amount_cents - o.refunded_cents) / 100).toFixed(2) },
    ], '只记账并按比例缩短套餐，不会转钱：请先在渠道或银行完成退款。');
    if (v) await act(() => post(`/admin/orders/${no}/record-refund`, { external_ref: v.ref, amount_cents: toCents(v.amount) }));
  },
  async channel(name) {
    const c = channelRows.find((x) => x.name === name);
    const fields = [{ name: 'enabled', label: '启用（停用只挡新订单）', type: 'checkbox', value: c.enabled }];
    if (name === 'manual') fields.push({ name: 'instructions', label: '付款说明（下单后给用户看）', type: 'textarea', value: c.instructions });
    const v = await openForm(`渠道 ${name}`, fields);
    if (!v) return;
    const body = { enabled: v.enabled };
    if (name === 'manual') body.config = { instructions: v.instructions };
    await act(() => put(`/admin/channels/${name}`, body));
  },
};

// ------------------------------------------------------------------ 套餐
let planRows = [];

async function loadSubs() {
  const body = $('plansTableBody');
  try {
    planRows = await apiCall('/admin/plans');
  } catch (e) {
    body.innerHTML = emptyRow(8, `加载失败：${e.message}`);
    return;
  }
  body.innerHTML = planRows.map((p) => `<tr>
    <td class="mono">${escapeHtml(p.code)}</td><td>${escapeHtml(p.name)}</td>
    <td>${[p.months ? `${p.months} 个月` : '', p.days ? `${p.days} 天` : ''].filter(Boolean).join(' ')}</td>
    <td>${traffic(p.traffic_limit)}</td><td>${p.max_devices}</td><td>${money(p.price_cents, p.currency)}</td>
    <td><span class="tag ${p.on_sale ? 'tag-green' : 'tag-muted'}">${p.on_sale ? '上架' : '下架'}</span></td>
    <td>${button('edit', p.code, '编辑')} ${button('toggle', p.code, p.on_sale ? '下架' : '上架')}</td>
  </tr>`).join('') || emptyRow(8, '还没有套餐');
}

// 套餐整行覆盖；code 在路径里，请求体里的 code 被忽略。
const savePlan = (p) => put(`/admin/plans/${encodeURIComponent(p.code)}`, p);

async function editPlan(plan) {
  const p = plan || { code: '', name: '', months: 1, days: 0, traffic_limit: UNLIMITED, max_devices: 3, price_cents: 0, currency: 'USD', on_sale: true, sort: 0 };
  const v = await openForm(plan ? '编辑套餐' : '新增套餐', [
    ...(plan ? [] : [{ name: 'code', label: '套餐代号（小写字母数字，建好后不可改）' }]),
    { name: 'name', label: '名称', value: p.name },
    { name: 'months', label: '月数', type: 'number', value: p.months },
    { name: 'days', label: '天数（与月数相加）', type: 'number', value: p.days },
    { name: 'gb', label: '流量（GB，0 = 不限量）', type: 'number', value: p.traffic_limit === UNLIMITED ? 0 : p.traffic_limit / GIB },
    { name: 'max_devices', label: '同时在线设备数', type: 'number', value: p.max_devices },
    { name: 'price', label: '价格', type: 'number', value: (p.price_cents / 100).toFixed(2) },
    { name: 'currency', label: '币种（三个大写字母）', value: p.currency },
    { name: 'sort', label: '排序（小的在前）', type: 'number', value: p.sort },
    { name: 'on_sale', label: '上架', type: 'checkbox', value: p.on_sale },
  ], plan ? '改价与下架不影响已有的自动续费。' : '');
  if (!v) return;
  const gb = Number(v.gb);
  await act(() => savePlan({
    code: plan ? plan.code : v.code, name: v.name, months: Number(v.months), days: Number(v.days),
    traffic_limit: gb === 0 ? UNLIMITED : Math.round(gb * GIB), max_devices: Number(v.max_devices),
    price_cents: toCents(v.price), currency: v.currency, on_sale: v.on_sale, sort: Number(v.sort),
  }));
}

const planActions = {
  edit: (code) => editPlan(planRows.find((p) => p.code === code)),
  toggle: (code) => {
    const p = planRows.find((x) => x.code === code);
    return act(() => savePlan({ ...p, on_sale: !p.on_sale }));
  },
};

// ------------------------------------------------------------------ 事件
window.addEventListener('DOMContentLoaded', () => {
  const delegate = (id, actions) => $(id).addEventListener('click', (e) => {
    const b = e.target.closest('button[data-act]');
    if (!b || !actions[b.dataset.act]) return;
    Promise.resolve(actions[b.dataset.act](b.dataset.id)).catch((err) => modalAlert(err.message));
  });
  delegate('usersTableBody', { detail: showAccount });
  delegate('accountModalActions', Object.fromEntries(Object.entries(accountActions).map(([name, fn]) => [name, async (uid) => {
    $('accountModal').classList.remove('active');
    await fn(uid);
  }])));
  delegate('ordersTableBody', orderActions);
  delegate('channelsTableBody', orderActions);
  delegate('plansTableBody', planActions);

  $('btnMyUsername').addEventListener('click', changeMyUsername);
  $('btnMyPassword').addEventListener('click', changeMyPassword);
  $('userSearch').addEventListener('input', renderUsers);
  $('btnAddUser').addEventListener('click', addUser);
  $('btnRefreshUsers').addEventListener('click', loadUsers);
  $('orderStatus').addEventListener('change', loadLedger);
  $('btnRefreshLedger').addEventListener('click', loadLedger);
  $('btnAddPlan').addEventListener('click', () => editPlan(null));
  $('btnRefreshPlans').addEventListener('click', loadSubs);
  $('btnCloseAccountModal').addEventListener('click', () => $('accountModal').classList.remove('active'));
  $('btnFormOk').addEventListener('click', () => formResolve && formResolve(true));
  $('btnFormCancel').addEventListener('click', () => formResolve && formResolve(false));
});
