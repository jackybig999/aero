// Aero AI System - Pure Vanilla JS User Console (Zero Runtime Dependencies)
(function () {
  'use strict';

  const TOKEN_KEY = 'vpn_user_token';
  const USER_KEY = 'vpn_user_user';
  const API_BASE = '/api/v1';
  const TITLES = { subs: '我的专属订阅', plans: '套餐与订购', orders: '账单记录', account: '账号安全' };
  const ORDER_STATUS = {
    pending: ['待付款', 'tag-amber'], paid: ['已付款', 'tag-green'], failed: ['付款失败', 'tag-red'],
    review: ['人工核对中', 'tag-amber'], refunded: ['已退款', 'tag-muted'],
    partial_refund: ['部分退款', 'tag-amber'], disputed: ['拒付', 'tag-red'],
  };

  let activeTab = 'subs';
  let plans = [];
  let channels = [];

  const $ = (id) => document.getElementById(id);
  const escapeHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const money = (cents, currency) => `${(cents / 100).toFixed(2)} ${currency}`;
  const day = (sec) => new Date(sec * 1000).toLocaleDateString('zh-CN');
  const moment = (sec) => new Date(sec * 1000).toLocaleString('zh-CN', { hour12: false });
  const traffic = (n) => (n < 0 ? '不限流量' : `${+(n / 1024 ** 3).toFixed(1)} GB`);
  const failed = (msg) => `<div style="color:var(--red);padding:14px">${escapeHtml(msg)}</div>`;
  // 付款信息只有 https 链接才做成可点的，其余按纯文字显示。
  const isLink = (s) => /^https:\/\/\S+$/.test(s || '');

  function showToast(msg, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast toast-${type} show`;
    el.textContent = msg;
    document.body.appendChild(el);
    setTimeout(() => {
      el.classList.remove('show');
      setTimeout(() => el.remove(), 300);
    }, 3000);
  }

  // api 返回应答里的 data；失败抛出带说明的错误。
  async function api(path, body) {
    const token = localStorage.getItem(TOKEN_KEY);
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    const options = { headers };
    if (body !== undefined) {
      options.method = 'POST';
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
    const res = await fetch(`${API_BASE}${path}`, options);
    if (res.status === 401 && path !== '/auth/login') {
      logout();
      throw new Error('登录已过期，请重新登录');
    }
    const reply = await res.json().catch(() => ({}));
    if (!res.ok || reply.code !== 0) throw new Error(reply.message || `请求失败 (${res.status})`);
    return reply.data;
  }

  // ---------------------------------------------------------------- 登录状态
  function showAuth(mode = 'login') {
    $('appLayout').style.display = 'none';
    $('authWrap').style.display = 'grid';
    $('loginForm').style.display = mode === 'login' ? 'flex' : 'none';
    $('registerForm').style.display = mode === 'register' ? 'flex' : 'none';
  }

  function showApp(username) {
    $('authWrap').style.display = 'none';
    $('appLayout').style.display = 'flex';
    $('topUserName').textContent = username;
    $('userBadge').textContent = username[0].toUpperCase();
    switchTab(activeTab);
  }

  function startSession(session) {
    localStorage.setItem(TOKEN_KEY, session.token);
    localStorage.setItem(USER_KEY, session.account.username);
    showApp(session.account.username);
  }

  function logout() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    showAuth('login');
  }

  // submit 在表单提交期间禁用按钮，出错弹提示。
  function onSubmit(formId, fn) {
    $(formId).addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = e.target.querySelector('button[type=submit]');
      btn.disabled = true;
      try {
        await fn(e.target);
      } catch (err) {
        showToast(err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    });
  }

  function checkNewPassword(p, again) {
    if (p.length < 8 || !/[a-zA-Z]/.test(p) || !/[0-9]/.test(p)) throw new Error('密码须至少8位，且必须包含字母与数字');
    if (p !== again) throw new Error('两次输入的密码不一致');
  }

  function bindEvents() {
    $('toRegister').addEventListener('click', (e) => { e.preventDefault(); showAuth('register'); });
    $('toLogin').addEventListener('click', (e) => { e.preventDefault(); showAuth('login'); });
    $('btnLogout').addEventListener('click', logout);

    onSubmit('loginForm', async () => {
      startSession(await api('/auth/login', { username: $('loginUser').value.trim(), password: $('loginPass').value }));
      $('loginPass').value = '';
    });
    onSubmit('registerForm', async () => {
      const username = $('regUser').value.trim();
      const password = $('regPass').value;
      if (!/^[a-zA-Z0-9_]{3,32}$/.test(username)) throw new Error('用户名须为3-32位英文字母、数字或下划线');
      checkNewPassword(password, $('regPassConfirm').value);
      startSession(await api('/auth/register', { username, email: $('regEmail').value.trim(), password }));
      showToast('注册成功', 'success');
    });
    onSubmit('passwordForm', async (form) => {
      checkNewPassword($('newPass').value, $('newPassConfirm').value);
      startSession(await api('/auth/password', { old_password: $('oldPass').value, new_password: $('newPass').value }));
      form.reset();
      showToast('密码已修改', 'success');
    });

    document.querySelectorAll('.menu-item').forEach((item) => {
      item.addEventListener('click', () => switchTab(item.getAttribute('data-tab')));
    });
    const sidebar = document.querySelector('.sidebar');
    const collapse = (on) => {
      sidebar.classList.toggle('collapsed', on);
      $('collapseIcon').textContent = on ? '▶' : '◀';
    };
    $('btnToggleSidebar').addEventListener('click', () => {
      const on = !sidebar.classList.contains('collapsed');
      collapse(on);
      localStorage.setItem('user_sidebar_collapsed', on ? '1' : '0');
    });
    collapse(localStorage.getItem('user_sidebar_collapsed') === '1');

    $('subList').addEventListener('click', onSubscriptionAction);
    $('plansList').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-plan]');
      if (b) buy(b);
    });
    $('payChannel').addEventListener('change', syncAutoRenew);
  }

  function switchTab(tab) {
    activeTab = tab;
    document.querySelectorAll('.menu-item').forEach((m) => m.classList.toggle('active', m.getAttribute('data-tab') === tab));
    document.querySelectorAll('.tab-content').forEach((c) => { c.style.display = c.id === `tab-${tab}` ? 'block' : 'none'; });
    $('pageTitle').textContent = TITLES[tab];
    if (tab === 'subs') loadSubscription();
    else if (tab === 'plans') loadPlans();
    else if (tab === 'orders') loadOrders();
  }

  // ---------------------------------------------------------------- 订阅
  async function loadSubscription() {
    try {
      renderSubscription(await api('/user/subscription'));
    } catch (err) {
      $('subList').innerHTML = failed(`获取订阅失败: ${err.message}`);
    }
  }

  function renderSubscription(s) {
    if (!s.paid_until) {
      $('subList').innerHTML = `<div class="card" style="text-align:center;padding:36px 16px">
        <div style="font-weight:700;font-size:16px;margin-bottom:8px">还没有开通套餐</div>
        <button class="btn btn-primary" data-act="shop">去选购套餐</button></div>`;
      return;
    }
    const expired = s.paid_until * 1000 <= Date.now();
    const renew = { active: '自动续费中', past_due: '续费扣款失败，稍后自动重试', cancel_pending: '已停止续费' }[s.auto_renew] || '';
    $('subList').innerHTML = `<div class="card">
      <div class="card-header">
        <span class="card-title">${escapeHtml(s.plan_name || s.plan_code)}</span>
        <span class="tag ${expired ? 'tag-red' : 'tag-green'}">${expired ? '已到期' : '使用中'}</span>
      </div>
      <div style="font-size:13px;line-height:2">
        <div>到期日：${day(s.paid_until)}${renew ? ` · ${escapeHtml(renew)}` : ''}</div>
        <div>流量：${traffic(s.traffic_limit)} · 同时在线设备：${s.max_devices} 台</div>
      </div>
      ${s.url ? `<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <input type="text" id="subUrlText" class="input-text mono" style="flex:1;min-width:240px" readonly value="${escapeHtml(s.url)}" />
          <button class="btn btn-primary" data-act="copy">复制订阅链接</button>
          <a class="btn btn-ghost" href="${escapeHtml(s.url)}.mobileconfig">安装到 iPhone / Mac</a>
          <button class="btn btn-ghost" data-act="reset">重置链接</button></div>
        <p style="font-size:12px;color:var(--muted);margin-top:8px">Windows 在客户端导入这个链接；iPhone / Mac（iOS 17、macOS 14 起）用 Safari 点“安装到 iPhone / Mac”，再到“设置”里安装描述文件。链接等同账号凭据，不要发给别人；怀疑泄露时点“重置链接”。</p>`
      : `<p style="font-size:12px;color:var(--amber);margin-top:10px">${expired ? '续费后订阅链接恢复可用。' : '节点正在分配，请稍后刷新页面。'}</p>`}
      <div style="margin-top:12px;display:flex;gap:8px">
        <button class="btn btn-ghost" data-act="shop">${expired ? '续费' : '续费 / 换套餐'}</button>
        ${s.auto_renew === 'active' || s.auto_renew === 'past_due' ? '<button class="btn btn-ghost" data-act="cancel">取消自动续费</button>' : ''}
      </div>
    </div>`;
  }

  async function onSubscriptionAction(e) {
    const b = e.target.closest('button[data-act]');
    if (!b) return;
    try {
      switch (b.dataset.act) {
        case 'shop':
          return switchTab('plans');
        case 'copy': {
          const input = $('subUrlText');
          input.select();
          await navigator.clipboard.writeText(input.value);
          return showToast('订阅链接已复制', 'success');
        }
        case 'reset':
          if (!window.confirm('重置后旧链接立即失效，所有设备须重新导入。继续？')) return;
          renderSubscription(await api('/user/subscription/reset', {}));
          return showToast('订阅链接已重置', 'success');
        case 'cancel':
          if (!window.confirm('取消自动续费？已付的期限仍可用完。')) return;
          await api('/user/autorenew/cancel', {});
          showToast('已取消自动续费', 'success');
          return loadSubscription();
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  // ---------------------------------------------------------------- 套餐与下单
  async function loadPlans() {
    try {
      [plans, channels] = await Promise.all([api('/plans'), api('/channels')]);
    } catch (err) {
      $('plansList').innerHTML = failed(`套餐加载失败: ${err.message}`);
      return;
    }
    $('payChannel').innerHTML = channels.map((c) => `<option value="${escapeHtml(c.name)}">${escapeHtml(c.name === 'manual' ? '人工转账' : c.name)}</option>`).join('');
    syncAutoRenew();
    const duration = (p) => [p.months ? `${p.months} 个月` : '', p.days ? `${p.days} 天` : ''].filter(Boolean).join(' ');
    $('plansList').innerHTML = !channels.length ? failed('暂未开放付款方式，请联系管理员。') : plans.map((p) => `
      <div class="plan-card">
        <div style="font-weight:700;font-size:16px">${escapeHtml(p.name)}</div>
        <div class="plan-price">${money(p.price_cents, escapeHtml(p.currency))}</div>
        <div style="font-size:12px;color:var(--muted)">有效期 ${duration(p)}</div>
        <div style="font-size:12px;color:var(--muted)">${traffic(p.traffic_limit)} · ${p.max_devices} 台设备</div>
        <button class="btn btn-primary" style="margin-top:10px" data-plan="${escapeHtml(p.code)}">购买</button>
      </div>`).join('') || '<div style="color:var(--muted)">暂无可选套餐</div>';
  }

  function syncAutoRenew() {
    const c = channels.find((x) => x.name === $('payChannel').value);
    $('autoRenewWrap').style.display = c && c.auto_renew ? 'inline' : 'none';
    if (!c || !c.auto_renew) $('autoRenew').checked = false;
  }

  async function buy(button) {
    button.disabled = true;
    try {
      const order = await api('/user/orders', { plan_code: button.dataset.plan, channel: $('payChannel').value, auto_renew: $('autoRenew').checked });
      if (isLink(order.checkout)) {
        window.location.href = order.checkout;
        return;
      }
      showToast('订单已创建，请按付款说明付款', 'success');
      switchTab('orders');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      button.disabled = false;
    }
  }

  // ---------------------------------------------------------------- 账单
  function payment(o) {
    if (o.status !== 'pending') return '—';
    if (o.checkout_expires_at && o.checkout_expires_at * 1000 <= Date.now()) return '已过期，请重新下单';
    if (isLink(o.checkout)) return `<a href="${escapeHtml(o.checkout)}" rel="noopener noreferrer">去付款</a>`;
    return `<span style="white-space:pre-wrap">${escapeHtml(o.checkout || '—')}</span>`;
  }

  async function loadOrders() {
    try {
      const orders = await api('/user/orders');
      $('ordersTbody').innerHTML = orders.map((o) => {
        const [text, cls] = ORDER_STATUS[o.status] || [o.status, 'tag-muted'];
        return `<tr><td class="mono">${escapeHtml(o.order_no)}</td><td>${escapeHtml(o.plan_code)}${o.renewal ? '（续费）' : ''}</td>
          <td>${money(o.amount_cents, escapeHtml(o.currency))}</td><td><span class="tag ${cls}">${escapeHtml(text)}</span></td>
          <td>${moment(o.created_at)}</td><td>${payment(o)}</td></tr>`;
      }).join('') || '<tr><td colspan="6" style="text-align:center;color:var(--muted)">还没有订单</td></tr>';
    } catch (err) {
      $('ordersTbody').innerHTML = `<tr><td colspan="6">${failed(`加载失败: ${err.message}`)}</td></tr>`;
    }
  }

  bindEvents();
  const username = localStorage.getItem(USER_KEY);
  // 旧版本存的是整个登录应答（JSON），其令牌已失效：直接重新登录。
  if (localStorage.getItem(TOKEN_KEY) && username && !username.startsWith('{')) showApp(username);
  else logout();
})();
