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

  // 2. 公共小工具（toast、复制、转义）
  const el = { toast: document.getElementById('toast') };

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

  function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  // 3. 会话信息：token 里的载荷只用来显示“有效至”（签名由服务端校验，这里不当作凭据判断）
  function sessionExpiry() {
    try {
      const b64 = sessionToken.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
      const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
      const p = JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
      return typeof p.exp === 'number' ? p.exp : 0;
    } catch (e) {
      return 0;
    }
  }
  function logout() {
    localStorage.removeItem(SESSION_KEY);
    window.location.reload();
  }
  function setSessionToken(tok) {
    sessionToken = tok;
    localStorage.setItem(SESSION_KEY, tok);
  }

  // 4. 页面切换（侧栏）与给其他脚本的桥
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
  document.addEventListener('click', (ev) => { // 页面里的“去某页”入口（data-goto）
    const g = ev.target.closest('[data-goto]');
    if (g) showPage(g.dataset.goto, true);
  });
  window.addEventListener('hashchange', () => showPage(location.hash.slice(1), false));

  // 5. 退出
  ['btnLogout', 'btnLogout2'].forEach((id) => {
    const b = document.getElementById(id);
    if (b) b.addEventListener('click', logout);
  });

  window.AeroConsole = {
    fetch, showToast, copyText, escapeHtml, showPage,
    currentPage: () => (pages.find((p) => p.classList.contains('active')) || {}).dataset.page,
    sessionExpiry, setSessionToken, logout, getToken: () => sessionToken,
  };
  showPage(location.hash.slice(1), false);
})();
