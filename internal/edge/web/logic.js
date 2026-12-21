// AERO Edge Console - 纯逻辑（不碰 DOM，便于测试）：总览的“需要注意”、新用户缺省值表单、游戏名单文本统计、格式化。
(() => {
  'use strict';
  const GB = 1024 * 1024 * 1024;
  const DAY = 86400;
  const MAX_LIMIT_GB = 1e6; // 1 PB：再大没有意义，也避免 1e300 之类算出 Infinity

  function fmtBytes(n) {
    if (!(n > 0)) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n >= 100 || i === 0 ? n.toFixed(0) : n.toFixed(n >= 10 ? 1 : 2)} ${u[i]}`;
  }
  const fmtRate = (n) => `${fmtBytes(n)}/s`;
  function fmtDuration(sec) {
    sec = Math.max(0, Math.floor(sec));
    const d = Math.floor(sec / DAY), h = Math.floor((sec % DAY) / 3600), m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d} 天 ${h} 小时`;
    if (h > 0) return `${h} 小时 ${m} 分`;
    return `${m} 分`;
  }

  // 总览“需要注意”：每条 {level: bad|warn|info, text, goto?}；没有问题返回空数组。
  // ctx: {status, node, purity, geodata, usersSummary, now(Unix 秒)}，缺哪块就跳过哪块（还没取到不报警）。
  function collectAlerts(ctx) {
    const out = [];
    const { status, node, purity, geodata, usersSummary, now } = ctx;
    if (status) {
      if (status.ready === false) out.push({ level: 'bad', text: '节点尚未就绪（还在启动或证书未加载），暂时不能服务用户' });
      const c = status.cert;
      if (c && c.not_after > 0) {
        if (c.days_left <= 3) out.push({ level: 'bad', text: `TLS 证书只剩 ${Math.max(0, c.days_left)} 天${c.days_left < 0 ? '（已过期）' : ''}，请尽快续期并在“节点设置”重新加载`, goto: 'settings' });
        else if (c.days_left <= 14) out.push({ level: 'warn', text: `TLS 证书 ${c.days_left} 天后到期，确认自动续期正常`, goto: 'settings' });
      } else if (c && !c.not_after) {
        out.push({ level: 'bad', text: '没有可用的 TLS 证书', goto: 'settings' });
      }
      const e = status.egress;
      if (e && e.config_error) out.push({ level: 'warn', text: `出站配置文件 egress.json 无效，节点沿用上一份可用配置：${e.config_error}`, goto: 'egress' });
      if (e && !e.healthy) {
        out.push({ level: 'bad', text: `出站已降级：默认出站“${e.final}”不通（${e.last_error || '未知原因'}），新连接正在用这台 VPS 自己的 IP 直连${e.degraded_since > 0 ? `，已持续 ${fmtDuration(now - e.degraded_since)}` : ''}；请检查 WARP 客户端`, goto: 'egress' });
      }
      const w = status.warp;
      if (!e && w && w.enabled && !w.available) out.push({ level: 'bad', text: 'WARP 接管已开启，但本机没有可用的 WARP 代理，走 WARP 的流量会不通', goto: 'egress' });
      const h = status.host;
      if (h) {
        if (h.disk_total > 0 && h.disk_used / h.disk_total >= 0.9) out.push({ level: 'bad', text: `磁盘已用 ${(h.disk_used / h.disk_total * 100).toFixed(0)}%，数据库与日志可能写不进去` });
        if (h.mem_total > 0 && h.mem_used / h.mem_total >= 0.92) out.push({ level: 'warn', text: `内存已用 ${(h.mem_used / h.mem_total * 100).toFixed(0)}%` });
      }
      if (status.feed_enabled) {
        if (status.feed_last_ok > 0 && now - status.feed_last_ok > 600) {
          out.push({ level: 'warn', text: `中台账户同步已 ${fmtDuration(now - status.feed_last_ok)}没有成功，中台账户的变更暂时不会生效` });
        } else if (status.feed_last_ok === 0 && status.uptime_sec > 180) { // 刚启动时第一次拉取还没来得及完成，不报
          out.push({ level: 'warn', text: '中台账户同步从启动以来一直没有成功过，请检查 feed_url 与 feed_key 是否配对（中台账户的变更不会生效）', goto: 'settings' });
        }
      }
    }
    if (geodata) {
      if (geodata.last_updated === 0) out.push({ level: 'warn', text: '直连名单还没有同步成功过', goto: 'rules' });
      else if (now - geodata.last_updated > 7 * DAY) out.push({ level: 'warn', text: `直连名单已 ${Math.floor((now - geodata.last_updated) / DAY)} 天没有更新`, goto: 'rules' });
    }
    if (purity && purity.results && !purity.results.probe_error && purity.checked_at > 0) {
      const r = purity.results;
      if (r.score < 60) out.push({ level: 'warn', text: `出口 IP 纯净度只有 ${r.score} 分，部分服务可能受限`, goto: 'egress' });
    }
    if (usersSummary) {
      if (usersSummary.expiring_soon > 0) out.push({ level: 'warn', text: `${usersSummary.expiring_soon} 位用户即将到期或流量快用完`, goto: 'users' });
      if (usersSummary.exhausted > 0) out.push({ level: 'info', text: `${usersSummary.exhausted} 位用户已到期或流量用尽（连接被拒绝）`, goto: 'users' });
    }
    const rank = { bad: 0, warn: 1, info: 2 };
    return out.sort((a, b) => rank[a.level] - rank[b.level]);
  }

  // 新用户缺省值表单 → UserDefaults（C13 PUT /admin/v1/user-defaults 五项必须全给）；非法抛 Error。
  function parseDefaultsForm(f) {
    const int = (v, name, lo, hi) => {
      const raw = String(v).trim();
      const n = Number(raw);
      if (!/^-?\d+$/.test(raw) || !Number.isInteger(n) || n < lo || n > hi) throw new Error(`${name}须是 ${lo}–${hi} 的整数`);
      return n;
    };
    const limRaw = String(f.limit).trim();
    let limit = 0;
    if (limRaw !== '') { // 留空才是不限量；0 或舍入成 0 字节会变成“不限量”，与意图相反
      const gb = Number(limRaw);
      if (!Number.isFinite(gb) || gb <= 0) throw new Error('流量上限须大于 0（想不限量请留空）');
      if (gb > MAX_LIMIT_GB) throw new Error(`流量上限不能超过 ${MAX_LIMIT_GB} GB（想不限量请留空）`);
      limit = Math.max(1, Math.round(gb * GB));
    }
    return {
      expire_days: int(f.expireDays, '有效期天数', 0, 3650),
      traffic_limit_bytes: limit,
      max_devices: int(f.devices, '设备上限', 1, 64),
      expiring_days: int(f.soonDays, '“即将耗尽”的天数', 1, 365),
      exhausting_percent: int(f.percent, '“即将耗尽”的百分比', 50, 99),
    };
  }
  const defaultsToForm = (d) => ({
    expireDays: String(d.expire_days), limit: d.traffic_limit_bytes > 0 ? String(+(d.traffic_limit_bytes / GB).toFixed(2)) : '',
    devices: String(d.max_devices), soonDays: String(d.expiring_days), percent: String(d.exhausting_percent),
  });

  // 游戏名单原文的本地统计（提示用；有效与否以服务端为准）。
  const GAME_MAX_BYTES = 256 * 1024;
  function gameTextStats(text) {
    const bytes = new TextEncoder().encode(text).length;
    const parts = text.split('\n');
    if (parts[parts.length - 1] === '') parts.pop(); // 末尾换行不算多一行
    let rules = 0;
    for (const line of parts) {
      const t = line.trim(); // \r\n 的 \r 在这里被去掉
      if (t !== '' && !t.startsWith('#')) rules++;
    }
    return { bytes, lines: parts.length, candidates: rules, overLimit: bytes > GAME_MAX_BYTES, maxBytes: GAME_MAX_BYTES };
  }

  window.AeroLogic = { MAX_LIMIT_GB, fmtBytes, fmtRate, fmtDuration, collectAlerts, parseDefaultsForm, defaultsToForm, gameTextStats };
})();
