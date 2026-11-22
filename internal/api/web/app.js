let state = {
  overview: null,
  servers: [],
  pollTimer: null,
};

const host = window.location.hostname || '127.0.0.1';

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  if (res.status === 401) {
    showLogin();
    throw new Error('需要登录');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add('hidden'), 2800);
}

function showLogin() {
  document.getElementById('loginOverlay').classList.remove('hidden');
}

function hideLogin() {
  document.getElementById('loginOverlay').classList.add('hidden');
}

async function initAuth() {
  const st = await fetch('/api/auth/status').then(r => r.json());
  if (st.auth_required) {
    document.getElementById('btnLogout').classList.remove('hidden');
    if (!st.authenticated) {
      showLogin();
      return false;
    }
  }
  hideLogin();
  return true;
}

document.getElementById('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('loginError');
  errEl.classList.add('hidden');
  try {
    const pw = document.getElementById('loginPassword').value;
    await api('/api/login', { method: 'POST', body: JSON.stringify({ password: pw }) });
    hideLogin();
    await loadAll();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
});

document.getElementById('btnLogout').addEventListener('click', async () => {
  await fetch('/api/logout', { method: 'POST' });
  showLogin();
});

// Tabs
document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    const id = btn.dataset.tab === 'slots' ? 'tabSlots' : 'tabPool';
    document.getElementById(id).classList.add('active');
    if (btn.dataset.tab === 'pool') loadVPNGateServers();
  });
});

async function loadAll() {
  try {
    const ov = await api('/api/overview');
    state.overview = ov;
    renderOverview(ov);
    renderSlots(ov.slots || []);
    populateCountryDropdowns(ov.countries || []);
  } catch (e) {
    console.error(e);
  }
}

async function loadVPNGateServers() {
  const q = document.getElementById('poolSearch').value.trim();
  const c = document.getElementById('poolCountry').value;
  const params = new URLSearchParams();
  if (q) params.set('q', q);
  if (c) params.set('country', c);
  const data = await api('/api/vpngate/servers?' + params.toString());
  state.servers = data.servers || [];
  renderPoolTable(state.servers, data.total || 0);
}

function renderOverview(ov) {
  const slots = ov.slots || [];
  const online = slots.filter(s => s.status === 'online').length;
  const uniqueIPs = new Set(slots.filter(s => s.exit && s.exit.exit_ip).map(s => s.exit.exit_ip));

  document.getElementById('statOnline').textContent = online;
  document.getElementById('statTotal').textContent = slots.length;
  document.getElementById('statUniqueIPs').textContent = uniqueIPs.size;
  document.getElementById('statVpsIP').textContent = ov.vps_public_ip || '未知';
  document.getElementById('statPoolCount').textContent = ov.vpngate_count || 0;
  document.getElementById('statPoolTime').textContent = ov.vpngate_updated_at ? fmtTime(ov.vpngate_updated_at) : '未同步';

  const gw = ov.gateway || {};
  if (gw.enabled) {
    document.getElementById('statGateway').textContent = `${host}:${gw.port}`;
    document.getElementById('statGatewayMeta').innerHTML =
      `SOCKS5 / HTTP 轮询 · 活跃连接 ${gw.active_conns || 0} · <a href="#" style="color:var(--cyan)" onclick="copyGateway();return false;">复制地址</a>`;
  } else {
    document.getElementById('statGateway').textContent = '已关闭';
    document.getElementById('statGatewayMeta').textContent = '可通过 POOL_GATEWAY_PORT 开启';
  }
}

function copyGateway() {
  const gw = state.overview?.gateway;
  if (!gw || !gw.enabled) return;
  const auth = gw.username ? `${gw.username}:<密码>@` : '';
  copyText(`socks5://${auth}${host}:${gw.port}`, '已复制轮询入口 SOCKS5 地址');
}

function populateCountryDropdowns(countries) {
  const prevPool = document.getElementById('poolCountry').value;
  const prevForm = document.getElementById('fCountry').value;

  const opts = countries.map(c => `<option value="${esc(c.code)}">${esc(c.code)} - ${esc(c.name)} (${c.count})</option>`).join('');
  document.getElementById('poolCountry').innerHTML = `<option value="">全部国家/地区 (${countries.length})</option>` + opts;
  document.getElementById('fCountry').innerHTML = `<option value="">不限国家 (自动择优)</option>` + opts;

  document.getElementById('poolCountry').value = prevPool;
  document.getElementById('fCountry').value = prevForm;
}

function renderSlots(slots) {
  const grid = document.getElementById('slotsGrid');
  const empty = document.getElementById('slotsEmpty');
  if (!slots.length) {
    grid.innerHTML = '';
    empty.classList.remove('hidden');
    return;
  }
  empty.classList.add('hidden');

  grid.innerHTML = slots.map(s => {
    const cfg = s.config;
    const exit = s.exit || {};
    const srv = s.server || {};
    const authStr = cfg.username ? `${encodeURIComponent(cfg.username)}:${encodeURIComponent(cfg.password || '')}@` : '';
    const socksUrl = `socks5://${authStr}${host}:${cfg.port}`;
    const httpUrl = `http://${authStr}${host}:${cfg.port}`;
    const curlCmd = cfg.username
      ? `curl --socks5-hostname ${host}:${cfg.port} -U ${cfg.username}:${cfg.password || ''} https://api.ipify.org`
      : `curl --socks5-hostname ${host}:${cfg.port} https://api.ipify.org`;

    const statusLabels = {
      online: '在线 Online',
      connecting: '连接中...',
      rotating: '切换IP中...',
      stopped: '已停用',
      error: '异常 Error',
    };

    const locText = [exit.country_code || srv.country_short, exit.city || srv.country_long, exit.isp || exit.org].filter(Boolean).join(' · ') || '—';
    const srvMeta = srv.ip
      ? `${srv.hostname} (${srv.ip} · ${String(srv.proto || '').toUpperCase()} ${srv.port})`
      : '尚未分配';
    const perfText = srv.ip
      ? `${(srv.speed_mbps || 0).toFixed(1)} Mbps · VPING ${srv.ping}ms · 实测 ${exit.latency_ms ?? '—'}ms`
      : '—';

    return `
      <div class="slot-card ${s.status}">
        <div class="slot-head">
          <div class="slot-title-wrap">
            <span class="slot-name">${esc(cfg.name)}</span>
            <span class="badge badge-${s.status}">${statusLabels[s.status] || s.status}</span>
            ${cfg.country ? `<span class="badge badge-stopped">限定: ${esc(cfg.country)}</span>` : ''}
          </div>
          <label class="checkbox-label" title="启用/停用">
            <input type="checkbox" ${cfg.enabled ? 'checked' : ''} onchange="toggleSlotEnabled('${cfg.id}', this.checked)" />
          </label>
        </div>

        <div class="endpoint-box">
          <span class="endpoint-text" title="${esc(socksUrl)}">${esc(socksUrl)}</span>
          <div class="endpoint-btns">
            <button class="btn btn-secondary btn-sm" onclick="copyText('${escAttr(socksUrl)}', '已复制 SOCKS5 地址')">SOCKS5</button>
            <button class="btn btn-secondary btn-sm" onclick="copyText('${escAttr(httpUrl)}', '已复制 HTTP 代理地址')">HTTP</button>
            <button class="btn btn-secondary btn-sm" onclick="copyText('${escAttr(curlCmd)}', '已复制 curl 测试命令')">curl</button>
          </div>
        </div>

        <div class="info-grid">
          <div class="info-item">
            <span class="info-label">当前出口 IP (Exit IP)</span>
            <span class="info-val exit-ip">${esc(exit.exit_ip || '—')}</span>
          </div>
          <div class="info-item">
            <span class="info-label">出口位置 / ISP</span>
            <span class="info-val">${esc(locText)}</span>
          </div>
          <div class="info-item">
            <span class="info-label">VPN Gate 中继节点</span>
            <span class="info-val">${esc(srvMeta)}</span>
          </div>
          <div class="info-item">
            <span class="info-label">速率与延迟</span>
            <span class="info-val">${esc(perfText)}</span>
          </div>
          <div class="info-item">
            <span class="info-label">流量 (↑ / ↓) · 活跃连接</span>
            <span class="info-val">${fmtBytes(s.bytes_up)} / ${fmtBytes(s.bytes_down)} · ${s.active_conns || 0}</span>
          </div>
          <div class="info-item">
            <span class="info-label">已切换次数 · 最近检测</span>
            <span class="info-val">${s.rotation_count || 0} 次 · ${s.last_checked_at ? fmtTime(s.last_checked_at) : '—'}</span>
          </div>
        </div>

        ${s.last_error ? `<div class="error-text">⚠ ${esc(s.last_error)}</div>` : ''}

        <div class="slot-footer">
          <span class="muted">自动故障切换: ${cfg.auto_rotate ? '开启' : '关闭'}</span>
          <div class="slot-actions">
            <button class="btn btn-primary btn-sm" ${!cfg.enabled || s.status === 'rotating' || s.status === 'connecting' ? 'disabled' : ''} onclick="refreshSlot('${cfg.id}')">刷新 IP</button>
            <button class="btn btn-secondary btn-sm" ${s.status !== 'online' ? 'disabled' : ''} onclick="testSlot('${cfg.id}')">测速</button>
            <button class="btn btn-secondary btn-sm" onclick="showSlotDetail('${cfg.id}')">详情</button>
            <button class="btn btn-secondary btn-sm" onclick="openEditSlot('${cfg.id}')">编辑</button>
            <button class="btn btn-danger btn-sm" onclick="deleteSlot('${cfg.id}', '${escAttr(cfg.name)}')">删除</button>
          </div>
        </div>
      </div>
    `;
  }).join('');
}

function renderPoolTable(servers, total) {
  document.getElementById('poolFilterCount').textContent = `显示 ${servers.length} / 总计 ${total} 个节点`;
  const tbody = document.getElementById('poolTableBody');
  tbody.innerHTML = servers.slice(0, 200).map(srv => {
    const inUse = srv.in_use_by
      ? `<span class="badge badge-online">使用中: ${esc(srv.in_use_by)}</span>`
      : `<span class="badge badge-stopped">空闲</span>`;
    return `
      <tr>
        <td>${inUse}</td>
        <td><strong>${esc(srv.hostname)}</strong><br><span class="muted">${esc(srv.ip)}</span></td>
        <td>${esc(srv.country_short)} · ${esc(srv.country_long)}</td>
        <td>${String(srv.proto || '').toUpperCase()} ${srv.port}</td>
        <td>${Number(srv.score || 0).toLocaleString()}</td>
        <td>${(srv.speed_mbps || 0).toFixed(1)} Mbps</td>
        <td>${srv.ping} ms</td>
        <td>${fmtDuration(srv.uptime_sec)}</td>
        <td>${srv.num_sessions}</td>
        <td>
          <button class="btn btn-primary btn-sm" ${srv.in_use_by ? 'disabled' : ''} onclick="createFromServer('${escAttr(srv.ip)}', '${escAttr(srv.country_short)}')">创建节点</button>
        </td>
      </tr>
    `;
  }).join('');
}

// Actions
document.getElementById('btnSyncFeed').addEventListener('click', async () => {
  try {
    toast('正在从 VPN Gate 同步最新节点列表...');
    const res = await api('/api/vpngate/sync', { method: 'POST' });
    toast(`同步完成，共获取 ${res.count} 个有效节点`);
    await loadAll();
    if (document.getElementById('tabPool').classList.contains('active')) {
      await loadVPNGateServers();
    }
  } catch (e) {
    toast('同步失败: ' + e.message);
  }
});

document.getElementById('btnRefreshAll').addEventListener('click', async () => {
  try {
    const res = await api('/api/slots/refresh-all', { method: 'POST' });
    toast(`已触发 ${res.triggered} 个节点刷新 IP`);
    await loadAll();
  } catch (e) {
    toast('刷新失败: ' + e.message);
  }
});

document.getElementById('btnAddSlot').addEventListener('click', () => openAddSlot());
document.getElementById('btnEmptyAdd').addEventListener('click', () => openAddSlot());
document.getElementById('poolSearch').addEventListener('input', () => loadVPNGateServers());
document.getElementById('poolCountry').addEventListener('change', () => loadVPNGateServers());

function openAddSlot(prefill = {}) {
  document.getElementById('slotModalTitle').textContent = '新增代理节点';
  document.getElementById('editSlotId').value = '';
  document.getElementById('fName').value = prefill.name || '';
  document.getElementById('fPort').value = prefill.port || '';
  document.getElementById('fCountry').value = prefill.country || '';
  document.getElementById('fPinnedIP').value = prefill.pinned_server_ip || '';
  document.getElementById('fMinSpeed').value = '0';
  document.getElementById('fMaxPing').value = '0';
  document.getElementById('fUsername').value = '';
  document.getElementById('fPassword').value = '';
  document.getElementById('fEnabled').checked = true;
  document.getElementById('fAutoRotate').checked = true;
  document.getElementById('slotFormError').classList.add('hidden');
  document.getElementById('slotModal').classList.remove('hidden');
}

function createFromServer(ip, country) {
  openAddSlot({ name: `${country.toLowerCase()}-${ip.split('.').slice(-1)[0]}`, country, pinned_server_ip: ip });
}

function openEditSlot(id) {
  const s = (state.overview?.slots || []).find(x => x.config.id === id);
  if (!s) return;
  const c = s.config;
  document.getElementById('slotModalTitle').textContent = `编辑节点: ${c.name}`;
  document.getElementById('editSlotId').value = c.id;
  document.getElementById('fName').value = c.name;
  document.getElementById('fPort').value = c.port;
  document.getElementById('fCountry').value = c.country || '';
  document.getElementById('fPinnedIP').value = c.pinned_server_ip || '';
  document.getElementById('fMinSpeed').value = c.min_speed_mbps || 0;
  document.getElementById('fMaxPing').value = c.max_ping || 0;
  document.getElementById('fUsername').value = c.username || '';
  document.getElementById('fPassword').value = c.password || '';
  document.getElementById('fEnabled').checked = !!c.enabled;
  document.getElementById('fAutoRotate').checked = !!c.auto_rotate;
  document.getElementById('slotFormError').classList.add('hidden');
  document.getElementById('slotModal').classList.remove('hidden');
}

function closeSlotModal() {
  document.getElementById('slotModal').classList.add('hidden');
}

function genRandomAuth() {
  const rand = (n) => Array.from(crypto.getRandomValues(new Uint8Array(n)), b => 'abcdefghjkmnpqrstuvwxyz23456789'[b % 31]).join('');
  if (!document.getElementById('fUsername').value) {
    document.getElementById('fUsername').value = 'gp_' + rand(5);
  }
  document.getElementById('fPassword').value = rand(12);
}

document.getElementById('slotForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('slotFormError');
  errEl.classList.add('hidden');
  const id = document.getElementById('editSlotId').value;
  const portVal = parseInt(document.getElementById('fPort').value, 10);
  const payload = {
    name: document.getElementById('fName').value.trim(),
    port: Number.isFinite(portVal) && portVal > 0 ? portVal : 0,
    country: document.getElementById('fCountry').value,
    pinned_server_ip: document.getElementById('fPinnedIP').value.trim(),
    min_speed_mbps: parseFloat(document.getElementById('fMinSpeed').value) || 0,
    max_ping: parseInt(document.getElementById('fMaxPing').value, 10) || 0,
    username: document.getElementById('fUsername').value.trim(),
    password: document.getElementById('fPassword').value,
    enabled: document.getElementById('fEnabled').checked,
    auto_rotate: document.getElementById('fAutoRotate').checked,
  };
  try {
    if (id) {
      if (!payload.port) delete payload.port;
      await api(`/api/slots/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
      toast('节点配置已更新');
    } else {
      await api('/api/slots', { method: 'POST', body: JSON.stringify(payload) });
      toast('节点已创建，正在连接 VPN...');
    }
    closeSlotModal();
    await loadAll();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
});

async function toggleSlotEnabled(id, enabled) {
  try {
    await api(`/api/slots/${id}`, { method: 'PUT', body: JSON.stringify({ enabled }) });
    toast(enabled ? '节点已启用，正在连接...' : '节点已停用');
    await loadAll();
  } catch (e) {
    toast('操作失败: ' + e.message);
  }
}

async function refreshSlot(id) {
  try {
    await api(`/api/slots/${id}/refresh?async=1`, { method: 'POST' });
    toast('正在切换至新的唯一出口节点...');
    await loadAll();
  } catch (e) {
    toast('刷新失败: ' + e.message);
  }
}

async function testSlot(id) {
  try {
    toast('正在通过隧道检测出口 IP...');
    const snap = await api(`/api/slots/${id}/test`, { method: 'POST' });
    toast(`检测成功: ${snap.exit?.exit_ip} (${snap.exit?.latency_ms}ms)`);
    await loadAll();
  } catch (e) {
    toast('检测失败: ' + e.message);
    await loadAll();
  }
}

async function deleteSlot(id, name) {
  if (!confirm(`确定删除节点「${name}」？对应的 Docker Worker 容器将被停止并销毁。`)) return;
  try {
    await api(`/api/slots/${id}`, { method: 'DELETE' });
    toast('节点已删除');
    await loadAll();
  } catch (e) {
    toast('删除失败: ' + e.message);
  }
}

function showSlotDetail(id) {
  const s = (state.overview?.slots || []).find(x => x.config.id === id);
  if (!s) return;
  document.getElementById('detailTitle').textContent = `节点详情 · ${s.config.name}`;
  const events = (s.events || []).slice().reverse().map(ev => `
    <div class="event-item">
      <span class="muted">${fmtTime(ev.time)}</span> · <strong>${esc(ev.type)}</strong> — ${esc(ev.message)}
    </div>
  `).join('') || '<div class="muted">暂无事件记录</div>';

  document.getElementById('detailBody').innerHTML = `
    <div style="margin-bottom:12px;">
      <strong>出口信息 (Exit GeoIP):</strong>
      <pre>${esc(JSON.stringify(s.exit || {}, null, 2))}</pre>
    </div>
    <div style="margin-bottom:12px;">
      <strong>VPN Gate 服务器信息:</strong>
      <pre>${esc(JSON.stringify(s.server || {}, null, 2))}</pre>
    </div>
    <div>
      <strong>最近事件与 IP 切换记录:</strong>
      <div class="event-list" style="margin-top:6px;">${events}</div>
    </div>
  `;
  document.getElementById('detailModal').classList.remove('hidden');
}

function closeDetailModal() {
  document.getElementById('detailModal').classList.add('hidden');
}

// Helpers
function fallbackCopyText(text, msg) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-9999px';
  ta.style.left = '-9999px';
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch (_) {
    ok = false;
  }
  document.body.removeChild(ta);
  if (ok) {
    toast(msg || '已复制');
  } else {
    window.prompt('浏览器限制了自动剪贴板写入，请手动复制:', text);
  }
}

function copyText(text, msg) {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text)
      .then(() => toast(msg || '已复制'))
      .catch(() => fallbackCopyText(text, msg));
    return;
  }
  fallbackCopyText(text, msg);
}
function fmtBytes(b) {
  b = Number(b || 0);
  if (b < 1024) return b + ' B';
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + ' MB';
  return (b / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
}
function fmtTime(iso) {
  const d = new Date(iso);
  return isNaN(d.getTime()) ? '—' : d.toLocaleTimeString('zh-CN', { hour12: false });
}
function fmtDuration(sec) {
  sec = Number(sec || 0);
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  if (d > 0) return `${d}d ${h}h`;
  const m = Math.floor((sec % 3600) / 60);
  return `${h}h ${m}m`;
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function escAttr(s) {
  return String(s ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'")
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

(async function boot() {
  const ok = await initAuth();
  if (ok) {
    await loadAll();
  }
  state.pollTimer = setInterval(() => {
    if (document.getElementById('loginOverlay').classList.contains('hidden')) {
      loadAll();
    }
  }, 3000);
})();
