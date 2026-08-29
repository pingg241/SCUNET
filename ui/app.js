// 川大网络认证 —— 前端逻辑(原生 DOM, 零依赖)

const $ = (id) => document.getElementById(id);
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const els = {
  lamp: $('lamp'), statusText: $('status-text'), uptime: $('uptime'),
  acct: $('acct-display'),
  banner: $('npcap-banner'), bannerDetail: $('npcap-detail'),
  btnNpcap: $('btn-install-npcap'),
  identity: $('identity'), egress: $('egress'), password: $('password'),
  nic: $('nic'),
  remember: $('remember'), autoconnect: $('autoconnect'),
  btnConnect: $('btn-connect'), btnLogoff: $('btn-logoff'), btnEye: $('btn-eye'),
  msg: $('msg'), msgTitle: $('msg-title'), msgBody: $('msg-body'),
  logLines: $('log-lines'),
  npcapVer: $('npcap-ver'),
};

let nics = [];
let busy = false;
let onlineSince = null;
let uptimeTimer = null;

// ---------------- 基础 UI ----------------

function setStatus(kind, text) {
  els.lamp.className = 'lamp' + (kind ? ' ' + kind : '');
  els.statusText.innerHTML = text;
  updateTray(kind === 'ok', text.replace(/<[^>]+>/g, ''));
}

function updateTray(online, text) {
  invoke('set_tray_state', { state: { online, statusText: text } })
    .catch((e) => log('托盘状态更新失败: ' + e));
}

function tickUptime() {
  if (!onlineSince) { els.uptime.textContent = ''; return; }
  const s = Math.floor((Date.now() - onlineSince) / 1000);
  const h = String(Math.floor(s / 3600)).padStart(2, '0');
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
  const ss = String(s % 60).padStart(2, '0');
  els.uptime.textContent = h > '00' ? `${h}:${m}:${ss}` : `${m}:${ss}`;
}

function goOnline() {
  onlineSince = Date.now();
  tickUptime();
  clearInterval(uptimeTimer);
  uptimeTimer = setInterval(tickUptime, 1000);
  els.acct.textContent = fullIdentity();
}

function goOffline() {
  onlineSince = null;
  clearInterval(uptimeTimer);
  els.uptime.textContent = '';
}

function log(msg) {
  const t = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  const div = document.createElement('div');
  div.textContent = `${t}  ${msg}`;
  els.logLines.appendChild(div);
  while (els.logLines.children.length > 150) {
    els.logLines.removeChild(els.logLines.firstChild);
  }
  els.logLines.scrollTop = els.logLines.scrollHeight;
}

function showMsg(kind, title, body) {
  els.msg.className = 'msg ' + kind;
  els.msgTitle.textContent = title;
  els.msgBody.textContent = body || '';
  els.msg.classList.remove('hidden');
}

function hideMsg() {
  els.msg.classList.add('hidden');
}

function fullIdentity() {
  const base = els.identity.value.trim();
  if (!base) return '';
  return base.includes('@') ? base.slice(0, base.indexOf('@')) : base;
}

function selectedNic() {
  if (!els.nic.value) return null;
  try {
    const v = JSON.parse(els.nic.value);
    const meta = nics.find((n) => n.pcap_name === v.device);
    return { device: v.device, mac: v.mac, friendly: meta ? meta.friendly : '' };
  } catch {
    return null;
  }
}

// ---------------- 初始化 ----------------

async function initNics() {
  try {
    nics = await invoke('list_nics');
  } catch (e) {
    // 空列表的根因提示(AdminOnly / 无网卡)
    nics = [];
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = '— ' + String(e).slice(0, 60) + ' —';
    els.nic.innerHTML = '';
    els.nic.appendChild(opt);
    showMsg('bad', '无法枚举网卡', String(e));
    log('网卡枚举失败: ' + e);
    return;
  }
  els.nic.innerHTML = '';
  for (const n of nics) {
    const opt = document.createElement('option');
    opt.value = JSON.stringify({ device: n.pcap_name, mac: n.mac });
    opt.textContent = n.friendly + (n.mac ? '  ·  ' + n.mac : '');
    els.nic.appendChild(opt);
  }
  const saved = window.__savedNic;
  if (saved) {
    for (const opt of els.nic.options) {
      if (opt.textContent.includes(saved)) {
        opt.selected = true;
        break;
      }
    }
  }
}

async function initNpcap() {
  try {
    const st = await invoke('npcap_status');
    if (st.version) els.npcapVer.textContent = st.version;
    if (st.present) {
      els.banner.classList.add('hidden');
      return true;
    }
    els.banner.classList.remove('hidden');
    if (!st.dll_ready) {
      els.bannerDetail.textContent = '内置组件释放失败, 请以管理员身份运行';
    } else {
      els.bannerDetail.textContent = '需安装内核驱动(管理员确认一次)';
    }
    return false;
  } catch (e) {
    log('驱动检测异常: ' + e);
    return false;
  }
}

async function initConfig() {
  try {
    const c = await invoke('get_config');
    els.identity.value = c.identity || '';
    els.password.value = c.password || '';
    if (c.password_error) log('已保存的密码无法解密，请重新输入后连接');
    els.remember.checked = !!c.remember_password;
    els.autoconnect.checked = !!c.auto_connect;
    window.__savedNic = c.nic_friendly || '';
    if ((c.identity || '').includes('@')) {
      const at = c.identity.indexOf('@');
      els.identity.value = c.identity.slice(0, at);
      const suffix = c.identity.slice(at + 1);
      let matched = false;
      for (const opt of els.egress.options) {
        if (opt.value === suffix) {
          opt.selected = true;
          matched = true;
          break;
        }
      }
      if (!matched) {
        const opt = document.createElement('option');
        opt.value = suffix;
        opt.textContent = suffix;
        els.egress.appendChild(opt);
        opt.selected = true;
      }
    }
    els.acct.textContent = c.identity || '';
  } catch (e) {
    log('配置读取失败: ' + e);
  }
}

async function saveConfig() {
  try {
    await invoke('save_config', {
      identity: fullIdentity(),
      password: els.password.value,
      rememberPassword: els.remember.checked,
      nicFriendly: selectedNic() ? selectedNic().friendly : '',
      autoConnect: els.autoconnect.checked,
    });
  } catch (e) {
    log('配置保存失败: ' + e);
  }
}

// ---------------- 认证动作 ----------------

async function connect() {
  if (busy) return;
  const identity = fullIdentity();
  const password = els.password.value;
  const nic = selectedNic();
  if (!identity) { showMsg('bad', '请输入账号', ''); return; }
  if (!password) { showMsg('bad', '请输入密码', ''); return; }
  if (!nic || !nic.mac) {
    showMsg('bad', '未选择网卡', nics.length === 0 ? '请以管理员身份重新运行本程序' : '');
    return;
  }

  // 点击连接即持久化选择；不再依赖认证成功事件。
  await saveConfig();

  busy = true;
  els.btnConnect.disabled = true;
  els.btnLogoff.disabled = true;
  els.btnConnect.textContent = '连接中';
  hideMsg();
  goOffline();
  setStatus('busy', '正在认证 <b>' + identity + '</b>');
  log(`连接: ${identity} @ ${nic.friendly}`);

  try {
    await invoke('start_auth', {
      device: nic.device,
      mac: nic.mac,
      identity: identity,
      password: password,
      service: els.egress.value,
      timeout: 45,
    });
  } catch (e) {
    busy = false;
    els.btnConnect.disabled = false;
    els.btnLogoff.disabled = false;
    els.btnConnect.textContent = '连 接';
    setStatus('bad', '<span class="err">启动失败</span>');
    showMsg('bad', '启动失败', String(e));
  }
}

async function logoff() {
  if (busy) return;
  const nic = selectedNic();
  if (!nic || !nic.mac) { showMsg('bad', '请选择网卡', ''); return; }
  busy = true;
  els.btnLogoff.disabled = true;
  els.btnConnect.disabled = true;
  setStatus('busy', '正在下线');
  hideMsg();
  log('发送下线请求');
  try {
    await invoke('do_logoff', { device: nic.device, mac: nic.mac });
  } catch (e) {
    resetButtons();
    setStatus('bad', '<span class="err">下线失败</span>');
    showMsg('bad', '下线失败', String(e));
  }
}

function resetButtons() {
  busy = false;
  els.btnConnect.disabled = false;
  els.btnLogoff.disabled = false;
  els.btnConnect.textContent = '连 接';
}

// ---------------- 认证事件 ----------------

listen('auth-event', (ev) => {
  const e = ev.payload;
  switch (e.kind) {
    case 'started':
      break;
    case 'log':
      log(e.msg);
      break;
    case 'server_message':
      log('服务器: ' + e.text);
      showMsg('', '服务器通知', e.text);
      break;
    case 'user_info':
      showMsg('', '账户信息', e.lines.join('\n'));
      break;
    case 'credentials':
      log('收到凭据 TLV(已忽略)');
      break;
    case 'success':
      resetButtons();
      setStatus('ok', '<span class="okc">已连接</span> · ' + fullIdentity());
      goOnline();
      showMsg('ok', '认证成功', e.dhcp_refreshed ? '正在续租 IP, 若无网络请稍候几秒' : '网络认证已完成');
      log('认证成功');
      break;
    case 'failure':
      resetButtons();
      setStatus('bad', '<span class="err">认证失败</span>');
      showMsg('bad', '认证失败', e.reason);
      log('失败: ' + e.reason);
      break;
    case 'logged_off':
      resetButtons();
      setStatus('', '已下线');
      goOffline();
      els.acct.textContent = '';
      showMsg('', e.confirmed ? '已确认下线' : '下线请求已发送',
        e.confirmed ? '交换机已终止认证会话' : '未收到交换机确认');
      log(e.confirmed ? '交换机确认下线' : '下线请求已发送，未收到确认');
      break;
    case 'logoff_failure':
      resetButtons();
      setStatus('bad', '<span class="err">下线失败</span>');
      showMsg('bad', '下线失败', e.reason);
      log('下线失败: ' + e.reason);
      break;
    case 'timeout':
      resetButtons();
      setStatus('bad', '<span class="err">连接超时</span>');
      showMsg('bad', '连接超时', '检查网线 / 认证口 / 账号状态');
      break;
    case 'peap_unsupported':
      resetButtons();
      setStatus('bad', '<span class="err">服务器要求 PEAP</span>');
      showMsg('bad', '服务器要求 PEAP', '本客户端仅支持 EAP-MD5');
      break;
  }
}).catch((e) => log('认证事件监听失败: ' + e));

// 托盘菜单动作
listen('tray-action', (ev) => {
  if (ev.payload === 'connect') connect();
  if (ev.payload === 'logoff') logoff();
}).catch((e) => log('托盘事件监听失败: ' + e));

// ---------------- 控件事件 ----------------

els.btnConnect.addEventListener('click', connect);
els.btnLogoff.addEventListener('click', logoff);

els.btnEye.addEventListener('click', () => {
  const show = els.password.type === 'password';
  els.password.type = show ? 'text' : 'password';
  els.btnEye.textContent = show ? '隐藏' : '显示';
});

els.remember.addEventListener('change', () => {
  if (!els.remember.checked) {
    saveConfig();
    log('已清除保存的密码');
  }
});

// 账号/出口变化即时更新顶部显示
for (const el of [els.identity, els.egress]) {
  el.addEventListener('input', () => { els.acct.textContent = fullIdentity(); });
  el.addEventListener('change', () => { els.acct.textContent = fullIdentity(); });
}

els.btnNpcap.addEventListener('click', async () => {
  els.btnNpcap.disabled = true;
  els.btnNpcap.textContent = '安装中…';
  try {
    const msg = await invoke('install_npcap');
    els.bannerDetail.textContent = msg;
    log(msg);
  } catch (e) {
    els.bannerDetail.textContent = '安装失败: ' + e;
    els.btnNpcap.disabled = false;
    els.btnNpcap.textContent = '重试';
  }
});

$('btn-refresh-npcap').addEventListener('click', async () => {
  const ok = await initNpcap();
  if (ok) {
    await initNics();
    log('状态已刷新');
  }
});

// ---------------- 启动 ----------------

(async () => {
  await initConfig();
  const driverOk = await initNpcap();
  await initNics();
  setStatus('', '未连接');
  log('就绪');
  if (driverOk && els.autoconnect.checked && els.identity.value && els.password.value) {
    connect();
  }
})();
