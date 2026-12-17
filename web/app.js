'use strict';

const el = (id) => document.getElementById(id);
const regions = ['新加坡', '美国'];
const slots = { primary: '主订阅', backup: '备用订阅' };
const modes = { rule: '规则分流', direct: '全局直连', global: '全局代理' };
const policies = { IKUUU: '海外代理', DIRECT: '直连', REJECT: '拒绝' };
const dialog = document.querySelector('dialog');
const nav = document.querySelector('nav');
let section = 'home';
let state;
let online = false;
let pending = false;
let paused = false;
let flows = [];
let rules = null;
let samples = [];
let previous;
let pollTimer;
let toastTimer;
let reading;
let commitForm;

function element(tag, className, text) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (text != null) item.textContent = text;
  return item;
}

function icon(id) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS(svg.namespaceURI, 'use');
  use.setAttribute('href', '#' + id);
  svg.setAttribute('aria-hidden', 'true');
  svg.append(use);
  return svg;
}

function button(className, label, action, image) {
  const item = element('button', className);
  if (image) item.append(icon(image));
  else item.textContent = label;
  item.setAttribute('aria-label', label);
  item.title = label;
  item.onclick = action;
  item.dataset.write = '';
  return item;
}

function empty(text) {
  return element('p', 'empty', text);
}

function bytes(n) {
  const i = Math.min(5, Math.floor(Math.log2(Math.max(1, n)) / 10));
  const size = n / 1024 ** i;
  return [size.toFixed(i === 0 || size >= 100 ? 0 : 1), ['B', 'KB', 'MB', 'GB', 'TB', 'PB'][i]];
}

function amount(n) {
  return bytes(n).join(' ');
}

const formatter = new Intl.DateTimeFormat('zh-CN', {
  month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false,
});

function date(value) {
  return value && Number.isFinite(Date.parse(value)) ? formatter.format(new Date(value)) : '';
}

function toast(message) {
  clearTimeout(toastTimer);
  el('toast').textContent = message;
  el('toast').hidden = false;
  toastTimer = setTimeout(() => { el('toast').hidden = true; }, 3300);
}

function notice(message) {
  el('error').hidden = !message;
  el('error').querySelector('span').textContent = message;
}

function status(ok) {
  online = ok;
  el('status').textContent = ok ? '运行中' : '未连接';
  el('status').className = ok ? 'online' : 'offline';
}

async function request(endpoint, payload, signal) {
  let res;
  try {
    res = await fetch('/app/lan31/api/' + endpoint, {
      method: payload ? 'POST' : 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      signal,
      headers: payload ? { 'X-Lan31': '1', 'X-Lan31-CSRF': state.csrf, 'Content-Type': 'application/json' } : { 'X-Lan31': '1' },
      body: payload ? JSON.stringify(payload) : undefined,
    });
  } catch (e) {
    if (signal?.aborted) throw e;
    throw new Error('请求未完成，请检查网络和飞牛登录状态。');
  }
  const value = await res.json().catch(() => null);
  if ([401, 403].includes(res.status)) throw new Error(value?.error || '请使用飞牛管理员账号重新登录。');
  if (value == null) throw new Error('飞牛未返回数据，请重新登录后再试。');
  if (value.error || !res.ok) throw new Error(value.error || '操作失败，请稍后重试。');
  return value;
}

function groups() {
  return regions.map(name => {
    const group = state.groups?.find(g => g.name === name);
    const nodes = (group?.nodes || []).filter(n => !['REJECT', 'DIRECT'].includes(n.name));
    const selected = nodes.some(n => n.name === group?.selected) ? group.selected : '';
    return { name, selected, nodes };
  });
}

function controls() {
  document.querySelectorAll('[data-write], #create, #refresh').forEach(b => {
    b.disabled = pending || !online;
  });
  if (state) {
    const choices = groups();
    document.querySelectorAll('[data-region]').forEach((b, i) => {
      b.disabled = pending || !online || !choices[i].nodes.length;
      b.title = choices[i].nodes.length ? '使用' + choices[i].name + '节点' : '暂无可用节点';
    });
    el('create').disabled ||= state.overrides.length >= 64;
  }
  el('retry').disabled = pending;
  el('submit').disabled = pending;
  el('cancel').disabled = pending;
}

function drawTraffic() {
  const peak = Math.max(1, ...samples.flatMap(p => [p.download, p.upload]));
  el('peak').textContent = samples.length && peak > 1 ? amount(peak) + '/s' : '';
  const recent = samples.at(-1);
  el('sampling').hidden = samples.length > 1;
  el('sampling').textContent = online ? '正在采集流量…' : '等待流量数据';
  for (const key of ['download', 'upload']) {
    if (recent) {
      const [value, unit] = bytes(recent[key]);
      el(key).replaceChildren(value + ' ', element('em', '', unit + '/s'));
    } else {
      el(key).textContent = '–';
    }
    const points = samples.map(s => [600 - (recent.at - s.at) / 100, 119 - 116 * s[key] / peak]);
    const line = points.map(([x, y], i) => {
      if (!i) return 'M' + x + ' ' + y;
      const [lastX, lastY] = points[i - 1];
      const mid = (x + lastX) / 2;
      return 'C' + [mid, lastY, mid, y, x, y].join(' ');
    }).join('');
    el('line-' + key).setAttribute('d', line);
    el('area-' + key).setAttribute('d', line ? line + 'V119H' + points[0][0] + 'Z' : '');
  }
}

function sample() {
  const { download, upload } = state;
  const at = performance.now();
  const duration = previous ? (at - previous.at) / 1000 : 0;
  if (duration > 8 || !previous || previous.download > download || previous.upload > upload) {
    samples = [];
  } else if (duration < .5) {
    return;
  } else {
    samples = samples.filter(s => s.at > at - 60000);
    const speed = { download: (download - previous.download) / duration, upload: (upload - previous.upload) / duration };
    if (!samples.length) samples.push({ at: previous.at, ...speed });
    samples.push({ at, ...speed });
  }
  previous = { download, upload, at };
}

function home() {
  const group = groups().find(g => g.name === state.region);
  document.querySelectorAll('[data-region]').forEach(b => {
    b.setAttribute('aria-pressed', String(b.dataset.region === state.region));
  });
  el('singapore').setAttribute('visibility', state.region === '美国' ? 'hidden' : 'visible');
  el('america').setAttribute('visibility', state.region === '美国' ? 'visible' : 'hidden');
  const current = group?.selected || '未选择节点，查看可用节点';
  el('selected').textContent = current;
  el('selected').title = current;
  el('count').textContent = state.connections;
  el('total-download').textContent = '累计 ' + amount(state.download);
  el('total-upload').textContent = '累计 ' + amount(state.upload);
  el('plan').textContent = slots[state.active] || '订阅';
  const updated = date(state.updated);
  el('updated').textContent = updated ? updated + ' 更新' : '管理订阅';
  el('mode').textContent = modes[state.mode] || '分流规则';
  el('policy').textContent = state.mode === 'rule' && !state.overrides.length
    ? '国内和未知地址直连' : state.overrides.length + ' 条自定义规则';
  drawTraffic();
}

function select(region, node = '') {
  const selected = groups().find(g => g.name === region)?.selected;
  if (!node && !selected) {
    navigate('nodes');
    toast('请手动选择' + region + '节点。');
    return;
  }
  if (state.region === region && (!node || selected === node)) return;
  mutate('select', { region, node }, '已选择' + (node || region));
}

function renderGroups() {
  const cards = groups().map(group => {
    const card = element('section', 'surface');
    const line = element('div', 'line');
    const active = group.name === state.region;
    line.append(element('h2', '', group.name));
    line.append(active ? element('span', 'badge', '当前出口') : element('small', '', group.nodes.length + ' 个节点'));
    card.append(line);
    const list = element('div', 'node-list');
    for (const node of group.nodes) {
      const chosen = active && group.selected === node.name;
      const entry = button('node', '选择 ' + node.name, () => select(group.name, node.name), 'check');
      entry.setAttribute('aria-pressed', String(chosen));
      const label = element('span');
      label.append(element('strong', '', node.name), element('small', '', node.type));
      entry.append(label);
      list.append(entry);
    }
    card.append(group.nodes.length ? list : empty('暂无节点，请更新订阅。'));
    return card;
  });
  el('groups').replaceChildren(...cards);
}

function usage(profile) {
  const { used = 0, total = 0, expire = 0 } = state.usage || {};
  if (total > 0) {
    const meter = element('progress');
    meter.max = total;
    meter.value = used;
    meter.setAttribute('aria-label', '已用流量');
    profile.append(meter, element('small', '', '已用 ' + amount(used) + '，共 ' + amount(total)));
  }
  const updated = date(state.updated);
  if (updated) profile.append(element('small', '', '更新于 ' + updated));
  if (expire > 0) profile.append(element('small', '', '到期日 ' + new Date(expire * 1000).toLocaleDateString('zh-CN')));
}

function renderSlots() {
  const cards = Object.entries(slots).map(([slot, title]) => {
    const card = element('section', 'surface');
    const line = element('div', 'line');
    const active = state.active === slot;
    const configured = !!state[slot];
    line.append(element('h2', '', title));
    if (active) line.append(element('span', 'badge', '使用中'));
    card.append(line, element('p', 'domain', state[slot] || '未配置'));
    if (active) usage(card);
    const actions = element('div', 'actions');
    if (slot === 'backup' && configured && !active) {
      actions.append(button('text danger', '删除', () => changeSlot(slot, 'delete')));
    }
    actions.append(button('soft', configured ? '更换链接' : '添加链接', () => changeSlot(slot, 'save')));
    if (configured && !active) actions.append(button('primary', '切换到' + title, () => changeSlot(slot, 'activate')));
    card.append(actions);
    return card;
  });
  el('slots').replaceChildren(...cards);
}

function renderCustom() {
  const items = state.overrides.map(({ domain, policy }, i) => {
    const row = element('div', 'list-row');
    row.append(element('strong', '', domain), element('span', 'policy', policies[policy] || policy),
      button('icon', '编辑 ' + domain, () => changeRule(i), 'edit'),
      button('icon danger', '删除 ' + domain, () => changeRule(i, true), 'trash'));
    return row;
  });
  el('custom').replaceChildren(...items);
}

function matches(filter, fields) {
  const input = el(filter).value.trim().toLowerCase();
  return !input || fields.some(field => String(field).toLowerCase().includes(input));
}

function renderFlows() {
  const items = flows.filter(f => matches('flow-filter', [f.host, f.source, f.network, f.chain, f.rule, policies[f.chain]]));
  const rows = items.map(f => {
    const row = element('div', 'list-row');
    const info = element('div');
    const source = [f.network?.toUpperCase(), f.source, date(f.start)].filter(Boolean).join(' · ');
    const chain = Array.isArray(f.chain) ? f.chain.join(' / ') : f.chain;
    const detail = [policies[chain] || chain, f.rule].filter(Boolean).join(' · ');
    info.append(element('strong', '', f.host || '未知目标'), element('small', '', source), element('small', '', detail));
    const totals = element('div', 'totals');
    for (const key of ['download', 'upload']) {
      const count = element('span', key);
      count.append(icon(key === 'download' ? 'down' : 'up'), amount(f[key]));
      totals.append(count);
    }
    row.append(info, totals);
    return row;
  });
  el('flow-stats').textContent = (paused ? '已暂停，' : '') + rows.length + ' / ' + flows.length;
  el('flow-list').replaceChildren(...(rows.length ? rows : [empty(flows.length ? '没有匹配的连接' : '暂无活跃连接')]));
}

function renderRules() {
  if (!rules) return;
  const items = rules.filter(r => matches('rule-filter', [r.type, r.payload, r.proxy, policies[r.proxy]]));
  const rows = items.map(rule => {
    const row = element('div', 'list-row');
    const target = element('div');
    target.append(element('strong', '', rule.payload || '其他地址'), element('small', '', rule.type));
    row.append(target, element('span', 'policy', policies[rule.proxy] || rule.proxy));
    return row;
  });
  el('rule-stats').textContent = rows.length + ' / ' + rules.length;
  el('rule-list').replaceChildren(...(rows.length ? rows : [empty('没有匹配的规则')]));
}

function openForm(title, label, hint, kind, commit) {
  dialog.querySelector('form').reset();
  el('caption').textContent = title;
  el('submit').textContent = label;
  el('explain').textContent = hint;
  el('subscription-form').hidden = kind !== 'subscription';
  el('rule-form').hidden = kind !== 'rule';
  el('form-error').hidden = true;
  commitForm = commit;
  dialog.showModal();
  if (kind === 'subscription') el('url').focus();
  if (kind === 'rule') el('domain').focus();
}

function formError(message) {
  el('form-error').textContent = message;
  el('form-error').hidden = false;
}

function changeSlot(slot, action) {
  const title = slots[slot];
  const configured = !!state[slot];
  const active = slot === state.active;
  if (action === 'save' && !window.isSecureContext) {
    toast('请通过 HTTPS 登录飞牛后再填写订阅链接。');
    return;
  }
  const messages = {
    save: [(configured ? '更换' : '添加') + title + '链接', '保存', active
      ? '更换使用中的订阅将重载配置，现有连接可能短暂中断。' : '请填写 HTTPS 链接。保存后不会自动切换。', title + '已保存'],
    activate: ['切换到' + title + '？', '切换', '切换订阅将重载配置，现有连接可能短暂中断。', '已切换到' + title],
    delete: ['删除备用订阅？', '删除', '保留正在使用的主订阅。删除后需重新填写备用链接。', '已删除备用订阅'],
  };
  const [caption, label, hint, success] = messages[action];
  const original = state;
  openForm(caption, label, hint, action === 'save' ? 'subscription' : '', () => {
    if (original.active !== state.active || original[slot] !== state[slot]) {
      return formError('订阅已发生变化，请关闭后重新确认。');
    }
    const payload = { slot, action };
    if (action === 'save') {
      payload.url = el('url').value.trim();
      if (!/^https:\/\/[^\s]+$/i.test(payload.url)) return formError('请填写完整的 HTTPS 订阅链接。');
    }
    mutate('subscription', payload, success);
  });
}

function changeRule(index, deleting = false) {
  const original = state.overrides;
  const rule = original[index];
  const title = deleting ? '删除 ' + rule.domain + '？' : rule ? '编辑规则' : '添加规则';
  openForm(title, deleting ? '删除' : '保存', '更改规则将重载配置，现有连接可能短暂中断。', deleting ? '' : 'rule', () => {
    if (JSON.stringify(original) !== JSON.stringify(state.overrides)) {
      return formError('规则已发生变化，请关闭后重新确认。');
    }
    const domain = el('domain').value.trim().toLowerCase();
    const policy = el('action').value;
    if (!deleting && !domain) return formError('请输入域名。');
    if (!deleting && original.some((r, i) => i !== index && r.domain === domain)) {
      return formError('该域名已有规则，请直接编辑。');
    }
    const next = [...original];
    if (deleting) next.splice(index, 1);
    else next[index] = { domain, policy };
    mutate('overrides', { rules: next }, deleting ? '规则已删除' : '规则已保存');
  });
  if (rule && !deleting) {
    el('domain').value = rule.domain;
    el('action').value = rule.policy;
  }
}

function stopReading() {
  clearTimeout(pollTimer);
  reading?.abort();
  reading = null;
}

async function mutate(endpoint, payload, success) {
  if (pending || !online) return;
  pending = true;
  stopReading();
  controls();
  el('form-error').hidden = true;
  const submitLabel = el('submit').textContent;
  const refreshLabel = el('refresh').lastChild;
  if (dialog.open) el('submit').textContent = '处理中…';
  if (endpoint === 'refresh') refreshLabel.textContent = '更新中…';
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 60000);
  try {
    await request(endpoint, payload, controller.signal);
    if (dialog.open) dialog.close();
    rules = null;
    toast(success);
  } catch (e) {
    const message = controller.signal.aborted ? '操作超时，请先检查是否已生效。' : e.message;
    if (dialog.open) formError(message);
    else toast(message);
  } finally {
    clearTimeout(timeout);
    el('submit').textContent = submitLabel;
    if (endpoint === 'refresh') refreshLabel.textContent = '立即更新';
    pending = false;
    controls();
    poll();
  }
}

function renderPage(before) {
  const changed = (...keys) => !before || keys.some(k => JSON.stringify(state[k]) !== JSON.stringify(before[k]));
  el('version').textContent = 'Mihomo ' + (state.version || '');
  el('core').textContent = ['192.168.31.2', el('version').textContent, state.memory ? '内存 ' + amount(state.memory) : ''].filter(Boolean).join(' · ');
  if (section === 'home') home();
  if (section === 'nodes' && changed('region', 'groups')) renderGroups();
  if (section === 'profiles' && changed('active', 'primary', 'backup', 'updated', 'usage')) renderSlots();
  if (section === 'rules' && changed('overrides')) {
    renderCustom();
    rules = null;
  }
  controls();
}

async function poll() {
  if (document.hidden || pending) return;
  stopReading();
  const reader = new AbortController();
  reading = reader;
  const timeout = setTimeout(() => reader.abort(), 14000);
  let gotState = false;
  try {
    const next = await request('state', null, reader.signal);
    if (reader !== reading) return;
    const before = state;
    state = { ...next, overrides: next.overrides || [] };
    gotState = true;
    status(true);
    notice('');
    sample();
    renderPage(before);
    if (section === 'flows' && !paused) {
      const data = await request('connections', null, reader.signal);
      if (reader !== reading) return;
      flows = data;
      renderFlows();
    }
    if (section === 'rules' && !rules) {
      const data = await request('rules', null, reader.signal);
      if (reader !== reading) return;
      rules = data;
      renderRules();
    }
  } catch (error) {
    if (reader !== reading) return;
    notice(reader.signal.aborted ? '读取超时，请稍后重试。' : error.message);
    if (!gotState) {
      status(false);
      samples = [];
      previous = null;
      drawTraffic();
      if (dialog.open) formError('连接已中断，请恢复后再试。');
    }
    controls();
  } finally {
    clearTimeout(timeout);
    if (reading === reader) {
      reading = null;
      el('retry').removeAttribute('aria-busy');
      const delay = online && (section === 'home' || section === 'flows' && !paused) ? 2000 : 8000;
      pollTimer = setTimeout(poll, delay);
    }
  }
}

function navigate(page) {
  if (section === page) return;
  stopReading();
  el(section).hidden = true;
  section = page;
  el(section).hidden = false;
  const current = nav.querySelector('[data-page="' + page + '"]');
  nav.querySelector('[aria-current]').removeAttribute('aria-current');
  current.setAttribute('aria-current', 'page');
  el('title').textContent = current.textContent;
  if (state) renderPage(null);
  if (page === 'flows' && paused) renderFlows();
  window.scrollTo(0, 0);
  poll();
}

const scheme = matchMedia('(prefers-color-scheme: dark)');
function applyTheme(dark) {
  document.documentElement.toggleAttribute('data-dark', dark);
  const title = dark ? '切换浅色模式' : '切换深色模式';
  el('theme').setAttribute('aria-label', title);
  el('theme').title = title;
  el('theme').replaceChildren(icon(dark ? 'sun' : 'moon'));
}

function themePreference() {
  try { return localStorage.getItem('lan31.theme'); } catch { return null; }
}

function systemTheme() {
  const saved = themePreference();
  applyTheme(saved ? saved === 'dark' : scheme.matches);
}

el('theme').onclick = () => {
  const dark = !document.documentElement.hasAttribute('data-dark');
  applyTheme(dark);
  try { localStorage.setItem('lan31.theme', dark ? 'dark' : 'light'); } catch {}
};
scheme.addEventListener('change', systemTheme);
systemTheme();

document.querySelectorAll('[data-page]').forEach(b => { b.onclick = () => navigate(b.dataset.page); });
document.querySelectorAll('[data-region]').forEach(b => { b.onclick = () => select(b.dataset.region); });
el('create').onclick = () => changeRule(state.overrides.length);
el('cancel').onclick = () => dialog.close();
dialog.addEventListener('cancel', e => { if (pending) e.preventDefault(); });
dialog.addEventListener('close', () => {
  dialog.querySelector('form').reset();
  commitForm = null;
});
dialog.querySelector('form').onsubmit = e => {
  e.preventDefault();
  if (!online) return formError('连接已中断，请稍后再试。');
  commitForm?.();
};
el('pause').onclick = () => {
  paused = !paused;
  el('pause').replaceChildren(icon(paused ? 'play' : 'pause-icon'), paused ? '继续' : '暂停');
  renderFlows();
  poll();
};
el('refresh').onclick = () => mutate('refresh', {}, '订阅已更新');
el('flow-filter').oninput = renderFlows;
el('rule-filter').oninput = renderRules;
function reload() {
  el('retry').setAttribute('aria-busy', 'true');
  rules = null;
  poll();
}
el('retry').onclick = reload;
el('error').querySelector('button').onclick = reload;
document.addEventListener('visibilitychange', () => {
  if (document.hidden) stopReading();
  else reload();
});
poll();
