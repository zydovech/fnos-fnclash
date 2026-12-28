'use strict';

const session = document.querySelector('meta[name="lan31-session"]');
const sessionToken = session.content;
session.remove();
document.body.hidden = false;

const host = window.lan31Host;
const homeTitle = document.title;
const el = (id) => document.getElementById(id);
const modes = { rule: '规则分流', direct: '全局直连', global: '全局代理' };
const basePolicies = { DIRECT: '直连', REJECT: '拒绝' };
const dialog = document.querySelector('dialog');
const nav = document.querySelector('nav');
let section = 'home';
let state;
let online = false;
let pending = false;
let checkingUpdate = false;
let paused = false;
let flows = [];
let rules = null;
let samples = [];
let previous;
let pollTimer;
let toastTimer;
let reading;
let commitForm;
let allowOfflineForm = false;

function policyName(key) {
  if (Object.hasOwn(basePolicies, key)) return basePolicies[key];
  if (state?.selector && key === state.selector) return '海外代理';
  return key;
}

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


const DELAY_CONCURRENCY = 4;
let outbound = 'all';
const delays = new Map();
const testingNodes = new Set();
const delayControllers = new Set();
let delayRunId = 0;
let batchState = null;
let autoTestedKey = '';

function status(ok) {
  online = ok;
  el('status').textContent = ok ? '运行中' : '未连接';
  el('status').className = ok ? 'online' : 'offline';
  el('retry').title = ok ? '运行中，点击刷新面板' : '重新连接';
  el('core-status').textContent = ok ? '运行中' : '未连接';
  el('core-status').classList.toggle('good', ok);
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
      headers: {
        'X-Lan31': '1',
        'X-Lan31-CSRF': sessionToken,
        ...(payload ? { 'Content-Type': 'application/json' } : {}),
      },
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


function controls() {
  document.querySelectorAll('[data-write]').forEach(b => {
    b.disabled = pending || !online || Boolean(state?.needsMigration);
  });
  el('migrate').disabled = pending || !online;
  el('create').disabled ||= state?.overrides.length >= 64;
  el('copy-ip').disabled = !state?.gateway;
  el('check-update').disabled = pending || checkingUpdate;
  el('retry').disabled = pending;
  el('submit').disabled = pending;
  el('cancel').disabled = pending;
  el('toggle-url').disabled = pending;
  updateTestAllButton();
}

function measured(label, count, unit = '') {
  const [value, scale] = bytes(count);
  el(label).replaceChildren(value + ' ', element('em', '', scale + unit));
}

function drawTraffic() {
  const recent = samples.at(-1);
  const maxValue = Math.max(1, ...samples.map(s => Math.max(s.upload, s.download)));
  const seconds = recent ? Math.round((recent.at - samples[0].at) / 1000) : 0;
  el('history').textContent = seconds ? '近 ' + seconds + ' 秒' : '采样中';
  for (const key of ['upload', 'download']) {
    const peak = Math.max(0, ...samples.map(s => s[key]));
    if (recent) measured(key, recent[key], '/s');
    else el(key).textContent = '–';
    el('peak-' + key).textContent = (key === 'download' ? '下载峰值 ' : '上传峰值 ') + (recent ? amount(peak) + '/s' : '–');
    const range = recent ? Math.max(1, recent.at - samples[0].at) : 1;
    const points = samples.map(s => [240 - (recent.at - s.at) * 240 / range, 56 - 49 * s[key] / maxValue]);
    const line = points.map(([x, y], i) => {
      if (!i) return 'M' + x + ' ' + y;
      const [lastX, lastY] = points[i - 1];
      const mid = (x + lastX) / 2;
      return 'C' + [mid, lastY, mid, y, x, y].join(' ');
    }).join('');
    el('line-' + key).setAttribute('d', line);
    el('area-' + key).setAttribute('d', line ? line + 'V60H0Z' : '');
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


function currentProfile() {
  return state.profiles.find(p => p.id === state.active);
}

function nameOf(profile) {
  return profile?.name || profile?.host || '未命名配置';
}

function runtime(seconds) {
  if (!Number.isFinite(seconds)) return '–';
  const clock = [seconds / 3600, (seconds / 60) % 60, seconds % 60];
  return clock.map(n => String(Math.floor(n)).padStart(2, '0')).join(':');
}

function summaryMeter(used, total) {
  const level = Math.max(0, Math.min(100, used / total * 100));
  const gauge = element('span', 'gauge');
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 100 100');
  const track = document.createElementNS(svg.namespaceURI, 'circle');
  for (const [key, value] of Object.entries({cx:50,cy:50,r:44,pathLength:100})) track.setAttribute(key, value);
  const arc = track.cloneNode();
  arc.setAttribute('stroke-dasharray', level + ' 100');
  if (level === 0) arc.setAttribute('stroke', 'transparent');
  svg.append(track, arc);
  gauge.append(svg, element('b', '', Math.round(level) + '%'), element('small', '', '已用'));
  return gauge;
}

function quota() {
  const { used = 0, total, expire } = state.usage || {};
  const row = element('span', 'quota');
  const stats = element('span','quota-main');
  if (total > 0) {
    stats.append(element('b', '', amount(used)), ' / ' + amount(total));
    row.append(stats);
  } else {
    row.append(element('span', '', '未提供流量额度'));
  }
  if (expire > 0) {
    const days = Math.ceil((expire * 1000 - Date.now()) / 86400000);
    row.append(element('small', '', days > 0 ? days + ' 天后到期' : '已到期'));
  }
  return row;
}

function planSummary() {
  const plan = el('plan');
  const profile = currentProfile();
  if (!profile) {
    plan.replaceChildren(icon('add'), element('span', '', '添加配置'));
    return;
  }
  const { used = 0, total } = state.usage || {};
  plan.title = nameOf(profile);
  const main = element('span','plan-name');
  main.append(element('b', '', plan.title), quota());
  const mark = total > 0 ? summaryMeter(used, total) : icon('document');
  plan.replaceChildren(mark, main);
}

function nodeLabel(name) {
  const [main, ...detail] = name.split(/\s*\|\s*/);
  const flag = main.match(/^\p{Regional_Indicator}{2}/u)?.[0] || '';
  const title = main.slice(flag.length).trim();
  if (!title) return {title:name, detail:'', flag:''};
  return {title, detail:detail.filter(Boolean).join('   '), flag};
}

function displaySelection() {
  const direct = state.mode === 'direct';
  const current = state.nodes.find(n => n.name === state.selected);
  const active = direct ? '全局直连' : state.selected || '未选择节点';
  const {flag, title, detail} = nodeLabel(active);
  const label = el('selected');
  label.replaceChildren();
  if (flag) label.append(element('span', 'country', flag));
  label.append(element('span', '', title));
  el('node-type').textContent = direct ? 'DIRECT' : [current?.type, detail].filter(Boolean).join('   /   ');
  el('node-type').title = active;
  label.title = active;
  el('node-choice').textContent = direct ? '出站方式' : '当前节点';
  el('node-count').textContent = state.nodes.length + ' 个节点';
}

function home(changed) {
  if (changed('nodes','mode','selected')) displaySelection();
  const hasGateway = Boolean(state.gateway);
  el('copy-ip').hidden = !hasGateway;
  el('service-details').toggleAttribute('data-no-gateway', !hasGateway);
  if (hasGateway) el('ip').textContent = state.gateway;
  el('uptime').textContent = runtime(state.uptime);
  el('count').textContent = state.connections;
  el('tun').textContent = tunLabel();
  el('tun').classList.toggle('good', state.tun === true);
  el('total-download').textContent = '累计 ' + amount(state.download);
  el('total-upload').textContent = '累计 ' + amount(state.upload);
  document.querySelectorAll('[data-mode]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.mode === state.mode)));
  if (state.memory > 0) measured('memory', state.memory + (state.appMemory || 0));
  else el('memory').textContent = performance.now() < 6000 ? '采样中' : '未上报';
  if (changed('profiles', 'usage', 'active', 'updated')) planSummary();
  drawTraffic();
}

function currentDelayKey() {
  return state ? `${state.active || ''}|${state.updated || ''}` : '';
}

function nodesSignature(list) {
  return (list || []).map(n => n.name + '\0' + n.type).join('\n');
}

function visibleNodes() {
  if (!state) return [];
  return state.nodes.filter(n => matches('node-filter', [n.name, n.type]));
}

function nodeDelay(node) {
  if (delays.has(node.name)) return delays.get(node.name);
  if (typeof node.delay === 'number' && node.delay > 0) return node.delay;
  return null;
}

function delayCategory(ms) {
  if (ms == null) return '';
  if (ms < 0) return 'fail';
  if (ms < 200) return 'fast';
  if (ms < 500) return 'mid';
  return 'slow';
}

function paintDelayButton(btn, node) {
  const name = node.name;
  if (testingNodes.has(name)) {
    btn.setAttribute('aria-busy', 'true');
    btn.removeAttribute('data-delay');
    btn.title = '正在测试延迟 ' + name;
    btn.setAttribute('aria-label', btn.title);
    if (!btn.querySelector('use[href="#sync"]')) btn.replaceChildren(icon('sync'));
    return;
  }
  btn.removeAttribute('aria-busy');
  const ms = nodeDelay(node);
  if (ms == null) {
    btn.removeAttribute('data-delay');
    btn.title = '测试延迟 ' + name;
    btn.setAttribute('aria-label', btn.title);
    if (!btn.querySelector('use[href="#speed"]')) btn.replaceChildren(icon('speed'));
    return;
  }
  btn.dataset.delay = delayCategory(ms);
  const label = ms < 0 ? '失败' : ms + ' ms';
  btn.textContent = label;
  const desc = ms < 0 ? '延迟测试失败，点击重测 ' + name : name + ' 延迟 ' + label + '，点击重测';
  btn.title = desc;
  btn.setAttribute('aria-label', desc);
}

function syncDelayButton(name) {
  if (section !== 'nodes' || !state) return;
  const node = state.nodes.find(n => n.name === name);
  if (!node) return;
  for (const btn of el('groups').querySelectorAll('button.delay')) {
    if (btn.dataset.node === name) {
      paintDelayButton(btn, node);
      break;
    }
  }
}

function syncDelayButtons() {
  if (section !== 'nodes' || !state) return;
  const byName = new Map(state.nodes.map(n => [n.name, n]));
  el('groups').querySelectorAll('button.delay').forEach(btn => {
    const node = byName.get(btn.dataset.node);
    if (node) paintDelayButton(btn, node);
  });
}

function updateTestAllButton() {
  const btn = el('test-all');
  if (batchState) {
    btn.setAttribute('aria-busy', 'true');
    const label = '测速中 ' + batchState.done + '/' + batchState.total;
    const text = btn.querySelector('span');
    if (btn.querySelector('use[href="#sync"]') && text) {
      text.textContent = label;
    } else {
      btn.replaceChildren(icon('sync'), element('span', '', label));
    }
    btn.title = '停止测速';
    btn.setAttribute('aria-label', '停止测速，' + label);
  } else {
    btn.removeAttribute('aria-busy');
    if (!btn.querySelector('use[href="#speed"]')) {
      btn.replaceChildren(icon('speed'), element('span', '', '全部测速'));
    } else {
      const text = btn.querySelector('span');
      if (text) text.textContent = '全部测速';
    }
    btn.title = '测试全部节点延迟';
    btn.setAttribute('aria-label', '测试全部节点延迟');
  }
  btn.disabled = pending || !online || Boolean(state?.needsMigration) || (!batchState && visibleNodes().length === 0);
}

function stopDelayTests() {
  delayRunId += 1;
  for (const controller of delayControllers) controller.abort();
  delayControllers.clear();
  testingNodes.clear();
  batchState = null;
  if (section === 'nodes') {
    syncDelayButtons();
    updateTestAllButton();
  }
}

async function probeNodeDelay(nodeName, runId) {
  if (!online || !state?.active || state.needsMigration || testingNodes.has(nodeName)) return false;
  const activeId = state.active;
  testingNodes.add(nodeName);
  syncDelayButton(nodeName);
  const controller = new AbortController();
  delayControllers.add(controller);
  let timedOut = false;
  const timeout = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, 8000);
  try {
    const response = await request('delay', { node: nodeName, id: activeId }, controller.signal);
    if (runId !== delayRunId || state?.active !== activeId) return false;
    const ms = Number(response?.delay);
    delays.set(nodeName, Number.isFinite(ms) && ms > 0 ? Math.round(ms) : -1);
    return true;
  } catch {
    if (runId !== delayRunId || state?.active !== activeId) return false;
    if (controller.signal.aborted && !timedOut) return false;
    delays.set(nodeName, -1);
    return true;
  } finally {
    clearTimeout(timeout);
    delayControllers.delete(controller);
    testingNodes.delete(nodeName);
    syncDelayButton(nodeName);
  }
}

function testSingleNode(nodeName) {
  if (pending || !online || !state?.active || state.needsMigration || testingNodes.has(nodeName)) return;
  const runId = delayRunId;
  const batch = batchState;
  const countedInBatch = Boolean(batch && batch.runId === runId && batch.targets.has(nodeName) && !batch.started.has(nodeName));
  if (countedInBatch) batch.started.add(nodeName);
  const task = probeNodeDelay(nodeName, runId).finally(() => {
    if (countedInBatch && batchState === batch && batch.runId === runId) {
      batch.done += 1;
      updateTestAllButton();
    }
  });
  if (countedInBatch) batch.extras.push(task);
}

async function runBatchDelayTest(names) {
  if (pending || !online || !state?.active || state.needsMigration) return;
  const list = [...new Set(names)];
  if (!list.length) return;
  stopDelayTests();
  const runId = delayRunId;
  const batch = { runId, total: list.length, done: 0, targets: new Set(list), started: new Set(), extras: [] };
  batchState = batch;
  updateTestAllButton();
  let cursor = 0;
  const workers = Array.from({ length: Math.min(DELAY_CONCURRENCY, list.length) }, async () => {
    while (cursor < list.length && runId === delayRunId && section === 'nodes') {
      const name = list[cursor++];
      if (batch.started.has(name)) continue;
      batch.started.add(name);
      await probeNodeDelay(name, runId);
      if (batchState === batch && runId === delayRunId) {
        batch.done += 1;
        updateTestAllButton();
      }
    }
  });
  await Promise.all(workers);
  while (batch.extras.length && batchState === batch && runId === delayRunId) {
    const pendingExtras = batch.extras.splice(0);
    await Promise.all(pendingExtras);
  }
  if (batchState === batch && runId === delayRunId) {
    batchState = null;
    updateTestAllButton();
  }
}

function maybeAutoTestNodes() {
  if (section !== 'nodes' || !state || !online || state.needsMigration || pending || batchState) return;
  const key = currentDelayKey();
  if (autoTestedKey === key) return;
  autoTestedKey = key;
  const missing = state.nodes.filter(n => nodeDelay(n) == null && !testingNodes.has(n.name)).map(n => n.name);
  if (missing.length) runBatchDelayTest(missing);
}

function renderGroups() {
  const items = visibleNodes();
  el('node-stats').textContent = items.length + ' / ' + state.nodes.length;
  el('active-profile').textContent = nameOf(currentProfile());
  const direct = state.mode === 'direct';
  el('node-hint').hidden = !direct;
  el('node-hint').textContent = direct ? '当前为直连模式' : '';
  const entries = items.map(node => {
    const chosen = state.selected === node.name;
    const row = element('div', chosen ? 'node current' : 'node');
    const data = { node: node.name, id: state.active };
    const entry = button('node-choice', '选择 ' + node.name, () => {
      if (!chosen) mutate('select', data, '已选择 ' + node.name);
    });
    entry.setAttribute('aria-pressed', String(chosen));
    const {title, flag, detail} = nodeLabel(node.name);
    const label = element('span','node-text');
    label.append(element('strong', '', title), element('small', '', [node.type, detail].filter(Boolean).join('  /  ')));
    entry.replaceChildren(flag ? element('span','country',flag) : icon('globe'), label);
    if (chosen) entry.append(icon('check'));
    const check = button('delay', '测试延迟 ' + node.name, () => {
      testSingleNode(node.name);
    }, 'speed');
    check.dataset.node = node.name;
    paintDelayButton(check, node);
    row.append(entry, check);
    return row;
  });
  el('groups').replaceChildren(...(entries.length ? entries : [empty(state.nodes.length ? '没有匹配的节点' : '暂无节点，请更新配置。')]));
  controls();
}

function subscriptionUsage(card) {
  const { used, total, expire } = state.usage || {};
  const report = element('div', 'report');
  const numbers = element('div');
  numbers.append(element('small', '', '订阅流量'), quota());
  if (total > 0) report.append(summaryMeter(used, total));
  report.append(numbers);
  card.append(report);
  const times = element('div', 'times');
  const updated = date(state.updated);
  if (updated) times.append(element('span', '', '上次更新  ' + updated));
  if (expire > 0) times.append(element('span', '', '到期日期  ' + new Date(expire * 1000).toLocaleDateString('zh-CN')));
  if (times.childElementCount) card.append(times);
}

function renderSlots() {
  const cards = state.profiles.map(profile => {
    const active = state.active === profile.id;
    const card = element('section', 'surface subscription' + (active ? ' current' : ''));
    const identity = element('div','sub-name');
    const label = element('div');
    const name = element('h2','',nameOf(profile));
    label.append(name);
    if (active) name.append(element('span', 'badge', '使用中'));
    if (profile.transport === 'http') label.append(element('small', 'http-source', 'HTTP · ' + profile.host));
    else if (profile.host && profile.host !== nameOf(profile)) label.append(element('small', '', profile.host));
    identity.append(icon('document'),label);
    card.append(identity);
    const selected = active ? state.selected : profile.selected;
    if (selected) {
      const node = element('div','sub-node');
      node.append(element('small','',active ? '当前节点' : '上次选择'),element('b','',selected));
      card.append(node);
    }
    if (active) subscriptionUsage(card);
    const actions = element('div', 'actions');
    if (!active) actions.append(button('text danger', '删除', () => changeProfile('delete', profile)));
    actions.append(button('soft', '编辑', () => changeProfile('edit', profile)));
    if (!active) actions.append(button('primary', '使用此配置', () => changeProfile('activate', profile)));
    card.append(actions);
    return card;
  });
  el('slots').replaceChildren(...cards);
}

function renderCustom() {
  const items = state.overrides.map(({ domain, policy }, i) => {
    const row = element('div', 'list-row');
    row.append(element('strong', '', domain), element('span', 'policy', policyName(policy)),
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


function targetName(flow) {
  const key = flow.chain?.split(' / ')[0];
  return policyName(key) || '–';
}

function table(target, items, detailed) {
  const heading = element('div', 'table-row');
  for (const label of ['来源', '目标', '出口', '下载', '上传']) heading.append(element('span', '', label));
  const rows = items.map(f => {
    const row = element('div', 'table-row');
    const exit = targetName(f);
    const exitLabel = detailed ? exit : nodeLabel(exit).title;
    const fields = [[f.source, f.network?.toUpperCase()], [f.host, date(f.start)], [exitLabel, f.rule, exit]];
    for (const [primary, secondary, fullText] of fields) {
      const col = element('div');
      col.title = fullText || primary || '–';
      col.append(element('strong', '', primary || '–'));
      if (detailed) col.append(element('small', '', secondary));
      row.append(col);
    }
    row.append(element('span', '', amount(f.download)), element('span', '', amount(f.upload)));
    return row;
  });
  if (rows.length) {
    el(target).replaceChildren(heading, ...rows);
    return;
  }
  const placeholder = element('div', 'no-traffic');
  placeholder.append(icon('live'), element('span', '', flows.length ? '没有匹配的连接' : '暂无活跃连接'));
  el(target).replaceChildren(placeholder);
}

function renderFlows() {
  if (section === 'home') {
    const byType = {
      all: flows,
      direct: flows.filter(f => f.chain === 'DIRECT'),
      proxy: flows.filter(f => f.chain && !['DIRECT','REJECT','REJECT-DROP','PASS'].includes(f.chain)),
    };
    const labels = { all:'全部', direct:'直连', proxy:'代理' };
    document.querySelectorAll('[data-out]').forEach(b => {
      const value = b.dataset.out;
      b.textContent = labels[value] + (value === 'all' ? '' : ' ' + byType[value].length);
      b.setAttribute('aria-pressed', String(outbound === value));
    });
    table('preview-table', byType[outbound].slice(0, 5), false);
  }
  if (section === 'flows') {
    const items = flows.filter(f => matches('flow-filter', [f.host, f.source, f.network, f.chain, f.rule, targetName(f)]));
    el('flow-stats').textContent = (paused ? '已暂停，' : '') + items.length + ' / ' + flows.length;
    table('flow-list', items, true);
  }
}

function renderRules() {
  if (!rules) return;
  const items = rules.filter(r => matches('rule-filter', [r.type, r.payload, r.proxy, policyName(r.proxy)]));
  const rows = items.map(rule => {
    const row = element('div', 'list-row');
    const target = element('div');
    target.append(element('strong', '', rule.payload || '其他地址'), element('small', '', rule.type));
    row.append(target, element('span', 'policy', policyName(rule.proxy)));
    return row;
  });
  el('rule-stats').textContent = rows.length + ' / ' + rules.length;
  el('rule-list').replaceChildren(...(rows.length ? rows : [empty('没有匹配的规则')]));
}

function setURLVisible(visible) {
  const field = el('url');
  const toggle = el('toggle-url');
  field.type = visible ? 'text' : 'password';
  toggle.setAttribute('aria-pressed', String(visible));
  toggle.title = visible ? '隐藏链接' : '显示链接';
  toggle.setAttribute('aria-label', toggle.title);
  toggle.replaceChildren(icon(visible ? 'eye-off' : 'eye'));
}

function openForm(title, label, hint, kind, commit, offlineAllowed = false) {
  dialog.querySelector('form').reset();
  setURLVisible(false);
  el('caption').textContent = title;
  el('submit').textContent = label;
  el('explain').textContent = hint;
  el('subscription-form').hidden = kind !== 'subscription';
  el('rule-form').hidden = kind !== 'rule';
  el('update-form').hidden = kind !== 'update';
  el('cancel').hidden = false;
  el('form-error').hidden = true;
  commitForm = commit;
  allowOfflineForm = offlineAllowed;
  if (host) {
    history.pushState({page:section, sheet:true}, '');
    el('caption').autofocus = true;
  }
  dialog.showModal();
  if (host) {
    fitSheet();
    dialog.scrollTop = 0;
    return;
  }
  if (kind === 'subscription') el('url').focus();
  if (kind === 'rule') el('domain').focus();
}

function formError(message) {
  el('form-error').textContent = message;
  el('form-error').hidden = false;
}


const sourceHint = el('link-hint').textContent;
const httpWarning = '飞牛将通过 HTTP 明文下载订阅，链接和节点信息可能被截获或篡改。请只使用可信来源。';

function changeProfile(action, profile) {
  const active = profile?.id === state.active;
  const title = nameOf(profile);
  const messages = {
    add: ['添加配置', '添加', '保存后可在配置列表中手动切换。', '已添加配置'],
    edit: ['编辑配置', '保存', active ? '更换当前链接将重载配置，连接可能短暂中断，出站模式将恢复为规则。' : '保存后不会切换当前配置。', '配置已保存'],
    activate: ['使用“' + title + '”？', '切换', '将重载配置和节点，所有经过此网关的设备都可能短暂断网，出站模式将恢复为规则。', '已切换配置'],
    delete: ['删除“' + title + '”？', '删除', '删除后无法恢复。请确保已保存订阅链接。', '配置已删除'],
  };
  const [caption, label, hint, success] = messages[action];
  const editing = action === 'add' || action === 'edit';
  const original = state.active;
  const activatingHTTP = action === 'activate' && profile?.transport === 'http';
  openForm(caption, label, activatingHTTP ? httpWarning + hint : hint, editing ? 'subscription' : '', () => {
    const now = state.profiles.find(p => p.id === profile?.id);
    if (profile && (original !== state.active || !now || now.host !== profile.host || now.name !== profile.name || now.transport !== profile.transport)) {
      return formError('配置已发生变化，请关闭后重新确认。');
    }
    const payload = { action };
    if (profile) payload.id = profile.id;
    if (editing) {
      payload.name = el('profile-name').value.trim();
      if (payload.name.includes('://')) return formError('请将订阅地址填写在链接栏。');
      const link = el('url').value.trim();
      if (link || action === 'add') {
        const base = link.split('#')[0];
        if (!base) return formError('请输入订阅链接。');
        if (!/^https?:\/\//i.test(base)) return formError('仅支持 http:// 或 https:// 开头的订阅链接。');
        if (/\s/.test(base)) return formError('订阅链接不能包含空格或换行，请检查是否误粘贴了多余内容。');
        if (!/^https?:\/\/[^\s]+$/i.test(base)) return formError('请填写完整的 HTTP 或 HTTPS 订阅链接。');
        try {
          payload.sealed = window.sealURL(base, state.publicKey);
        } catch {
          return formError('链接加密失败，请检查长度或刷新页面后重试。');
        }
      }
    }
    mutate('subscription', payload, success);
  });
  if (editing) {
    el('profile-name').value = profile?.name || '';
    const field = el('url');
    field.placeholder = profile ? '留空保留原链接' : 'http:// 或 https://';
    field.oninput = () => {
      const value = field.value.trim();
      const http = value ? /^http:\/\//i.test(value) : profile?.transport === 'http';
      const note = el('link-hint');
      note.textContent = http ? httpWarning : sourceHint;
      note.classList.toggle('http-source', http);
    };
    field.oninput();
    if (!host) el('profile-name').focus();
  }
}

function chooseMode(mode) {
  if (mode === state.mode) return;
  const info = {
    global: '所有经过此网关的流量都将走代理，国内访问也会受到影响。',
    direct: '所有经过此网关的流量都将直连，部分海外网站可能无法访问。',
    rule: '所有经过此网关的设备都将按规则分流，国内和未匹配的地址默认直连。',
  };
  openForm('切换到' + modes[mode] + '？', '切换', info[mode] + '重载配置后恢复规则模式。', '',
    () => mutate('mode', { mode }, '已切换到' + modes[mode]));
}

function changeRule(index, deleting = false) {
  const original = state.overrides;
  const rule = original[index];
  const title = deleting ? '删除 ' + rule.domain + '？' : rule ? '编辑规则' : '添加规则';
  el('proxy-policy').value = state.selector || 'Proxy';
  openForm(title, deleting ? '删除' : '保存', '更改规则将重载配置，连接可能短暂中断，出站模式将恢复为规则。', deleting ? '' : 'rule', () => {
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
  const updating = endpoint === 'update';
  if (pending || (!updating && (!online || state.needsMigration && endpoint !== 'migrate'))) return;
  if (['subscription', 'refresh', 'migrate', 'overrides', 'update'].includes(endpoint)) stopDelayTests();
  pending = true;
  stopReading();
  controls();
  el('form-error').hidden = true;
  const submitLabel = el('submit').textContent;
  if (dialog.open) el('submit').textContent = updating ? '更新中…' : '处理中…';
  if (endpoint === 'refresh') {
    el('refresh').setAttribute('aria-busy','true');
    el('quick-refresh').setAttribute('aria-busy','true');
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 95000);
  let restarting = false;
  try {
    await request(endpoint, payload, controller.signal);
    if (payload.sealed) el('url').value = '';
    if (dialog.open) dialog.close();
    if (updating) {
      restarting = true;
      toast(success);
      setTimeout(() => { try { window.location.reload(); } catch {} }, 1500);
    } else {
      rules = null;
      if (['subscription','refresh'].includes(endpoint)) {
        delays.clear();
        autoTestedKey = '';
      }
      toast(success);
    }
  } catch (e) {
    const message = controller.signal.aborted ? '操作超时，请先检查是否已生效。' : e.message;
    if (dialog.open) formError(message);
    else toast(message);
  } finally {
    clearTimeout(timeout);
    el('submit').textContent = submitLabel;
    el('refresh').removeAttribute('aria-busy');
    el('quick-refresh').removeAttribute('aria-busy');
    pending = false;
    if (!restarting) {
      controls();
      poll();
    }
  }
}

function tunLabel() {
  if (state.tun == null) return '–';
  return state.tun ? '已启用' : '已关闭';
}

function renderPage(before) {
  const changed = (...keys) => !before || keys.some(k => JSON.stringify(state[k]) !== JSON.stringify(before[k]));
  el('version').textContent = state.version || '–';
  el('proxy-policy').value = state.selector || 'Proxy';
  el('migration').hidden = !state.needsMigration;
  if (before && changed('active','updated')) {
    stopDelayTests();
    delays.clear();
    autoTestedKey = '';
  }
  if (section === 'home') home(changed);
  if (section === 'nodes') {
    const nodesChanged = !before || nodesSignature(state.nodes) !== nodesSignature(before.nodes);
    if (nodesChanged || changed('selected','active','profiles','mode','updated')) renderGroups();
    else if (changed('nodes')) syncDelayButtons();
    maybeAutoTestNodes();
  }
  if (section === 'profiles' && changed('active','profiles','updated','usage','selected')) renderSlots();
  if (section === 'rules' && changed('overrides')) {
    renderCustom();
    rules = null;
  }
  if (section === 'tools') {
    el('tools-app').textContent = state.appVersion ? 'v' + String(state.appVersion).replace(/^v/i, '') : '–';
    el('tools-gateway-row').hidden = !state.gateway;
    if (state.gateway) el('tools-gateway').textContent = state.gateway;
    el('app-memory').textContent = state.appMemory > 0 ? amount(state.appMemory) : '–';
    el('core-memory').textContent = state.memory > 0 ? amount(state.memory) : '–';
    el('tools-core').textContent = 'Mihomo ' + state.version;
    el('tools-mode').textContent = modes[state.mode] || '–';
    el('tools-tun').textContent = tunLabel();
    el('tools-rules').textContent = state.overrides.length + ' 条自定义规则';
    el('tools-flows').textContent = state.connections;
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
    state = { ...next, overrides: next.overrides || [], nodes: next.nodes || [], profiles: next.profiles || [] };
    gotState = true;
    status(true);
    notice('');
    sample();
    renderPage(before);
    if (section === 'home' || section === 'flows' && !paused) {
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
      stopDelayTests();
      autoTestedKey = '';
      samples = [];
      previous = null;
      drawTraffic();
      if (dialog.open && !allowOfflineForm) formError('连接已中断，请恢复后再试。');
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
  if (section === 'nodes') stopDelayTests();
  el(section).hidden = true;
  section = page;
  el(section).hidden = false;
  const navPage = page === 'rules' ? 'tools' : page;
  if (page === 'nodes') {
    el('node-filter').value = '';
    autoTestedKey = '';
  }
  const current = nav.querySelector('[data-page="' + navPage + '"]');
  nav.querySelector('[aria-current]').removeAttribute('aria-current');
  current.setAttribute('aria-current', 'page');
  el('title').textContent = page === 'rules' ? '分流规则' : current.textContent;
  if (host) {
    document.title = page === 'home' ? homeTitle : el('title').textContent;
    host.sdk?.setTitle(document.title).catch(() => {});
  }
  el('retry').hidden = page === 'profiles';
  el('add-profile').hidden = page !== 'profiles';
  el('back-tools').hidden = page !== 'rules';
  if (state) renderPage(null);
  if (page === 'flows' || page === 'home') renderFlows();
  window.scrollTo(0, 0);
  poll();
}

const scheme = matchMedia('(prefers-color-scheme: dark)');
function applyTheme(dark) {
  document.documentElement.toggleAttribute('data-dark', dark);
  el('quick-theme').replaceChildren(icon(dark ? 'sun' : 'moon'));
  el('quick-theme').title = dark ? '切换到浅色模式' : '切换到深色模式';
  el('theme').setAttribute('aria-pressed', String(dark));
  el('theme').querySelector('small').textContent = dark ? '已开启' : '已关闭';
}


function themePreference() {
  try { return localStorage.getItem('lan31.theme'); } catch { return null; }
}

function systemTheme() {
  const saved = host ? host.override ?? host.theme : themePreference();
  applyTheme(saved === 'dark' || saved !== 'light' && scheme.matches);
}

el('quick-theme').onclick = el('theme').onclick = () => {
  const dark = !document.documentElement.hasAttribute('data-dark');
  applyTheme(dark);
  if (host) {
    host.override = dark ? 'dark' : 'light';
    return;
  }
  try { localStorage.setItem('lan31.theme', dark ? 'dark' : 'light'); } catch {}
};
scheme.addEventListener('change', systemTheme);
systemTheme();

function fitSheet() {
  if (!dialog.open || !window.visualViewport) return;
  const {height, offsetTop} = window.visualViewport;
  dialog.toggleAttribute('data-short', height < 280);
  dialog.style.setProperty('--visible', height + 'px');
  dialog.style.setProperty('--keyboard', Math.max(0, window.innerHeight - height - offsetTop) + 'px');
}

function selectPage(page) {
  if (host && section === 'rules' && page !== 'rules') {
    history.back();
  } else if (host && page === 'rules') {
    history.pushState({page}, '');
  }
  navigate(page);
}

function decodeReply(value) {
  return typeof value === 'string' ? JSON.parse(value) : value;
}

async function readMobileTheme(method) {
  let timer;
  try {
    const timeout = new Promise(resolve => {timer = setTimeout(resolve, 1600);});
    const result = await Promise.race([window.flutter_inappwebview.callHandler(method), timeout]);
    const reply = decodeReply(result);
    if (!reply || reply.success === false || reply.error || (reply.code != null && Number(reply.code) !== 0)) return;
    const info = decodeReply(reply.result ?? reply.data ?? reply);
    const theme = info?.theme ?? info?.nightMode;
    if (theme === true || theme === 'dark') return 'dark';
    if (theme === false || theme === 'light') return 'light';
  } catch {
    return;
  } finally {
    clearTimeout(timer);
  }
}

async function syncMobileTheme() {
  host.theme = await readMobileTheme('getPlatformConfig') ?? await readMobileTheme('getAppMessage');
  systemTheme();
}

if (host) {
  syncMobileTheme();
  import('./trim.js').then(async ({TrimApp}) => {
    const sdk = new TrimApp({appName:'lan31'});
    await sdk.ready();
    host.sdk = sdk;
  }).catch(() => {});
  history.replaceState({page:'home'}, '');
  window.addEventListener('popstate', event => {
    if (dialog.open) {
      if (pending) history.pushState({page:section, sheet:true}, '');
      else dialog.close();
      return;
    }
    if (section === 'rules') navigate('tools');
    else if (event.state?.page === 'rules' && !event.state.sheet) navigate('rules');
  });
  window.visualViewport?.addEventListener('resize', fitSheet);
  window.visualViewport?.addEventListener('scroll', fitSheet);
  dialog.addEventListener('click', event => {
    if (event.target === dialog && event.clientY < dialog.getBoundingClientRect().top && !pending) dialog.close();
  });
}
document.querySelectorAll('[data-page]').forEach(b => { b.onclick = () => selectPage(b.dataset.page); });

el('collapse').onclick = () => {
  const compact = document.documentElement.toggleAttribute('data-compact');
  el('collapse').title = compact ? '展开侧栏' : '收起侧栏';
  el('collapse').setAttribute('aria-label', el('collapse').title);
};
document.querySelectorAll('[data-mode]').forEach(b => { b.onclick = () => chooseMode(b.dataset.mode); });
document.querySelectorAll('[data-out]').forEach(b => { b.onclick = () => { outbound = b.dataset.out; renderFlows(); }; });
el('copy-ip').onclick = async () => {
  if (!state?.gateway) return;
  try {
    await navigator.clipboard.writeText(state.gateway);
    toast('已复制内网 IP');
  } catch {
    const selection = window.getSelection();
    selection.selectAllChildren(el('ip'));
    if (document.execCommand?.('copy')) toast('已复制内网 IP');
    else toast('已选中内网 IP，请手动复制。');
  }
};
function appendInlineMarkdown(parent, rawText) {
  const text = rawText
    .replace(/\s+by\s+@[\w-]+\s+in\s+https?:\/\/\S+\/pull\/(\d+)\s*$/i, ' (#$1)')
    .replace(/\s+in\s+https?:\/\/\S+\/pull\/(\d+)\s*$/i, ' (#$1)');
  const pattern = /`([^`\n]+)`|\*\*([^*\n]+)\*\*|\[([^\]\n]+)\]\((https?:\/\/[^)\s]+)\)/g;
  let last = 0;
  for (const match of text.matchAll(pattern)) {
    if (match.index > last) parent.append(document.createTextNode(text.slice(last, match.index)));
    if (match[1] != null) parent.append(element('code', '', match[1]));
    else if (match[2] != null) parent.append(element('strong', '', match[2]));
    else parent.append(document.createTextNode(match[3]));
    last = match.index + match[0].length;
  }
  if (last < text.length) parent.append(document.createTextNode(text.slice(last)));
}

function renderReleaseNotes(container, raw) {
  container.replaceChildren();
  const stopHeadings = new Set(['下载', 'download', 'downloads', 'assets', '校验', 'checksum', 'checksums', 'new contributors']);
  const skipHeadings = new Set(['更新内容', '更新日志', "what's changed", 'whats changed', 'changelog']);
  let list = null;
  const flushList = () => {
    if (list) {
      container.append(list);
      list = null;
    }
  };
  for (const line of String(raw || '').replace(/\r\n?/g, '\n').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) {
      flushList();
      continue;
    }
    if (/^[-*_ ]{3,}$/.test(trimmed) && !/[a-z0-9\u4e00-\u9fff]/i.test(trimmed)) continue;
    if (/^[*_ ]*full changelog[*_ ]*[:：]/i.test(trimmed)) continue;
    const headingMatch = trimmed.match(/^#{1,6}\s+(.+?)\s*#*\s*$/);
    if (headingMatch) {
      flushList();
      const heading = headingMatch[1].replace(/[:：]+$/, '').trim();
      const key = heading.toLowerCase();
      if (stopHeadings.has(key)) break;
      if (skipHeadings.has(key)) continue;
      const h = element('h3');
      appendInlineMarkdown(h, heading);
      container.append(h);
      continue;
    }
    const bulletMatch = trimmed.match(/^(?:[-*•]|\d+\.)\s+(.+)$/);
    if (bulletMatch) {
      if (!list) list = element('ul');
      const li = element('li', line.length - line.trimStart().length >= 2 ? 'sub' : '');
      appendInlineMarkdown(li, bulletMatch[1]);
      list.append(li);
      continue;
    }
    flushList();
    const p = element('p');
    appendInlineMarkdown(p, trimmed);
    container.append(p);
  }
  flushList();
  container.hidden = container.childElementCount === 0;
}

async function checkForUpdate() {
  if (pending || checkingUpdate) return;
  checkingUpdate = true;
  el('update-hint').textContent = '检查中…';
  controls();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 16000);
  try {
    const info = await request('update', null, controller.signal);
    if (!info.available) {
      el('update-hint').textContent = '已是最新';
      toast('当前已是最新版本（v' + String(info.current || '').replace(/^v/i, '') + '）');
      return;
    }
    const currentVer = 'v' + String(info.current || '').replace(/^v/i, '');
    const latestVer = 'v' + String(info.latest || '').replace(/^v/i, '');
    el('update-hint').textContent = '发现 ' + latestVer;
    const detail = info.canApply
      ? '确认后将校验安装包并重启面板，旁路由转发不受影响。'
      : '当前环境未启用应用内自更新，请从 GitHub Releases 下载最新安装包并通过飞牛应用中心升级。';
    const populateUpdate = () => {
      el('update-current').textContent = currentVer;
      el('update-latest').textContent = latestVer;
      renderReleaseNotes(el('update-notes'), info.notes || '');
      el('cancel').hidden = !info.canApply;
    };
    if (!info.canApply) {
      openForm('发现新版本 ' + latestVer, '知道了', detail, 'update', () => dialog.close(), true);
      populateUpdate();
      return;
    }
    openForm('更新到 ' + latestVer + '？', '立即更新', detail, 'update', () => {
      mutate('update', { version: info.latest }, '已更新到 ' + latestVer + '，正在重启应用…');
    }, true);
    populateUpdate();
  } catch (e) {
    el('update-hint').textContent = '';
    toast(controller.signal.aborted ? '检查更新超时，请稍后重试。' : e.message);
  } finally {
    clearTimeout(timer);
    checkingUpdate = false;
    controls();
  }
}
el('check-update').onclick = checkForUpdate;
el('migrate').onclick = () => openForm('启用全部节点？','启用',
  '将取消地区筛选，保留当前节点和分流规则。重载期间连接可能短暂中断，不会自动切换节点。','',
  () => mutate('migrate', {}, '已启用全部节点'));
el('node-filter').oninput = () => { if (state) renderGroups(); };
el('test-all').onclick = () => {
  if (batchState) {
    autoTestedKey = currentDelayKey();
    stopDelayTests();
    return;
  }
  autoTestedKey = currentDelayKey();
  runBatchDelayTest(visibleNodes().map(n => n.name));
};
el('add-profile').onclick = () => changeProfile('add');
el('create').onclick = () => changeRule(state.overrides.length);
el('cancel').onclick = () => dialog.close();
el('toggle-url').onclick = () => {
  setURLVisible(el('url').type === 'password');
  if (!host) el('url').focus();
};
dialog.addEventListener('cancel', e => { if (pending) e.preventDefault(); });
dialog.addEventListener('close', () => {
  if (host && history.state?.sheet) history.back();
  dialog.querySelector('form').reset();
  setURLVisible(false);
  commitForm = null;
  allowOfflineForm = false;
});
dialog.querySelector('form').onsubmit = e => {
  e.preventDefault();
  if (!online && !allowOfflineForm) return formError('连接已中断，请稍后再试。');
  commitForm?.();
};
el('pause').onclick = () => {
  paused = !paused;
  el('pause').replaceChildren(icon(paused ? 'play' : 'pause-icon'), paused ? '继续' : '暂停');
  renderFlows();
  poll();
};

el('refresh').onclick = el('quick-refresh').onclick = () => mutate('refresh', {id:state.active}, '配置已更新');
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
  if (document.hidden) {
    stopReading();
    if (batchState || testingNodes.size) {
      stopDelayTests();
      autoTestedKey = '';
    }
  } else {
    reload();
    if (host) syncMobileTheme();
  }
});
poll();
