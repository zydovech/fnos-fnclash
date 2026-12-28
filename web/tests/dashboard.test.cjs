'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { JSDOM } = require('jsdom');

const read = file => readFileSync(join(__dirname, '..', file), 'utf8');
const origin = 'http://nas.invalid';
const path = '/app/lan31/';
const html = read('index.html').replace('{{session}}', 'test-window');
const options = { runScripts: 'outside-only', pretendToBeVisual: true };

function launch(t, desktop) {
  const doc = desktop ? '<iframe src="' + path + '"></iframe>' : html;
  const browser = new JSDOM(doc, { ...options, url: origin + (desktop ? '/' : path) });
  t.after(() => browser.window.close());
  if (!desktop) return browser.window;
  const frame = browser.window.frames[0];
  frame.document.open();
  frame.document.write(html);
  frame.document.close();
  return frame;
}

test('opening the app directly reveals no dashboard or controls', t => {
  const w = launch(t, false);
  w.eval(read('launch.js'));
  assert.equal(w.document.querySelector('button'), null);
  assert(!w.document.documentElement.outerHTML.includes('test-window'));
});

test('the dashboard preserves full node names, shows cached delays, auto-tests untested nodes on the proxy page without blocking selection', async t => {
  const w = launch(t, true);
  const query = selector => w.document.querySelector(selector);
  const queryAll = selector => [...w.document.querySelectorAll(selector)];
  const tick = () => new Promise(resolve => setImmediate(resolve));
  const flush = async (n = 6) => { for (let i = 0; i < n; i++) await tick(); };
  const errors = [];
  w.addEventListener('error', event => errors.push(event.message));
  w.matchMedia = () => ({ matches: false, addEventListener() {} });
  w.scrollTo = () => {};
  const first = 'Singapore A01 | IEPL | x2';
  const second = 'Tokyo B02 | <script> | x1';
  const third = 'US C03 | Standard';
  const fourth = 'Dead D04 | Offline';
  const state = {
    mode: 'rule', selected: first, connections: 0, download: 0, upload: 0, appMemory: 100, memory: 200,
    active: 'one', updated: '2026-01-01T00:00:00Z', profiles: [{ id: 'one', name: 'Sample' }], usage: { used: 88, total: 300 },
    nodes: [
      { name: first, type: 'Shadowsocks', delay: 85 },
      { name: second, type: 'Shadowsocks' },
      { name: third, type: 'Vmess' },
      { name: fourth, type: 'Trojan' },
    ],
  };
  const changes = [];
  const delayCalls = [];
  const pendingDelayResolvers = new Map();
  w.fetch = async (url, request) => {
    if (request.headers['X-Lan31-CSRF'] !== 'test-window') errors.push('Missing window credential');
    if (request.method === 'POST') {
      const data = JSON.parse(request.body);
      if (url.endsWith('/delay')) {
        delayCalls.push(data.node);
        return await new Promise((resolve, reject) => {
          const onAbort = () => reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
          if (request.signal?.aborted) return onAbort();
          request.signal?.addEventListener('abort', onAbort, { once: true });
          pendingDelayResolvers.set(data.node, result => {
            request.signal?.removeEventListener('abort', onAbort);
            if (result instanceof Error) return resolve({ ok: false, status: 502, json: async () => ({ error: result.message }) });
            resolve({ ok: true, status: 200, json: async () => ({ delay: result }) });
          });
        });
      }
      changes.push([url, data]);
      if (url.endsWith('/select')) state.selected = data.node;
    }
    const response = url.endsWith('/state') ? structuredClone(state) : [];
    return { ok: true, status: 200, json: async () => response };
  };
  w.eval(read('launch.js'));
  assert(query('script[src="/app/lan31/app.js"]'));
  w.eval(read('app.js'));
  await flush();
  assert.match(query('#selected').textContent, /Singapore A01/);
  assert.match(query('#node-type').textContent, /IEPL.*x2/);
  assert.match(query('#plan').textContent, /29%/);
  assert.match(query('#plan').textContent, /Sample/);
  // Never runs delay tests while staying on dashboard home.
  assert.deepEqual(delayCalls, []);

  // Entering the proxy page shows cached delay immediately and auto-tests only untested nodes.
  query('#pick').click();
  await flush();
  assert.deepEqual(delayCalls, [second, third, fourth]);
  const delayBtn = name => queryAll('#groups button.delay').find(b => b.dataset.node === name);
  assert.equal(delayBtn(first).textContent, '85 ms');
  assert.equal(delayBtn(first).dataset.delay, 'fast');
  assert.equal(delayBtn(second).getAttribute('aria-busy'), 'true');
  assert.equal(query('#test-all').getAttribute('aria-busy'), 'true');
  assert.match(query('#test-all').textContent, /测速中 0\/3/);

  // Other buttons (node selection, filter, cached node delay re-test) are NOT locked while probing.
  assert.equal(query('#test-all').disabled, false);
  const field = query('#node-filter');
  field.value = 'Tokyo';
  field.dispatchEvent(new w.Event('input'));
  assert(!query('#groups script'));
  assert(!query('#groups').textContent.includes('Singapore'));
  assert.match(query('#groups').textContent, /Tokyo B02/);
  const choiceBtn = query('#groups [aria-pressed]');
  assert.equal(choiceBtn.disabled, false);
  choiceBtn.click();
  await flush();
  assert.deepEqual(changes, [[path + 'api/select', { id: 'one', node: second }]]);

  // Clear filter and resolve auto-test probes with mid, slow, and fail outcomes.
  field.value = '';
  field.dispatchEvent(new w.Event('input'));
  pendingDelayResolvers.get(second)(260);
  pendingDelayResolvers.get(third)(620);
  pendingDelayResolvers.get(fourth)(new Error('timeout'));
  pendingDelayResolvers.clear();
  await flush();
  assert.equal(delayBtn(second).textContent, '260 ms');
  assert.equal(delayBtn(second).dataset.delay, 'mid');
  assert.equal(delayBtn(third).textContent, '620 ms');
  assert.equal(delayBtn(third).dataset.delay, 'slow');
  assert.equal(delayBtn(fourth).textContent, '失败');
  assert.equal(delayBtn(fourth).dataset.delay, 'fail');
  assert.equal(query('#test-all').hasAttribute('aria-busy'), false);
  assert.match(query('#test-all').textContent, /全部测速/);

  // Clicking "全部测速" re-tests all displayed nodes (including cached ones) and clicking again cancels.
  delayCalls.length = 0;
  query('#test-all').click();
  await flush();
  assert.deepEqual(delayCalls, [first, second, third, fourth]);
  assert.equal(query('#test-all').getAttribute('aria-busy'), 'true');
  query('#test-all').click();
  await flush();
  assert.equal(query('#test-all').hasAttribute('aria-busy'), false);
  // Cancelled nodes keep their previous delay instead of being marked failed.
  assert.equal(delayBtn(first).textContent, '85 ms');
  assert.equal(delayBtn(second).textContent, '260 ms');

  // Clicking a single node's delay button re-tests it independently without locking others.
  delayCalls.length = 0;
  pendingDelayResolvers.clear();
  delayBtn(first).click();
  await flush();
  assert.deepEqual(delayCalls, [first]);
  assert.equal(delayBtn(first).getAttribute('aria-busy'), 'true');
  assert.equal(delayBtn(second).disabled, false);
  pendingDelayResolvers.get(first)(110);
  await flush();
  assert.equal(delayBtn(first).textContent, '110 ms');
  assert.equal(delayBtn(first).dataset.delay, 'fast');

  query('nav [data-page="home"]').click();
  await flush();
  assert.match(query('#selected').textContent, /Tokyo B02/);
  assert.match(query('#node-type').textContent, /<script>.*x1/);
  assert.deepEqual(errors, []);
});

test('subscription dialog toggles URL visibility, strips fragments before sealing, and keeps input on validation error', async t => {
  const w = launch(t, true);
  const query = selector => w.document.querySelector(selector);
  const tick = () => new Promise(resolve => setImmediate(resolve));
  const flush = async (n = 6) => { for (let i = 0; i < n; i++) await tick(); };
  const errors = [];
  w.addEventListener('error', event => errors.push(event.message));
  w.matchMedia = () => ({ matches: false, addEventListener() {} });
  w.scrollTo = () => {};
  const dialog = query('dialog');
  dialog.showModal = () => { dialog.open = true; dialog.setAttribute('open', ''); };
  dialog.close = () => {
    if (!dialog.open) return;
    dialog.open = false;
    dialog.removeAttribute('open');
    dialog.dispatchEvent(new w.Event('close'));
  };
  const state = {
    publicKey: 'pub',
    mode: 'rule', selected: 'SG A', connections: 0, download: 0, upload: 0, appMemory: 100, memory: 200,
    active: 'one', updated: '2026-01-01T00:00:00Z', profiles: [{ id: 'one', name: 'Sample' }],
    nodes: [{ name: 'SG A', type: 'Shadowsocks', delay: 50 }],
  };
  const sealedInputs = [];
  w.sealURL = url => { sealedInputs.push(url); return 'sealed:' + url; };
  let failOnce = true;
  w.fetch = async (url, request) => {
    if (request.method === 'POST' && url.endsWith('/subscription')) {
      if (failOnce) {
        failOnce = false;
        return { ok: false, status: 400, json: async () => ({ error: '订阅链接不能使用内网、回环或保留 IP 地址，请使用公网域名或公网 IP。' }) };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    const response = url.endsWith('/state') ? structuredClone(state) : [];
    return { ok: true, status: 200, json: async () => response };
  };
  w.eval(read('launch.js'));
  w.eval(read('app.js'));
  await flush();

  query('nav [data-page="profiles"]').click();
  await flush();
  query('#add-profile').click();
  assert.equal(dialog.open, true);
  const urlField = query('#url');
  const toggle = query('#toggle-url');
  assert.equal(urlField.type, 'password');
  assert.equal(toggle.getAttribute('aria-pressed'), 'false');

  urlField.value = 'https://43.129.207.58:8000/api/v1/client/subscribe?token=abc#魔戒 备注';
  toggle.click();
  assert.equal(urlField.type, 'text');
  assert.equal(toggle.getAttribute('aria-pressed'), 'true');
  assert.equal(toggle.getAttribute('aria-label'), '隐藏链接');

  const form = dialog.querySelector('form');
  form.dispatchEvent(new w.Event('submit', { cancelable: true }));
  await flush();
  assert.equal(dialog.open, true, 'Dialog stays open on backend error');
  assert.equal(query('#form-error').hidden, false);
  assert.equal(query('#form-error').textContent, '订阅链接不能使用内网、回环或保留 IP 地址，请使用公网域名或公网 IP。');
  assert.equal(urlField.value, 'https://43.129.207.58:8000/api/v1/client/subscribe?token=abc#魔戒 备注');
  assert.deepEqual(sealedInputs, ['https://43.129.207.58:8000/api/v1/client/subscribe?token=abc']);

  form.dispatchEvent(new w.Event('submit', { cancelable: true }));
  await flush();
  assert.equal(dialog.open, false, 'Dialog closes on success');
  assert.equal(urlField.value, '', 'URL input clears after success');
  assert.equal(urlField.type, 'password', 'URL input masks again after closing');
  assert.equal(toggle.getAttribute('aria-pressed'), 'false');
  assert.deepEqual(errors, []);
});

test('update dialog renders formatted release notes safely and hides boilerplate-only notes', async t => {
  const w = launch(t, true);
  const query = selector => w.document.querySelector(selector);
  const tick = () => new Promise(resolve => setImmediate(resolve));
  const flush = async (n = 6) => { for (let i = 0; i < n; i++) await tick(); };
  const errors = [];
  w.addEventListener('error', event => errors.push(event.message));
  w.matchMedia = () => ({ matches: false, addEventListener() {} });
  w.scrollTo = () => {};
  const dialog = query('dialog');
  dialog.showModal = () => { dialog.open = true; dialog.setAttribute('open', ''); };
  dialog.close = () => {
    if (!dialog.open) return;
    dialog.open = false;
    dialog.removeAttribute('open');
    dialog.dispatchEvent(new w.Event('close'));
  };
  const state = {
    mode: 'rule', selected: 'SG A', connections: 0, download: 0, upload: 0, appMemory: 100, memory: 200,
    active: 'one', updated: '2026-01-01T00:00:00Z', profiles: [{ id: 'one', name: 'Sample' }],
    nodes: [{ name: 'SG A', type: 'Shadowsocks', delay: 50 }],
  };
  const updatePayloads = [
    {
      current: '1.3.2', latest: '1.3.3', available: true, canApply: true,
      notes: '**Full Changelog**: https://github.com/zydovech/fnos-fnclash/compare/v1.3.2...v1.3.3',
    },
    {
      current: '1.3.3', latest: '1.3.4', available: true, canApply: false,
      notes: '### 更新内容\n- **公网 IP 支持**：兼容 `https://43.x.x.x:8000` 和 `<script>alert(1)</script>`\n- 优化弹窗排版 by @zydovech in https://github.com/zydovech/fnos-fnclash/pull/9\n### 下载\n- FnClash.fpk',
    },
  ];
  w.fetch = async url => {
    if (url.endsWith('/update')) return { ok: true, status: 200, json: async () => updatePayloads.shift() };
    const response = url.endsWith('/state') ? structuredClone(state) : [];
    return { ok: true, status: 200, json: async () => response };
  };
  w.eval(read('launch.js'));
  w.eval(read('app.js'));
  await flush();

  query('nav [data-page="tools"]').click();
  await flush();
  query('#check-update').click();
  await flush();
  assert.equal(query('#update-form').hidden, false);
  assert.equal(query('#update-current').textContent, 'v1.3.2');
  assert.equal(query('#update-latest').textContent, 'v1.3.3');
  assert.equal(query('#update-notes').hidden, true, 'Boilerplate-only Full Changelog must be hidden');
  assert.equal(query('#cancel').hidden, false);
  assert(!query('#explain').textContent.includes('Full Changelog'));
  dialog.close();

  query('#check-update').click();
  await flush();
  assert.equal(query('#update-current').textContent, 'v1.3.3');
  assert.equal(query('#update-latest').textContent, 'v1.3.4');
  assert.equal(query('#update-notes').hidden, false);
  assert.equal(query('#cancel').hidden, true, 'Read-only update dialog hides redundant cancel button');
  assert.equal(query('#update-notes script'), null, 'Must never inject raw HTML');
  assert.equal(query('#update-notes strong').textContent, '公网 IP 支持');
  assert.equal(query('#update-notes code').textContent, 'https://43.x.x.x:8000');
  assert.match(query('#update-notes').textContent, /优化弹窗排版 \(#9\)/);
  assert(!query('#update-notes').textContent.includes('FnClash.fpk'));
  assert.deepEqual(errors, []);
});


