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
