'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { JSDOM } = require('jsdom');

const read = file => readFileSync(join(__dirname, 'web', file), 'utf8');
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
  w.eval(read('desktop.js'));
  assert.equal(w.document.querySelector('button'), null);
  assert(!w.document.documentElement.outerHTML.includes('test-window'));
});

test('the dashboard preserves full node names for selection and never runs a latency test on its own', async t => {
  const w = launch(t, true);
  const query = selector => w.document.querySelector(selector);
  const tick = () => new Promise(resolve => setImmediate(resolve));
  const errors = [];
  w.addEventListener('error', event => errors.push(event.message));
  w.matchMedia = () => ({ matches: false, addEventListener() {} });
  w.scrollTo = () => {};
  const first = 'Singapore A01 | IEPL | x2';
  const second = 'Tokyo B02 | <script> | x1';
  const state = {
    mode: 'rule', selected: first, connections: 0, download: 0, upload: 0, appMemory: 100, memory: 200,
    active: 'one', profiles: [{ id: 'one', name: 'Sample' }], usage: { used: 88, total: 300 },
    nodes: [first, second].map(name => ({ name, type: 'Shadowsocks' })),
  };
  const changes = [];
  w.fetch = async (url, request) => {
    if (request.headers['X-Lan31-CSRF'] !== 'test-window') errors.push('Missing window credential');
    if (request.method === 'POST') {
      const data = JSON.parse(request.body);
      changes.push([url, data]);
      if (url.endsWith('/select')) state.selected = data.node;
    }
    const response = url.endsWith('/state') ? structuredClone(state) : [];
    return { ok: true, status: 200, json: async () => response };
  };
  w.eval(read('desktop.js'));
  assert(query('script[src="/app/lan31/app.js"]'));
  w.eval(read('app.js'));
  await tick();
  assert.match(query('#selected').textContent, /Singapore A01/);
  assert.match(query('#node-type').textContent, /IEPL.*x2/);
  assert.match(query('#plan').textContent, /29%/);
  assert.match(query('#plan').textContent, /Sample/);
  query('#pick').click();
  await tick();
  const field = query('#node-filter');
  field.value = 'Tokyo';
  field.dispatchEvent(new w.Event('input'));
  assert(!query('#groups script'));
  assert(!query('#groups').textContent.includes('Singapore'));
  assert.match(query('#groups').textContent, /Tokyo B02/);
  query('#groups [aria-pressed]').click();
  await tick();
  assert.deepEqual(changes, [[path + 'api/select', { id: 'one', node: second }]]);
  query('nav [data-page="home"]').click();
  await tick();
  assert.match(query('#selected').textContent, /Tokyo B02/);
  assert.match(query('#node-type').textContent, /<script>.*x1/);
  assert.deepEqual(errors, []);
});
