'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { chromium } = require('playwright-core');

const base = 'https://nas.invalid/app/lan31/';
const read = name => readFileSync(join(__dirname, '..', name), 'utf8');
const html = read('index.html').replace('lan31-session', 'lan31-start').replace('{{session}}', 'bootstrap');
const state = {
  publicKey:Buffer.alloc(32, 9).toString('base64'),
  mode:'rule', selected:'Sample node', nodes:[{name:'Sample node', type:'Test'}],
  profiles:[{id:'one', name:'Example'}], active:'one', overrides:[],
  download:0, upload:0, connections:0, memory:100, appMemory:20,
};
let browser;

before(async () => {
  browser = await chromium.launch({executablePath:process.env.CHROME_PATH, args:['--disable-background-networking']});
});
after(() => browser?.close());

async function open(t, bridge) {
  const page = await browser.newPage({
    offline:true, isMobile:true, hasTouch:true, viewport:{width:320, height:568},
    colorScheme:'light', reducedMotion:'reduce', serviceWorkers:'block',
    userAgent:bridge === 'browser' ? 'Mozilla/5.0 (Android) Mobile' : 'Mozilla/5.0 (Linux; Android) FNAppType/Android FNAppVer/1.36.0',
  });
  t.after(() => page.close());
  page.setDefaultTimeout(4000);
  const calls = [];
  const submissions = [];
  await page.route('**/*', route => {
    const request = route.request();
    if (!request.url().startsWith(base)) return route.abort();
    const name = request.url().slice(base.length);
    if (name === '') return route.fulfill({contentType:'text/html; charset=utf-8', body:html});
    if (name === 'mobile-session') {
      if (bridge === 'network') return route.abort();
      if (bridge === 'invalid-session') return route.fulfill({contentType:'text/html',body:'<html></html>'});
      calls.push(name);
      if (request.method() !== 'POST' || request.headers()['x-lan31-start'] !== 'bootstrap' || bridge === 'expired') {
        return route.fulfill({status:403});
      }
      return route.fulfill({json:{session:'window-token'}});
    }
    if (name.startsWith('api/')) {
      calls.push(name);
      if ((name === 'api/subscription' || name === 'api/update' || name === 'api/select') && request.method() === 'POST' && request.headers()['x-lan31-csrf'] === 'window-token') {
        submissions.push({endpoint:name, ...request.postDataJSON()});
        return route.fulfill({json:{ok:true, version:'1.3.1', restarting:name === 'api/update'}});
      }
      if (name === 'api/delay' && request.method() === 'POST' && request.headers()['x-lan31-csrf'] === 'window-token') {
        const body = request.postDataJSON();
        submissions.push({endpoint:name, ...body});
        if (body.all) return route.fulfill({json:{delays:{'Sample node':128}}});
        return route.fulfill({json:{delay: body.node === 'Sample node' ? 128 : 340}});
      }
      if (request.method() !== 'GET' || request.headers()['x-lan31-csrf'] !== 'window-token') {
        return route.fulfill({status:403});
      }
      if (name === 'api/update') {
        return route.fulfill({json:{current:'1.3.0', latest:'1.3.1', available:true, canApply:true, notes:'修复问题'}});
      }
      return route.fulfill({json:name === 'api/state' ? state : []});
    }
    if (name === 'icon.svg') return route.fulfill({contentType:'image/svg+xml', body:read(name)});
    if (!/^[a-z.]+\.(css|js)$/.test(name)) return route.abort();
    return route.fulfill({contentType:name.endsWith('.css') ? 'text/css' : 'text/javascript', body:read(name)});
  });
  await page.addInitScript(mode => {
    if (mode === 'absent') return;
    if (mode === 'no-handler') {
      window.flutter_inappwebview = { _platformReady:true };
      return;
    }
    window.flutter_inappwebview = {
      _platformReady:mode !== 'early',
      async callHandler(method) {
        if (mode === 'empty' || mode === 'expired') return null;
        if (mode === 'unsupported') throw new Error('Unsupported metadata method');
        if (mode === 'malformed') return 'invalid';
        if (mode === 'unknown') return {result:{unknownField:1}};
        if (mode === 'hanging') return new Promise(() => {});
        if (mode === 'object') return {code:0, result:{theme:'dark', language:'zh-CN'}};
        if (mode === 'denied') return JSON.stringify({code:1, result:JSON.stringify({theme:'dark'})});
        if (mode === 'old') return JSON.stringify({result:JSON.stringify({nightMode:true,language:'zh-CN'})});
        if (mode === 'partial') {
          if (method === 'getPlatformConfig') throw new Error('Unavailable');
          return JSON.stringify({code:0,result:JSON.stringify({appApi:'v1'})});
        }
        if (mode === 'early') return {data:{theme:'dark'}};
        if (mode === 'platform-only') return method === 'getPlatformConfig' ? {theme:'dark'} : null;
        const data = method === 'getAppMessage' ? {appApi:'v1'} : {theme:'dark', language:'zh-CN'};
        return JSON.stringify({code:0, result:JSON.stringify(data)});
      },
    };
  }, bridge);
  if (['absent','no-handler','hanging'].includes(bridge)) await page.clock.install();
  await page.goto(base);
  return {page, calls, submissions};
}

for (const [condition,reason] of Object.entries({
  absent:/未检测到飞牛/, 'no-handler':/未检测到飞牛/, browser:/请登录飞牛/, expired:/管理员登录/,
  network:/无法连接飞牛网关/, 'invalid-session':/会话响应异常/,
})) {
  test('management stays unavailable when mobile access is ' + condition, async t => {
    const {page, calls} = await open(t, condition);
    if (['absent','no-handler'].includes(condition)) await page.clock.fastForward(10000);
    await page.getByText(reason).waitFor();
    assert.deepEqual(calls, condition === 'expired' ? ['mobile-session'] : []);
    assert.equal(await page.getByRole('button').count(), 0);
  });
}

for (const mode of ['empty','malformed','unsupported','unknown','denied','hanging']) {
  test('an authenticated Android session opens when host metadata is ' + mode, async t => {
    const {page, calls, submissions} = await open(t, mode);
    await page.getByText('Sample node',{exact:true}).first().waitFor();
    assert.deepEqual(calls.slice(0,2), ['mobile-session','api/state']);
    assert.equal(calls.filter(name => name === 'mobile-session').length, 1);
    assert.equal(await page.locator('html').evaluate(el => getComputedStyle(el).colorScheme), 'light');
    await page.locator('nav [data-page=tools]').tap();
    await page.locator('#tools').waitFor();
    assert.deepEqual(submissions, []);
    assert(!calls.includes('api/delay'));
  });
}

for (const format of ['object','old','partial','early','platform-only']) {
  test('Android can open when the host response is ' + format, async t => {
    const {page, calls} = await open(t, format);
    await page.getByText('Sample node',{exact:true}).first().waitFor();
    if (format !== 'partial') {
      assert.equal(await page.locator('html').evaluate(el => getComputedStyle(el).colorScheme), 'dark');
    }
    assert.equal(calls.filter(name => name === 'mobile-session').length, 1);
    await page.locator('nav [data-page=tools]').tap();
    await page.locator('#tools').waitFor();
    assert(!calls.includes('api/delay'));
  });
}

test('the mobile home title matches the installed app after returning from another tab', async t => {
  const {page} = await open(t, 'working');
  const manifest = readFileSync(join(__dirname, '..', '..', 'fpk', 'manifest'), 'utf8');
  const name = manifest.match(/^display_name=(.+)$/m)[1].trim();
  await page.locator('nav [data-page=tools]').waitFor();
  assert.equal(await page.title(), name);
  await page.locator('nav [data-page=tools]').tap();
  assert.equal(await page.title(), await page.locator('nav [data-page=tools]').innerText());
  await page.locator('nav [data-page=home]').tap();
  assert.equal(await page.title(), name);
});

test('mobile navigation follows the host theme and back closes a sheet before leaving rules', async t => {
  const {page,calls} = await open(t,'working');
  await page.getByText('Sample node',{exact:true}).first().waitFor();
  assert.equal(await page.locator('html').evaluate(el => getComputedStyle(el).colorScheme), 'dark');
  await page.locator('nav [data-page=tools]').tap();
  await page.locator('#tools [data-page=rules]').tap();
  await page.locator('#create').tap();
  await page.getByRole('dialog').waitFor();
  assert.equal(await page.locator('input:focus').count(), 0);
  await page.goBack();
  await page.getByRole('dialog').waitFor({state:'hidden'});
  assert(await page.locator('#rules').isVisible());
  await page.goBack();
  await page.locator('#tools').waitFor();
  await page.locator('nav [data-page=profiles]').tap();
  await page.locator('#add-profile').tap();
  await page.getByRole('dialog').waitFor();
  assert.equal(await page.locator('input:focus').count(), 0);
  await page.locator('#url').tap();
  await page.setViewportSize({width:320,height:300});
  await page.waitForFunction(() => {
    const button = document.getElementById('submit').getBoundingClientRect();
    return button.top >= 0 && button.bottom <= window.innerHeight;
  });
  await page.locator('#cancel').tap();
  await page.getByRole('dialog').waitFor({state:'hidden'});
  assert.equal(await page.locator('html').evaluate(el => el.scrollWidth <= el.clientWidth), true);
  assert.equal(calls[0],'mobile-session');
  assert(!calls.includes('api/delay'));
});

test('HTTP subscriptions show a warning, URL visibility toggles cleanly, and both transports submit only encrypted links', async t => {
  const {page, submissions} = await open(t, 'working');
  await page.locator('nav [data-page=profiles]').tap();
  await page.getByRole('button',{name:'添加配置'}).tap();
  const field = page.getByLabel('订阅链接');
  const toggle = page.locator('#toggle-url');
  const sheet = page.getByRole('dialog');
  assert.equal(await field.getAttribute('type'), 'password');
  assert.equal(await toggle.getAttribute('aria-pressed'), 'false');
  await field.fill('http://43.129.207.58:8000/sub?key=private-token#魔戒 备注');
  await toggle.tap();
  assert.equal(await field.getAttribute('type'), 'text');
  assert.equal(await toggle.getAttribute('aria-pressed'), 'true');
  assert.equal(await toggle.getAttribute('aria-label'), '隐藏链接');
  assert.equal(await page.locator('html').evaluate(el => el.scrollWidth <= el.clientWidth), true);
  await toggle.tap();
  assert.equal(await field.getAttribute('type'), 'password');
  const warning = sheet.getByText(/明文/);
  assert(await warning.isVisible(), 'Warn before submitting an HTTP subscription');
  await toggle.tap();
  await sheet.getByRole('button',{name:'添加',exact:true}).tap();
  await sheet.waitFor({state:'hidden'});
  await page.getByRole('button',{name:'编辑',exact:true}).tap();
  assert.equal(await field.getAttribute('type'), 'password', 'Reopening dialog must mask subscription URL again');
  await field.fill('http://feeds.example/s');
  assert(await warning.isVisible());
  await field.fill('https://feeds.example/sub?key=private-token#魔戒');
  assert(!await warning.isVisible());
  await sheet.getByRole('button',{name:'保存',exact:true}).tap();
  await sheet.waitFor({state:'hidden'});
  assert.deepEqual(submissions.map(s => s.action), ['add','edit']);
  for (const payload of submissions) {
    assert(payload.sealed && !payload.url);
    assert.doesNotMatch(JSON.stringify(payload), /43\.129|feeds\.example|private-token|魔戒/);
  }
});

test('updates are checked only on demand and require confirmation before applying', async t => {
  const {page, calls, submissions} = await open(t, 'working');
  await page.getByText('Sample node', {exact:true}).first().waitFor();
  assert(!calls.includes('api/update'), 'Must not check GitHub updates automatically on launch');
  await page.locator('nav [data-page=tools]').tap();
  await page.locator('#check-update').tap();
  const sheet = page.getByRole('dialog');
  await sheet.waitFor();
  assert(await sheet.getByRole('heading', {name:/1\.3\.1/}).isVisible());
  assert.equal(await sheet.locator('#update-current').textContent(), 'v1.3.0');
  assert.equal(await sheet.locator('#update-latest').textContent(), 'v1.3.1');
  assert.equal(await sheet.locator('#update-notes').isVisible(), true);
  assert.match(await sheet.locator('#update-notes').textContent(), /修复问题/);
  assert.equal(await page.locator('html').evaluate(el => el.scrollWidth <= el.clientWidth), true);
  await sheet.getByRole('button', {name:'立即更新', exact:true}).tap();
  await sheet.waitFor({state:'hidden'});
  assert.deepEqual(submissions, [{endpoint:'api/update', version:'1.3.1'}]);
});

test('mobile proxy page auto-tests untested nodes, shows colored delays, and keeps 320px layout overflow-free', async t => {
  const {page, calls, submissions} = await open(t, 'working');
  await page.getByText('Sample node', {exact:true}).first().waitFor();
  assert(!calls.includes('api/delay'), 'Must not probe delays before entering proxy page');
  await page.locator('nav [data-page=nodes]').tap();
  const delayBtn = page.locator('#groups button.delay').first();
  await delayBtn.waitFor();
  await page.waitForFunction(() => document.querySelector('#groups button.delay')?.textContent === '128 ms');
  assert.equal(await delayBtn.getAttribute('data-delay'), 'fast');
  assert.equal(await page.locator('html').evaluate(el => el.scrollWidth <= el.clientWidth), true);
  await page.locator('#test-all').tap();
  await page.waitForFunction(() => document.querySelectorAll('#groups button.delay').length === 1 && !document.getElementById('test-all').hasAttribute('aria-busy'));
  assert.equal(submissions.filter(s => s.endpoint === 'api/delay').length, 2);
});
