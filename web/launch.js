'use strict';

function inDesktopWindow() {
  try {
    return window !== window.top && window.parent === window.top &&
      window.parent.location.origin === window.location.origin &&
      window.parent.location.pathname === '/' && window.frameElement?.isConnected;
  } catch {
    return false;
  }
}

function openPanel() {
  const app = document.createElement('script');
  app.src = '/app/lan31/app.js';
  app.onerror = () => launchError('加载失败，请从飞牛重新打开旁路由。');
  document.head.append(app);
}

function launchError(message) {
  document.querySelector('meta[name^="lan31-"]')?.remove();
  document.body.replaceChildren();
  const note = document.createElement('p');
  note.className = 'launch-note';
  note.textContent = message;
  document.body.append(note);
  document.body.hidden = false;
}

async function mobileHost() {
  const { TrimApp } = await import('./trim.js');
  const sdk = new TrimApp({appName: 'lan31'});
  await sdk.ready();
  if (sdk.isWeb || sdk.isStandaloneWeb || (await sdk.getHostCapabilities()).runtime !== 'mobile') {
    throw new Error('Mobile host required');
  }
  const config = await sdk.getPlatformConfig();
  if (!config?.systemVersion && !config?.appVersion && !['light', 'dark'].includes(config?.theme)) {
    throw new Error('Mobile host unavailable');
  }
  return {sdk, theme: config.theme};
}

async function launchMobile(start) {
  const abort = new AbortController();
  const timeout = new Promise((_, reject) => {
    abort.signal.addEventListener('abort', () => reject(new Error('Launch timed out')), {once:true});
  });
  const timer = setTimeout(() => abort.abort(), 9000);
  document.documentElement.dataset.launch = '正在连接飞牛…';
  try {
    const host = await Promise.race([mobileHost(), timeout]);
    const response = await fetch('/app/lan31/mobile-session', {
      method:'POST', credentials:'same-origin', cache:'no-store', redirect:'error', signal:abort.signal,
      headers:{'X-Lan31-Start':start.content},
    });
    if (!response.ok) throw new Error('Session unavailable');
    const {session} = await response.json();
    if (!session) throw new Error('Session unavailable');
    start.name = 'lan31-session';
    start.content = session;
    window.lan31Host = host;
    document.documentElement.dataset.mobile = '';
    openPanel();
  } catch {
    launchError('未能连接飞牛 App。请更新飞牛 App 后，用管理员账号重新打开「旁路由」。');
  } finally {
    clearTimeout(timer);
    delete document.documentElement.dataset.launch;
  }
}

const start = document.querySelector('meta[name="lan31-start"]');
if (!start && inDesktopWindow()) {
  openPanel();
} else if (start && window === window.top && /FNAppVer\/\d+\.\d+/.test(navigator.userAgent)) {
  launchMobile(start);
} else {
  launchError('请登录飞牛，在桌面或手机 App 内打开「旁路由」。');
}
