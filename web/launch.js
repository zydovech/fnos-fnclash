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
  app.onerror = () => launchError('加载失败，请从飞牛重新打开应用。');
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

function decodeReply(value) {
  return typeof value === 'string' ? JSON.parse(value) : value;
}

function mobileTheme(config) {
  const theme = config?.theme ?? config?.nightMode;
  if (theme === true || theme === 'dark') return 'dark';
  if (theme === false || theme === 'light') return 'light';
}

async function readHostInfo(method) {
  let timer;
  try {
    const timeout = new Promise(resolve => {timer = setTimeout(resolve, 1600);});
    const result = await Promise.race([window.flutter_inappwebview.callHandler(method), timeout]);
    const reply = decodeReply(result);
    if (!reply || reply.success === false || reply.error || (reply.code != null && Number(reply.code) !== 0)) return;
    const info = decodeReply(reply.result ?? reply.data ?? reply);
    if (mobileTheme(info) || info?.appApi || info?.appVersion || info?.systemVersion || info?.language) {
      return info;
    }
  } catch {
    return;
  } finally {
    clearTimeout(timer);
  }
}

function bridgeReady() {
  const available = () => typeof window.flutter_inappwebview?.callHandler === 'function';
  if (available() && window.flutter_inappwebview._platformReady) return true;
  return new Promise(resolve => {
    const check = () => { if (available()) finish(); };
    const finish = () => {
      clearTimeout(deadline);
      clearInterval(poll);
      window.removeEventListener('flutterInAppWebViewPlatformReady', check);
      resolve(available());
    };
    const deadline = setTimeout(finish, 5000);
    const poll = setInterval(check, 150);
    window.addEventListener('flutterInAppWebViewPlatformReady', check);
  });
}

async function mobileHost() {
  if (!await bridgeReady()) return;
  const config = await readHostInfo('getPlatformConfig') || await readHostInfo('getAppMessage');
  if (config) return {theme:mobileTheme(config)};
  return null;
}

async function launchMobile(start) {
  document.documentElement.dataset.launch = '正在连接飞牛…';
  const host = await mobileHost();
  if (!host) {
    delete document.documentElement.dataset.launch;
    launchError(host === null ? '飞牛 App 未返回有效的应用信息。请关闭应用后重新打开。'
      : '未检测到飞牛 App 的应用接口。请从飞牛 App 的应用列表重新打开。');
    return;
  }
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), 9000);
  document.documentElement.dataset.launch = '正在验证飞牛登录…';
  try {
    const response = await fetch('/app/lan31/mobile-session', {
      method:'POST', credentials:'same-origin', cache:'no-store', redirect:'error',
      signal:abort.signal, referrerPolicy:'same-origin',
      headers:{'X-Lan31-Start':start.content, 'Content-Type':'application/json'}, body:'{}',
    });
    if (response.status === 401 || response.status === 403) {
      return launchError('无法验证飞牛管理员登录，请重新登录后打开应用。');
    }
    if (!response.ok) return launchError('飞牛网关暂不可用（HTTP ' + response.status + '），请稍后重试。');
    const result = await response.json().catch(() => null);
    if (!result?.session) return launchError('飞牛会话响应异常，请重新登录后打开应用。');
    start.name = 'lan31-session';
    start.content = result.session;
    window.lan31Host = host;
    document.documentElement.dataset.mobile = '';
    openPanel();
  } catch {
    launchError(abort.signal.aborted ? '飞牛网关连接超时，请检查网络后重试。' : '无法连接飞牛网关，请检查网络后重试。');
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
  launchError(`请登录飞牛，在桌面或手机 App 内打开「${document.title}」。`);
}
