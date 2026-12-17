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

if (inDesktopWindow()) {
  const app = document.createElement('script');
  app.src = '/app/lan31/app.js';
  document.head.append(app);
} else {
  document.head.replaceChildren();
  document.body.textContent = '请登录飞牛，在桌面打开「旁路由」。';
  document.body.hidden = false;
}
