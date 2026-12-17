'use strict';

window.sealURL = function sealURL(url, publicKey) {
  const { crypto, nacl } = window;
  if (!crypto?.getRandomValues || !nacl?.box || !publicKey) {
    throw new Error('无法加密订阅链接，请刷新页面后重试。');
  }
  const recipient = Uint8Array.from(atob(publicKey), c => c.charCodeAt(0));
  if (recipient.length !== nacl.box.publicKeyLength || !recipient.some(Boolean)) {
    throw new Error('应用密钥无效，请刷新页面后重试。');
  }
  const message = new TextEncoder().encode(url);
  if (!message.length || message.length > 4096) {
    throw new Error('请填写不超过 4096 字节的订阅链接。');
  }
  const sender = nacl.box.keyPair();
  try {
    const nonce = crypto.getRandomValues(new Uint8Array(nacl.box.nonceLength));
    const box = nacl.box(message, nonce, recipient, sender.secretKey);
    return btoa(String.fromCharCode(...sender.publicKey, ...nonce, ...box));
  } finally {
    sender.secretKey.fill(0);
    message.fill(0);
  }
};
