'use strict';

const { handler, loadStore } = require('../server');
const sniffHandler = require('./fanqie');

module.exports = async (req, res) => {
  const pathname = String(req.url || '').split('?')[0];
  // 网页资源嗅探：独立处理，不加载站点数据
  if (pathname === '/api/sniff') {
    return sniffHandler(req, res);
  }
  // 语音信令使用轻量独立状态行，不加载整份站点数据，降低轮询延迟与流量
  if (pathname.startsWith('/api/voice/') && pathname !== '/api/voice/token') {
    return handler(req, res);
  }
  try {
    await loadStore();
  } catch (e) {
    console.error('加载云端数据失败:', e);
    if (!res.headersSent) {
      const body = JSON.stringify({ error: '云端服务暂时不可用，请稍后重试' });
      res.writeHead(503, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': '*'
      });
      res.end(body);
      return;
    }
    res.end();
    return;
  }
  return handler(req, res);
};
