'use strict';

const { handler, loadStore } = require('../server');

module.exports = async (req, res) => {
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
