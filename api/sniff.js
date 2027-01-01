'use strict';

/**
 * 网页资源嗅探（服务端真实抓取）
 * 用法： GET /api/sniff?url=目标网址
 * 返回： JSON（标题 / 视频地址含真实时长 / 小说正文）
 * 仅用于学习与演示，请遵守目标网站服务条款与版权规定。
 */

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';
const MAX_BYTES = 6 * 1024 * 1024;
const TIMEOUT_MS = 10000;

/* ---------- HTTP ---------- */
async function httpGet(url, referer) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const headers = {
      'User-Agent': UA,
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.6'
    };
    if (referer) headers['Referer'] = referer;
    const res = await fetch(url, { headers, redirect: 'follow', signal: ctrl.signal });
    const ab = await res.arrayBuffer();
    const buf = Buffer.from(ab).slice(0, MAX_BYTES);
    return {
      status: res.status,
      finalUrl: res.url || url,
      contentType: res.headers.get('content-type') || '',
      text: decodeBuf(buf, res.headers.get('content-type') || '')
    };
  } finally {
    clearTimeout(timer);
  }
}

function decodeBuf(buf, contentType) {
  let enc = '';
  const m = /charset\s*=\s*([\w-]+)/i.exec(contentType || '');
  if (m) enc = m[1];
  if (!enc) {
    const head = buf.slice(0, 4096).toString('latin1');
    const m2 = /charset\s*=\s*["']?([\w-]+)/i.exec(head);
    if (m2) enc = m2[1];
  }
  const tries = [enc, 'utf-8', 'gb18030', 'big5'].filter(Boolean);
  for (const e of tries) {
    try { return new TextDecoder(e).decode(buf); } catch (err) { /* next */ }
  }
  return buf.toString('utf8');
}

function assertSafeUrl(u) {
  let p;
  try { p = new URL(u); } catch (e) { throw new Error('网址格式不正确'); }
  if (!/^https?:$/i.test(p.protocol)) throw new Error('只支持 http/https 网址');
  const h = p.hostname.toLowerCase();
  if (h === 'localhost' || h === '::1' || /\.local$/.test(h) ||
      /^(127\.|10\.|0\.|169\.254\.|192\.168\.)/.test(h) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(h)) {
    throw new Error('不允许访问内网地址');
  }
  return p;
}

/* ---------- HTML 工具 ---------- */
function decodeEntities(s) {
  return String(s)
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => {
      try { return String.fromCodePoint(parseInt(h, 16)); } catch (e) { return ''; }
    })
    .replace(/&#(\d+);/g, (_, d) => {
      try { return String.fromCodePoint(parseInt(d, 10)); } catch (e) { return ''; }
    });
}

function extractTitle(html) {
  let m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (m) {
    const t = decodeEntities(m[1]).replace(/\s+/g, ' ').trim();
    if (t) return t;
  }
  m = /<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)/i.exec(html);
  if (m) return decodeEntities(m[1]).trim();
  return '';
}

function normalizeUrl(raw, base) {
  let u = decodeEntities(String(raw || '').trim());
  u = u.replace(/\\u002F/gi, '/').replace(/\\\//g, '/');
  if (!u || /^(data:|javascript:|blob:)/i.test(u)) return null;
  try { return new URL(u, base).href; } catch (e) { return null; }
}

function extractMedia(html, base) {
  const found = [];
  const seen = new Set();
  const add = (raw) => {
    const abs = normalizeUrl(raw, base);
    if (!abs) return;
    if (!/\.(m3u8|mp4|flv|webm)(\?|#|$)/i.test(abs)) return;
    if (seen.has(abs)) return;
    seen.add(abs);
    found.push(abs);
  };

  const tagRe = /<(?:video|source|iframe|embed|a|div|meta)[^>]+?(?:src|href|data-src|data-url|content)\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = tagRe.exec(html))) add(m[1]);

  const urlRe = /(?:https?:)?(?:\\u002F|\\\/|\/){2}[^\s"'<>\\]+?\.(?:m3u8|mp4|flv|webm)(?:\?[^\s"'<>\\]*)?/gi;
  while ((m = urlRe.exec(html))) add(m[0]);

  return found;
}

function blockToText(block) {
  let t = block.replace(/<(script|style|noscript)[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  t = t.replace(/<br\s*\/?>/gi, '\n');
  t = t.replace(/<\/(p|div|section|article|h[1-6]|li|tr)>/gi, '\n');
  t = t.replace(/<[^>]+>/g, '');
  t = decodeEntities(t).replace(/\u3000/g, ' ').replace(/\xa0/g, ' ');
  const out = [];
  for (const line of t.split(/\r?\n/)) {
    const s = line.replace(/[ \t]+/g, ' ').trim();
    if (s.length >= 8) out.push(s);
  }
  return out.join('\n');
}

function extractText(html) {
  const cleaned = html.replace(/<(script|style|noscript|template|svg)[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  const candidates = [];

  const blockRe = /<(div|article|section|main)\b[^>]*(?:id|class)\s*=\s*["'][^"']*(?:content|chapter|article|read|txt|text|novel|book|zw)[^"']*["'][^>]*>([\s\S]*?)<\/\1>/gi;
  let m;
  while ((m = blockRe.exec(cleaned))) {
    const t = blockToText(m[2]);
    if (t.length > 100) candidates.push(t);
  }

  const articleRe = /<article[^>]*>([\s\S]*?)<\/article>/gi;
  while ((m = articleRe.exec(cleaned))) {
    const t = blockToText(m[1]);
    if (t.length > 100) candidates.push(t);
  }

  const whole = blockToText(cleaned);
  let best = candidates.length ? candidates.reduce((a, b) => (b.length > a.length ? b : a)) : whole;
  if (best.length < 120) best = whole;

  const paragraphs = best.split('\n').map(s => s.trim()).filter(Boolean);
  return { text: paragraphs.join('\n'), paragraphs };
}

/* ---------- m3u8 解析：真实时长 + 清晰度 ---------- */
async function parseM3u8(url, depth, referer) {
  if (depth > 2) return { master: false, duration: null, variants: [] };
  const r = await httpGet(url, referer);
  const text = r.text || '';

  if (text.includes('#EXT-X-STREAM-INF')) {
    const lines = text.split(/\r?\n/).map(s => s.trim());
    const variants = [];
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].startsWith('#EXT-X-STREAM-INF')) continue;
      const bw = /BANDWIDTH=(\d+)/.exec(lines[i]);
      const res = /RESOLUTION=(\d+x\d+)/.exec(lines[i]);
      let j = i + 1;
      while (j < lines.length && (!lines[j] || lines[j].startsWith('#'))) j++;
      if (j < lines.length) {
        variants.push({
          url: new URL(lines[j], url).href,
          bandwidth: bw ? Number(bw[1]) : 0,
          resolution: res ? res[1] : ''
        });
      }
    }
    variants.sort((a, b) => b.bandwidth - a.bandwidth);
    const info = { master: true, variants, duration: null };
    if (variants.length) {
      try {
        const sub = await parseM3u8(variants[0].url, depth + 1, referer);
        info.duration = sub.duration;
      } catch (e) { /* ignore */ }
    }
    return info;
  }

  let total = 0;
  const segs = text.match(/#EXTINF:\s*[\d.]+/g) || [];
  for (const s of segs) {
    const v = parseFloat(s.split(':')[1]);
    if (!isNaN(v)) total += v;
  }
  return { master: false, duration: segs.length ? total : null, variants: [], segments: segs.length };
}

function fmtDuration(sec) {
  if (sec === null || sec === undefined) return '';
  const t = Math.round(sec);
  const h = Math.floor(t / 3600);
  const m = Math.floor((t % 3600) / 60);
  const s = t % 60;
  const p = n => (n < 10 ? '0' + n : '' + n);
  return h ? `${p(h)}:${p(m)}:${p(s)}` : `${p(m)}:${p(s)}`;
}

/* ---------- 总入口 ---------- */
async function sniff(input) {
  const t0 = Date.now();
  let url = String(input || '').trim();
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  assertSafeUrl(url);

  const done = (obj) => Object.assign(obj, { elapsed: Number(((Date.now() - t0) / 1000).toFixed(2)) });

  // 直接给了 m3u8
  if (/\.m3u8(\?|#|$)/i.test(url)) {
    const info = await parseM3u8(url, 0, null);
    const dur = info.duration;
    return done({
      ok: true, url, finalUrl: url,
      title: url.split('/').pop().split('?')[0],
      kind: 'video',
      media: [{
        url, type: 'HLS (m3u8)', duration: dur, durationText: fmtDuration(dur),
        streams: Array.from(new Set(info.variants.map(v => v.resolution).filter(Boolean))),
        segments: info.segments || 0
      }],
      text: '', wordCount: 0, paragraphCount: 0
    });
  }

  const page = await httpGet(url);
  const finalUrl = page.finalUrl;
  const ctype = page.contentType || '';

  if (/\bvideo\//i.test(ctype) || /mpegurl/i.test(ctype)) {
    return done({
      ok: true, url, finalUrl,
      title: url.split('/').pop().split('?')[0],
      kind: 'video',
      media: [{ url: finalUrl, type: ctype.split(';')[0], duration: null, durationText: '', streams: [] }],
      text: '', wordCount: 0, paragraphCount: 0
    });
  }

  const html = page.text || '';
  const title = extractTitle(html);
  const mediaUrls = extractMedia(html, finalUrl);
  const tx = extractText(html);
  const wordCount = tx.text.replace(/\s/g, '').length;

  const media = [];
  for (const u of mediaUrls.slice(0, 10)) {
    const item = { url: u, type: 'MP4/视频文件', duration: null, durationText: '', streams: [] };
    if (/\.m3u8/i.test(u)) {
      item.type = 'HLS (m3u8)';
      try {
        const info = await parseM3u8(u, 0, finalUrl);
        item.duration = info.duration;
        item.durationText = fmtDuration(info.duration);
        item.streams = Array.from(new Set(info.variants.map(v => v.resolution).filter(Boolean)));
        item.segments = info.segments || 0;
      } catch (e) {
        item.parseError = String(e && e.message || e);
      }
    }
    media.push(item);
  }

  const kind = media.length ? 'video' : (wordCount >= 100 ? 'novel' : 'page');
  return done({
    ok: true,
    url,
    finalUrl,
    title: title || new URL(finalUrl).host,
    kind,
    media,
    text: tx.text.slice(0, 20000),
    wordCount,
    paragraphCount: tx.paragraphs.length
  });
}

/* ---------- Vercel handler ---------- */
module.exports = async function handler(req, res) {
  const headers = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  };

  if (req.method === 'OPTIONS') {
    res.writeHead(204, headers);
    res.end();
    return;
  }

  let parsed;
  try { parsed = new URL(req.url || '/', 'http://localhost'); }
  catch (e) { parsed = new URL('http://localhost/'); }

  const target = (parsed.searchParams.get('url') || '').trim();
  const send = (obj) => {
    const body = Buffer.from(JSON.stringify(obj));
    res.writeHead(200, Object.assign({ 'Content-Length': body.length }, headers));
    res.end(body);
  };

  if (!target) {
    send({ ok: false, error: '缺少 url 参数，用法：/api/sniff?url=目标网址' });
    return;
  }

  try {
    const data = await sniff(target);
    data.host = (() => { try { return new URL(data.finalUrl || target).host; } catch (e) { return ''; } })();
    data.status = 200;
    send(data);
  } catch (e) {
    send({ ok: false, error: String((e && e.message) || e) });
  }
};

module.exports.sniff = sniff;
