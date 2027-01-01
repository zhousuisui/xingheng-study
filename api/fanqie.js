'use strict';

/**
 * 番茄小说专用抓取（真实请求 fanqienovel.com）
 *   GET /api/sniff?url=https://fanqienovel.com/page/书籍ID   → 书籍信息 + 完整目录（含是否免费）
 *   GET /api/sniff?url=https://fanqienovel.com/reader/章节ID → 解码后的章节正文
 * 其它网址自动交给 ./sniff 原有嗅探逻辑。
 * 仅供学习交流，请支持正版。
 */

const baseSniffHandler = require('./sniff');
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';
const TIMEOUT_MS = 10000;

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
    const buf = Buffer.from(await res.arrayBuffer());
    return { status: res.status, finalUrl: res.url || url, text: new TextDecoder('utf-8').decode(buf) };
  } finally {
    clearTimeout(timer);
  }
}

function decodeEntities(s) {
  return String(s)
    .replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/&lt;/gi, '<').replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => { try { return String.fromCodePoint(parseInt(h, 16)); } catch (e) { return ''; } })
    .replace(/&#(\d+);/g, (_, d) => { try { return String.fromCodePoint(parseInt(d, 10)); } catch (e) { return ''; } });
}

function extractTitle(html) {
  const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  return m ? decodeEntities(m[1]).replace(/\s+/g, ' ').trim() : '';
}

/* ---------- 番茄字体混淆解码：字体字形 → 常用汉字（内置 10 段区间映射表） ---------- */
const FQ_FONT_RUNS = [["e3e8","D在主特家军然表场4要只V和"],["e3f7","6别还g现儿岁"],["e400","此象月3出战工相o男直失世F都平文什VO将真T那当"],["e41a","会立些u是十张学气大爱两命全后东性通被1它乐接而感车山公了常以何可话先pi叫轻M士W着变尔快l个说少色里安花远7难师放t报认面道S"],["e45c","克地度|好机U民写把万同水新没书电吃像斯5为y白几日教看但第加候作上拉住有法r事应位利你声身国问马女他Y比父XAHNsX边美对所金活回意到z从j知又内因点Q三定8Rb正或夫向德听更"],["e4b7","得告并本q过记L让打f人就者去原满体做经K走如孩cG给使物"],["e4d5","最笑部"],["e4d9","员等受k行一条果动光门头见往自解成处天能于名其发总母的死手入路进心来h时力多开已许d至由很界n小与Z想代么分生口再妈望次西风种带J"],["e51b","实情才这"],["e520","E我神格长觉间年眼无不亲关结0友信下却重己老2音字m呢明之前高PB目太e9起稜她也W用方子英每理便四数期中C外样a海们任"]];
const FQ_FONT_MAP = (function () {
  const m = {};
  for (const [h, s] of FQ_FONT_RUNS) { let cp = parseInt(h, 16); for (const ch of s) { m[cp.toString(16)] = ch; cp++; } }
  return { 'dc027189e0ba4cd': m };
})();

function parseFanqie(u) {
  let p; try { p = new URL(u); } catch (e) { return null; }
  const h = p.hostname.toLowerCase();
  if (!/(^|\.)(fanqienovel\.com|changdunovel\.com)$/.test(h)) return null;
  let m = /^\/page\/(\d+)/.exec(p.pathname) || /^\/book\/(\d+)/.exec(p.pathname);
  if (m) return { type: 'book', id: m[1] };
  m = /^\/reader\/(?:view\/)?(\d+)/.exec(p.pathname);
  if (m) return { type: 'reader', id: m[1] };
  const q = p.searchParams;
  const iid = q.get('item_id') || q.get('itemId') || q.get('chapter_id') || q.get('chapterId');
  if (iid && /^\d+$/.test(iid)) return { type: 'reader', id: iid };
  const bid = q.get('book_id') || q.get('bookId');
  if (bid && /^\d+$/.test(bid)) return { type: 'book', id: bid };
  return null;
}

function fqRawField(seg, key) {
  const re = new RegExp('"' + key + '":"((?:\\\\.|[^"\\\\])*)"');
  const m = re.exec(seg);
  return m ? m[1] : '';
}

function fqField(seg, key) {
  const raw = fqRawField(seg, key);
  if (!raw) return '';
  try { return JSON.parse('"' + raw + '"'); } catch (e) { return raw; }
}

function fqFlag(seg, key) {
  const m = new RegExp('"' + key + '":(true|false|\\d+)').exec(seg);
  return m ? m[1] : '';
}

function fqDecodeText(s, fontHash) {
  const map = FQ_FONT_MAP[fontHash] || FQ_FONT_MAP['dc027189e0ba4cd'];
  return String(s).replace(/[\uE000-\uF8FF]/g, function (ch) {
    return map[ch.charCodeAt(0).toString(16)] || ch;
  });
}

function fqParseContent(contentRaw, fontHash) {
  let content = contentRaw;
  try { content = JSON.parse('"' + contentRaw + '"'); } catch (e) { /* 保持原样 */ }
  content = String(content).replace(/<img[^>]*>/gi, '');
  const parts = content.split(/<\/p>|<br\s*\/?>|<\/div>|<\/section>/i);
  const paras = [];
  for (let i = 0; i < parts.length; i++) {
    const t = decodeEntities(parts[i].replace(/<[^>]+>/g, ''))
      .replace(/\u3000/g, ' ').replace(/\xa0/g, ' ').trim();
    if (t) paras.push(fqDecodeText(t, fontHash));
  }
  return paras;
}

async function fanqieChapter(id) {
  const url = 'https://fanqienovel.com/reader/' + id;
  const page = await httpGet(url, 'https://fanqienovel.com/');
  const html = page.text || '';
  const i = html.indexOf('"chapterData":{');
  if (i < 0) throw new Error('番茄章节页里没有找到正文数据（可能被拦截或链接失效）');
  const seg = html.slice(i, i + 80000);
  const fm = /awesome-font\/c\/([0-9a-f]+)\.woff2?/i.exec(html) || /awesome-font\/c\/([0-9a-f]+)\.otf/i.exec(html);
  const fontHash = fm ? fm[1].toLowerCase() : '';
  const paras = fqParseContent(fqRawField(seg, 'content'), fontHash);
  const text = paras.join('\n');
  const title = fqField(seg, 'title') || extractTitle(html).split('_')[0] || '未命名章节';
  const locked = fqFlag(seg, 'isChapterLock') === 'true' || fqFlag(seg, 'needPay') === '1';
  return {
    ok: true, url, finalUrl: url, title, kind: 'fanqie-chapter',
    bookName: fqField(seg, 'bookName'), bookId: fqField(seg, 'bookId'),
    nextItemId: fqField(seg, 'nextItemId'), prevItemId: fqField(seg, 'preItemId'),
    locked: locked, preview: locked,
    text: text, paragraphs: paras,
    wordCount: text.replace(/\s/g, '').length, paragraphCount: paras.length,
    note: locked ? '该章为锁定（付费）章节，网页只提供试读片段' : ''
  };
}

function fqSliceJsonArray(html, marker) {
  const k = html.indexOf(marker);
  if (k < 0) return [];
  const start = html.indexOf('[', k + marker.length - 1);
  if (start < 0) return [];
  let depth = 0, inStr = false, esc = false, end = -1;
  for (let i = start; i < html.length; i++) {
    const c = html[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === '"') inStr = false;
    } else if (c === '"') inStr = true;
    else if (c === '[') depth++;
    else if (c === ']') { depth--; if (depth === 0) { end = i; break; } }
  }
  if (end < 0) return [];
  try { return JSON.parse(html.slice(start, end + 1)); } catch (e) { return []; }
}

async function fanqieBook(id) {
  const url = 'https://fanqienovel.com/page/' + id;
  const page = await httpGet(url, 'https://fanqienovel.com/');
  const html = page.text || '';
  const vols = fqSliceJsonArray(html, '"chapterListWithVolume":');
  const chapters = [];
  const seen = new Set();
  for (let v = 0; v < vols.length; v++) {
    const vol = vols[v];
    if (!Array.isArray(vol)) continue;
    for (let c = 0; c < vol.length; c++) {
      const it = vol[c];
      if (!it || !it.itemId || seen.has(it.itemId)) continue;
      seen.add(it.itemId);
      chapters.push({
        id: String(it.itemId), title: it.title || ('第' + (chapters.length + 1) + '章'),
        volume: it.volume_name || '',
        free: !it.isChapterLock && Number(it.needPay || 0) === 0
      });
    }
  }
  const bi = html.indexOf('"bookId":"' + id + '"');
  const infoSeg = bi >= 0 ? html.slice(bi, bi + 6000) : html;
  const bookName = fqField(infoSeg, 'bookName') || extractTitle(html).split('完整版')[0] || '番茄小说';
  const author = fqField(html, 'authorName');
  const ai = html.indexOf('"abstract"');
  const intro = ai >= 0 ? fqField(html.slice(ai, ai + 8000), 'abstract') : '';
  const wi = html.indexOf('"wordNumber"');
  const wordNumber = wi >= 0 ? Number(fqFlag(html.slice(wi, wi + 60), 'wordNumber') || 0) : 0;
  const freeCount = chapters.filter(function (c) { return c.free; }).length;
  return {
    ok: true, url, finalUrl: url, kind: 'fanqie-book',
    title: bookName, bookId: id, bookName: bookName, author: author,
    intro: intro, wordNumber: wordNumber,
    chapters: chapters, chapterTotal: chapters.length, freeCount: freeCount,
    text: intro, wordCount: intro.replace(/\s/g, '').length, paragraphCount: intro ? intro.split('\n').length : 0,
    media: []
  };
}

async function sniffFanqie(u) {
  const t0 = Date.now();
  const fq = parseFanqie(u);
  if (!fq) return null;
  const data = fq.type === 'book' ? await fanqieBook(fq.id) : await fanqieChapter(fq.id);
  data.elapsed = Number(((Date.now() - t0) / 1000).toFixed(2));
  return data;
}

/* ---------- Vercel handler ---------- */
async function handler(req, res) {
  let parsed;
  try { parsed = new URL(req.url || '/', 'http://localhost'); }
  catch (e) { parsed = new URL('http://localhost/'); }
  const raw = (parsed.searchParams.get('url') || '').trim();
  if (raw && parseFanqie(/^https?:\/\//i.test(raw) ? raw : 'https://' + raw)) {
    const headers = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    };
    if (req.method === 'OPTIONS') { res.writeHead(204, headers); res.end(); return; }
    const send = (obj) => {
      const body = Buffer.from(JSON.stringify(obj));
      res.writeHead(200, Object.assign({ 'Content-Length': body.length }, headers));
      res.end(body);
    };
    try {
      const data = await sniffFanqie(raw);
      data.host = (() => { try { return new URL(data.finalUrl || raw).host; } catch (e) { return ''; } })();
      data.status = 200;
      send(data);
    } catch (e) {
      send({ ok: false, error: String((e && e.message) || e) });
    }
    return;
  }
  return baseSniffHandler(req, res);
}

module.exports = handler;
module.exports.sniff = sniffFanqie;
