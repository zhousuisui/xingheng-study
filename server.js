'use strict';

/*
 * 清雾 · 高中学习站 —— 自建全栈服务器
 * 零第三方依赖：Node 18+，静态站点 + REST API + JSON 持久化数据库
 * 支持多设备账号同步、真实多人社区、举报与管理后台。
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const pathmod = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { URL } = require('url');

const pkg = require('./package.json');
const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';
const ROOT = pathmod.resolve(process.env.STATIC_DIR || pathmod.join(__dirname, 'public'));
const INDEX = pathmod.join(ROOT, 'index.html');
const DATA_DIR = pathmod.resolve(process.env.DATA_DIR || pathmod.join(__dirname, 'data'));
const DATA_FILE = pathmod.resolve(process.env.DATA_FILE || pathmod.join(DATA_DIR, 'xingheng.json'));
const UPLOADS_DIR = pathmod.resolve(process.env.UPLOAD_DIR || pathmod.join(DATA_DIR, 'uploads'));
const SUPABASE_URL = String(process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const SUPABASE_SERVICE_ROLE_KEY = String(process.env.SUPABASE_SERVICE_ROLE_KEY || '');
const SUPABASE_BUCKET = String(process.env.SUPABASE_BUCKET || 'exam-files');
const USE_SUPABASE = !!(SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY);
const SUPABASE_STORE_ID = 1;
const PASSWORD_LIMIT = 10;

const INVITE_CODE = '1018';
/* 最高权限员（owner）：手机号固定，初始密码仅保存哈希，源码不出现明文密码 */
const OWNER_PHONE = '17874164017';
const OWNER_HASH_DEFAULT = 'c3c673e0781c51e1ae8cef7d5f8bf07664b30a513996700eb17056f3474531d2';
const OWNER_INITIAL_HASH = String(process.env.OWNER_INITIAL_PASSWORD_HASH || OWNER_HASH_DEFAULT);
// 历史初始口令（tiancha6890）的哈希别名：仅在最高权限员仍使用初始哈希时可用于登录；修改密码后自动失效
const OWNER_ALT_HASH = '5f33159a04d90e266a6c9220ec4a9a306c150f0bd5e103da5aef9a486596f5f4';
const AVATARS = ['🎓', '📚', '🧪', '🧭', '🌱', '✨', '🦊', '🐳', '🧠', '🔭', '🌙', '🍀', '🛡️'];
const AV_COLORS = [
  ['#0f8f83', '#3568ee'], ['#e8903a', '#e25c7a'], ['#4f6de8', '#7a5ae0'], ['#169c76', '#5bbf68'],
  ['#2d8fb5', '#4b6fe8'], ['#d0648a', '#e99a54'], ['#6d58d8', '#b06fe8'], ['#1e728a', '#38a78e']
];
const CATS = ['数学', '语文', '英语', '物理', '化学', '生物', '政治', '历史', '地理', '学法'];
const REASONS = ['垃圾广告', '不实信息', '人身攻击', '侵权抄袭', '违规内容', '其他'];
const PRESENCE_TTL_MS = 20000;
const PRESENCE_KEEP_MS = 600000;
const PRESENCE = new Map();
const VOICE_TTL_MS = 10000;
const VOICE_RING_TTL_MS = 40000;
const VOICE_MAX_CALL_MS = 4 * 3600000;
const VOICE_MSG_TTL_MS = 60000;
const VOICE_STORE_ID = 2;
const TEACHER_STORE_ID = 3;
const EXAM_TICKET_TTL = 20 * 60 * 1000;
const EXAM_TICKET_SECRET = String(process.env.EXAM_TICKET_SECRET || SUPABASE_SERVICE_ROLE_KEY || 'xingheng-local-exam-ticket-secret');
const VOICE_TOKEN_SECRET = String(process.env.VOICE_TOKEN_SECRET || EXAM_TICKET_SECRET);
function b64url(buf) { return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function signExamTicket(payload) {
  const body = b64url(JSON.stringify(payload));
  const sig = b64url(crypto.createHmac('sha256', EXAM_TICKET_SECRET).update(body).digest());
  return 'tk1.' + body + '.' + sig;
}
function verifyExamTicket(ticket) {
  try {
    const parts = String(ticket || '').split('.');
    if (parts.length !== 3 || parts[0] !== 'tk1') return null;
    const body = parts[1], sig = parts[2];
    const expect = b64url(crypto.createHmac('sha256', EXAM_TICKET_SECRET).update(body).digest());
    const a = Buffer.from(sig), b = Buffer.from(expect);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const payload = JSON.parse(Buffer.from(body.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    if (!payload || !payload.exp || payload.exp <= Date.now()) return null;
    return payload;
  } catch (e) { return null; }
}

const MIME = {
  '.html': 'text/html; charset=utf-8', '.htm': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.webp': 'image/webp', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.woff': 'font/woff'
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'SAMEORIGIN',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(self), geolocation=()',
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline' https://miaoda.feishu.cn",
    "font-src 'self' data: https:",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "connect-src 'self'",
    "frame-ancestors 'self'",
    "base-uri 'self'"
  ].join('; ')
};

/* ---------- 基础工具 ---------- */
function hashPw(pw) {
  return crypto.createHash('sha256').update('xh:' + pw, 'utf8').digest('hex');
}
function token64() { return crypto.randomBytes(32).toString('hex'); }
function rid(prefix, bytes = 6) { return prefix + crypto.randomBytes(bytes).toString('hex'); }
function runeLen(s) { return Array.from(String(s)).length; }
function cstNow() { return new Date(Date.now() + 8 * 3600000); }
function cstYear() { return cstNow().getUTCFullYear(); }
function cstToday() { return cstNow().toISOString().slice(0, 10); }

const rePhone = /^1[3-9]\d{9}$/;
const reEmail = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const reName = /^[\u4e00-\u9fa5·]{2,20}$/;
const reId = /^\d{17}[\dX]$/;
const reUid = /^\d{6,10}$/;
const reColor = /^#[0-9a-fA-F]{6}$/;

/* ---------- 角色与权限 ---------- */
const ROLES = ['user', 'teacher', 'manager', 'admin', 'owner'];
function isOwner(u) { return !!(u && u.role === 'owner'); }
function isAdminRole(u) { return !!(u && (u.role === 'admin' || u.role === 'owner')); }
function isTeacherOrAdmin(u) { return !!(u && (u.role === 'teacher' || isAdminRole(u))); }

/* ---------- 扩展功能通用数据层 ---------- */
const EXT_COLLECTIONS = {
  wrongQuestions: { feature: 'wrongBook', visibility: 'own', prefix: 'wq', defaultStatus: 'unmastered' },
  reviewSchedules: { feature: 'wrongBook', visibility: 'own', prefix: 'rs' },
  studyPlans: { feature: 'studyPlans', visibility: 'own', prefix: 'sp' },
  studySessions: { feature: 'studyPlans', visibility: 'own', prefix: 'ss' },
  resourceReviews: { feature: 'resourceReviews', visibility: 'public', prefix: 'rv', defaultStatus: 'published' },
  resourceReports: { feature: 'resourceReviews', visibility: 'own', prefix: 'rp', defaultStatus: 'pending' },
  campusPosts: { feature: 'campusFeed', visibility: 'public', prefix: 'cp', defaultStatus: 'published' },
  lostFound: { feature: 'lostFound', visibility: 'public', prefix: 'lf', defaultStatus: 'published' },
  secondHand: { feature: 'secondHand', visibility: 'public', prefix: 'sh', defaultStatus: 'onSale' },
  clubs: { feature: 'clubs', visibility: 'public', prefix: 'cl', defaultStatus: 'published' },
  activities: { feature: 'clubs', visibility: 'public', prefix: 'ac', defaultStatus: 'published' },
  activitySignups: { feature: 'clubs', visibility: 'own', prefix: 'as' },
  toolboxItems: { feature: 'toolbox', visibility: 'own', prefix: 'tb' },
  academicInfo: { feature: 'academicInfo', visibility: 'public', prefix: 'ain', defaultStatus: 'published' },
  polls: { feature: null, visibility: 'public', prefix: 'pl', defaultStatus: 'published' },
  pointsLogs: { feature: 'points', visibility: 'own', prefix: 'pt' },
  aiChatLogs: { feature: 'aiTutor', visibility: 'own', prefix: 'ail' },
  questionBank: { feature: 'paperBuilder', visibility: 'publishedOnly', prefix: 'qb', defaultStatus: 'published', staffWrite: true },
  paperTemplates: { feature: 'paperBuilder', visibility: 'publishedOnly', prefix: 'ptpl', defaultStatus: 'draft', staffWrite: true },
  paperItems: { feature: 'paperBuilder', visibility: 'public', prefix: 'pi', staffWrite: true }
};
const EXT_KEYS = Object.keys(EXT_COLLECTIONS);
const DEFAULT_FEATURE_FLAGS = {
  wrongBook: true, aiTutor: true, studyPlans: true, resourceReviews: true, paperBuilder: true,
  pwaOffline: true, campusFeed: true, treeHole: true, lostFound: true, secondHand: true,
  clubs: true, toolbox: true, academicInfo: true, points: true
};
const EXT_STATUSES = ['published', 'pending', 'draft', 'hidden', 'deleted', 'onSale', 'sold', 'off', 'resolved', 'dismissed', 'open', 'closed', 'active', 'done', 'archived'];
function emptyExt() { const o = {}; for (const k of EXT_KEYS) o[k] = []; return o; }

/* ---------- 数据存储 ---------- */
function seedStore() {
  const t = Date.now(), day = 86400000;
  return {
    version: 3,
    users: [{
      uid: '100001', phone: OWNER_PHONE, email: 'owner@qingwu.local', passwordHash: OWNER_INITIAL_HASH,
      nickname: '最高权限员', role: 'owner', avatar: '🛡️', avatarColor: ['#0f8f83', '#3568ee'],
      birthday: '', realName: '系统管理员', idMasked: '', verified: true, blocked: false, banned: false,
      createdAt: t - day * 30, lastUidChangeYear: null
    }],
    posts: [
      { id: 'p1', authorUid: '100001', authorName: '星衡教研组', subject: '数学', title: '导数压轴：分离参数后，为什么一定要讨论端点？', content: '最近在刷导数恒成立题，发现很多答案在分离参数之后都会单独讨论端点，但我总是直接写完就结束，结果步骤分被扣。\n\n我的理解是：分离参数得到 a ≥ f(x) 之后，只需求 f(x) 的最大值。但如果端点取不到（开区间），或者 f(x) 在端点处极限不存在，是不是就不能直接写 a ≥ f(x)max？\n\n想请教大家：端点讨论的触发条件有哪些？有没有一套固定的检查清单？', createdAt: t - day * 5, updatedAt: t - day * 5, status: 'published', pinned: true, views: 286 },
      { id: 'p2', authorUid: '100001', authorName: '星衡教研组', subject: '英语', title: '读后续写怎么把 150 词写满又不流水账？分享我的三段式', content: '以前每次读后续写都卡在 90 词左右，后来按“情绪落地 → 动作推进 → 主题回扣”三段来写，字数稳定在 160—180 词。\n\n第一段：先接住原文最后一句的情绪，用 2—3 个细节（动作、环境、心理）写反应；\n第二段：用一个小冲突或转折推进情节，别急着给结果；\n第三段：解决冲突 + 一句主题句收束，呼应原文关键词。\n\n大家还有什么好用的扩写办法？', createdAt: t - day * 4, updatedAt: t - day * 4, status: 'published', pinned: false, views: 214 },
      { id: 'p3', authorUid: '100001', authorName: '星衡教研组', subject: '物理', title: '楞次定律的“增反减同”到底怎么判断？', content: '做题时总在“磁通量增大还是减小”这一步绕晕，尤其是线圈面积变化、磁场反向变化同时出现的时候。\n\n我现在的步骤是：① 找原磁场方向；② 判断穿过回路的磁通量变化；③ 用增反减同定感应磁场；④ 右手螺旋定电流方向。\n\n但遇到多匝线圈或者部分导体切割磁感线，又容易和右手定则混在一起。大家怎么区分使用场景？', createdAt: t - day * 3, updatedAt: t - day * 3, status: 'published', pinned: false, views: 178 },
      { id: 'p4', authorUid: '100001', authorName: '星衡教研组', subject: '学法', title: '高三一轮复习，每天各科时间怎么分比较稳？', content: '目前语数英各 60—70 分钟，物理 50 分钟，化生各 35 分钟，但经常被作业打乱。\n\n想听听大家一轮复习的节奏：是每天全科都碰一点，还是主副科交替？错题整理每天花多久比较合理？', createdAt: t - day * 2, updatedAt: t - day * 2, status: 'published', pinned: false, views: 302 }
    ],
    comments: [
      { id: 'c1', postId: 'p1', authorUid: '100001', authorName: '星衡教研组', content: '可以按三步查：① 分离后是否出现恒正/恒负的分母；② 端点是否能取到；③ 取不到时看极限值是否仍满足不等式。开区间端点只是趋近，通常要验证边界值。', createdAt: t - day * 5 + 3600000, status: 'published' },
      { id: 'c2', postId: 'p1', authorUid: '100001', authorName: '星衡教研组', content: '补充：如果端点处导数为 0 或极限不存在，先单独把端点代回原函数验证，不要只盯分离后的新函数。', createdAt: t - day * 5 + 7200000, status: 'published' },
      { id: 'c3', postId: 'p2', authorUid: '100001', authorName: '星衡教研组', content: '三段式很实用。还可以在第二段加一句“感官描写 + 短句”，画面感会更强，也不容易写成剧情梗概。', createdAt: t - day * 4 + 5400000, status: 'published' },
      { id: 'c4', postId: 'p3', authorUid: '100001', authorName: '星衡教研组', content: '先分清“原因”：回路中磁通量变化用楞次定律；导体棒切割磁感线求电势方向用右手定则，二者本质一致但入口不同。', createdAt: t - day * 3 + 4200000, status: 'published' },
      { id: 'c5', postId: 'p3', authorUid: 'sys', authorName: '某同学', content: '我有 2027 内部押题卷，私信低价出，包过。', createdAt: t - day * 2, status: 'published' }
    ],
    reports: [
      { id: 'r1', targetType: 'comment', targetId: 'c5', targetPostId: 'p3', targetExcerpt: '我有 2027 内部押题卷，私信低价出，包过。', reason: '垃圾广告', detail: '疑似兜售所谓押题卷并引流，请管理员核实处理。', reporterUid: '100001', reporterName: '星衡教研组', createdAt: t - day * 2 + 3600000, status: 'pending', result: '' }
    ],
    sessions: {},
    passwordChanges: {},
    exams: [],
    examFiles: {},
    examUploads: {},
    examScores: [],
    loginLogs: [],
    auditLogs: [],
    geoCache: {},
    ext: emptyExt(),
    featureFlags: { ...DEFAULT_FEATURE_FLAGS },
    featureMeta: {},
    meta: { nextUid: 100002, seq: 1 }
  };
}

let STORE = null;
let saveChain = Promise.resolve();

let ownerDirty = false;
function ensureOwner(store) {
  if (!store || !Array.isArray(store.users)) return;
  let u = store.users.find(x => x && x.phone === OWNER_PHONE);
  if (u) {
    if (u.role !== 'owner') { u.role = 'owner'; ownerDirty = true; }
    if (!u.passwordHash) { u.passwordHash = OWNER_INITIAL_HASH; ownerDirty = true; }
  } else {
    if (!store.meta || typeof store.meta !== 'object') store.meta = { nextUid: 100002, seq: 1 };
    let n = Number(store.meta.nextUid || 100002);
    while (store.users.some(x => x && x.uid === String(n))) n++;
    store.meta.nextUid = n + 1;
    store.users.push({
      uid: String(n), phone: OWNER_PHONE, email: '', passwordHash: OWNER_INITIAL_HASH, nickname: '最高权限员', role: 'owner',
      avatar: '🛡️', avatarColor: ['#0f8f83', '#3568ee'], birthday: '', realName: '', idMasked: '',
      verified: true, blocked: false, banned: false, createdAt: Date.now(), lastUidChangeYear: null
    });
    ownerDirty = true;
  }
  if (!store.users.some(x => x && x.role === 'owner')) {
    const cand = store.users.find(x => x && x.phone === OWNER_PHONE) || store.users.find(x => x && x.role === 'admin') || store.users[0];
    if (cand) { cand.role = 'owner'; ownerDirty = true; }
  }
}

function normalizeStore(d) {
  if (!d || !Array.isArray(d.users) || !Array.isArray(d.posts) || !Array.isArray(d.comments) || !Array.isArray(d.reports)) return null;
  if (!d.sessions || typeof d.sessions !== 'object') d.sessions = {};
  if (!d.passwordChanges || typeof d.passwordChanges !== 'object') d.passwordChanges = {};
  if (!Array.isArray(d.exams)) d.exams = [];
  if (!d.examFiles || typeof d.examFiles !== 'object') d.examFiles = {};
  if (!d.examUploads || typeof d.examUploads !== 'object') d.examUploads = {};
  if (!Array.isArray(d.examScores)) d.examScores = [];
  if (!Array.isArray(d.loginLogs)) d.loginLogs = [];
  if (!Array.isArray(d.auditLogs)) d.auditLogs = [];
  if (!d.geoCache || typeof d.geoCache !== 'object') d.geoCache = {};
  if (!d.meta || typeof d.meta !== 'object') d.meta = { nextUid: 100002, seq: 1 };
  if (!d.meta.nextUid) d.meta.nextUid = 100002;
  if (!d.ext || typeof d.ext !== 'object' || Array.isArray(d.ext)) d.ext = {};
  for (const k of EXT_KEYS) if (!Array.isArray(d.ext[k])) d.ext[k] = [];
  if (!d.featureFlags || typeof d.featureFlags !== 'object' || Array.isArray(d.featureFlags)) d.featureFlags = {};
  for (const k of Object.keys(DEFAULT_FEATURE_FLAGS)) if (typeof d.featureFlags[k] !== 'boolean') d.featureFlags[k] = DEFAULT_FEATURE_FLAGS[k];
  if (!d.featureMeta || typeof d.featureMeta !== 'object' || Array.isArray(d.featureMeta)) d.featureMeta = {};
  ensureOwner(d);
  return d;
}

function supaHeaders(extra = {}) {
  return {
    apikey: SUPABASE_SERVICE_ROLE_KEY,
    Authorization: 'Bearer ' + SUPABASE_SERVICE_ROLE_KEY,
    ...extra
  };
}

async function loadStore() {
  if (USE_SUPABASE) {
    let lastErr = null;
    for (let attempt = 1; attempt <= 4; attempt++) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 20000);
      try {
        const r = await fetch(SUPABASE_URL + '/rest/v1/xh_store?id=eq.' + SUPABASE_STORE_ID + '&select=data', { headers: supaHeaders(), signal: ctrl.signal });
        if (!r.ok) throw new Error('HTTP ' + r.status);
        const rows = await r.json();
        if (Array.isArray(rows) && rows[0]) {
          const d = normalizeStore(rows[0].data);
          if (!d) throw new Error('云端数据结构异常');
          STORE = d;
          if (ownerDirty) { ownerDirty = false; try { await saveStore(); } catch (e) { console.warn('保存最高权限员初始化失败:', e.message); } }
          return;
        }
        STORE = seedStore();
        await saveStore();
        return;
      } catch (e) {
        lastErr = e;
        console.error('读取 Supabase 数据失败（第 ' + attempt + ' 次）:', e.message);
        if (attempt < 4) await new Promise(r => setTimeout(r, 900 * attempt));
      } finally { clearTimeout(timer); }
    }
    throw new Error('无法读取 Supabase 云端数据，已中止启动以避免覆盖现有数据：' + (lastErr && lastErr.message));
  }
  try {
    if (fs.existsSync(DATA_FILE)) {
      const d = normalizeStore(JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')));
      if (d) {
        STORE = d;
        if (ownerDirty) { ownerDirty = false; try { await saveStore(); } catch (e) { console.warn('保存最高权限员初始化失败:', e.message); } }
        return;
      }
    }
  } catch (e) {
    console.error('读取数据文件失败，将使用初始数据:', e.message);
  }
  STORE = seedStore();
  await saveStore();
}

function saveStore() {
  if (!STORE) return Promise.resolve();
  if (!USE_SUPABASE) {
    fs.mkdirSync(pathmod.dirname(DATA_FILE), { recursive: true });
    const tmp = DATA_FILE + '.tmp-' + process.pid;
    fs.writeFileSync(tmp, JSON.stringify(STORE), 'utf8');
    fs.renameSync(tmp, DATA_FILE);
    return Promise.resolve();
  }
  const snapshot = JSON.stringify(STORE);
  const job = saveChain.catch(() => {}).then(async () => {
    const r = await fetch(SUPABASE_URL + '/rest/v1/xh_store?on_conflict=id', {
      method: 'POST',
      headers: supaHeaders({
        'Content-Type': 'application/json',
        'Prefer': 'resolution=merge-duplicates,return=minimal'
      }),
      body: JSON.stringify({ id: SUPABASE_STORE_ID, data: JSON.parse(snapshot), updated_at: new Date().toISOString() })
    });
    if (!r.ok) {
      const t = await r.text().catch(() => '');
      throw new Error('保存云端数据失败（' + r.status + '）' + t.slice(0, 120));
    }
  });
  saveChain = job;
  return job;
}

/* ---------- 快照与认证 ---------- */
function safeUser(u) {
  if (!u) return null;
  const out = {};
  for (const [k, v] of Object.entries(u)) {
    if (k === 'passwordHash') continue;
    out[k] = v;
  }
  return out;
}
function publicUser(u) {
  return { uid: u.uid, nickname: u.nickname, role: u.role, avatar: u.avatar, avatarColor: u.avatarColor, verified: !!u.verified };
}
function getUserByUid(uid) { return STORE.users.find(u => u.uid === uid) || null; }
function getUserByToken(token) {
  if (!token) return null;
  const s = STORE.sessions[token];
  if (!s) return null;
  const u = getUserByUid(s.userUid);
  if (!u || u.banned) return null;
  return u;
}
function authUser(req) {
  const token = String(req.headers['x-xh-token'] || '').trim();
  return getUserByToken(token);
}
function presenceStats() {
  const now = Date.now(), cutoff = now - PRESENCE_TTL_MS;
  let online = 0, members = 0;
  for (const [key, ts] of PRESENCE) {
    if (ts < cutoff) {
      if (ts < now - PRESENCE_KEEP_MS) PRESENCE.delete(key);
      continue;
    }
    online++;
    if (key.startsWith('u:')) members++;
  }
  return { online, members, guests: online - members, ttl: PRESENCE_TTL_MS / 1000, updatedAt: now };
}
function presenceKey(req, viewer, clientId) {
  if (viewer) return 'u:' + viewer.uid;
  let c = cleanStr(clientId);
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(c)) {
    c = 'anon-' + crypto.createHash('sha256').update(String(req.socket.remoteAddress || '') + '|' + String(req.headers['user-agent'] || '')).digest('hex').slice(0, 16);
  }
  return 'g:' + c;
}

/* ---------- 实时语音通话：令牌、在线成员与信令 ---------- */
function signVoiceToken(u) {
  const exp = Date.now() + 6 * 3600000;
  const avatar = typeof u.avatar === 'string' && u.avatar.length <= 12 ? u.avatar : '🎓';
  const colors = Array.isArray(u.avatarColor) && u.avatarColor.length >= 2 ? u.avatarColor.slice(0, 2) : ['#0f8f83', '#3568ee'];
  const payload = { uid: String(u.uid), nickname: String(u.nickname || '某同学'), avatar, avatarColor: colors, verified: !!u.verified, role: u.role || 'user', exp };
  const body = b64url(JSON.stringify(payload));
  const sig = b64url(crypto.createHmac('sha256', VOICE_TOKEN_SECRET).update('voice:' + body).digest());
  return { token: 'vk1.' + body + '.' + sig, exp, payload };
}
function verifyVoiceToken(req) {
  try {
    const raw = String(req.headers['x-xh-voice'] || '').trim();
    const parts = raw.split('.');
    if (parts.length !== 3 || parts[0] !== 'vk1') return null;
    const body = parts[1], sig = parts[2];
    const expect = b64url(crypto.createHmac('sha256', VOICE_TOKEN_SECRET).update('voice:' + body).digest());
    const a = Buffer.from(sig), b = Buffer.from(expect);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const payload = JSON.parse(Buffer.from(body.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    if (!payload || !payload.uid || !payload.exp || payload.exp <= Date.now()) return null;
    return payload;
  } catch (e) { return null; }
}
function emptyVoiceState() { return { members: {}, calls: {}, inbox: {}, seq: 1 }; }
function normalizeVoiceState(d) {
  if (!d || typeof d !== 'object') return emptyVoiceState();
  if (!d.members || typeof d.members !== 'object' || Array.isArray(d.members)) d.members = {};
  if (!d.calls || typeof d.calls !== 'object' || Array.isArray(d.calls)) d.calls = {};
  if (!d.inbox || typeof d.inbox !== 'object' || Array.isArray(d.inbox)) d.inbox = {};
  if (!d.seq) d.seq = 1;
  return d;
}
let VOICE_STATE = emptyVoiceState();
async function fetchVoiceRow() {
  const base = SUPABASE_URL + '/rest/v1/xh_store';
  let r = await fetch(base + '?id=eq.' + VOICE_STORE_ID + '&select=data,updated_at', { headers: supaHeaders(), cache: 'no-store' });
  if (!r.ok) throw new Error('读取语音状态失败（' + r.status + '）');
  let rows = await r.json();
  if (!rows || !rows[0]) {
    const nowIso = new Date().toISOString();
    const cr = await fetch(base + '?on_conflict=id', {
      method: 'POST',
      headers: supaHeaders({ 'Content-Type': 'application/json', 'Prefer': 'resolution=ignore-duplicates,return=minimal' }),
      body: JSON.stringify({ id: VOICE_STORE_ID, data: emptyVoiceState(), updated_at: nowIso })
    });
    if (!cr.ok) throw new Error('初始化语音状态失败（' + cr.status + '）');
    r = await fetch(base + '?id=eq.' + VOICE_STORE_ID + '&select=data,updated_at', { headers: supaHeaders(), cache: 'no-store' });
    if (!r.ok) throw new Error('读取语音状态失败（' + r.status + '）');
    rows = await r.json();
    if (!rows || !rows[0]) throw new Error('语音状态初始化异常');
  }
  return { state: normalizeVoiceState(rows[0].data), updatedAt: rows[0].updated_at };
}
async function casVoiceRow(expectedUpdatedAt, state) {
  const url = SUPABASE_URL + '/rest/v1/xh_store?id=eq.' + VOICE_STORE_ID + '&updated_at=eq.' + encodeURIComponent(String(expectedUpdatedAt));
  const r = await fetch(url, {
    method: 'PATCH',
    headers: supaHeaders({ 'Content-Type': 'application/json', 'Prefer': 'return=representation' }),
    body: JSON.stringify({ data: state, updated_at: new Date().toISOString() })
  });
  if (!r.ok) {
    const t = await r.text().catch(() => '');
    throw new Error('更新语音状态失败（' + r.status + '）' + t.slice(0, 100));
  }
  const rows = await r.json().catch(() => []);
  return Array.isArray(rows) && rows.length > 0;
}
async function mutateVoice(fn) {
  if (!USE_SUPABASE) {
    const draft = JSON.parse(JSON.stringify(VOICE_STATE));
    const out = fn(draft);
    VOICE_STATE = draft;
    return out;
  }
  let lastErr = null;
  for (let i = 0; i < 8; i++) {
    try {
      const row = await fetchVoiceRow();
      const out = fn(row.state);
      if (await casVoiceRow(row.updatedAt, row.state)) return out;
    } catch (e) { lastErr = e; }
    await new Promise(r => setTimeout(r, 25 + Math.floor(Math.random() * 90)));
  }
  throw lastErr || new Error('语音服务繁忙，请稍后重试');
}
function emptyTeacherState() { return { boards: [] }; }
function normalizeTeacherState(d) {
  if (!d || typeof d !== 'object') return emptyTeacherState();
  if (!Array.isArray(d.boards)) d.boards = [];
  return d;
}
const TEACHER_FILE = pathmod.join(DATA_DIR, 'teacher-store.json');
let TEACHER_LOCAL_STATE = null;
function teacherLocalRead() {
  if (TEACHER_LOCAL_STATE) return TEACHER_LOCAL_STATE;
  try {
    if (fs.existsSync(TEACHER_FILE)) TEACHER_LOCAL_STATE = normalizeTeacherState(JSON.parse(fs.readFileSync(TEACHER_FILE, 'utf8')));
  } catch (e) { console.warn('读取教师端数据失败:', e.message); }
  if (!TEACHER_LOCAL_STATE) TEACHER_LOCAL_STATE = emptyTeacherState();
  return TEACHER_LOCAL_STATE;
}
function teacherLocalWrite(state) {
  TEACHER_LOCAL_STATE = state;
  fs.mkdirSync(pathmod.dirname(TEACHER_FILE), { recursive: true });
  const tmp = TEACHER_FILE + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(state), 'utf8');
  fs.renameSync(tmp, TEACHER_FILE);
}
async function fetchTeacherRow() {
  const base = SUPABASE_URL + '/rest/v1/xh_store';
  let r = await fetch(base + '?id=eq.' + TEACHER_STORE_ID + '&select=data,updated_at', { headers: supaHeaders(), cache: 'no-store' });
  if (!r.ok) throw new Error('读取教师端数据失败（' + r.status + '）');
  let rows = await r.json();
  if (!rows || !rows[0]) {
    const nowIso = new Date().toISOString();
    const cr = await fetch(base + '?on_conflict=id', {
      method: 'POST',
      headers: supaHeaders({ 'Content-Type': 'application/json', 'Prefer': 'resolution=ignore-duplicates,return=minimal' }),
      body: JSON.stringify({ id: TEACHER_STORE_ID, data: emptyTeacherState(), updated_at: nowIso })
    });
    if (!cr.ok) throw new Error('初始化教师端数据失败（' + cr.status + '）');
    r = await fetch(base + '?id=eq.' + TEACHER_STORE_ID + '&select=data,updated_at', { headers: supaHeaders(), cache: 'no-store' });
    if (!r.ok) throw new Error('读取教师端数据失败（' + r.status + '）');
    rows = await r.json();
    if (!rows || !rows[0]) throw new Error('教师端数据初始化异常');
  }
  return { state: normalizeTeacherState(rows[0].data), updatedAt: rows[0].updated_at };
}
async function casTeacherRow(expectedUpdatedAt, state) {
  const url = SUPABASE_URL + '/rest/v1/xh_store?id=eq.' + TEACHER_STORE_ID + '&updated_at=eq.' + encodeURIComponent(String(expectedUpdatedAt));
  const r = await fetch(url, {
    method: 'PATCH',
    headers: supaHeaders({ 'Content-Type': 'application/json', 'Prefer': 'return=representation' }),
    body: JSON.stringify({ data: state, updated_at: new Date().toISOString() })
  });
  if (!r.ok) {
    const t = await r.text().catch(() => '');
    throw new Error('保存教师端数据失败（' + r.status + '）' + t.slice(0, 100));
  }
  const rows = await r.json().catch(() => []);
  return Array.isArray(rows) && rows.length > 0;
}
async function readTeacherState() {
  if (!USE_SUPABASE) return JSON.parse(JSON.stringify(teacherLocalRead()));
  const row = await fetchTeacherRow();
  return row.state;
}
async function mutateTeacherState(fn) {
  if (!USE_SUPABASE) {
    const draft = normalizeTeacherState(JSON.parse(JSON.stringify(teacherLocalRead())));
    const out = fn(draft);
    teacherLocalWrite(draft);
    return out;
  }
  let lastErr = null;
  for (let i = 0; i < 8; i++) {
    try {
      const row = await fetchTeacherRow();
      const out = fn(row.state);
      if (await casTeacherRow(row.updatedAt, row.state)) return out;
    } catch (e) { lastErr = e; }
    await new Promise(r => setTimeout(r, 30 + Math.floor(Math.random() * 100)));
  }
  throw lastErr || new Error('教师端服务繁忙，请稍后重试');
}

function callHasUid(c, uid) { return !!(c && (c.fromUid === uid || c.toUid === uid)); }
function callForUid(state, uid, status) {
  return Object.values(state.calls || {}).find(c => c && c.status === status && callHasUid(c, uid)) || null;
}
function statusForUid(state, uid) {
  if (callForUid(state, uid, 'accepted')) return 'in-call';
  const ringing = callForUid(state, uid, 'ringing');
  if (ringing) return ringing.fromUid === uid ? 'calling' : 'ringing';
  return 'idle';
}
function pushVoiceMsg(state, toUid, msg) {
  if (!toUid) return;
  const now = Date.now();
  state.seq = (Number(state.seq) || 1) + 1;
  const item = { id: 'm' + state.seq.toString(36) + crypto.randomBytes(3).toString('hex'), ts: now, ...msg };
  if (!Array.isArray(state.inbox[toUid])) state.inbox[toUid] = [];
  state.inbox[toUid].push(item);
  if (state.inbox[toUid].length > 80) state.inbox[toUid] = state.inbox[toUid].slice(-80);
}
function pruneVoice(state, now) {
  for (const [uid, m] of Object.entries(state.members || {})) {
    if (!m || now - Number(m.ts || 0) > VOICE_TTL_MS) delete state.members[uid];
  }
  for (const [cid, c] of Object.entries(state.calls || {})) {
    if (!c) { delete state.calls[cid]; continue; }
    let expire = false;
    if (c.status === 'ringing' && now - Number(c.createdAt || 0) > VOICE_RING_TTL_MS) expire = true;
    if (c.status === 'accepted') {
      const seen = c.seen || {};
      const base = Number(c.acceptedAt || c.createdAt || 0);
      if (now - Number(seen[c.fromUid] || base) > 25000 || now - Number(seen[c.toUid] || base) > 25000) expire = true;
    }
    if (now - Number(c.createdAt || 0) > VOICE_MAX_CALL_MS) expire = true;
    if (expire) {
      delete state.calls[cid];
      if (c.status === 'ringing') pushVoiceMsg(state, c.fromUid, { callId: cid, kind: 'missed', payload: {} });
    }
  }
  for (const [uid, list] of Object.entries(state.inbox || {})) {
    const keep = (Array.isArray(list) ? list : []).filter(m => m && now - Number(m.ts || 0) <= VOICE_MSG_TTL_MS).slice(-80);
    if (keep.length) state.inbox[uid] = keep; else delete state.inbox[uid];
  }
}
function memberPublic(m) { return { uid: m.uid, nickname: m.nickname, avatar: m.avatar || '👤', avatarColor: m.avatarColor || ['#0f8f83', '#3568ee'], verified: !!m.verified }; }
function callPublic(c) { return { id: c.id, fromUid: c.fromUid, fromName: c.fromName, toUid: c.toUid, toName: c.toName, status: c.status, createdAt: c.createdAt, acceptedAt: c.acceptedAt || 0 }; }
function voicePollView(state, uid) {
  const accepted = callForUid(state, uid, 'accepted');
  const incoming = Object.values(state.calls || {}).find(c => c && c.status === 'ringing' && c.toUid === uid) || null;
  const outgoing = Object.values(state.calls || {}).find(c => c && c.status === 'ringing' && c.fromUid === uid) || null;
  const me = state.members[uid];
  return {
    serverTime: Date.now(),
    self: me ? memberPublic(me) : null,
    members: Object.values(state.members || {}).map(m => { const p = memberPublic(m); p.status = statusForUid(state, m.uid); p.busy = p.status !== 'idle'; return p; }),
    active: accepted ? callPublic(accepted) : null,
    incoming: incoming ? callPublic(incoming) : null,
    outgoing: outgoing ? callPublic(outgoing) : null,
    messages: (state.inbox[uid] || []).slice()
  };
}
function putVoiceMember(state, me) {
  state.members[me.uid] = { uid: me.uid, nickname: me.nickname, avatar: me.avatar, avatarColor: me.avatarColor, verified: !!me.verified, ts: Date.now() };
}
async function handleVoiceApi(req, res, path, method) {
  const me = verifyVoiceToken(req);
  if (!me) return sendErr(res, 401, '语音登录已过期，请刷新页面后重试');
  if (method === 'POST' && path === '/api/voice/poll') {
    let b = {};
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const view = await mutateVoice(state => {
      const now = Date.now();
      pruneVoice(state, now);
      putVoiceMember(state, me);
      for (const c of Object.values(state.calls || {})) {
        if (c && c.status === 'accepted' && callHasUid(c, me.uid)) {
          if (!c.seen || typeof c.seen !== 'object') c.seen = {};
          c.seen[me.uid] = now;
        }
      }
      pruneVoice(state, now);
      return voicePollView(state, me.uid);
    });
    return sendJson(res, 200, view);
  }
  if (method === 'POST' && path === '/api/voice/invite') {
    let b;
    try { b = await readJsonBody(req, 64 * 1024); } catch (e) { return bodyError(res, e); }
    const toUid = cleanStr(b.toUid);
    if (!/^\d{6,10}$/.test(toUid) || toUid === me.uid) return sendErr(res, 400, '请选择要呼叫的用户');
    const out = await mutateVoice(state => {
      const now = Date.now();
      pruneVoice(state, now);
      putVoiceMember(state, me);
      const target = state.members[toUid];
      if (!target || now - Number(target.ts || 0) > VOICE_TTL_MS) return { error: '对方当前不在线', status: 404 };
      if (Object.values(state.calls || {}).some(c => callHasUid(c, me.uid))) return { error: '你正在通话或呼叫中，请先结束当前通话', status: 409 };
      if (Object.values(state.calls || {}).some(c => callHasUid(c, toUid))) return { error: '对方正在通话或等待接听', status: 409 };
      const c = {
        id: 'v' + crypto.randomBytes(8).toString('hex'),
        fromUid: me.uid, fromName: me.nickname, toUid, toName: target.nickname,
        status: 'ringing', createdAt: now
      };
      state.calls[c.id] = c;
      return { call: callPublic(c) };
    });
    if (out.error) return sendErr(res, out.status || 400, out.error);
    return sendJson(res, 200, { ok: true, call: out.call });
  }
  if (method === 'POST' && path === '/api/voice/respond') {
    let b;
    try { b = await readJsonBody(req, 64 * 1024); } catch (e) { return bodyError(res, e); }
    const callId = cleanStr(b.callId), action = cleanStr(b.action);
    if (!callId || (action !== 'accept' && action !== 'decline')) return sendErr(res, 400, '操作不正确');
    const out = await mutateVoice(state => {
      const now = Date.now();
      pruneVoice(state, now);
      putVoiceMember(state, me);
      const c = state.calls[callId];
      if (!c || c.status !== 'ringing' || c.toUid !== me.uid) return { error: '通话已结束或已被取消', status: 404 };
      if (action === 'accept') {
        c.status = 'accepted';
        c.acceptedAt = now;
        c.seen = { [c.fromUid]: now, [c.toUid]: now };
        return { call: callPublic(c) };
      }
      delete state.calls[callId];
      pushVoiceMsg(state, c.fromUid, { fromUid: me.uid, fromName: me.nickname, callId, kind: 'decline', payload: {} });
      return { declined: true };
    });
    if (out.error) return sendErr(res, out.status || 404, out.error);
    return sendJson(res, 200, { ok: true, ...out });
  }
  if (method === 'POST' && path === '/api/voice/signal') {
    let b;
    try { b = await readJsonBody(req, 512 * 1024); } catch (e) { return bodyError(res, e); }
    const callId = cleanStr(b.callId), kind = cleanStr(b.kind);
    if (!['offer', 'answer', 'candidate'].includes(kind)) return sendErr(res, 400, '信令类型不正确');
    if (!b.payload || typeof b.payload !== 'object') return sendErr(res, 400, '信令内容为空');
    const out = await mutateVoice(state => {
      const now = Date.now();
      pruneVoice(state, now);
      putVoiceMember(state, me);
      const c = state.calls[callId];
      if (!c || c.status !== 'accepted' || !callHasUid(c, me.uid)) return { error: '通话已结束', status: 404 };
      const peer = c.fromUid === me.uid ? c.toUid : c.fromUid;
      pushVoiceMsg(state, peer, { fromUid: me.uid, fromName: me.nickname, callId, kind, payload: b.payload });
      return { ok: true };
    });
    if (out.error) return sendErr(res, out.status || 404, out.error);
    return sendJson(res, 200, { ok: true });
  }
  if (method === 'POST' && path === '/api/voice/hangup') {
    let b;
    try { b = await readJsonBody(req, 64 * 1024); } catch (e) { return bodyError(res, e); }
    const callId = cleanStr(b.callId);
    const out = await mutateVoice(state => {
      const now = Date.now();
      pruneVoice(state, now);
      putVoiceMember(state, me);
      const c = state.calls[callId];
      if (!c || !callHasUid(c, me.uid)) return { ok: true };
      delete state.calls[callId];
      const peer = c.fromUid === me.uid ? c.toUid : c.fromUid;
      pushVoiceMsg(state, peer, { fromUid: me.uid, fromName: me.nickname, callId, kind: 'hangup', payload: {} });
      return { ok: true };
    });
    return sendJson(res, 200, out);
  }
  if (method === 'POST' && path === '/api/voice/leave') {
    let b = {};
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    await mutateVoice(state => {
      const now = Date.now();
      pruneVoice(state, now);
      delete state.members[me.uid];
      for (const [cid, c] of Object.entries(state.calls || {})) {
        if (!callHasUid(c, me.uid)) continue;
        delete state.calls[cid];
        const peer = c.fromUid === me.uid ? c.toUid : c.fromUid;
        pushVoiceMsg(state, peer, { fromUid: me.uid, fromName: me.nickname, callId: cid, kind: 'hangup', payload: {} });
      }
      return { ok: true };
    });
    return sendJson(res, 200, { ok: true });
  }
  return sendErr(res, 404, '接口不存在');
}

function validAvatarValue(v) {
  if (AVATARS.includes(v)) return true;
  return typeof v === 'string' && v.length > 0 && v.length <= 200000 && /^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(v);
}
function passwordQuota(uid) {
  const year = cstYear();
  const used = Math.min(PASSWORD_LIMIT, Number((STORE.passwordChanges || {})[uid + ':' + year] || 0));
  return { year, used, remaining: PASSWORD_LIMIT - used, limit: PASSWORD_LIMIT };
}
function examFilePath(examId, kind) { return pathmod.join(UPLOADS_DIR, 'exams', examId, kind); }
function examUploadDir(uploadId) { return pathmod.join(UPLOADS_DIR, '_tmp', uploadId); }
function examStoragePath(examId, kind) { return 'exams/' + examId + '/' + kind; }
function examFileReady(examId, kind, meta) {
  if (!meta) return false;
  if (USE_SUPABASE) return !!(meta.path || meta.storage === 'supabase');
  return fs.existsSync(examFilePath(examId, kind));
}
async function supaUploadObject(objectPath, raw, mime) {
  const r = await fetch(SUPABASE_URL + '/storage/v1/object/' + SUPABASE_BUCKET + '/' + objectPath, {
    method: 'POST',
    headers: supaHeaders({ 'Content-Type': mime || 'application/octet-stream', 'x-upsert': 'true', 'Cache-Control': '3600' }),
    body: raw
  });
  if (!r.ok) {
    const t = await r.text().catch(() => '');
    throw new Error('云端文件上传失败（' + r.status + '）' + t.slice(0, 120));
  }
}
async function supaDeleteObject(objectPath) {
  try {
    const r = await fetch(SUPABASE_URL + '/storage/v1/object/' + SUPABASE_BUCKET + '/' + objectPath, { method: 'DELETE', headers: supaHeaders() });
    if (!r.ok && r.status !== 404) console.warn('删除云端文件失败:', r.status, objectPath);
  } catch (e) { console.warn('删除云端文件异常:', e.message); }
}
async function supaDownloadObject(objectPath) {
  const signed = await supaSignObject(objectPath, 600);
  const r = await fetch(signed, { method: 'GET', redirect: 'follow' });
  if (!r.ok) throw new Error('云端文件读取失败（' + r.status + '）');
  return Buffer.from(await r.arrayBuffer());
}
function examUploadObjectPath(uploadId, idx) { return 'examUploads/' + uploadId + '/' + idx; }
async function supaSignObject(objectPath, expiresIn = 3600) {
  const r = await fetch(SUPABASE_URL + '/storage/v1/object/sign/' + SUPABASE_BUCKET + '/' + objectPath, {
    method: 'POST',
    headers: supaHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ expiresIn })
  });
  if (!r.ok) {
    const t = await r.text().catch(() => '');
    throw new Error('生成云端文件链接失败（' + r.status + '）' + t.slice(0, 120));
  }
  const j = await r.json();
  if (!j || !j.signedURL) throw new Error('生成云端文件链接失败');
  return j.signedURL.startsWith('http') ? j.signedURL : SUPABASE_URL + '/storage/v1' + j.signedURL;
}
async function removeExamFiles(examId) {
  for (const kind of ['paper', 'listening', 'answer']) {
    const key = examId + ':' + kind;
    const meta = STORE.examFiles && STORE.examFiles[key];
    if (USE_SUPABASE) {
      if (meta) await supaDeleteObject(meta.path || examStoragePath(examId, kind));
    }
    if (STORE.examFiles && STORE.examFiles[key]) delete STORE.examFiles[key];
    try { fs.unlinkSync(examFilePath(examId, kind)); } catch (e) {}
  }
  try { fs.rmSync(pathmod.join(UPLOADS_DIR, 'exams', examId), { recursive: true, force: true }); } catch (e) {}
}
function validExamKind(kind) { return kind === 'paper' || kind === 'listening' || kind === 'answer'; }
function examKindCols(kind) { return kind === 'paper' ? ['paperName', 'paperMime'] : kind === 'listening' ? ['listeningName', 'listeningMime'] : ['answerName', 'answerMime']; }
function trimRunes(v, max) {
  const a = Array.from(String(v == null ? '' : v));
  return a.length > max ? a.slice(0, max).join('') : a.join('');
}
function normalizeIP(raw) {
  let v = String(raw == null ? '' : raw).trim();
  if (!v) return '';
  if (v.startsWith('[')) { const i = v.indexOf(']'); if (i > 0) v = v.slice(1, i); }
  else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(v)) v = v.slice(0, v.lastIndexOf(':'));
  if (v.toLowerCase().startsWith('::ffff:')) v = v.slice(7);
  if (v === '::1') return '127.0.0.1';
  if (!/^[0-9a-fA-F:.]+$/.test(v)) return '';
  return v;
}
function isPrivateIP(ip) {
  if (!ip || ip === '127.0.0.1' || ip === '::1') return true;
  if (/^10\./.test(ip) || /^192\.168\./.test(ip) || /^169\.254\./.test(ip)) return true;
  const m = ip.match(/^172\.(\d+)\./);
  if (m && Number(m[1]) >= 16 && Number(m[1]) <= 31) return true;
  if (/^(fc|fd|fe80)/i.test(ip)) return true;
  return ip === '0.0.0.0' || ip === '::';
}
function clientIP(req) {
  for (const h of ['cf-connecting-ip', 'true-client-ip', 'x-real-ip', 'x-client-ip']) {
    const v = normalizeIP(req.headers[h]);
    if (v) return v;
  }
  const xff = String(req.headers['x-forwarded-for'] || '');
  if (xff) {
    let first = '';
    for (const part of xff.split(',')) {
      const ip = normalizeIP(part);
      if (!ip) continue;
      if (!first) first = ip;
      if (!isPrivateIP(ip)) return ip;
    }
    if (first) return first;
  }
  const sock = normalizeIP(req.socket && req.socket.remoteAddress);
  return sock || '未知';
}
function geoJoin(parts) {
  const out = [], seen = new Set();
  for (const raw of parts) {
    const p = String(raw == null ? '' : raw).trim();
    if (!p || p === '0' || p === '中国' || p === 'China' || seen.has(p)) continue;
    seen.add(p); out.push(p);
  }
  return out.join(' ');
}
async function fetchJsonTimed(url, ms = 2600) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    const r = await fetch(url, { headers: { 'User-Agent': 'xingheng-study/1.0', 'Accept': 'application/json' }, signal: ctrl.signal });
    if (!r.ok) return null;
    return await r.json();
  } catch (e) { return null; }
  finally { clearTimeout(timer); }
}
async function lookupGeo(ip) {
  if (!ip || ip === '未知') return { location: '未知', isp: '' };
  if (isPrivateIP(ip)) return { location: '内网/本地', isp: '' };
  const cache = STORE.geoCache || (STORE.geoCache = {});
  const hit = cache[ip];
  if (hit && hit.location && Date.now() - Number(hit.updatedAt || 0) < 30 * 86400000) return { location: hit.location, isp: hit.isp || '' };
  const [taobao, who, ipapi] = await Promise.all([
    fetchJsonTimed('https://ip.taobao.com/outGetIpInfo?ip=' + encodeURIComponent(ip) + '&accessKey=alibaba-inc'),
    fetchJsonTimed('https://ipwho.is/' + encodeURIComponent(ip) + '?lang=zh-CN'),
    fetchJsonTimed('http://ip-api.com/json/' + encodeURIComponent(ip) + '?lang=zh-CN&fields=status,country,regionName,city,isp')
  ]);
  let location = '', isp = '';
  if (taobao && Number(taobao.code) === 0 && taobao.data) {
    const d = taobao.data;
    location = geoJoin([d.country, d.region, d.city, d.county]);
    isp = cleanStr(d.isp);
  }
  if (!location && who && who.success) {
    location = geoJoin([who.country, who.region, who.city]);
    isp = cleanStr((who.connection && (who.connection.isp || who.connection.org)) || who.isp);
  }
  if (!location && ipapi && ipapi.status === 'success') {
    location = geoJoin([ipapi.country, ipapi.regionName, ipapi.city]);
    isp = cleanStr(ipapi.isp);
  }
  if (!location) return { location: '未知', isp: '' };
  cache[ip] = { location, isp, updatedAt: Date.now() };
  const keys = Object.keys(cache);
  if (keys.length > 800) for (const k of keys.slice(0, keys.length - 600)) delete cache[k];
  return { location, isp };
}
async function recordLoginLog(req, uid, nickname, account, status) {
  const ip = clientIP(req);
  let location = '', isp = '';
  if (status === 'success' || status === 'register') {
    const geo = await lookupGeo(ip);
    location = geo.location; isp = geo.isp;
  }
  const entry = {
    id: 'll-' + crypto.randomBytes(8).toString('hex'),
    uid: cleanStr(uid), nickname: trimRunes(nickname, 32), account: trimRunes(account, 80),
    ip, location, isp: trimRunes(isp, 60), status,
    userAgent: trimRunes(req.headers['user-agent'] || '', 240), createdAt: Date.now()
  };
  STORE.loginLogs.push(entry);
  if (STORE.loginLogs.length > 600) STORE.loginLogs.splice(0, STORE.loginLogs.length - 500);
  if ((status === 'success' || status === 'register') && uid) {
    const u = getUserByUid(uid);
    if (u) { u.lastLoginIp = entry.ip; u.lastLoginLocation = entry.location; u.lastLoginIsp = entry.isp; u.lastLoginAt = entry.createdAt; }
  }
}
function pathIDAfter(prefix, suffix, pathname) {
  let rest = pathname.startsWith(prefix) ? pathname.slice(prefix.length) : pathname;
  if (suffix && rest.endsWith(suffix)) rest = rest.slice(0, -suffix.length);
  rest = rest.replace(/^\/+|\/+$/g, '');
  const i = rest.indexOf('/');
  if (i >= 0) rest = rest.slice(0, i);
  try { return decodeURIComponent(rest); } catch (e) { return rest; }
}
function auditActionInfo(method, pathname) {
  if (pathname.startsWith('/api/admin/users/') && pathname.endsWith('/flag')) return ['用户管理 · 调整账号状态', '用户 ' + pathIDAfter('/api/admin/users/', '/flag', pathname), '用户与权限'];
  if (pathname.startsWith('/api/admin/posts/') && pathname.endsWith('/status')) return ['社区管理 · 修改帖子状态', '帖子 ' + pathIDAfter('/api/admin/posts/', '/status', pathname), '社区内容'];
  if (pathname.startsWith('/api/admin/posts/') && method === 'PATCH') return ['社区管理 · 编辑帖子', '帖子 ' + pathIDAfter('/api/admin/posts/', '', pathname), '社区内容'];
  if (pathname.startsWith('/api/admin/comments/') && pathname.endsWith('/status')) return ['社区管理 · 修改评论状态', '评论 ' + pathIDAfter('/api/admin/comments/', '/status', pathname), '社区内容'];
  if (pathname.startsWith('/api/admin/comments/') && method === 'PATCH') return ['社区管理 · 编辑评论', '评论 ' + pathIDAfter('/api/admin/comments/', '', pathname), '社区内容'];
  if (pathname.startsWith('/api/admin/reports/') && pathname.endsWith('/resolve')) return ['社区管理 · 处理举报', '举报 ' + pathIDAfter('/api/admin/reports/', '/resolve', pathname), '社区内容'];
  if (pathname === '/api/admin/sessions/revoke-all' && method === 'POST') return ['用户管理 · 一键下线全部用户', '全部登录会话', '用户与权限'];
  if (pathname === '/api/admin/exams' && method === 'POST') return ['考试管理 · 新建考试', '考试资料', '考试数据'];
  if (pathname.startsWith('/api/admin/exams/') && pathname.endsWith('/scores')) {
    if (method === 'DELETE') return ['考试管理 · 清空考试成绩', '考试 ' + pathIDAfter('/api/admin/exams/', '/scores', pathname), '考试数据'];
    return ['考试管理 · 导入考试成绩', '考试 ' + pathIDAfter('/api/admin/exams/', '/scores', pathname), '考试数据'];
  }
  if (pathname.endsWith('/upload/complete')) return ['考试管理 · 上传考试文件', '考试资料', '考试数据'];
  if (pathname.startsWith('/api/admin/exams/') && method === 'PATCH') return ['考试管理 · 编辑考试信息', '考试 ' + pathIDAfter('/api/admin/exams/', '', pathname), '考试数据'];
  if (pathname.startsWith('/api/admin/exams/') && method === 'DELETE') return ['考试管理 · 删除考试资料', '考试 ' + pathIDAfter('/api/admin/exams/', '', pathname), '考试数据'];
  if (pathname.startsWith('/api/owner/users/') && pathname.endsWith('/role') && method === 'POST') return ['用户与权限 · 调整用户角色', '用户 ' + pathIDAfter('/api/owner/users/', '/role', pathname), '用户与权限'];
  if (pathname.startsWith('/api/owner/users/') && pathname.endsWith('/flag') && method === 'POST') return ['用户与权限 · 调整账号状态', '用户 ' + pathIDAfter('/api/owner/users/', '/flag', pathname), '用户与权限'];
  if (pathname === '/api/owner/features' && method === 'POST') return ['系统配置 · 修改功能开关', '功能开关', '系统配置'];
  if (pathname.startsWith('/api/teacher/') && method !== 'GET' && method !== 'HEAD') return ['教师端 · 板书管理', '教师端板书', '教师端'];
  return null;
}
async function pushAudit(req, actor, info = {}) {
  try {
    const ip = clientIP(req);
    const geo = await lookupGeo(ip);
    const entry = {
      id: 'al-' + crypto.randomBytes(8).toString('hex'),
      operatorUid: actor ? actor.uid : '', operatorName: actor ? trimRunes(actor.nickname, 32) : '',
      actorRole: actor ? (actor.role || 'user') : 'guest',
      module: info.module || '系统', action: info.action || '操作', target: info.target || '',
      detail: info.detail || '', ip, location: geo.location, createdAt: Date.now()
    };
    if (info.before !== undefined) entry.before = info.before;
    if (info.after !== undefined) entry.after = info.after;
    STORE.auditLogs.push(entry);
    if (STORE.auditLogs.length > 600) STORE.auditLogs.splice(0, STORE.auditLogs.length - 500);
    await saveStore();
    return entry;
  } catch (e) { console.warn('写入审计日志失败:', e.message); return null; }
}
async function recordAdminAudit(req, pathname, method, status, actorOverride) {
  try {
    if (req._auditDone) return;
    const actor = actorOverride || authUser(req);
    if (!actor || !isAdminRole(actor)) return;
    const extra = req._auditExtra || {};
    const info = auditActionInfo(method, pathname) || (extra.action ? [extra.action, extra.target || '', extra.module || '管理后台'] : null);
    if (!info) return;
    const ip = clientIP(req);
    const geo = await lookupGeo(ip);
    const ok = status >= 200 && status < 300;
    const entry = {
      id: 'al-' + crypto.randomBytes(8).toString('hex'),
      operatorUid: actor.uid, operatorName: trimRunes(actor.nickname, 32), actorRole: actor.role || 'user',
      module: extra.module || info[2] || '管理后台',
      action: extra.action || info[0],
      target: extra.target !== undefined ? extra.target : info[1],
      detail: method + ' ' + pathname + ' · HTTP ' + status + (ok ? ' · 成功' : ' · 失败'),
      ip, location: geo.location, createdAt: Date.now()
    };
    if (extra.before !== undefined) entry.before = extra.before;
    if (extra.after !== undefined) entry.after = extra.after;
    STORE.auditLogs.push(entry);
    if (STORE.auditLogs.length > 600) STORE.auditLogs.splice(0, STORE.auditLogs.length - 500);
    await saveStore();
  } catch (e) { console.warn('写入后台操作日志失败:', e.message); }
}
function buildSnapshot(viewer) {
  const isAdmin = isAdminRole(viewer);
  const loginLogs = isAdmin ? (STORE.loginLogs || []).slice().sort((a, b) => b.createdAt - a.createdAt).slice(0, 300) : [];
  const latest = {};
  if (isAdmin) {
    for (const l of loginLogs) {
      if (l.uid && (l.status === 'success' || l.status === 'register') && !latest[l.uid]) latest[l.uid] = l;
    }
  }
  const decorateUser = u => {
    const out = safeUser(u);
    const l = latest[u.uid];
    if (l) { out.lastLoginIp = l.ip; out.lastLoginLocation = l.location; out.lastLoginIsp = l.isp; out.lastLoginAt = l.createdAt; }
    return out;
  };
  const users = STORE.users.map(u => {
    if (isAdmin) return decorateUser(u);
    if (viewer && u.uid === viewer.uid) return safeUser(u);
    return publicUser(u);
  });
  const posts = STORE.posts.filter(p => isAdmin || p.status === 'published').map(p => ({ ...p }));
  const comments = STORE.comments.filter(c => isAdmin || c.status === 'published').map(c => ({ ...c }));
  let reports = [];
  if (isAdmin) reports = STORE.reports.map(r => ({ ...r }));
  else if (viewer) reports = STORE.reports.filter(r => r.reporterUid === viewer.uid).map(r => ({ ...r }));
  const me = viewer ? decorateUser(STORE.users.find(u => u.uid === viewer.uid) || viewer) : null;
  const meta = isAdmin ? { nextUid: STORE.meta.nextUid || 100002 } : {};
  const exams = isAdmin ? (STORE.exams || []).slice().sort((a, b) => b.createdAt - a.createdAt).map(e => ({ ...e })) : [];
  const out = { me, users, posts, comments, reports, exams, meta, presence: presenceStats() };
  if (isAdmin) {
    out.examScores = (STORE.examScores || []).slice().sort((a, b) => String(a.examId).localeCompare(String(b.examId)) || (Number(a.seq) || 0) - (Number(b.seq) || 0));
    out.loginLogs = loginLogs;
    out.auditLogs = (STORE.auditLogs || []).slice().sort((a, b) => b.createdAt - a.createdAt).slice(0, 200);
  }
  if (viewer) out.passwordQuota = passwordQuota(viewer.uid);
  return out;
}
function nextUid() {
  let n = Number(STORE.meta.nextUid || 100002);
  while (getUserByUid(String(n))) n++;
  STORE.meta.nextUid = n + 1;
  return String(n);
}
function snapshotResponse(res, viewer, extra = {}) {
  sendJson(res, 200, { snapshot: buildSnapshot(viewer), ...extra });
}

/* ---------- HTTP 响应 ---------- */
function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-XH-Token, X-XH-Voice, Authorization, Range',
    'Access-Control-Expose-Headers': 'Content-Type, Content-Length, Content-Range, Content-Disposition, Accept-Ranges',
    'Access-Control-Max-Age': '86400'
  };
}
function sendJson(res, status, body) {
  const data = Buffer.from(JSON.stringify(body));
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    ...corsHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': data.length,
    'Cache-Control': 'no-store'
  });
  res.end(data);
}
function sendErr(res, status, msg) { sendJson(res, status, { error: msg }); }
function okTrue(res, extra = {}) { sendJson(res, 200, { ok: true, ...extra }); }

function readJsonBody(req, maxBytes = 1 << 20) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxBytes) { reject(new Error('请求内容过大')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return reject(new Error('请求内容为空'));
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(JSON.parse(text));
      } catch (e) { reject(new Error('请求格式不正确')); }
    });
    req.on('error', () => reject(new Error('请求读取失败')));
  });
}
function bodyError(res, e) {
  sendErr(res, 400, e.message || '请求格式不正确');
}
function cleanStr(v) { return String(v == null ? '' : v).trim(); }

/* ---------- API 路由 ---------- */
function teacherBoardMeta(b) {
  const { image, shapes, ...rest } = b;
  return { ...rest, hasImage: !!image, shapeCount: Array.isArray(shapes) ? shapes.length : 0 };
}
async function handleTeacherApi(req, res, path, method) {
  const user = authUser(req);
  if (!user) return sendErr(res, 401, '请先登录');
  if (!isTeacherOrAdmin(user)) return sendErr(res, 403, '教师端仅对教师账号开放，请联系管理员开通教师身份');

  if (method === 'GET' && path === '/api/teacher/boards') {
    const state = await readTeacherState();
    const boards = state.boards.filter(b => b && (isOwner(user) || b.ownerUid === user.uid))
      .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)).map(teacherBoardMeta);
    return sendJson(res, 200, { boards });
  }
  let m = path.match(/^\/api\/teacher\/boards\/([^/]+)$/);
  if (m && method === 'GET') {
    const id = decodeURIComponent(m[1]);
    const state = await readTeacherState();
    const board = state.boards.find(b => b && b.id === id && (isOwner(user) || b.ownerUid === user.uid));
    if (!board) return sendErr(res, 404, '板书不存在或已删除');
    return sendJson(res, 200, { board });
  }
  if (method === 'POST' && path === '/api/teacher/boards') {
    let body;
    try { body = await readJsonBody(req, 4 * 1024 * 1024); } catch (e) { return bodyError(res, e); }
    const title = (cleanStr(body.title) || '未命名板书').slice(0, 60);
    const kind = ['question', 'geometry3d', 'blank'].includes(body.kind) ? body.kind : 'question';
    const image = String(body.image || '');
    if (!/^data:image\/(png|jpeg|webp);base64,/.test(image)) return sendErr(res, 400, '请先上传有效的题目或图形图片');
    if (image.length > 3100000) return sendErr(res, 413, '图片体积过大，请压缩后重新上传');
    let shapes = Array.isArray(body.shapes) ? body.shapes.slice(0, 2500) : [];
    let shapesJson = '';
    try { shapesJson = JSON.stringify(shapes); } catch (e) { return sendErr(res, 400, '画板内容格式不正确'); }
    if (shapesJson.length > 700000) return sendErr(res, 413, '板书批注过多，请导出后清理部分批注再保存');
    shapes = JSON.parse(shapesJson);
    const width = Math.max(0, Math.round(Number(body.width) || 0));
    const height = Math.max(0, Math.round(Number(body.height) || 0));
    let reqId = String(body.id || '').trim();
    if (reqId && !/^[A-Za-z0-9_-]{6,64}$/.test(reqId)) reqId = '';
    const now = Date.now();
    let saved = null;
    await mutateTeacherState(state => {
      let idx = reqId ? state.boards.findIndex(b => b && b.id === reqId) : -1;
      if (idx >= 0 && state.boards[idx].ownerUid !== user.uid) { idx = -1; reqId = ''; }
      if (idx < 0) {
        const mine = state.boards.filter(b => b && b.ownerUid === user.uid);
        if (mine.length >= 60) throw new Error('教师端最多保存 60 份板书，请先删除不需要的板书');
        let id = reqId || rid('tb', 8);
        while (state.boards.some(b => b && b.id === id)) id = rid('tb', 8);
        const rec = {
          id, ownerUid: user.uid, ownerName: user.nickname || '', title, kind, image, width, height, shapes,
          createdAt: now, updatedAt: now
        };
        state.boards.push(rec);
        saved = teacherBoardMeta(rec);
      } else {
        const rec = state.boards[idx];
        rec.title = title; rec.kind = kind; rec.image = image; rec.width = width; rec.height = height; rec.shapes = shapes;
        rec.ownerName = rec.ownerName || user.nickname || '';
        rec.updatedAt = now;
        saved = teacherBoardMeta(rec);
      }
    });
    return sendJson(res, 200, { ok: true, board: saved });
  }
  if (m && method === 'DELETE') {
    const id = decodeURIComponent(m[1]);
    let removed = false;
    await mutateTeacherState(state => {
      const before = state.boards.length;
      state.boards = state.boards.filter(b => !(b && b.id === id && (isOwner(user) || b.ownerUid === user.uid)));
      removed = state.boards.length !== before;
    });
    if (!removed) return sendErr(res, 404, '板书不存在或已删除');
    return sendJson(res, 200, { ok: true });
  }
  return sendErr(res, 404, '接口不存在');
}

/* ---------- 扩展数据层 / 最高权限员 / AI 答疑 ---------- */
const AI_DAILY_LIMIT = Math.max(1, Number(process.env.AI_DAILY_LIMIT || 20) || 20);
const AI_API_KEY = String(process.env.AI_API_KEY || '').trim();
const AI_API_BASE = String(process.env.AI_API_BASE || 'https://api.deepseek.com').replace(/\/+$/, '');
const AI_MODEL = String(process.env.AI_MODEL || 'deepseek-flash');

function cstDayStart() {
  const cst = new Date(Date.now() + 8 * 3600000);
  return Date.UTC(cst.getUTCFullYear(), cst.getUTCMonth(), cst.getUTCDate()) - 8 * 3600000;
}
function decodePart(v) { try { return decodeURIComponent(v); } catch (e) { return v; } }
function sanitizeExtValue(v, depth = 0) {
  if (depth > 6) throw new Error('数据嵌套层级过深');
  if (v === null || typeof v === 'boolean') return v;
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('数值格式不正确');
    return v;
  }
  if (typeof v === 'string') {
    if (v.length > 20000) throw new Error('单个文本字段过长（最多 20000 字符）');
    return v;
  }
  if (Array.isArray(v)) {
    if (v.length > 500) throw new Error('列表字段过长（最多 500 项）');
    return v.map(x => sanitizeExtValue(x, depth + 1));
  }
  if (typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v)) {
      if (k === '__proto__' || k === 'prototype' || k === 'constructor') continue;
      if (String(k).length > 64) throw new Error('字段名过长');
      out[k] = sanitizeExtValue(v[k], depth + 1);
    }
    return out;
  }
  return undefined;
}
function extFeatureOff(cfg) { return !!(cfg && cfg.feature && STORE.featureFlags && STORE.featureFlags[cfg.feature] === false); }
function extVisibleTo(item, coll, viewer) {
  if (!item) return false;
  if (isAdminRole(viewer)) return true;
  const cfg = EXT_COLLECTIONS[coll];
  if (!cfg) return false;
  if (viewer && item.ownerUid === viewer.uid) return true;
  if (cfg.visibility === 'own') return false;
  const st = item.status;
  if (cfg.visibility === 'publishedOnly') return st === 'published';
  return !(st === 'hidden' || st === 'deleted' || st === 'draft' || st === 'pending');
}
function buildExtState(viewer, forceAll) {
  const out = {};
  const full = isAdminRole(viewer) || !!forceAll;
  for (const coll of EXT_KEYS) {
    const list = Array.isArray(STORE.ext[coll]) ? STORE.ext[coll] : [];
    out[coll] = (full ? list : list.filter(it => extVisibleTo(it, coll, viewer))).map(x => ({ ...x }));
  }
  return out;
}
function auditBrief(o) {
  if (!o || typeof o !== 'object') return null;
  const out = {};
  for (const k of ['id', 'ownerUid', 'status', 'role', 'title', 'subject', 'rating', 'resourceId', 'name', 'mode', 'enabled']) {
    if (o[k] !== undefined) out[k] = o[k];
  }
  const keys = Object.keys(o);
  if (!out.id) out.fields = keys.slice(0, 12);
  out._keys = keys.slice(0, 20);
  return out;
}
function unwrapItemBody(b) {
  if (b && typeof b === 'object' && !Array.isArray(b) && b.item && typeof b.item === 'object' && !Array.isArray(b.item)) return b.item;
  return b;
}
function trimExtCollection(coll) {
  const list = STORE.ext[coll];
  if (coll === 'aiChatLogs' && list.length > 5000) STORE.ext[coll] = list.slice(list.length - 5000);
}

async function handleExtApi(req, res, path, method) {
  const user = authUser(req);
  if (!user) return sendErr(res, 401, '请先登录');
  if (method === 'GET' && path === '/api/ext/state') {
    const qs = new URL(req.url, 'http://localhost').searchParams;
    const all = qs.get('all') === '1' || qs.get('all') === 'true';
    return sendJson(res, 200, {
      ok: true,
      state: buildExtState(user, all && isAdminRole(user)),
      featureFlags: STORE.featureFlags,
      me: safeUser(user)
    });
  }
  const single = path.match(/^\/api\/ext\/([^/]+)$/);
  const pair = path.match(/^\/api\/ext\/([^/]+)\/([^/]+)$/);
  const coll = single ? decodePart(single[1]) : pair ? decodePart(pair[1]) : '';
  const cfg = EXT_COLLECTIONS[coll];
  if (!cfg) return sendErr(res, 400, '未知的数据集合');
  if (extFeatureOff(cfg) && !isOwner(user)) return sendErr(res, 403, '该功能已关闭');
  const staffWriteGuard = () => cfg.staffWrite && !isTeacherOrAdmin(user);

  if (single && method === 'POST') {
    if (staffWriteGuard()) return sendErr(res, 403, '仅管理员或教师可操作题库与组卷');
    let b;
    try { b = await readJsonBody(req, 1 << 20); } catch (e) { return bodyError(res, e); }
    const raw = unwrapItemBody(b);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return sendErr(res, 400, '内容格式不正确');
    let item;
    try { item = sanitizeExtValue(raw); } catch (e) { return sendErr(res, 400, e.message); }
    const now = Date.now();
    let id = typeof item.id === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(item.id) ? item.id : '';
    if (id) {
      if (STORE.ext[coll].some(x => x && x.id === id)) return sendErr(res, 409, '记录 ID 已存在');
    } else {
      do { id = rid(cfg.prefix + '-', 6); } while (STORE.ext[coll].some(x => x && x.id === id));
    }
    item.id = id;
    if (isAdminRole(user) && item.ownerUid) {
      if (!getUserByUid(String(item.ownerUid))) return sendErr(res, 400, '指定的 ownerUid 对应用户不存在');
      item.ownerUid = String(item.ownerUid);
    } else item.ownerUid = user.uid;
    if (item.status !== undefined && item.status !== null) {
      const st = cleanStr(item.status);
      if (!EXT_STATUSES.includes(st)) return sendErr(res, 400, '状态值不正确');
      item.status = st;
    } else if (cfg.defaultStatus) item.status = cfg.defaultStatus;
    if (coll === 'resourceReviews') {
      const ridVal = cleanStr(item.resourceId);
      if (!ridVal) return sendErr(res, 400, '缺少资源编号 resourceId');
      item.resourceId = ridVal.slice(0, 120);
      const rating = Number(item.rating);
      if (!Number.isFinite(rating) || rating < 1 || rating > 5) return sendErr(res, 400, '评分需为 1—5 星');
      item.rating = Math.round(rating);
      if (runeLen(cleanStr(item.content)) > 1000) return sendErr(res, 400, '评价内容不能超过 1000 字');
      if (STORE.ext.resourceReviews.some(x => x && x.ownerUid === item.ownerUid && x.resourceId === item.resourceId && x.status !== 'deleted')) {
        return sendErr(res, 409, '你已经评价过该资源，可修改或删除已有评价');
      }
    }
    if (coll === 'campusPosts' && runeLen(cleanStr(item.content)) > 5000) return sendErr(res, 400, '正文不能超过 5000 字');
    if (coll === 'resourceReports' && !cleanStr(item.reason)) item.reason = '其他';
    item.createdAt = now;
    item.updatedAt = now;
    let json = '';
    try { json = JSON.stringify(item); } catch (e) { return sendErr(res, 400, '内容格式不正确'); }
    if (json.length > 200000) return sendErr(res, 413, '单条内容过大（最多约 200KB）');
    STORE.ext[coll].push(item);
    trimExtCollection(coll);
    await saveStore();
    if (isAdminRole(user)) await pushAudit(req, user, { module: '数据中心', action: '新增 · ' + coll, target: coll + ' ' + item.id, after: auditBrief(item) });
    return sendJson(res, 200, { ok: true, item });
  }

  if (pair && method === 'PATCH') {
    const id = decodePart(pair[2]);
    if (staffWriteGuard()) return sendErr(res, 403, '仅管理员或教师可操作题库与组卷');
    const list = STORE.ext[coll];
    const idx = list.findIndex(x => x && x.id === id);
    if (idx < 0) return sendErr(res, 404, '记录不存在');
    const item = list[idx];
    if (!isAdminRole(user) && item.ownerUid !== user.uid) return sendErr(res, 403, '无权修改该记录');
    let b;
    try { b = await readJsonBody(req, 1 << 20); } catch (e) { return bodyError(res, e); }
    const raw = unwrapItemBody(b);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return sendErr(res, 400, '内容格式不正确');
    let patch;
    try { patch = sanitizeExtValue(raw); } catch (e) { return sendErr(res, 400, e.message); }
    if (patch.id !== undefined && patch.id !== id) return sendErr(res, 400, '不能修改记录 ID');
    if (patch.status !== undefined && patch.status !== null && !EXT_STATUSES.includes(cleanStr(patch.status))) return sendErr(res, 400, '状态值不正确');
    if (coll === 'resourceReviews' && patch.rating !== undefined) {
      const rating = Number(patch.rating);
      if (!Number.isFinite(rating) || rating < 1 || rating > 5) return sendErr(res, 400, '评分需为 1—5 星');
      patch.rating = Math.round(rating);
    }
    if (isAdminRole(user) && patch.ownerUid !== undefined) {
      if (!getUserByUid(String(patch.ownerUid))) return sendErr(res, 400, '指定的 ownerUid 对应用户不存在');
      patch.ownerUid = String(patch.ownerUid);
    }
    const before = auditBrief(item);
    const cand = { ...item };
    for (const k of Object.keys(patch)) {
      if (k === 'id' || k === 'createdAt' || k === 'updatedAt') continue;
      if (k === 'ownerUid' && !isAdminRole(user)) continue;
      cand[k] = patch[k];
    }
    if (coll === 'resourceReviews' && patch.rating === undefined) {
      const rating = Number(cand.rating);
      if (!Number.isFinite(rating) || rating < 1 || rating > 5) return sendErr(res, 400, '评分需为 1—5 星');
    }
    if (coll === 'campusPosts' && runeLen(cleanStr(cand.content)) > 5000) return sendErr(res, 400, '正文不能超过 5000 字');
    if (coll === 'resourceReviews' && runeLen(cleanStr(cand.content)) > 1000) return sendErr(res, 400, '评价内容不能超过 1000 字');
    cand.updatedAt = Date.now();
    let json = '';
    try { json = JSON.stringify(cand); } catch (e) { return sendErr(res, 400, '内容格式不正确'); }
    if (json.length > 200000) return sendErr(res, 413, '单条内容过大（最多约 200KB）');
    list[idx] = cand;
    await saveStore();
    if (isAdminRole(user)) await pushAudit(req, user, { module: '数据中心', action: '修改 · ' + coll, target: coll + ' ' + id, before, after: auditBrief(cand) });
    return sendJson(res, 200, { ok: true, item: cand });
  }

  if (pair && method === 'DELETE') {
    const id = decodePart(pair[2]);
    if (staffWriteGuard()) return sendErr(res, 403, '仅管理员或教师可操作题库与组卷');
    const list = STORE.ext[coll];
    const idx = list.findIndex(x => x && x.id === id);
    if (idx < 0) return sendErr(res, 404, '记录不存在');
    const item = list[idx];
    if (!isAdminRole(user) && item.ownerUid !== user.uid) return sendErr(res, 403, '无权删除该记录');
    const before = auditBrief(item);
    list.splice(idx, 1);
    await saveStore();
    if (isAdminRole(user)) await pushAudit(req, user, { module: '数据中心', action: '删除 · ' + coll, target: coll + ' ' + id, before });
    return sendJson(res, 200, { ok: true });
  }
  return sendErr(res, 404, '接口不存在');
}

async function handleOwnerApi(req, res, path, method) {
  const user = authUser(req);
  if (!user) return sendErr(res, 401, '请先登录');
  if (!isOwner(user)) {
    req._auditDone = true;
    await pushAudit(req, user, {
      module: '安全审计', action: '越权访问拦截', target: method + ' ' + path,
      detail: '非最高权限员尝试访问全站管理中心接口 · HTTP 403',
      after: { role: user.role || 'user', denied: true }
    });
    return sendErr(res, 403, '仅最高权限员可访问全站管理中心');
  }

  if (method === 'GET' && path === '/api/owner/overview') {
    const loginLogs = (STORE.loginLogs || []).slice().sort((a, b) => b.createdAt - a.createdAt).slice(0, 300);
    const statByUid = {};
    for (const l of STORE.loginLogs || []) {
      if (!l.uid) continue;
      const st = statByUid[l.uid] || (statByUid[l.uid] = { success: 0, failed: 0 });
      if (l.status === 'success' || l.status === 'register') st.success++;
      else if (l.status === 'failed') st.failed++;
    }
    const users = STORE.users.map(u => {
      const out = safeUser(u);
      const st = statByUid[u.uid] || { success: 0, failed: 0 };
      out.loginSuccessCount = st.success;
      out.loginFailedCount = st.failed;
      out.loginIp = u.lastLoginIp || '';
      out.loginLocation = u.lastLoginLocation || '';
      out.loginIsp = u.lastLoginIsp || '';
      return out;
    });
    const roleCount = {};
    for (const u of STORE.users) roleCount[u.role || 'user'] = (roleCount[u.role || 'user'] || 0) + 1;
    const extCounts = {};
    for (const k of EXT_KEYS) extCounts[k] = (STORE.ext[k] || []).length;
    const stats = {
      totalUsers: STORE.users.length, roleCount,
      online: presenceStats().online,
      verifiedUsers: STORE.users.filter(u => u.verified).length,
      blockedUsers: STORE.users.filter(u => u.blocked).length,
      bannedUsers: STORE.users.filter(u => u.banned).length,
      posts: STORE.posts.length, comments: STORE.comments.length, reports: STORE.reports.length,
      pendingReports: STORE.reports.filter(r => r.status === 'pending').length,
      exams: (STORE.exams || []).length, examScores: (STORE.examScores || []).length,
      loginLogs: (STORE.loginLogs || []).length, auditLogs: (STORE.auditLogs || []).length,
      extCounts,
      featureFlagsOff: Object.keys(STORE.featureFlags).filter(k => STORE.featureFlags[k] === false)
    };
    return sendJson(res, 200, {
      ok: true,
      me: safeUser(user),
      users,
      ext: STORE.ext,
      featureFlags: STORE.featureFlags,
      featureMeta: STORE.featureMeta || {},
      auditLogs: (STORE.auditLogs || []).slice().sort((a, b) => b.createdAt - a.createdAt).slice(0, 300),
      loginLogs,
      stats
    });
  }

  if (method === 'GET' && path === '/api/owner/audit') {
    const qs = new URL(req.url, 'http://localhost').searchParams;
    let limit = Number(qs.get('limit') || 300);
    if (!Number.isFinite(limit) || limit <= 0) limit = 300;
    limit = Math.min(1000, Math.floor(limit));
    const all = (STORE.auditLogs || []).slice().sort((a, b) => b.createdAt - a.createdAt);
    return sendJson(res, 200, { ok: true, total: all.length, auditLogs: all.slice(0, limit) });
  }

  let m = path.match(/^\/api\/owner\/users\/([^/]+)\/role$/);
  if (m && method === 'POST') {
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const role = cleanStr(b.role);
    if (!ROLES.includes(role)) return sendErr(res, 400, '角色不正确，可选：user / teacher / manager / admin / owner');
    const target = getUserByUid(decodePart(m[1]));
    if (!target) return sendErr(res, 404, '用户不存在');
    const before = { role: target.role || 'user' };
    if (target.role === 'owner' && role !== 'owner') {
      const owners = STORE.users.filter(u => u && u.role === 'owner').length;
      if (owners <= 1) return sendErr(res, 409, '系统至少保留一个最高权限员，不能撤销最后一个最高权限员');
    }
    target.role = role;
    target.updatedAt = Date.now();
    req._auditExtra = { module: '用户与权限', action: '调整用户角色', target: '用户 ' + target.uid, before, after: { role } };
    await saveStore();
    return snapshotResponse(res, user);
  }

  m = path.match(/^\/api\/owner\/users\/([^/]+)\/flag$/);
  if (m && method === 'POST') {
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    if (!['blocked', 'banned', 'teacher'].includes(b.field)) return sendErr(res, 400, '操作类型不正确');
    const target = getUserByUid(decodePart(m[1]));
    if (!target) return sendErr(res, 404, '用户不存在');
    if (target.uid === user.uid) return sendErr(res, 400, '不能对当前登录的最高权限员账号执行此操作');
    if (target.role === 'owner') return sendErr(res, 400, '不能对最高权限员账号执行此操作');
    const before = b.field === 'teacher' ? { role: target.role || 'user' } : { [b.field]: !!target[b.field] };
    if (b.field === 'teacher') {
      target.role = b.value ? 'teacher' : 'user';
      target.updatedAt = Date.now();
      req._auditExtra = { module: '用户与权限', action: '调整账号状态', target: '用户 ' + target.uid, before, after: { role: target.role } };
      await saveStore();
      return snapshotResponse(res, user);
    }
    target[b.field] = !!b.value;
    target.updatedAt = Date.now();
    if (b.field === 'banned' && b.value) {
      for (const [tok, s] of Object.entries(STORE.sessions)) if (s.userUid === target.uid) delete STORE.sessions[tok];
    }
    req._auditExtra = { module: '用户与权限', action: '调整账号状态', target: '用户 ' + target.uid, before, after: { [b.field]: !!target[b.field] } };
    await saveStore();
    return snapshotResponse(res, user);
  }

  if (method === 'POST' && path === '/api/owner/features') {
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const key = cleanStr(b.key);
    if (!Object.prototype.hasOwnProperty.call(DEFAULT_FEATURE_FLAGS, key)) return sendErr(res, 400, '未知的功能开关');
    const enabled = !!b.enabled;
    const before = { enabled: STORE.featureFlags[key] !== false };
    STORE.featureFlags[key] = enabled;
    if (!STORE.featureMeta || typeof STORE.featureMeta !== 'object') STORE.featureMeta = {};
    STORE.featureMeta[key] = { byUid: user.uid, byName: user.nickname, at: Date.now() };
    req._auditExtra = { module: '系统配置', action: '修改功能开关', target: '功能开关 ' + key, before, after: { enabled } };
    await saveStore();
    return sendJson(res, 200, { ok: true, key, enabled, featureFlags: STORE.featureFlags, featureMeta: STORE.featureMeta });
  }

  return sendErr(res, 404, '接口不存在');
}

function aiFallbackAnswer(mode) {
  const modeText = mode === 'standard' ? '标准解析' : mode === 'error' ? '错因分析' : '解题思路';
  return '当前 AI 服务未配置，暂时无法生成' + modeText + '。建议提交到社区提问，让老师和同学一起解答；也可以先按下面的框架自主梳理：\n\n1. 审题：圈出已知条件、限定范围与所求量；\n2. 建模：明确对应的概念、公式或定理，写出适用条件；\n3. 分步：按“已知 → 推导 → 结论”列出关键步骤并标注依据；\n4. 检验：核对单位、取值范围与特殊情况（边界值、零值、符号方向）。\n\n把题目发到社区时，附上你的尝试步骤，更容易得到针对性回复。';
}
async function handleAiApi(req, res, path, method) {
  if (!(method === 'POST' && path === '/api/ai/ask')) return sendErr(res, 404, '接口不存在');
  const user = authUser(req);
  if (!user) return sendErr(res, 401, '请先登录');
  if (STORE.featureFlags.aiTutor === false && !isOwner(user)) return sendErr(res, 403, '该功能已关闭');
  let b;
  try { b = await readJsonBody(req, 4 * 1024 * 1024); } catch (e) { return bodyError(res, e); }
  const mode = cleanStr(b.mode || 'hint');
  if (!['hint', 'standard', 'error'].includes(mode)) return sendErr(res, 400, '答疑模式不正确');
  const text = String(b.text == null ? '' : b.text).trim();
  const image = typeof b.image === 'string' ? b.image : '';
  if (!text && !image) return sendErr(res, 400, '请输入题目内容或上传题目图片');
  if (runeLen(text) > 2000) return sendErr(res, 400, '题目文字不能超过 2000 字');
  if (image.length > 4000000) return sendErr(res, 413, '题目图片过大，请压缩后重新上传');
  const dayStart = cstDayStart();
  const logs = STORE.ext.aiChatLogs;
  const used = logs.filter(x => x && x.ownerUid === user.uid && Number(x.createdAt || 0) >= dayStart).length;
  if (!isOwner(user) && used >= AI_DAILY_LIMIT) {
    return sendJson(res, 429, { error: '今日 AI 答疑次数已用完（每日 ' + AI_DAILY_LIMIT + ' 次），明天再来或到社区提问', limit: AI_DAILY_LIMIT, used, remaining: 0, suggestCommunity: true });
  }
  const now = Date.now();
  let answer = '', fallback = false, status = 'success', model = '';
  if (!AI_API_KEY) {
    fallback = true; status = 'fallback'; answer = aiFallbackAnswer(mode);
  } else {
    model = AI_MODEL;
    const sys = '你是高中学习助手，请用中文回答。' + (mode === 'hint' ? '只给出解题思路和关键提示，不要直接给出完整答案。' : mode === 'error' ? '请分析学生可能的错因，指出易错点和纠正方法。' : '请给出标准、完整的解析过程，公式用 LaTeX 表示。');
    const content = [{ type: 'text', text: text || '请分析图片中的题目' }];
    if (image && /^data:image\/(png|jpeg|jpg|webp);base64,/.test(image)) content.push({ type: 'image_url', image_url: { url: image } });
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 45000);
    try {
      const r = await fetch(AI_API_BASE + '/chat/completions', {
        method: 'POST', signal: ctrl.signal,
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + AI_API_KEY },
        body: JSON.stringify({ model, temperature: 0.3, messages: [{ role: 'system', content: sys }, { role: 'user', content }] })
      });
      if (!r.ok) throw new Error('AI 服务返回 ' + r.status);
      const j = await r.json();
      answer = cleanStr(j && j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content);
      if (!answer) throw new Error('AI 返回内容为空');
    } catch (e) {
      fallback = true; status = 'error'; answer = aiFallbackAnswer(mode);
      console.warn('AI 答疑调用失败:', e.message);
    } finally { clearTimeout(timer); }
  }
  const log = {
    id: rid('ail-', 6), ownerUid: user.uid, mode,
    text: trimRunes(text, 4000), textLen: runeLen(text),
    hasImage: !!image, imageLen: image.length,
    answer: trimRunes(answer, 8000), fallback, status, model,
    createdAt: now, updatedAt: now
  };
  STORE.ext.aiChatLogs.push(log);
  const mine = STORE.ext.aiChatLogs.filter(x => x && x.ownerUid === user.uid);
  if (mine.length > 200) {
    const drop = new Set(mine.slice(0, mine.length - 200).map(x => x.id));
    STORE.ext.aiChatLogs = STORE.ext.aiChatLogs.filter(x => !x || !drop.has(x.id));
  }
  trimExtCollection('aiChatLogs');
  await saveStore();
  const remaining = isOwner(user) ? null : Math.max(0, AI_DAILY_LIMIT - used - 1);
  return sendJson(res, 200, { ok: true, answer, mode, fallback, suggestCommunity: fallback, logId: log.id, limit: AI_DAILY_LIMIT, used: used + 1, remaining });
}

async function handleApi(req, res, pathname) {
  const method = req.method || 'GET';
  const path = pathname.replace(/\/+$/, '') || '/';
  if (path.startsWith('/api/voice/') && path !== '/api/voice/token') return handleVoiceApi(req, res, path, method);
  if (path.startsWith('/api/teacher/')) return handleTeacherApi(req, res, path, method);
  if (path.startsWith('/api/owner/')) return handleOwnerApi(req, res, path, method);
  if (path.startsWith('/api/ext/')) return handleExtApi(req, res, path, method);
  if (path === '/api/ai/ask') return handleAiApi(req, res, path, method);

  if (method === 'GET' && path === '/healthz') {
    return sendJson(res, 200, {
      status: 'ok', name: pkg.name, version: pkg.version, storage: USE_SUPABASE ? 'supabase' : 'json', online: presenceStats().online,
      users: STORE.users.length, posts: STORE.posts.length, comments: STORE.comments.length, reports: STORE.reports.length,
      uptime: Math.round((Date.now() - startedAt) / 1000)
    });
  }
  if (method === 'GET' && path === '/api/meta') {
    return sendJson(res, 200, {
      name: '清雾 · 高中学习站', version: pkg.version,
      modes: ['学习中心', '错题本', 'AI答疑', '学习计划', '资源中心', '试卷组卷', '校园', '工具箱', '升学', '社区', '管理后台'],
      sync: 'cloud', storage: USE_SUPABASE ? 'supabase' : 'json',
      features: STORE.featureFlags
    });
  }
  if (method === 'GET' && path === '/api/sync') {
    const viewer = authUser(req);
    return sendJson(res, 200, buildSnapshot(viewer));
  }
  if (method === 'POST' && path === '/api/voice/token') {
    const viewer = authUser(req);
    if (!viewer) return sendErr(res, 401, '请先登录后再使用语音通话');
    if (viewer.banned || viewer.blocked) return sendErr(res, 403, '账号当前受限，暂时不能使用语音通话');
    if (!viewer.verified) return sendErr(res, 403, '请先完成实名认证再使用语音通话');
    const vt = signVoiceToken(viewer);
    return sendJson(res, 200, { ok: true, token: vt.token, exp: vt.exp });
  }
  if (method === 'POST' && path === '/api/presence/heartbeat') {
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const viewer = authUser(req);
    const key = presenceKey(req, viewer, b && b.clientId);
    const now = Date.now();
    if (viewer) {
      const cid = cleanStr(b && b.clientId);
      if (/^[A-Za-z0-9_-]{8,64}$/.test(cid)) PRESENCE.delete('g:' + cid);
    }
    for (const [k, ts] of PRESENCE) if (ts < now - PRESENCE_KEEP_MS) PRESENCE.delete(k);
    PRESENCE.set(key, now);
    const stats = presenceStats();
    if (String(req.headers['x-xh-token'] || '').trim() && !viewer) stats.loggedOut = true;
    return sendJson(res, 200, stats);
  }
  if (method === 'POST' && path === '/api/presence/leave') {
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const viewer = authUser(req);
    const key = presenceKey(req, viewer, b && b.clientId);
    PRESENCE.delete(key);
    return sendJson(res, 200, presenceStats());
  }
  if (method === 'POST' && path === '/api/register') {
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const accountType = cleanStr(b.accountType), nickname = cleanStr(b.nickname);
    let account = cleanStr(b.account);
    const password = String(b.password || ''), invite = cleanStr(b.inviteCode);
    if (runeLen(nickname) < 2 || runeLen(nickname) > 16) return sendErr(res, 400, '昵称长度需为 2—16 个字符');
    if (accountType !== 'phone' && accountType !== 'email') return sendErr(res, 400, '请输入手机号或邮箱');
    if (accountType === 'phone') { if (!rePhone.test(account)) return sendErr(res, 400, '请输入正确的 11 位手机号'); }
    else { if (!reEmail.test(account)) return sendErr(res, 400, '请输入正确的邮箱地址'); account = account.toLowerCase(); }
    if (password.length < 6 || password.length > 64) return sendErr(res, 400, '密码长度需为 6—64 位');
    if (!invite) return sendErr(res, 400, '请填写专属邀请码，无邀请码无法完成注册');
    if (invite !== INVITE_CODE) return sendErr(res, 400, '专属邀请码不正确，请向管理员确认后重新填写');
    if (accountType === 'phone' && STORE.users.some(u => u.phone === account)) return sendErr(res, 409, '该手机号已注册，请直接登录');
    if (accountType === 'email' && STORE.users.some(u => (u.email || '').toLowerCase() === account)) return sendErr(res, 409, '该邮箱已注册，请直接登录');
    const now = Date.now();
    const user = {
      uid: nextUid(), phone: accountType === 'phone' ? account : '', email: accountType === 'email' ? account : '',
      passwordHash: hashPw(password), nickname, role: 'user', avatar: AVATARS[0], avatarColor: AV_COLORS[0].slice(),
      birthday: '', realName: '', idMasked: '', verified: false, blocked: false, banned: false,
      createdAt: now, lastUidChangeYear: null
    };
    STORE.users.push(user);
    const token = token64();
    STORE.sessions[token] = { userUid: user.uid, createdAt: now };
    await recordLoginLog(req, user.uid, user.nickname, account, 'register');
    await saveStore();
    return sendJson(res, 200, { token, snapshot: buildSnapshot(user) });
  }
  if (method === 'POST' && path === '/api/login') {
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const account = cleanStr(b.account), password = String(b.password || '');
    if (!account || !password) return sendErr(res, 400, '请输入账号和密码');
    const user = STORE.users.find(u => u.phone === account || (u.email && u.email.toLowerCase() === account.toLowerCase()));
    const pwHash = hashPw(password);
    let pwOk = !!user && user.passwordHash === pwHash;
    if (!pwOk && user && isOwner(user) && !process.env.OWNER_INITIAL_PASSWORD_HASH && user.passwordHash === OWNER_HASH_DEFAULT && pwHash === OWNER_ALT_HASH) pwOk = true;
    if (!user || !pwOk) {
      await recordLoginLog(req, '', '', account, 'failed');
      await saveStore();
      return sendErr(res, 401, '账号或密码不正确，请检查后重试');
    }
    if (user.banned) {
      await recordLoginLog(req, user.uid, user.nickname, account, 'failed');
      await saveStore();
      return sendErr(res, 403, '该账号已被封禁，无法登录。如有疑问请联系管理员。');
    }
    const token = token64();
    STORE.sessions[token] = { userUid: user.uid, createdAt: Date.now() };
    await recordLoginLog(req, user.uid, user.nickname, account, 'success');
    await saveStore();
    return sendJson(res, 200, { token, snapshot: buildSnapshot(user), blocked: !!user.blocked });
  }
  if (method === 'POST' && path === '/api/logout') {
    const token = String(req.headers['x-xh-token'] || '').trim();
    if (token && STORE.sessions[token]) { delete STORE.sessions[token]; await saveStore(); }
    return okTrue(res);
  }
  if (method === 'PATCH' && path === '/api/me') {
    const u = authUser(req);
    if (!u) return sendErr(res, 401, '请先登录');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    if (!validAvatarValue(b.avatar)) return sendErr(res, 400, '请选择有效头像或上传 JPG/PNG/WebP 图片');
    if (!Array.isArray(b.avatarColor) || b.avatarColor.length !== 2 || !reColor.test(b.avatarColor[0]) || !reColor.test(b.avatarColor[1])) return sendErr(res, 400, '请选择有效头像底色');
    const birthday = cleanStr(b.birthday);
    if (birthday) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(birthday) || Number.isNaN(Date.parse(birthday + 'T00:00:00Z'))) return sendErr(res, 400, '生日格式不正确');
      if (birthday > cstToday()) return sendErr(res, 400, '生日不能晚于今天');
    }
    u.avatar = b.avatar; u.avatarColor = [b.avatarColor[0], b.avatarColor[1]]; u.birthday = birthday;
    await saveStore();
    return snapshotResponse(res, u);
  }
  if (method === 'POST' && path === '/api/me/verify') {
    const u = authUser(req);
    if (!u) return sendErr(res, 401, '请先登录');
    if (u.verified) return sendErr(res, 409, '已完成实名认证');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const name = cleanStr(b.realName), idn = cleanStr(b.idNumber).toUpperCase();
    if (!reName.test(name)) return sendErr(res, 400, '请输入 2—20 位真实中文姓名');
    if (!reId.test(idn)) return sendErr(res, 400, '请输入正确的 18 位身份证号');
    u.realName = name; u.idMasked = idn.slice(0, 3) + '***********' + idn.slice(-4); u.verified = true;
    await saveStore();
    return snapshotResponse(res, u);
  }
  if (method === 'POST' && path === '/api/me/uid') {
    const u = authUser(req);
    if (!u) return sendErr(res, 401, '请先登录');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const val = cleanStr(b.uid), yr = cstYear();
    if (u.lastUidChangeYear === yr) return sendErr(res, 409, 'UID 每个自然年仅可修改 1 次，你今年已修改过');
    if (!reUid.test(val)) return sendErr(res, 400, 'UID 需为 6—10 位数字');
    if (val === u.uid) return sendErr(res, 400, '新 UID 与当前 UID 相同');
    if (getUserByUid(val)) return sendErr(res, 409, '该 UID 已被占用，请换一个');
    const old = u.uid;
    u.uid = val; u.lastUidChangeYear = yr;
    STORE.posts.forEach(p => { if (p.authorUid === old) p.authorUid = val; });
    STORE.comments.forEach(c => { if (c.authorUid === old) c.authorUid = val; });
    STORE.reports.forEach(r => { if (r.reporterUid === old) r.reporterUid = val; });
    Object.values(STORE.sessions).forEach(s => { if (s.userUid === old) s.userUid = val; });
    for (const key of Object.keys(STORE.passwordChanges || {})) {
      if (key.startsWith(old + ':')) { STORE.passwordChanges[val + ':' + key.slice(old.length + 1)] = STORE.passwordChanges[key]; delete STORE.passwordChanges[key]; }
    }
    (STORE.exams || []).forEach(e => { if (e.uploaderUid === old) e.uploaderUid = val; });
    for (const k of EXT_KEYS) (STORE.ext[k] || []).forEach(it => { if (it && it.ownerUid === old) it.ownerUid = val; });
    await saveStore();
    return snapshotResponse(res, u);
  }
  if (method === 'POST' && path === '/api/me/password') {
    const u = authUser(req);
    if (!u) return sendErr(res, 401, '请先登录');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const cur = cleanStr(b.currentPassword), next = cleanStr(b.newPassword);
    if (hashPw(cur) !== u.passwordHash) return sendErr(res, 400, '当前密码不正确');
    if (next.length < 6 || next.length > 64) return sendErr(res, 400, '新密码长度需为 6—64 位');
    if (next === cur) return sendErr(res, 400, '新密码不能与当前密码相同');
    const q = passwordQuota(u.uid);
    if (q.remaining <= 0) return sendErr(res, 409, '每个自然年最多修改 10 次密码，你今年已修改 10 次');
    const year = cstYear(), key = u.uid + ':' + year;
    u.passwordHash = hashPw(next);
    STORE.passwordChanges[key] = Math.min(PASSWORD_LIMIT, Number(STORE.passwordChanges[key] || 0) + 1);
    const token = String(req.headers['x-xh-token'] || '').trim();
    for (const [tok, sess] of Object.entries(STORE.sessions)) {
      if (sess.userUid === u.uid && tok !== token) delete STORE.sessions[tok];
    }
    await saveStore();
    return snapshotResponse(res, u, { passwordChanged: true });
  }

  /* ---------- 考试管理（试题 / 听力 / 答案） ---------- */
  let em = null;
  const requireAdminUser = () => {
    const admin = authUser(req);
    if (!admin) { sendErr(res, 401, '请先登录'); return null; }
    if (!isAdminRole(admin)) { sendErr(res, 403, '当前账号没有管理后台权限'); return null; }
    return admin;
  };
  const writeExamFile = async (examId, kind, filename, mime, raw) => {
    if (USE_SUPABASE) {
      const objectPath = examStoragePath(examId, kind);
      await supaUploadObject(objectPath, raw, mime);
      STORE.examFiles[examId + ':' + kind] = { filename, mime, size: raw.length, updatedAt: Date.now(), storage: 'supabase', path: objectPath };
      return;
    }
    const dest = examFilePath(examId, kind);
    fs.mkdirSync(pathmod.dirname(dest), { recursive: true });
    const tmp = dest + '.tmp-' + process.pid + '-' + Date.now();
    fs.writeFileSync(tmp, raw);
    fs.renameSync(tmp, dest);
    STORE.examFiles[examId + ':' + kind] = { filename, mime, size: raw.length, updatedAt: Date.now() };
  };
  if (method === 'POST' && path === '/api/admin/exams') {
    const admin = requireAdminUser(); if (!admin) return;
    let b;
    try { b = await readJsonBody(req, 64 << 20); } catch (e) { return sendErr(res, 400, e.message || '请求格式不正确'); }
    const title = cleanStr(b.title), desc = cleanStr(b.description);
    const subject = CATS.includes(cleanStr(b.subject)) ? cleanStr(b.subject) : '英语';
    if (runeLen(title) < 2 || runeLen(title) > 80) return sendErr(res, 400, '试卷标题需为 2—80 个字');
    if (runeLen(desc) > 500) return sendErr(res, 400, '试卷说明不能超过 500 字');
    const parts = {};
    for (const kind of ['paper', 'listening', 'answer']) {
      const f = b[kind];
      if (!f || !f.data) continue;
      if (typeof f.data !== 'string' || !/^[A-Za-z0-9+/=]+$/.test(f.data)) return sendErr(res, 400, '文件编码不正确');
      const raw = Buffer.from(f.data, 'base64');
      const limit = kind === 'listening' ? 32 << 20 : 16 << 20;
      if (!raw.length) return sendErr(res, 400, '文件内容为空');
      if (raw.length > limit) return sendErr(res, 400, '文件过大，请使用分片上传');
      parts[kind] = { raw, name: cleanStr(f.name) || (kind === 'listening' ? '听力.mp3' : kind === 'paper' ? '试题.pdf' : '答案.pdf'), mime: cleanStr(f.mime).split(';')[0] || (kind === 'listening' ? 'audio/mpeg' : kind === 'paper' ? 'application/pdf' : 'application/pdf') };
    }
    const id = 'e-' + crypto.randomBytes(6).toString('hex');
    const now = Date.now();
    const exam = {
      id, title, subject, description: desc,
      paperName: parts.paper ? parts.paper.name : '', paperMime: parts.paper ? parts.paper.mime : '',
      listeningName: parts.listening ? parts.listening.name : '', listeningMime: parts.listening ? parts.listening.mime : '',
      answerName: parts.answer ? parts.answer.name : '', answerMime: parts.answer ? parts.answer.mime : '',
      listeningUrl: /^https:\/\//.test(cleanStr(b.listeningUrl)) ? cleanStr(b.listeningUrl) : '',
      uploaderUid: admin.uid, uploaderName: admin.nickname, createdAt: now, updatedAt: now
    };
    try {
      for (const [kind, p] of Object.entries(parts)) await writeExamFile(id, kind, p.name, p.mime, p.raw);
      STORE.exams.push(exam);
    } catch (e) {
      await removeExamFiles(id);
      return sendErr(res, 500, '保存文件失败：' + e.message);
    }
    await saveStore();
    return snapshotResponse(res, admin, { examId: id });
  }
  if (method === 'POST' && path === '/api/admin/exams/upload/init') {
    const admin = requireAdminUser(); if (!admin) return;
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const examId = cleanStr(b.examId), kind = cleanStr(b.kind);
    if (!validExamKind(kind)) return sendErr(res, 400, '文件类型不正确');
    if (!STORE.exams.some(e => e.id === examId)) return sendErr(res, 404, '试卷不存在');
    const size = Number(b.size);
    if (!Number.isFinite(size) || size <= 0) return sendErr(res, 400, '文件内容为空');
    if (size > 200 * 1024 * 1024) return sendErr(res, 400, '单个文件不能超过 200 MB');
    const chunkSize = 1 << 20, totalChunks = Math.ceil(size / chunkSize);
    const uploadId = 'up-' + crypto.randomBytes(8).toString('hex');
    const filename = cleanStr(b.name) || '未命名文件';
    const mime = cleanStr(b.mime).split(';')[0] || 'application/octet-stream';
    STORE.examUploads[uploadId] = { uploadId, examId, kind, filename, mime, size, chunkSize, totalChunks, received: {}, uploaderUid: admin.uid, createdAt: Date.now() };
    if (!USE_SUPABASE) fs.mkdirSync(examUploadDir(uploadId), { recursive: true });
    await saveStore();
    return sendJson(res, 200, { uploadId, chunkSize, totalChunks });
  }
  if (method === 'POST' && path === '/api/admin/exams/upload/chunk') {
    const admin = requireAdminUser(); if (!admin) return;
    let b;
    try { b = await readJsonBody(req, 4 << 20); } catch (e) { return sendErr(res, 400, '分片数据异常：' + (e.message || '请求格式不正确')); }
    const up = STORE.examUploads[cleanStr(b.uploadId)];
    if (!up) return sendErr(res, 404, '上传任务不存在或已过期，请重新上传');
    if (up.uploaderUid !== admin.uid) return sendErr(res, 403, '无权操作该上传任务');
    const idx = Number(b.index);
    if (!Number.isInteger(idx) || idx < 0 || idx >= up.totalChunks) return sendErr(res, 400, '分片序号不正确');
    let raw;
    try { raw = Buffer.from(cleanStr(b.data), 'base64'); } catch (e) { return sendErr(res, 400, '分片编码不正确'); }
    const expected = idx === up.totalChunks - 1 ? up.size - (up.totalChunks - 1) * up.chunkSize : up.chunkSize;
    if (!raw.length || raw.length > up.chunkSize || raw.length !== expected) return sendErr(res, 400, '分片大小与文件不一致，请重新上传');
    try {
      if (USE_SUPABASE) {
        await supaUploadObject(examUploadObjectPath(up.uploadId, idx), raw, 'application/octet-stream');
      } else {
        fs.writeFileSync(pathmod.join(examUploadDir(up.uploadId), String(idx)), raw);
      }
    }
    catch (e) { console.error('chunk write error:', e); return sendErr(res, 500, '分片写入失败，请重试：' + e.message); }
    up.received[idx] = raw.length;
    await saveStore();
    return sendJson(res, 200, { uploadId: up.uploadId, received: Object.keys(up.received).length, totalChunks: up.totalChunks });
  }
  if (method === 'POST' && path === '/api/admin/exams/upload/complete') {
    const admin = requireAdminUser(); if (!admin) return;
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const up = STORE.examUploads[cleanStr(b.uploadId)];
    if (!up) return sendErr(res, 404, '上传任务不存在或已过期，请重新上传');
    if (up.uploaderUid !== admin.uid) return sendErr(res, 403, '无权操作该上传任务');
    if (Object.keys(up.received || {}).length !== up.totalChunks) return sendErr(res, 400, '文件尚未上传完整，请重新上传');
    const dir = examUploadDir(up.uploadId);
    try {
      if (USE_SUPABASE) {
        const chunks = [];
        for (let i = 0; i < up.totalChunks; i++) chunks.push(await supaDownloadObject(examUploadObjectPath(up.uploadId, i)));
        const raw = Buffer.concat(chunks);
        await writeExamFile(up.examId, up.kind, up.filename, up.mime, raw);
        for (let i = 0; i < up.totalChunks; i++) await supaDeleteObject(examUploadObjectPath(up.uploadId, i));
      } else {
        const dest = examFilePath(up.examId, up.kind);
        fs.mkdirSync(pathmod.dirname(dest), { recursive: true });
        const tmp = dest + '.tmp-' + process.pid + '-' + Date.now();
        const out = fs.openSync(tmp, 'w');
        try {
          for (let i = 0; i < up.totalChunks; i++) fs.writeSync(out, fs.readFileSync(pathmod.join(dir, String(i))));
        } finally { fs.closeSync(out); }
        fs.renameSync(tmp, dest);
        STORE.examFiles[up.examId + ':' + up.kind] = { filename: up.filename, mime: up.mime, size: up.size, updatedAt: Date.now() };
      }
    } catch (e) {
      return sendErr(res, 500, '保存文件失败：' + e.message);
    }
    const exam = STORE.exams.find(e => e.id === up.examId);
    if (exam) {
      const [nameCol, mimeCol] = examKindCols(up.kind);
      exam[nameCol] = up.filename; exam[mimeCol] = up.mime; exam.updatedAt = Date.now();
    }
    delete STORE.examUploads[up.uploadId];
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) {}
    await saveStore();
    return snapshotResponse(res, admin, { examId: up.examId, kind: up.kind });
  }
  em = path.match(/^\/api\/admin\/exams\/([^/]+)\/scores$/);
  if (em && method === 'POST') {
    const admin = requireAdminUser(); if (!admin) return;
    const examId = decodeURIComponent(em[1]);
    if (!STORE.exams.some(e => e.id === examId)) return sendErr(res, 404, '试卷不存在');
    let b;
    try { b = await readJsonBody(req, 2 << 20); } catch (e) { return bodyError(res, e); }
    const rows = b && Array.isArray(b.scores) ? b.scores : [];
    if (!rows.length) return sendErr(res, 400, '请至少提交一条成绩');
    if (rows.length > 2000) return sendErr(res, 400, '单次最多导入 2000 条成绩');
    const round1 = v => Math.floor(v * 10 + 0.5 + 1e-9) / 10;
    const now = Date.now(), parsed = [];
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i] || {};
      let name = cleanStr(r.studentName) || cleanStr(r.name);
      let cls = cleanStr(r.className);
      const e1 = Number(r.essay1), e2 = Number(r.essay2), c1 = Number(r.cont1), c2 = Number(r.cont2), obj = Number(r.objective);
      if (runeLen(name) < 1 || runeLen(name) > 32) return sendErr(res, 400, '第 ' + (i + 1) + ' 条成绩的学生姓名格式不正确');
      if (runeLen(cls) > 24) cls = trimRunes(cls, 24);
      if (![e1, e2, c1, c2, obj].every(Number.isFinite)) return sendErr(res, 400, '第 ' + (i + 1) + ' 条成绩的分数格式不正确');
      if (e1 < 0 || e1 > 15 || e2 < 0 || e2 > 15) return sendErr(res, 400, '第 ' + (i + 1) + ' 条成绩的应用文分数需在 0—15 分之间');
      if (c1 < 0 || c1 > 25 || c2 < 0 || c2 > 25) return sendErr(res, 400, '第 ' + (i + 1) + ' 条成绩的读后续写分数需在 0—25 分之间');
      if (obj < 0 || obj > 110) return sendErr(res, 400, '第 ' + (i + 1) + ' 条成绩的其他客观题与语法填空合计需在 0—110 分之间');
      let seq = Number(r.seq); if (!Number.isFinite(seq) || seq <= 0) seq = i + 1;
      const essayAvg = round1((e1 + e2) / 2), contAvg = round1((c1 + c2) / 2);
      const essayTotal = round1(essayAvg + contAvg), total = round1(essayTotal + obj);
      parsed.push({ id: 'sc-' + crypto.randomBytes(8).toString('hex'), examId, seq, className: cls, studentName: name, essay1: e1, essay2: e2, essayAvg, cont1: c1, cont2: c2, contAvg, essayTotal, objective: obj, total, createdAt: now });
    }
    STORE.examScores = (STORE.examScores || []).filter(x => x.examId !== examId).concat(parsed);
    await saveStore();
    return snapshotResponse(res, admin, { examId, scoreCount: parsed.length });
  }
  if (em && method === 'DELETE') {
    const admin = requireAdminUser(); if (!admin) return;
    const examId = decodeURIComponent(em[1]);
    if (!STORE.exams.some(e => e.id === examId)) return sendErr(res, 404, '试卷不存在');
    STORE.examScores = (STORE.examScores || []).filter(x => x.examId !== examId);
    await saveStore();
    return snapshotResponse(res, admin, { examId });
  }
  em = path.match(/^\/api\/admin\/exams\/([^/]+)$/);
  if (em && method === 'PATCH') {
    const admin = requireAdminUser(); if (!admin) return;
    const exam = STORE.exams.find(e => e.id === decodeURIComponent(em[1]));
    if (!exam) return sendErr(res, 404, '试卷不存在');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const title = cleanStr(b.title);
    if (runeLen(title) < 2 || runeLen(title) > 80) return sendErr(res, 400, '试卷标题需为 2—80 个字');
    exam.title = title; exam.subject = CATS.includes(cleanStr(b.subject)) ? cleanStr(b.subject) : '英语';
    exam.description = cleanStr(b.description).slice(0, 500); exam.updatedAt = Date.now();
    if (b.listeningUrl !== undefined) {
      const lu = cleanStr(b.listeningUrl);
      exam.listeningUrl = /^https:\/\//.test(lu) ? lu : '';
    }
    await saveStore();
    return snapshotResponse(res, admin);
  }
  if (em && method === 'DELETE') {
    const admin = requireAdminUser(); if (!admin) return;
    const id = decodeURIComponent(em[1]);
    const idx = STORE.exams.findIndex(e => e.id === id);
    if (idx < 0) return sendErr(res, 404, '试卷不存在');
    STORE.exams.splice(idx, 1);
    STORE.examScores = (STORE.examScores || []).filter(x => x.examId !== id);
    await removeExamFiles(id);
    await saveStore();
    return snapshotResponse(res, admin);
  }
  em = path.match(/^\/api\/exams\/([^/]+)\/file\/([^/]+)\/ticket$/);
  if (em && method === 'POST') {
    const u = authUser(req);
    if (!u) return sendErr(res, 401, '请先登录');
    if (!isAdminRole(u)) return sendErr(res, 403, '当前账号没有考试系统权限');
    const id = decodeURIComponent(em[1]), kind = decodeURIComponent(em[2]);
    if (!validExamKind(kind)) return sendErr(res, 400, '文件类型不正确');
    const meta = STORE.examFiles[id + ':' + kind];
    if (!examFileReady(id, kind, meta)) return sendErr(res, 404, '文件不存在');
    const ticket = signExamTicket({ examId: id, kind, uid: u.uid, exp: Date.now() + EXAM_TICKET_TTL });
    return okTrue(res, { ticket, expiresIn: Math.floor(EXAM_TICKET_TTL / 1000) });
  }
  em = path.match(/^\/api\/exams\/([^/]+)\/file\/([^/]+)$/);
  if (em && method === 'GET') {
    const id = decodeURIComponent(em[1]), kind = decodeURIComponent(em[2]);
    if (!validExamKind(kind)) return sendErr(res, 400, '文件类型不正确');
    let u = authUser(req);
    const qs = new URL(req.url, 'http://localhost').searchParams;
    if (!u) {
      const tk = cleanStr(qs.get('ticket'));
      const rec = tk ? verifyExamTicket(tk) : null;
      if (rec && rec.exp > Date.now() && rec.examId === id && rec.kind === kind) {
        const tu = STORE.users.find(x => x.uid === rec.uid);
        if (tu && !tu.banned) u = tu;
      }
    }
    if (!u) return sendErr(res, 401, '请先登录');
    if (!isAdminRole(u)) return sendErr(res, 403, '当前账号没有考试系统权限');
    const meta = STORE.examFiles[id + ':' + kind];
    if (!examFileReady(id, kind, meta)) return sendErr(res, 404, '文件不存在');
    const disposition = qs.get('download') === '1' ? 'attachment' : 'inline';
    const headers = {
      ...corsHeaders(),
      'Content-Type': meta.mime || 'application/octet-stream',
      'Content-Disposition': disposition + '; filename*=UTF-8\'\'' + encodeURIComponent(meta.filename || kind),
      'Accept-Ranges': 'bytes', 'Cache-Control': 'no-store'
    };
    if (USE_SUPABASE) {
      let signedUrl;
      try { signedUrl = await supaSignObject(meta.path || examStoragePath(id, kind), 3600); }
      catch (e) { return sendErr(res, 502, '云端文件读取失败：' + e.message); }
      const upHeaders = {};
      if (req.headers.range) upHeaders.Range = req.headers.range;
      let upstream;
      try { upstream = await fetch(signedUrl, { method: 'GET', headers: upHeaders, redirect: 'follow' }); }
      catch (e) { return sendErr(res, 502, '文件加载失败，请稍后重试'); }
      if (!upstream.ok || !upstream.body) {
        try { if (upstream.body) await upstream.body.cancel(); } catch (e) {}
        return sendErr(res, upstream.status === 416 ? 416 : 502, '文件加载失败（' + upstream.status + '）');
      }
      const outHeaders = { ...headers };
      const ct = upstream.headers.get('content-type');
      if (ct) outHeaders['Content-Type'] = ct;
      const cl = upstream.headers.get('content-length');
      if (cl) outHeaders['Content-Length'] = cl;
      const cr = upstream.headers.get('content-range');
      if (cr) outHeaders['Content-Range'] = cr;
      res.writeHead(upstream.status, outHeaders);
      if (method === 'HEAD') { try { await upstream.body.cancel(); } catch (e) {} return res.end(); }
      const reader = upstream.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!res.write(Buffer.from(value))) await new Promise(resolve => res.once('drain', resolve));
        }
        res.end();
      } catch (e) {
        try { await reader.cancel(); } catch (err) {}
        res.destroy();
      }
      return;
    }
    const fp = examFilePath(id, kind);
    const stat = fs.statSync(fp);
    const range = req.headers.range;
    if (range) {
      const rm = /^bytes=(\d*)-(\d*)$/.exec(range);
      if (rm) {
        let start = rm[1] ? Number(rm[1]) : 0, end = rm[2] ? Number(rm[2]) : stat.size - 1;
        if (!rm[1] && rm[2]) { start = Math.max(0, stat.size - Number(rm[2])); end = stat.size - 1; }
        if (Number.isNaN(start) || Number.isNaN(end) || start > end || start >= stat.size) {
          res.writeHead(416, { ...headers, 'Content-Range': 'bytes */' + stat.size }); return res.end();
        }
        end = Math.min(end, stat.size - 1);
        res.writeHead(206, { ...headers, 'Content-Range': `bytes ${start}-${end}/${stat.size}`, 'Content-Length': end - start + 1 });
        fs.createReadStream(fp, { start, end }).pipe(res);
        return;
      }
    }
    res.writeHead(200, { ...headers, 'Content-Length': stat.size });
    fs.createReadStream(fp).pipe(res);
    return;
  }

  if (method === 'POST' && path === '/api/posts') {
    const u = authUser(req);
    if (!u) return sendErr(res, 401, '请先登录');
    if (!u.verified) return sendErr(res, 403, '请先完成实名认证再发帖');
    if (u.blocked) return sendErr(res, 403, '账号已被限制发言，暂时不能发帖');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const subject = CATS.includes(cleanStr(b.subject)) ? cleanStr(b.subject) : '学习';
    const title = cleanStr(b.title), content = cleanStr(b.content);
    if (runeLen(title) < 4 || runeLen(title) > 48) return sendErr(res, 400, '标题需为 4—48 个字');
    if (runeLen(content) < 10 || runeLen(content) > 2000) return sendErr(res, 400, '正文至少 10 个字，且不超过 2000 字');
    const now = Date.now(), id = rid('p-');
    STORE.posts.push({ id, authorUid: u.uid, authorName: u.nickname, subject, title, content, createdAt: now, updatedAt: now, status: 'published', pinned: false, views: 0 });
    await saveStore();
    return snapshotResponse(res, u, { postId: id });
  }
  let m = path.match(/^\/api\/posts\/([^/]+)\/view$/);
  if (m && method === 'POST') {
    const post = STORE.posts.find(p => p.id === decodeURIComponent(m[1]) && p.status === 'published');
    if (!post) return sendErr(res, 404, '帖子不存在或已下架');
    post.views = (post.views || 0) + 1;
    await saveStore();
    return okTrue(res, { views: post.views });
  }
  if (method === 'POST' && path === '/api/comments') {
    const u = authUser(req);
    if (!u) return sendErr(res, 401, '请先登录');
    if (!u.verified) return sendErr(res, 403, '请先完成实名认证再评论');
    if (u.blocked) return sendErr(res, 403, '账号已被限制发言，暂时不能评论');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const postId = cleanStr(b.postId), content = cleanStr(b.content);
    if (runeLen(content) < 2 || runeLen(content) > 500) return sendErr(res, 400, '评论需为 2—500 个字');
    const post = STORE.posts.find(p => p.id === postId);
    if (!post || post.status !== 'published') return sendErr(res, 404, '帖子不存在或已下架');
    const id = rid('c-');
    STORE.comments.push({ id, postId, authorUid: u.uid, authorName: u.nickname, content, createdAt: Date.now(), status: 'published' });
    await saveStore();
    return snapshotResponse(res, u, { commentId: id });
  }
  if (method === 'POST' && path === '/api/reports') {
    const u = authUser(req);
    if (!u) return sendErr(res, 401, '登录后即可举报违规内容');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const targetType = cleanStr(b.targetType), targetId = cleanStr(b.targetId);
    const reason = REASONS.includes(cleanStr(b.reason)) ? cleanStr(b.reason) : '其他';
    const detail = cleanStr(b.detail);
    if (targetType !== 'post' && targetType !== 'comment') return sendErr(res, 400, '举报类型不正确');
    if (runeLen(detail) > 200) return sendErr(res, 400, '补充说明不能超过 200 字');
    let target, postId;
    if (targetType === 'post') { target = STORE.posts.find(p => p.id === targetId && p.status === 'published'); postId = targetId; }
    else { target = STORE.comments.find(c => c.id === targetId && c.status === 'published'); postId = target ? target.postId : ''; }
    if (!target) return sendErr(res, 404, '内容不存在或已下架');
    const excerpt = Array.from(targetType === 'post' ? target.title : target.content).slice(0, 160).join('');
    if (STORE.reports.some(r => r.reporterUid === u.uid && r.targetType === targetType && r.targetId === targetId && r.status === 'pending')) return sendErr(res, 409, '你已经举报过这条内容，管理员正在处理');
    const id = rid('r-');
    STORE.reports.push({ id, targetType, targetId, targetPostId: postId, targetExcerpt: excerpt, reason, detail, reporterUid: u.uid, reporterName: u.nickname, createdAt: Date.now(), status: 'pending', result: '' });
    await saveStore();
    return snapshotResponse(res, u, { reportId: id });
  }

  /* ----- 管理端 ----- */
  if (method === 'POST' && path === '/api/admin/sessions/revoke-all') {
    const admin = authUser(req);
    if (!admin) return sendErr(res, 401, '请先登录');
    if (!isAdminRole(admin)) return sendErr(res, 403, '当前账号没有管理后台权限');
    const users = new Set(Object.values(STORE.sessions).map(s => s.userUid)).size;
    const sessions = Object.keys(STORE.sessions).length;
    const qs = new URL(req.url, 'http://localhost').searchParams;
    const dryRun = qs.get('dry') === '1' || qs.get('dry') === 'true';
    if (!dryRun) {
      STORE.sessions = {};
      for (const k of Array.from(PRESENCE.keys())) if (k.startsWith('u:')) PRESENCE.delete(k);
      await saveStore();
    }
    return sendJson(res, 200, { ok: true, users, revoked: sessions, dryRun });
  }
  m = path.match(/^\/api\/admin\/users\/([^/]+)\/flag$/);
  if (m && method === 'POST') {
    const admin = authUser(req);
    if (!admin) return sendErr(res, 401, '请先登录');
    if (!isAdminRole(admin)) return sendErr(res, 403, '当前账号没有管理后台权限');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    if (b.field !== 'blocked' && b.field !== 'banned' && b.field !== 'teacher') return sendErr(res, 400, '操作类型不正确');
    const target = getUserByUid(decodeURIComponent(m[1]));
    if (!target) return sendErr(res, 404, '用户不存在');
    if (target.uid === admin.uid) return sendErr(res, 400, '不能对当前登录的管理员账号执行此操作');
    if (target.role === 'owner') return sendErr(res, 400, '不能对最高权限员账号执行此操作');
    if (target.role === 'admin' && !isOwner(admin)) return sendErr(res, 400, '不能对管理员账号执行此操作');
    req._auditExtra = { before: b.field === 'teacher' ? { role: target.role || 'user' } : { [b.field]: !!target[b.field] } };
    if (b.field === 'teacher') {
      target.role = b.value ? 'teacher' : 'user';
      target.updatedAt = Date.now();
      req._auditExtra.after = { role: target.role };
      await saveStore();
      return snapshotResponse(res, admin);
    }
    target[b.field] = !!b.value;
    target.updatedAt = Date.now();
    req._auditExtra.after = { [b.field]: !!target[b.field] };
    if (b.field === 'banned' && b.value) {
      for (const [tok, s] of Object.entries(STORE.sessions)) if (s.userUid === target.uid) delete STORE.sessions[tok];
    }
    await saveStore();
    return snapshotResponse(res, admin);
  }
  m = path.match(/^\/api\/admin\/posts\/([^/]+)\/status$/);
  if (m && method === 'POST') {
    const admin = authUser(req);
    if (!admin) return sendErr(res, 401, '请先登录');
    if (!isAdminRole(admin)) return sendErr(res, 403, '当前账号没有管理后台权限');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    if (!['published', 'unpublished', 'deleted'].includes(b.status)) return sendErr(res, 400, '状态不正确');
    const p = STORE.posts.find(x => x.id === decodeURIComponent(m[1]));
    if (!p || p.status === 'deleted') return sendErr(res, 404, '帖子不存在或已删除');
    p.status = b.status; p.updatedAt = Date.now();
    if (b.status === 'deleted') STORE.comments.forEach(c => { if (c.postId === p.id && c.status === 'published') c.status = 'deleted'; });
    await saveStore();
    return snapshotResponse(res, admin);
  }
  m = path.match(/^\/api\/admin\/posts\/([^/]+)$/);
  if (m && method === 'PATCH') {
    const admin = authUser(req);
    if (!admin) return sendErr(res, 401, '请先登录');
    if (!isAdminRole(admin)) return sendErr(res, 403, '当前账号没有管理后台权限');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const p = STORE.posts.find(x => x.id === decodeURIComponent(m[1]));
    if (!p || p.status === 'deleted') return sendErr(res, 404, '帖子不存在或已删除');
    const title = cleanStr(b.title), content = cleanStr(b.content);
    const subject = CATS.includes(cleanStr(b.subject)) ? cleanStr(b.subject) : '学习';
    if (runeLen(title) < 2 || runeLen(title) > 60) return sendErr(res, 400, '标题不能为空且不超过 60 字');
    if (runeLen(content) < 2 || runeLen(content) > 2000) return sendErr(res, 400, '正文不能为空且不超过 2000 字');
    p.title = title; p.content = content; p.subject = subject; p.updatedAt = Date.now();
    await saveStore();
    return snapshotResponse(res, admin);
  }
  m = path.match(/^\/api\/admin\/comments\/([^/]+)\/status$/);
  if (m && method === 'POST') {
    const admin = authUser(req);
    if (!admin) return sendErr(res, 401, '请先登录');
    if (!isAdminRole(admin)) return sendErr(res, 403, '当前账号没有管理后台权限');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    if (!['published', 'unpublished', 'deleted'].includes(b.status)) return sendErr(res, 400, '状态不正确');
    const c = STORE.comments.find(x => x.id === decodeURIComponent(m[1]));
    if (!c || c.status === 'deleted') return sendErr(res, 404, '评论不存在或已删除');
    c.status = b.status; c.updatedAt = Date.now();
    await saveStore();
    return snapshotResponse(res, admin);
  }
  m = path.match(/^\/api\/admin\/comments\/([^/]+)$/);
  if (m && method === 'PATCH') {
    const admin = authUser(req);
    if (!admin) return sendErr(res, 401, '请先登录');
    if (!isAdminRole(admin)) return sendErr(res, 403, '当前账号没有管理后台权限');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    const c = STORE.comments.find(x => x.id === decodeURIComponent(m[1]));
    if (!c || c.status === 'deleted') return sendErr(res, 404, '评论不存在或已删除');
    const content = cleanStr(b.content);
    if (runeLen(content) < 2 || runeLen(content) > 500) return sendErr(res, 400, '评论内容不能为空且不超过 500 字');
    c.content = content; c.updatedAt = Date.now();
    await saveStore();
    return snapshotResponse(res, admin);
  }
  m = path.match(/^\/api\/admin\/reports\/([^/]+)\/resolve$/);
  if (m && method === 'POST') {
    const admin = authUser(req);
    if (!admin) return sendErr(res, 401, '请先登录');
    if (!isAdminRole(admin)) return sendErr(res, 403, '当前账号没有管理后台权限');
    let b;
    try { b = await readJsonBody(req); } catch (e) { return bodyError(res, e); }
    if (!['dismiss', 'delete', 'unpublish'].includes(b.action)) return sendErr(res, 400, '处理方式不正确');
    const r = STORE.reports.find(x => x.id === decodeURIComponent(m[1]));
    if (!r) return sendErr(res, 404, '举报不存在');
    if (r.status !== 'pending') return sendErr(res, 409, '该举报已处理');
    if (b.action === 'dismiss') {
      r.status = 'dismissed'; r.result = '已忽略举报';
      await saveStore();
      return snapshotResponse(res, admin);
    }
    const isDelete = b.action === 'delete';
    const targetStatus = isDelete ? 'deleted' : 'unpublished';
    const result = isDelete ? '已删除内容' : '已下架内容';
    const now = Date.now();
    if (r.targetType === 'post') {
      const p = STORE.posts.find(x => x.id === r.targetId);
      if (p && p.status !== 'deleted') { p.status = targetStatus; p.updatedAt = now; }
      if (isDelete) STORE.comments.forEach(c => { if (c.postId === r.targetId && c.status === 'published') c.status = 'deleted'; });
    } else {
      const c = STORE.comments.find(x => x.id === r.targetId);
      if (c && c.status !== 'deleted') { c.status = targetStatus; c.updatedAt = now; }
    }
    STORE.reports.forEach(o => {
      if (o.status === 'pending' && o.targetType === r.targetType && o.targetId === r.targetId) { o.status = 'resolved'; o.result = result; }
    });
    await saveStore();
    return snapshotResponse(res, admin);
  }

  return sendErr(res, 404, '接口不存在');
}

/* ---------- 静态文件服务 ---------- */
const gzipCache = new Map();
const startedAt = Date.now();

function resolveFile(urlPath) {
  let decoded;
  try { decoded = decodeURIComponent(urlPath); } catch { return null; }
  if (decoded.includes('\0')) return null;
  const clean = path.posix.normalize(decoded).replace(/^\/+/, '');
  const target = pathmod.resolve(ROOT, clean);
  if (target !== ROOT && !target.startsWith(ROOT + path.sep)) return null;
  return target;
}
function statFile(file) {
  try { const st = fs.statSync(file); return st.isFile() ? st : null; } catch { return null; }
}
function getGzip(file, stat) {
  const key = file + ':' + stat.size + ':' + stat.mtimeMs;
  if (gzipCache.has(key)) return gzipCache.get(key);
  const gz = zlib.gzipSync(fs.readFileSync(file), { level: 6 });
  gzipCache.set(key, gz);
  if (gzipCache.size > 64) gzipCache.delete(gzipCache.keys().next().value);
  return gz;
}
function serveFile(req, res, file, stat, isIndex) {
  const ext = path.extname(file).toLowerCase();
  const type = MIME[ext] || 'application/octet-stream';
  const etag = `W/"${stat.size.toString(16)}-${Math.floor(stat.mtimeMs).toString(16)}"`;
  const headers = {
    ...SECURITY_HEADERS,
    'Content-Type': type,
    'ETag': etag,
    'Last-Modified': stat.mtime.toUTCString(),
    'Cache-Control': isIndex ? 'no-cache' : 'public, max-age=3600'
  };
  if (req.headers['if-none-match'] === etag) { res.writeHead(304, headers); res.end(); return; }
  const compressible = /^(text\/|application\/(json|xml|javascript)|image\/svg)/.test(type);
  const useGzip = compressible && stat.size > 1024 && /\bgzip\b/.test(req.headers['accept-encoding'] || '');
  if (useGzip) {
    const body = getGzip(file, stat);
    headers['Content-Encoding'] = 'gzip';
    headers['Vary'] = 'Accept-Encoding';
    headers['Content-Length'] = body.length;
  } else {
    headers['Content-Length'] = stat.size;
  }
  res.writeHead(200, headers);
  if (req.method === 'HEAD') { res.end(); return; }
  if (useGzip) res.end(getGzip(file, stat));
  else fs.createReadStream(file).on('error', () => res.destroy()).pipe(res);
}

/* ---------- 启动 ---------- */
async function requestHandler(req, res) {
  const method = req.method || 'GET';
  let pathname;
  try { pathname = new URL(req.url, 'http://localhost').pathname; }
  catch { res.writeHead(400, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Bad Request'); return; }

  if (method === 'OPTIONS') { res.writeHead(204, { ...SECURITY_HEADERS, ...corsHeaders() }); res.end(); return; }
  const isWrite = method !== 'GET' && method !== 'HEAD';
  const isAdminAudit = isWrite && (pathname.startsWith('/api/admin/') || pathname.startsWith('/api/owner/') || pathname.startsWith('/api/teacher/'));
  const auditActor = isAdminAudit ? authUser(req) : null;
  if (pathname === '/healthz' || pathname.startsWith('/api/')) {
    try { await handleApi(req, res, pathname); }
    catch (e) {
      console.error('API error:', e);
      if (!res.headersSent) sendErr(res, 500, '服务内部错误');
      else res.end();
    }
    if (isAdminAudit && auditActor) {
      try { await recordAdminAudit(req, pathname, method, res.statusCode, auditActor); }
      catch (e) { console.warn('审计日志异常:', e.message); }
    }
    return;
  }
  if (method !== 'GET' && method !== 'HEAD') {
    res.writeHead(405, { ...SECURITY_HEADERS, 'Allow': 'GET, HEAD, OPTIONS', 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Method Not Allowed');
    return;
  }
  const target = resolveFile(pathname);
  if (!target) { res.writeHead(400, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Bad Request'); return; }
  let file = target, stat = statFile(file);
  if (!stat && (pathname === '/' || !path.extname(pathname))) { file = INDEX; stat = statFile(file); }
  if (!stat) { res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Not Found'); return; }
  serveFile(req, res, file, stat, file === INDEX);
}

let server = null;
if (require.main === module) {
  loadStore().then(() => {
    server = http.createServer(requestHandler);
    server.listen(PORT, HOST, () => {
      console.log(`清雾 · 高中学习站已启动: http://${HOST}:${PORT}`);
      console.log(`静态目录: ${ROOT}`);
      console.log(`存储模式: ${USE_SUPABASE ? 'Supabase (PostgreSQL + Storage)' : '本地 JSON'}`);
    });
  }).catch(err => {
    console.error('启动失败:', err);
    process.exit(1);
  });

  const shutdown = () => {
    if (!server) process.exit(0);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 5000).unref();
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

module.exports = { handler: requestHandler, loadStore, saveStore, buildSnapshot };