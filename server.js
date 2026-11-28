'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 3000;
const VKEY = process.env.K_VERIFY || crypto.randomBytes(32).toString('hex');
const GKEY = process.env.GUARDIAN_KEY || crypto.randomBytes(6).toString('hex');
const VVER = 1;

const GS_TTL = 30 * 24 * 3600 * 1000;
const AUDIT_MAX = 1000;
const SESS_MAX = 24 * 3600 * 1000;
const EXT_CAP = 3600;
const FAIL_MAX = 3;
const FAIL_WIN = 60 * 1000;
const HB_MS = 8000;
const SCAN_MS = 5000;

const ROOT = __dirname;
const DIR_PUB = path.join(ROOT, 'public');
const DIR_PROT = path.join(ROOT, 'protected');
const F_CONF = path.join(ROOT, 'guardian-config.json');
const K_CONF = 'guardian_config';

const R_URL = process.env.UPSTASH_REDIS_REST_URL || '';
const R_TOK = process.env.UPSTASH_REDIS_REST_TOKEN || '';
const R_ON = !!(R_URL && R_TOK);

async function stGet(k) {
  if (!R_ON) return null;
  try {
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), 3000);
    const r = await fetch(R_URL + '/get/' + k, {
      headers: { Authorization: 'Bearer ' + R_TOK }, signal: ac.signal,
    });
    clearTimeout(t);
    if (!r.ok) return null;
    const d = await r.json();
    return d.result || null;
  } catch (e) { console.error('redis get failed:', e.message); return null; }
}

async function stSet(k, v) {
  if (!R_ON) return false;
  try {
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), 3000);
    const r = await fetch(R_URL + '/set/' + k, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + R_TOK, 'Content-Type': 'text/plain' },
      body: v, signal: ac.signal,
    });
    clearTimeout(t);
    return r.ok;
  } catch (e) { console.error('redis set failed:', e.message); return false; }
}

const gstore = new Map();
const vindex = new Map();
const sess = new Map();
const gsess = new Map();
const audit = [];
const fails = new Map();

let cfgStore = { pages: {} };

const MIME = {
  '.html': 'text/html; charset=utf-8', '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.gif': 'image/gif', '.webp': 'image/webp', '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon', '.bmp': 'image/bmp',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.otf': 'font/otf',
  '.mp4': 'video/mp4', '.webm': 'video/webm', '.mp3': 'audio/mpeg',
  '.txt': 'text/plain; charset=utf-8', '.map': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
};

const DIGITS = '0123456789';
const ALNUM = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const WORDS = [
  'tiger','moon','river','stone','cloud','light','forest','ocean','star','flame',
  'wind','song','bird','leaf','rock','snow','rain','fire','wave','peak',
  'gold','silver','iron','glass','paper','water','earth','air','sun','sky',
  'hill','valley','lake','pond','creek','road','path','bridge','gate','door',
  'house','tower','castle','garden','field','meadow','orchard','grove','village','town',
  'city','ship','boat','anchor','sail','helm','wheel','compass','map','key',
];

const TEMPLATES = {
  standard: { name:'标准', charset:'digits', length:8, format:'plain',
    useWindowSec:300, maxUses:1, sessionTtlSec:1800 },
  strict:   { name:'严格', charset:'alnum',  length:8, format:'grouped',
    useWindowSec:180, maxUses:1, sessionTtlSec:900 },
  loose:    { name:'宽松', charset:'digits', length:6, format:'plain',
    useWindowSec:600, maxUses:3, sessionTtlSec:3600 },
  phrase:   { name:'短语', charset:'words',  length:3, format:'phrase',
    useWindowSec:1800, maxUses:1, sessionTtlSec:1800 },
};

function rc() {
  const a = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = '';
  for (let i = 0; i < 4; i++) s += a[crypto.randomInt(a.length)];
  return s;
}

function mkPage(fp) {
  const b = path.basename(fp, path.extname(fp));
  return {
    protected: false,
    title: fp.includes('/') || fp.includes('\\') ? fp : b,
    subtitle: '请输入访问密码以访问此页面',
    shortCode: rc(),
    siteId: 'site_' + crypto.randomBytes(6).toString('hex'),
    group: '',
    backgroundImage: '/images/6.jpg',
  };
}

function scanHtml(dir, pre) {
  const out = [];
  let ents;
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); }
  catch (e) { return out; }
  for (const e of ents) {
    if (e.name[0] === '.' || e.name === 'node_modules') continue;
    const rel = pre ? pre + '/' + e.name : e.name;
    if (e.isDirectory()) out.push(...scanHtml(path.join(dir, e.name), rel));
    else if (e.isFile() && e.name.toLowerCase().endsWith('.html')) out.push(rel);
  }
  return out;
}

function findPages(migrated) {
  let ch = false;
  for (const f of scanHtml(DIR_PUB, '')) {
    if (cfgStore.pages[f]) continue;
    const c = mkPage(f);
    if (migrated && migrated.includes(f)) c.protected = true;
    cfgStore.pages[f] = c;
    ch = true;
    console.log('[scan] ' + f + (c.protected ? ' locked' : ' open'));
  }
  return ch;
}

async function saveConf() {
  const j = JSON.stringify(cfgStore, null, 2);
  try { fs.writeFileSync(F_CONF, j, 'utf8'); }
  catch (e) { console.error('conf write:', e.message); }
  if (R_ON && await stSet(K_CONF, j)) console.log('[conf] pushed to redis');
}

function moveLegacy() {
  const moved = [];
  if (!fs.existsSync(DIR_PROT)) return moved;
  try {
    for (const f of fs.readdirSync(DIR_PROT)) {
      if (!f.toLowerCase().endsWith('.html')) continue;
      const s = path.join(DIR_PROT, f);
      const d = path.join(DIR_PUB, f);
      try {
        if (fs.statSync(s).isFile() && !fs.existsSync(d)) {
          fs.copyFileSync(s, d);
          moved.push(f);
          console.log('[migrate] ' + f);
        }
      } catch (e) { console.error('[migrate]', f, e.message); }
    }
  } catch (e) { console.error('[migrate]', e.message); }
  return moved;
}

async function readConf() {
  if (R_ON) {
    const r = await stGet(K_CONF);
    if (r) {
      try {
        const p = JSON.parse(r);
        if (p && p.pages && typeof p.pages === 'object') {
          console.log('[conf] loaded from redis');
          return p;
        }
      } catch (e) { console.error('[conf] bad redis payload', e.message); }
    }
  }
  try {
    if (fs.existsSync(F_CONF)) {
      const raw = fs.readFileSync(F_CONF, 'utf8');
      const d = JSON.parse(raw);
      if (d && d.pages) {
        console.log('[conf] loaded from file');
        if (R_ON) await stSet(K_CONF, raw);
        return d;
      }
    }
  } catch (e) { console.error('[conf] file read:', e.message); }
  return { pages: {} };
}

async function initConf() {
  const moved = moveLegacy();
  let ok = false;
  try {
    const d = await readConf();
    if (d && d.pages && Object.keys(d.pages).length) { cfgStore = d; ok = true; }
  } catch (e) { console.error('[conf]', e.message); }
  if (!ok) cfgStore = { pages: {} };
  const ch = findPages(moved);
  if (ch || !ok) await saveConf();
}

function sidOf(c) {
  if (c.group && String(c.group).trim()) {
    return 'site_g_' + crypto.createHash('sha256')
      .update('group:' + String(c.group).trim()).digest('hex').slice(0, 12);
  }
  return c.siteId;
}

function norm(raw) { return String(raw || '').replace(/[\s\-_]/g, '').toUpperCase(); }

function vhash(site, n) {
  return crypto.createHmac('sha256', VKEY).update(site + '|' + n).digest('hex');
}

function genCode(cs, len, fmt) {
  if (cs === 'words') {
    const w = [];
    for (let i = 0; i < len; i++) w.push(WORDS[crypto.randomInt(WORDS.length)]);
    return w.join('-');
  }
  const pool = cs === 'digits' ? DIGITS : ALNUM;
  let s = '';
  for (let i = 0; i < len; i++) s += pool[crypto.randomInt(pool.length)];
  if (fmt === 'grouped' && len >= 4) {
    const p = [];
    for (let i = 0; i < s.length; i += 4) p.push(s.slice(i, i + 4));
    return p.join('-');
  }
  return s;
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function pcookies(h) {
  const o = {};
  String(h || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > -1) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return o;
}

function curSess(req) {
  const tk = pcookies(req.headers.cookie)._gs;
  if (!tk) return null;
  const s = sess.get(tk);
  if (!s || s.exp <= Date.now()) { if (s) sess.delete(tk); return null; }
  return Object.assign({ token: tk }, s);
}

function curGuard(req) {
  const tk = pcookies(req.headers.cookie)._gg;
  if (!tk) return null;
  const s = gsess.get(tk);
  if (!s || s.exp <= Date.now()) { if (s) gsess.delete(tk); return null; }
  return Object.assign({ token: tk }, s);
}

function auditPush(t, d, m) {
  audit.unshift({ id: crypto.randomUUID(), ts: Date.now(), type: String(t), detail: String(d || ''), meta: m || {} });
  if (audit.length > AUDIT_MAX) audit.length = AUDIT_MAX;
}

function rateOk(ip) {
  const now = Date.now();
  let b = fails.get(ip);
  if (!b || now > b.resetAt) { b = { count: 0, resetAt: now + FAIL_WIN }; fails.set(ip, b); }
  return b.count < FAIL_MAX;
}
function rateFail(ip) { const b = fails.get(ip); if (b) b.count++; }

function vCustom(r) {
  if (!r || typeof r !== 'object') throw new Error('自定义策略格式错误');
  const cs = r.charset;
  if (!['digits', 'alnum', 'words'].includes(cs)) throw new Error('字符集无效');
  const len = Number(r.length);
  if (cs === 'words') {
    if (!Number.isInteger(len) || len < 2 || len > 6) throw new Error('词数需为 2-6');
  } else {
    if (!Number.isInteger(len) || len < 4 || len > 32) throw new Error('长度需为 4-32');
  }
  const win = Number(r.useWindowSec);
  if (!Number.isFinite(win) || win < 30 || win > 86400) throw new Error('使用窗口需为 30-86400 秒');
  let fmt = 'plain';
  if (cs === 'words') fmt = 'phrase';
  else if (r.format === 'grouped') fmt = 'grouped';
  return { name: '自定义', charset: cs, length: len, format: fmt, useWindowSec: win };
}

function vOv(o) {
  const out = {};
  if (o && o.sessionTtlSec !== undefined && o.sessionTtlSec !== null && o.sessionTtlSec !== '') {
    const v = Number(o.sessionTtlSec);
    if (!Number.isFinite(v) || v < 60 || v > 604800)
      throw new Error('会话时长需为 60-604800 秒（1 分钟 ~ 7 天）');
    out.sessionTtlSec = Math.floor(v);
  }
  if (o && o.maxUses !== undefined && o.maxUses !== null && o.maxUses !== '') {
    const v = Number(o.maxUses);
    if (!Number.isInteger(v) || v < 1 || v > 1000) throw new Error('次数上限需为 1-1000');
    out.maxUses = v;
  }
  return out;
}

function makeGrant(o) {
  const c = cfgStore.pages[o.fileKey];
  if (!c) throw new Error('目标页面不存在');
  if (!c.protected) throw new Error('该页面尚未开启加护');
  const sid = sidOf(c);

  let tpl;
  if (o.templateName === 'custom') tpl = vCustom(o.customPolicy);
  else { tpl = TEMPLATES[o.templateName]; if (!tpl) throw new Error('模板无效'); }

  const ov = vOv(o.override);
  const fin = Object.assign({}, tpl, {
    sessionTtlSec: ov.sessionTtlSec !== undefined ? ov.sessionTtlSec : tpl.sessionTtlSec,
    maxUses: ov.maxUses !== undefined ? ov.maxUses : tpl.maxUses,
  });

  const code = genCode(fin.charset, fin.length, fin.format);
  const vh = vhash(sid, norm(code));
  if (vindex.has(vh)) return makeGrant(o);

  const gid = crypto.randomUUID();
  const now = Date.now();
  const g = {
    grantId: gid, siteId: sid, fileKey: o.fileKey, verifier: vh,
    keyVersion: VVER,
    policy: {
      template: fin.name, charset: fin.charset, length: fin.length, format: fin.format,
      useWindowSec: fin.useWindowSec, maxUses: fin.maxUses, sessionTtlSec: fin.sessionTtlSec,
      label: String(o.label || '').slice(0, 100),
    },
    createdAt: now, expiresAt: now + fin.useWindowSec * 1000,
    usedCount: 0, lastUsedAt: null, revokedAt: null,
  };
  gstore.set(gid, g);
  vindex.set(vh, gid);
  auditPush('grant_created', '签发密码（' + fin.name + '）→ ' + o.fileKey +
    ' [会话' + fin.sessionTtlSec + 's ×' + fin.maxUses + '次]',
    { grantId: gid, fileKey: o.fileKey, label: g.policy.label });
  return { grant: g, code: code };
}

function doRedeem(fileKey, rawCode) {
  const c = cfgStore.pages[fileKey];
  if (!c) return { ok: false, reason: 'unknown_page' };
  if (!c.protected) return { ok: false, reason: 'not_protected' };
  const sid = sidOf(c);
  const n = norm(rawCode);
  if (!n) return { ok: false, reason: 'empty' };
  const gid = vindex.get(vhash(sid, n));
  if (!gid) return { ok: false, reason: 'not_found' };
  const g = gstore.get(gid);
  if (!g) return { ok: false, reason: 'not_found' };
  const now = Date.now();
  if (g.revokedAt) return { ok: false, reason: 'revoked', grant: g };
  if (g.expiresAt <= now) return { ok: false, reason: 'expired', grant: g };
  if (g.usedCount >= g.policy.maxUses) return { ok: false, reason: 'used_up', grant: g };
  g.usedCount++;
  g.lastUsedAt = now;
  const tk = crypto.randomBytes(24).toString('hex');
  const exp = now + g.policy.sessionTtlSec * 1000;
  const s = { token: tk, siteId: sid, grantId: gid, fileKey: fileKey, exp: exp,
    createdAt: now, label: g.policy.label, ttlSec: g.policy.sessionTtlSec };
  sess.set(tk, s);
  auditPush('redeem_success', '密码核销成功 → ' + fileKey +
    (g.policy.label ? '（' + g.policy.label + '）' : ''), { grantId: gid, fileKey: fileKey });
  return { ok: true, session: s, grant: g };
}

function dropGrant(gid) {
  const g = gstore.get(gid);
  if (!g) return { ok: false, error: '授权不存在' };
  if (g.revokedAt) return { ok: false, error: '已经撤销' };
  g.revokedAt = Date.now();
  auditPush('grant_revoked', '撤销授权' + (g.policy.label ? '（' + g.policy.label + '）' : ''), { grantId: gid });
  return { ok: true };
}

function extendSess(tk, sec) {
  const s = sess.get(tk);
  if (!s) return { ok: false, error: '会话不存在' };
  if (s.exp <= Date.now()) { sess.delete(tk); return { ok: false, error: '会话已过期' }; }
  if (!Number.isFinite(sec) || sec <= 0 || sec > EXT_CAP) return { ok: false, error: '延长时长无效' };
  const cap = s.createdAt + SESS_MAX;
  const base = Math.max(s.exp, Date.now());
  const ne = Math.min(base + sec * 1000, cap);
  if (ne <= s.exp) return { ok: false, error: '已达延长上限' };
  s.exp = ne;
  auditPush('session_extended', '会话延长 ' + sec + ' 秒' + (s.label ? '（' + s.label + '）' : ''), { grantId: s.grantId });
  return { ok: true, session: s };
}

function killSess(tk) {
  const s = sess.get(tk);
  if (!s) return { ok: false, error: '会话不存在' };
  sess.delete(tk);
  auditPush('session_kicked', '会话被踢下线' + (s.label ? '（' + s.label + '）' : ''), { grantId: s.grantId });
  return { ok: true };
}

function gstate(g) {
  if (g.revokedAt) return 'revoked';
  if (g.usedCount >= g.policy.maxUses) return 'used_up';
  if (g.expiresAt <= Date.now()) return 'expired';
  return 'active';
}

function reply(res, st, hdr, body) { res.writeHead(st, hdr); res.end(body); }
function rjson(res, st, o, extra) {
  reply(res, st, Object.assign({
    'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
  }, extra || {}), JSON.stringify(o));
}
function rhtml(res, st, h) {
  reply(res, st, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }, h);
}
function rfile(res, fp, mt, cc) {
  fs.stat(fp, function (e, st) {
    if (e || !st.isFile()) return reply(res, 404, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Not Found');
    res.writeHead(200, { 'Content-Type': mt, 'Content-Length': st.size, 'Cache-Control': cc || 'public, max-age=3600' });
    fs.createReadStream(fp).pipe(res);
  });
}
function readBody(req) {
  return new Promise(function (ok, ko) {
    let d = '';
    req.on('data', function (c) { d += c; if (d.length > 1e6) ko(new Error('too large')); });
    req.on('end', function () { ok(d); });
    req.on('error', ko);
  });
}
function jbody(req) {
  return readBody(req).then(function (b) {
    try { return JSON.parse(b || '{}'); } catch (e) { throw new Error('请求格式错误'); }
  });
}

function lockPage(fileKey, cfg) {
  const bg = cfg.backgroundImage || '';
  return `<!DOCTYPE html>
<html lang="zh-CN" class="light">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${esc(cfg.title || fileKey)}</title>
<link rel="icon" href="/images/favicon.ico">
<script src="https://cdn.tailwindcss.com"></script>
<style>
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; min-height: 100vh; }
  body {
    ${bg ? "background-image: url('" + esc(bg) + "');" : ''}
    background-color: #1a1a24;
    background-repeat: no-repeat; background-size: cover; background-attachment: fixed;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
    position: relative;
  }
  body::before { content: ""; position: fixed; inset: 0; background: rgba(10, 10, 20, 0.35); z-index: 0; }
  html.dark body::before { background: rgba(0, 0, 0, 0.6); }
  .lock-overlay { position: fixed; inset: 0; z-index: 10; display: flex; align-items: center; justify-content: center; padding: 20px;
    backdrop-filter: blur(8px); -webkit-backdrop-filter: blur(8px); }
  .lock-card { width: 400px; max-width: 100%; background: rgba(205, 205, 212, 0.88); border-radius: 22px;
    box-shadow: 0 30px 80px -20px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(255, 255, 255, 0.15) inset;
    padding: 22px; animation: cardIn .38s cubic-bezier(.2,.8,.2,1); }
  html.dark .lock-card { background: rgba(35, 35, 45, 0.9); }
  @keyframes cardIn { from { opacity: 0; transform: translateY(12px) scale(.97); } to { opacity: 1; transform: none; } }
  .lock-icon-box { background: #c8102e; border-radius: 14px; aspect-ratio: 1.1 / 1; display: flex; align-items: center; justify-content: center;
    margin-bottom: 22px; overflow: hidden; }
  .lock-icon-box svg { width: 72%; height: 72%; }
  .lock-title { font-size: 17px; font-weight: 700; margin: 0 0 6px; display: flex; align-items: center; gap: 7px; color: #0a0a0a; }
  html.dark .lock-title { color: #f0f0f5; }
  .lock-subtitle { font-size: 12.5px; color: #4a4a52; margin: 0 0 18px; line-height: 1.5; }
  html.dark .lock-subtitle { color: #b0b0bb; }
  .input-wrap { position: relative; margin-bottom: 12px; }
  .input-wrap input { width: 100%; padding: 12px 44px 12px 14px; background: rgba(255, 255, 255, 0.85);
    border: 1px solid rgba(0, 0, 0, 0.08); border-radius: 11px; font-size: 14px; outline: none; color: #111;
    transition: border-color .2s, background .2s, box-shadow .2s; }
  html.dark .input-wrap input { background: rgba(255, 255, 255, 0.08); border-color: rgba(255, 255, 255, 0.12); color: #eee; }
  .input-wrap input:focus { background: #fff; border-color: #c8102e; box-shadow: 0 0 0 3px rgba(200, 16, 46, 0.15); }
  html.dark .input-wrap input:focus { background: rgba(255,255,255,0.14); }
  .eye-btn { position: absolute; right: 6px; top: 50%; transform: translateY(-50%); background: transparent; border: none; padding: 8px;
    cursor: pointer; color: #666; border-radius: 8px; display: flex; align-items: center; justify-content: center; }
  .eye-btn:hover { color: #333; background: rgba(0,0,0,0.06); }
  html.dark .eye-btn { color: #aaa; }
  html.dark .eye-btn:hover { color: #fff; background: rgba(255,255,255,0.08); }
  .unlock-btn { width: 100%; padding: 13px; background: linear-gradient(135deg, #d0122e 0%, #a00d25 100%); color: #fff;
    font-size: 15px; font-weight: 700; border: none; border-radius: 11px; cursor: pointer; letter-spacing: 6px;
    padding-left: 22px; transition: filter .2s, transform .08s, box-shadow .2s;
    box-shadow: 0 6px 18px -6px rgba(200, 16, 46, 0.6); }
  .unlock-btn:hover { filter: brightness(1.08); }
  .unlock-btn:active { transform: scale(.98); }
  .unlock-btn:disabled { opacity: .65; cursor: default; box-shadow: none; }
  .err-msg { min-height: 18px; color: #b00020; font-size: 12.5px; margin-top: 10px; text-align: center; font-weight: 500; }
  html.dark .err-msg { color: #ff8a8a; }
  .lock-footer { margin-top: 14px; padding-top: 13px; border-top: 1px solid rgba(0, 0, 0, 0.08);
    text-align: center; font-size: 11px; color: #888; letter-spacing: .2px; }
  html.dark .lock-footer { border-top-color: rgba(255,255,255,0.08); color: #777; }
</style>
</head>
<body>
  <div class="lock-overlay">
    <div class="lock-card">
      <div class="lock-icon-box" aria-hidden="true">
        <svg viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg">
          <path d="M34 54 V36 A16 16 0 0 1 66 36 V54" fill="none" stroke="#0a0a0a" stroke-width="12" stroke-linecap="round"/>
          <rect x="22" y="52" width="56" height="34" rx="9" fill="#0a0a0a"/>
          <circle cx="50" cy="69" r="5.5" fill="#c8102e"/>
        </svg>
      </div>
      <h1 class="lock-title">安全验证</h1>
      <p class="lock-subtitle">${esc(cfg.subtitle || '请输入访问密码')}</p>
      <form id="lockForm" autocomplete="off">
        <div class="input-wrap">
          <input type="password" id="pwd" placeholder="请输入密码" autocomplete="current-password" autofocus maxlength="64">
          <button type="button" id="togglePwd" class="eye-btn" aria-label="切换密码可见性">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/>
              <circle cx="12" cy="12" r="3"/>
            </svg>
          </button>
        </div>
        <button type="submit" class="unlock-btn" id="unlockBtn">解锁</button>
      </form>
      <div id="errMsg" class="err-msg"></div>
      <div class="lock-footer">安全访问网关 &nbsp;|&nbsp; 错误超过 ${FAIL_MAX} 次将触发锁定</div>
    </div>
  </div>
<script>
(function(){
  var fk = ${JSON.stringify(fileKey)};
  var form = document.getElementById('lockForm');
  var pwd = document.getElementById('pwd');
  var btn = document.getElementById('unlockBtn');
  var err = document.getElementById('errMsg');
  var tg = document.getElementById('togglePwd');
  try { if (localStorage.getItem('theme') === 'dark') document.documentElement.classList.add('dark'); } catch(e) {}
  tg.onclick = function(){ pwd.type = (pwd.type === 'password') ? 'text' : 'password'; };
  form.onsubmit = async function(e){
    e.preventDefault(); err.textContent = '';
    if (!pwd.value.trim()) { err.textContent = '请输入密码'; pwd.focus(); return; }
    var orig = btn.textContent;
    btn.disabled = true; btn.textContent = '验证中…';
    try {
      var r = await fetch('/api/redeem', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({ code: pwd.value, page: fk })
      });
      var j = await r.json().catch(function(){ return { ok:false }; });
      if (j.ok) location.reload();
      else { err.textContent = j.error || '密码无效或已过期'; pwd.select(); }
    } catch(e) { err.textContent = '网络错误，请稍后重试'; }
    finally { btn.disabled = false; btn.textContent = orig; }
  };
})();
</script>
</body>
</html>`;
}

function hbInject(html) {
  const sc = `<script>(function(){
  var tm = null, done = false;
  function pop(reason){
    if (done) return; done = true;
    if (tm) { clearInterval(tm); tm = null; }
    var ov = document.createElement('div');
    ov.id = '__gl_kicked__';
    ov.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:rgba(0,0,0,0.88);color:#fff;display:flex;align-items:center;justify-content:center;flex-direction:column;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;backdrop-filter:blur(8px);';
    ov.innerHTML = '<div style="font-size:30px;margin-bottom:14px">会话已失效</div>'
      + '<div style="opacity:.7;font-size:14px;margin-bottom:20px">' + (reason || '正在返回登录页…') + '</div>'
      + '<div style="opacity:.5;font-size:12px">即将自动刷新…</div>';
    document.body.appendChild(ov);
    setTimeout(function(){ location.reload(); }, 1200);
  }
  async function chk(){
    if (document.visibilityState === 'hidden') return;
    try {
      var r = await fetch('/api/session/check', { credentials: 'same-origin', cache: 'no-store' });
      if (r.status === 401) pop('该会话已被终止');
    } catch(e) {}
  }
  function go(){
    if (tm) return;
    chk();
    tm = setInterval(chk, ${HB_MS});
  }
  document.addEventListener('visibilitychange', function(){
    if (document.visibilityState === 'visible') chk();
  });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', go);
  else go();
  window.addEventListener('pagehide', function(){ if (tm) clearInterval(tm); });
})();</script>`;
  return /<\/body\s*>/i.test(html) ? html.replace(/<\/body\s*>/i, sc + '</body>') : html + sc;
}

const PWA_HEAD = `
<link rel="manifest" href="/manifest.json">
<meta name="theme-color" content="#4f8cff">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="加护方">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<link rel="apple-touch-icon" href="/icon.svg">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
`;

const GUARDIAN_CSS = `
:root{--bg:#0f1115;--card:#171a21;--line:#262b36;--text:#e6e9ef;--muted:#8b93a3;
--accent:#4f8cff;--err:#ff5c5c;--ok:#3ddc84;--warn:#f5a623;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;
min-height:100vh;display:flex;align-items:flex-start;justify-content:center;
padding:32px 24px;padding-top:max(32px, env(safe-area-inset-top))}
.wrap{width:100%;max-width:880px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px;box-shadow:0 10px 30px rgba(0,0,0,.3)}
.badge{display:inline-block;font-size:12px;padding:4px 10px;border-radius:999px;background:#1f2633;border:1px solid var(--line);color:var(--muted);margin-bottom:12px}
.badge.ok{color:#0b3d1e;background:#a8f0c0;border-color:transparent}
.badge.warn{color:#3d2a00;background:#ffe0a3;border-color:transparent}
.badge.err{color:#3d0000;background:#ffb3b3;border-color:transparent}
h1{font-size:20px;margin:0 0 8px}
p{margin:0 0 16px}
.muted{color:var(--muted)}
.small{font-size:12px}
.field{display:block;margin:12px 0}
.field span{display:block;font-size:12px;color:var(--muted);margin-bottom:6px}
input,select,textarea{width:100%;background:#0f131a;border:1px solid var(--line);border-radius:10px;color:var(--text);padding:11px 12px;font-size:14px;outline:none;font-family:inherit}
input:focus,select:focus{border-color:var(--accent)}
.btn{width:100%;padding:12px 14px;border-radius:10px;border:1px solid transparent;background:var(--accent);color:#fff;font-size:15px;font-weight:600;cursor:pointer}
.btn:disabled{opacity:.6;cursor:default}
.btn.ghost{background:transparent;border-color:var(--line);color:var(--text)}
.btn.sm{width:auto;padding:6px 12px;font-size:13px;border-radius:8px}
.btn.danger{background:#3a1a1a;border-color:#5a2626;color:#ffb3b3}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:8px 0;border-top:1px solid var(--line)}
.msg{min-height:20px;margin-top:12px;font-size:13px;color:var(--muted)}
.msg.err{color:var(--err)}
.msg.ok{color:var(--ok)}
.out{margin-top:16px;padding-top:16px;border-top:1px solid var(--line)}
.bigcode{font:700 28px/1.2 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.15em;text-align:center;margin:10px 0 16px;color:#fff;word-break:break-all}
.tabs{display:flex;gap:6px;margin-bottom:20px;border-bottom:1px solid var(--line);padding-bottom:12px;flex-wrap:wrap}
.tabs button{flex:1;padding:9px;border-radius:10px;border:1px solid transparent;background:transparent;color:var(--muted);font-size:14px;cursor:pointer;font-weight:500;min-width:70px}
.tabs button.active{background:#1f2633;color:var(--text);border-color:var(--line)}
.panel{display:none}.panel.active{display:block}
.list{display:flex;flex-direction:column;gap:10px;margin-top:12px}
.item{background:#0f131a;border:1px solid var(--line);border-radius:12px;padding:14px}
.item-head{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap}
.item-title{font-weight:600}
.item-sub{font-size:12px;color:var(--muted);margin-top:2px;word-break:break-all}
.item-actions{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}
.empty{color:var(--muted);text-align:center;padding:24px;font-size:13px}
.field-row{display:flex;gap:10px}.field-row > *{flex:1}
.login-wrap{max-width:400px}
.config-section{background:#0f131a;border:1px solid var(--line);border-radius:12px;padding:14px;margin:12px 0}
.config-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.config-head-title{font-weight:600;font-size:14px}
.switch{position:relative;display:inline-block;width:44px;height:24px;flex-shrink:0}
.switch input{opacity:0;width:0;height:0}
.switch-slider{position:absolute;cursor:pointer;top:0;left:0;right:0;bottom:0;background:#2a2f3d;transition:.2s;border-radius:24px}
.switch-slider:before{position:absolute;content:"";height:18px;width:18px;left:3px;bottom:3px;background:#8b93a3;transition:.2s;border-radius:50%}
.switch input:checked + .switch-slider{background:#2a5a3a}
.switch input:checked + .switch-slider:before{transform:translateX(20px);background:#3ddc84}
.page-fields{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.page-fields label{display:flex;flex-direction:column;font-size:11px;color:var(--muted);gap:3px}
.page-fields label.full{grid-column:1/-1}
.page-fields input{font-size:12px;padding:7px 9px}
.override-box{background:#0f1a2a;border:1px solid #2a4060;border-radius:12px;padding:14px;margin:12px 0}
.override-box .small{margin-bottom:10px;color:#8aaacc}
.override-fields{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.override-fields label{display:flex;flex-direction:column;font-size:11px;color:var(--muted);gap:4px}
.override-fields input{font-size:13px;padding:9px 11px}
.hint{font-size:11px;color:#6a90b8;margin-top:6px}
.storage-status{padding:10px 12px;border-radius:10px;font-size:12px;margin-bottom:16px;border:1px solid}
.storage-status.ok{background:#163d26;border-color:#2a5a3a;color:#a8f0c0}
.storage-status.warn{background:#3a2a10;border-color:#5a4020;color:#ffe0a3}
`;

function guardianLoginPage() {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>加护方登录</title>${PWA_HEAD}<style>${GUARDIAN_CSS}</style></head><body>
<div class="wrap login-wrap"><div class="card">
<div class="badge">加护方</div>
<h1>登录</h1>
<p class="muted small">输入启动时终端打印的 GUARDIAN_KEY。<br>登录后 30 天内免登录。</p>
<form id="f">
<label class="field"><span>密钥</span><input id="key" type="password" autocomplete="off" autofocus></label>
<button class="btn" type="submit">登录</button>
</form>
<div id="msg" class="msg"></div>
</div></div>
<script>
var f=document.getElementById('f'),k=document.getElementById('key'),m=document.getElementById('msg');
f.onsubmit=async function(e){
  e.preventDefault(); m.textContent='验证中…'; m.className='msg';
  var r=await fetch('/api/guardian/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:k.value})});
  var j=await r.json().catch(function(){return {ok:false};});
  if(j.ok) location.href='/guardian';
  else { m.textContent='密钥无效'; m.className='msg err'; k.select(); }
};
if('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(function(){});
</script></body></html>`;
}

function guardianPage() {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>加护方 App</title>${PWA_HEAD}<style>${GUARDIAN_CSS}</style></head><body>
<div class="wrap"><div class="card">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
<div><div class="badge" style="margin-bottom:0">加护方 App</div></div>
<button class="btn ghost sm" id="logout">退出</button></div>

<div id="storage-status" class="storage-status warn" style="display:none"></div>

<div class="install-hint" id="install-hint" style="display:none;margin-bottom:16px;padding:12px;border-radius:12px;background:#1a2540;border:1px solid #4f8cff33">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px">
    <div>
      <div style="font-weight:600;font-size:14px">安装到桌面</div>
      <div class="muted small">点图标直接打开，无需浏览器</div>
    </div>
    <button class="btn sm" id="install-btn">安装</button>
  </div>
</div>

<div class="tabs">
<button data-tab="issue" class="active">签发</button>
<button data-tab="grants">授权</button>
<button data-tab="sessions">会话</button>
<button data-tab="audit">审计</button>
</div>

<div class="panel active" id="panel-issue">
  <label class="field"><span>目标页面</span><select id="page"></select></label>

  <div id="page-empty" class="empty" style="display:none">
    public/ 目录下暂无 HTML 文件<br>
    <span class="small">把网页放到 public/ 目录，5 秒内会自动出现在下拉列表</span>
  </div>

  <div id="page-config-box" style="display:none">
    <div class="config-section">
      <div class="config-head">
        <span class="config-head-title">加护此页面</span>
        <label class="switch"><input type="checkbox" id="page-protected"><span class="switch-slider"></span></label>
      </div>
      <div class="page-fields">
        <label>标题<input id="cfg-title"></label>
        <label>短码<input id="cfg-shortCode"></label>
        <label class="full">副标题<input id="cfg-subtitle"></label>
        <label>背景图路径<input id="cfg-backgroundImage"></label>
        <label>分组（留空=独立，相同值=同组共享密码）<input id="cfg-group"></label>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-top:10px">
        <div class="msg small" id="cfg-msg"></div>
        <button class="btn ghost sm" id="cfg-save">保存配置</button>
      </div>
    </div>

    <div id="issue-form">
      <label class="field"><span>模板</span><select id="tpl">
        <option value="standard">标准 · 8位数字 · 5分钟窗口 · 30分钟会话</option>
        <option value="strict">严格 · 8位字母数字 · 3分钟窗口 · 15分钟会话</option>
        <option value="loose">宽松 · 6位数字 · 10分钟窗口 · 60分钟会话 · 3次</option>
        <option value="phrase">短语 · 3词 · 30分钟窗口 · 30分钟会话</option>
        <option value="custom">自定义 …</option>
      </select></label>

      <div id="custom-box" style="display:none">
        <div class="field-row">
          <label class="field"><span>字符集</span><select id="c-charset">
            <option value="digits">纯数字</option><option value="alnum">字母+数字</option><option value="words">英文短词</option>
          </select></label>
          <label class="field"><span>长度（数字/字母位或词数）</span><input id="c-length" type="number" min="2" max="32" value="8"></label>
        </div>
        <div class="field-row">
          <label class="field"><span>使用窗口（秒）</span><input id="c-window" type="number" min="30" max="86400" value="300"></label>
          <label class="field"><span>分组显示</span><select id="c-format">
            <option value="plain">不分组</option><option value="grouped">每4位加-</option>
          </select></label>
        </div>
      </div>

      <div class="override-box">
        <div class="small">以下两项会覆盖模板默认值，可自由调整</div>
        <div class="override-fields">
          <label>会话时长（秒）<input id="ov-ttl" type="number" min="60" max="604800" value="1800"></label>
          <label>次数上限<input id="ov-uses" type="number" min="1" max="1000" value="1"></label>
        </div>
        <div class="hint">会话时长：解锁后网页保持开放多久（默认 1800 秒 = 30 分钟）<br>次数上限：同一个密码最多可以被使用几次（默认 1 次）</div>
      </div>

      <label class="field"><span>备注（可选，用于名单/追溯）</span>
      <input id="label" placeholder="例如：给小明的" maxlength="100"></label>
      <button class="btn" id="gen">生成密码</button>
      <div id="out" class="out" hidden>
        <div class="muted small">密码（仅在有效期内可使用，次数按设置）</div>
        <div class="bigcode" id="bigcode"></div>
        <div class="row"><span class="muted">使用窗口剩余</span><b id="win">--</b></div>
        <div class="row"><span class="muted">会话时长</span><b id="ttl">--</b></div>
        <div class="row"><span class="muted">次数上限</span><b id="uses">--</b></div>
        <div class="muted small" style="margin-top:12px">请将密码口述或发送给使用者。</div>
      </div>
      <div id="issue-msg" class="msg"></div>
    </div>

    <div id="issue-warn" class="msg small" style="display:none;text-align:center;padding:16px;color:var(--muted)">
      该页面未开启加护，打开上方开关后才能签发密码
    </div>
  </div>
</div>

<div class="panel" id="panel-grants">
<div style="display:flex;justify-content:space-between;align-items:center">
<span class="muted small">最近 100 条签发记录</span>
<button class="btn ghost sm" id="reload-grants">刷新</button></div>
<div id="grants-list" class="list"><div class="empty">加载中…</div></div>
</div>

<div class="panel" id="panel-sessions">
<div style="display:flex;justify-content:space-between;align-items:center">
<span class="muted small">当前活跃的网页会话</span>
<button class="btn ghost sm" id="reload-sessions">刷新</button></div>
<div id="sessions-list" class="list"><div class="empty">加载中…</div></div>
</div>

<div class="panel" id="panel-audit">
<div style="display:flex;justify-content:space-between;align-items:center">
<span class="muted small">最近 200 条事件</span>
<button class="btn ghost sm" id="reload-audit">刷新</button></div>
<div id="audit-list" class="list"><div class="empty">加载中…</div></div>
</div>

</div></div>
<script>${GUARDIAN_SCRIPT}</script>
</body></html>`;
}

const GUARDIAN_SCRIPT = `
var q = function(s){ return document.querySelector(s); };
var qa = function(s){ return Array.prototype.slice.call(document.querySelectorAll(s)); };
var allPages = [];
var winTimer = null;
var grantsCache = {};
try { grantsCache = JSON.parse(localStorage.getItem('_glc') || '{}'); } catch(e) { grantsCache = {}; }

function saveGrantsCache() {
  try { localStorage.setItem('_glc', JSON.stringify(grantsCache)); } catch(e) {}
}
function cleanExpiredGrants() {
  var now = Date.now(), ch = false;
  for (var k in grantsCache) {
    if (grantsCache[k].winExp <= now) { delete grantsCache[k]; ch = true; }
  }
  if (ch) saveGrantsCache();
}
var TPL_DEF = {
  standard: { sessionTtlSec: 1800, maxUses: 1 },
  strict:   { sessionTtlSec: 900,  maxUses: 1 },
  loose:    { sessionTtlSec: 3600, maxUses: 3 },
  phrase:   { sessionTtlSec: 1800, maxUses: 1 },
  custom:   { sessionTtlSec: 1800, maxUses: 1 }
};
var deferredPrompt = null;
window.addEventListener('beforeinstallprompt', function(e){
  e.preventDefault(); deferredPrompt = e;
  var h = q('#install-hint'); if (h) h.style.display = 'block';
});
var ib = q('#install-btn');
if (ib) ib.onclick = async function(){
  if (!deferredPrompt) return;
  deferredPrompt.prompt();
  var c = await deferredPrompt.userChoice;
  deferredPrompt = null;
  if (c.outcome === 'accepted') q('#install-hint').style.display = 'none';
};
window.addEventListener('appinstalled', function(){
  var h = q('#install-hint'); if (h) h.style.display = 'none';
});
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(function(){});

function fmt(ts){ return new Date(ts).toLocaleString('zh-CN',{hour12:false}); }
function fmtSec(n){
  if (n <= 0) return '已过期';
  var d = Math.floor(n/86400), h = Math.floor(n%86400/3600), m = Math.floor(n%3600/60), s = Math.floor(n%60);
  if (d) return d+'天'+h+'小时';
  if (h) return h+'小时'+m+'分';
  if (m) return m+'分'+s+'秒';
  return s+'秒';
}
function escH(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }

async function api(p, o) {
  var r = await fetch(p, Object.assign({}, o, { headers: Object.assign({'Content-Type':'application/json'}, (o && o.headers) || {}) }));
  var j = await r.json().catch(function(){ return { ok:false, error:'网络错误' }; });
  if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
  return j;
}

async function loadStorageStatus(){
  try {
    var j = await api('/api/guardian/storage-status');
    var el = q('#storage-status');
    if (j.persistent) { el.className = 'storage-status ok'; el.textContent = '配置持久化已启用（Upstash Redis），重启后开关保留'; }
    else { el.className = 'storage-status warn'; el.textContent = '未配置外部存储，本地使用没问题；部署到云端时建议配置 Upstash'; }
    el.style.display = 'block';
  } catch(e) {}
}

var loaders = { issue: loadPageSelector, grants: loadGrants, sessions: loadSessions, audit: loadAudit };
qa('.tabs button').forEach(function(b){
  b.onclick = function(){
    qa('.tabs button').forEach(function(x){ x.classList.remove('active'); });
    qa('.panel').forEach(function(x){ x.classList.remove('active'); });
    b.classList.add('active');
    q('#panel-' + b.dataset.tab).classList.add('active');
    var fn = loaders[b.dataset.tab]; if (fn) fn();
  };
});

function optionText(c){ return c.title + ' (' + c.file + ') · ' + (c.protected ? '已加护' : '未加护'); }

function updatePasswordDisplay(fileKey){
  var out = q('#out');
  if (!out) return;
  if (winTimer) { clearInterval(winTimer); winTimer = null; }
  cleanExpiredGrants();
  var g = grantsCache[fileKey];
  if (!g) { out.hidden = true; return; }
  out.hidden = false;
  q('#bigcode').textContent = g.code;
  q('#ttl').textContent = fmtSec(g.sessionTtlSec);
  q('#uses').textContent = g.maxUses + ' 次';
  var tick = function(){
    var l = g.winExp - Date.now();
    if (l <= 0) {
      q('#win').textContent = '已过期';
      clearInterval(winTimer); winTimer = null;
      delete grantsCache[fileKey]; saveGrantsCache(); out.hidden = true;
    } else {
      q('#win').textContent = fmtSec(Math.ceil(l / 1000));
    }
  };
  tick();
  winTimer = setInterval(tick, 1000);
}

async function loadPageSelector(){
  try {
    var j = await api('/api/guardian/pages');
    allPages = j.pages;
    var sel = q('#page'), cur = sel.value;
    if (!allPages.length) {
      q('#page-empty').style.display = 'block';
      q('#page-config-box').style.display = 'none';
      sel.innerHTML = ''; return;
    }
    q('#page-empty').style.display = 'none';
    sel.innerHTML = allPages.map(function(p){
      return '<option value="' + escH(p.file) + '">' + escH(optionText(p)) + '</option>';
    }).join('');
    if (cur && allPages.some(function(p){ return p.file === cur; })) sel.value = cur;
    renderPageConfig(sel.value);
  } catch(e) { console.error(e); }
}

function renderPageConfig(fileKey){
  if (!fileKey) { q('#page-config-box').style.display = 'none'; return; }
  var c = allPages.find(function(p){ return p.file === fileKey; });
  if (!c) { q('#page-config-box').style.display = 'none'; return; }
  q('#page-config-box').style.display = 'block';
  q('#cfg-title').value = c.title || '';
  q('#cfg-shortCode').value = c.shortCode || '';
  q('#cfg-subtitle').value = c.subtitle || '';
  q('#cfg-backgroundImage').value = c.backgroundImage || '';
  q('#cfg-group').value = c.group || '';
  q('#page-protected').checked = !!c.protected;
  q('#cfg-msg').textContent = '';
  q('#cfg-msg').className = 'msg small';
  if (c.protected) {
    q('#issue-form').style.display = 'block';
    q('#issue-warn').style.display = 'none';
    applyTemplateDefaults(q('#tpl').value);
  } else {
    q('#issue-form').style.display = 'none';
    q('#issue-warn').style.display = 'block';
  }
  updatePasswordDisplay(fileKey);
}

function applyTemplateDefaults(v){
  var d = TPL_DEF[v] || TPL_DEF.standard;
  q('#ov-ttl').value = d.sessionTtlSec;
  q('#ov-uses').value = d.maxUses;
}

q('#page').onchange = function(){ renderPageConfig(q('#page').value); };

q('#page-protected').onchange = async function(){
  var file = q('#page').value, on = q('#page-protected').checked;
  try {
    await api('/api/guardian/pages/toggle', { method:'POST', body: JSON.stringify({ file:file, protected:on }) });
    var c = allPages.find(function(p){ return p.file === file; });
    if (c) c.protected = on;
    var opt = Array.prototype.slice.call(q('#page').options).find(function(o){ return o.value === file; });
    if (opt && c) opt.textContent = optionText(c);
    q('#issue-form').style.display = on ? 'block' : 'none';
    q('#issue-warn').style.display = on ? 'none' : 'block';
    if (on) applyTemplateDefaults(q('#tpl').value);
  } catch(e) {
    alert(e.message);
    q('#page-protected').checked = !on;
  }
};

q('#cfg-save').onclick = async function(){
  var file = q('#page').value;
  if (!file) return;
  q('#cfg-msg').textContent = '保存中…'; q('#cfg-msg').className = 'msg small';
  try {
    await api('/api/guardian/pages/config', {
      method:'POST',
      body: JSON.stringify({
        file: file,
        title: q('#cfg-title').value,
        shortCode: q('#cfg-shortCode').value,
        subtitle: q('#cfg-subtitle').value,
        backgroundImage: q('#cfg-backgroundImage').value,
        group: q('#cfg-group').value
      })
    });
    var c = allPages.find(function(p){ return p.file === file; });
    if (c) {
      c.title = q('#cfg-title').value; c.subtitle = q('#cfg-subtitle').value;
      c.shortCode = q('#cfg-shortCode').value; c.backgroundImage = q('#cfg-backgroundImage').value;
      c.group = q('#cfg-group').value;
      var opt = Array.prototype.slice.call(q('#page').options).find(function(o){ return o.value === file; });
      if (opt) opt.textContent = optionText(c);
    }
    q('#cfg-msg').textContent = '已保存'; q('#cfg-msg').className = 'msg small ok';
  } catch(e) {
    q('#cfg-msg').textContent = e.message; q('#cfg-msg').className = 'msg small err';
  }
};

var tplSel = q('#tpl'), customBox = q('#custom-box');
if (tplSel) tplSel.onchange = function(){
  customBox.style.display = tplSel.value === 'custom' ? 'block' : 'none';
  applyTemplateDefaults(tplSel.value);
};

var genBtn = q('#gen');
if (genBtn) genBtn.onclick = async function(){
  var btn = q('#gen'), msg = q('#issue-msg'), out = q('#out');
  msg.textContent = ''; msg.className = 'msg'; out.hidden = true; btn.disabled = true;
  try {
    var body = {
      template: tplSel.value,
      label: q('#label').value,
      page: q('#page').value,
      override: {
        sessionTtlSec: Number(q('#ov-ttl').value),
        maxUses: Number(q('#ov-uses').value)
      }
    };
    if (tplSel.value === 'custom') {
      body.customPolicy = {
        charset: q('#c-charset').value,
        length: Number(q('#c-length').value),
        format: q('#c-format').value,
        useWindowSec: Number(q('#c-window').value)
      };
    }
    var j = await api('/api/guardian/grants', { method:'POST', body: JSON.stringify(body) });
    grantsCache[body.page] = {
      code: j.code, winExp: j.expiresAt,
      sessionTtlSec: j.policy.sessionTtlSec, maxUses: j.policy.maxUses
    };
    saveGrantsCache();
    updatePasswordDisplay(body.page);
  } catch(e) { msg.textContent = e.message; msg.className = 'msg err'; }
  finally { btn.disabled = false; }
};

function statusBadge(s){
  if (s === 'active') return '<span class="badge ok">有效</span>';
  if (s === 'used_up') return '<span class="badge">已用完</span>';
  if (s === 'expired') return '<span class="badge warn">已过期</span>';
  if (s === 'revoked') return '<span class="badge err">已撤销</span>';
  return '';
}

async function loadGrants(){
  var el = q('#grants-list');
  try {
    var j = await api('/api/guardian/grants');
    if (!j.grants.length) { el.innerHTML = '<div class="empty">暂无签发记录</div>'; return; }
    el.innerHTML = j.grants.map(function(g){
      return '<div class="item"><div class="item-head">'
        + '<span class="item-title">' + escH(g.label || '无备注') + '</span>' + statusBadge(g.status) + '</div>'
        + '<div class="item-sub">页面：' + escH(g.fileKey) + ' · 模板：' + escH(g.template)
        + ' · 使用 ' + g.usedCount + '/' + g.maxUses + ' · 会话 ' + fmtSec(g.sessionTtlSec)
        + ' · 签发 ' + fmt(g.createdAt) + ' · 窗口至 ' + fmt(g.expiresAt) + '</div>'
        + (g.status === 'active' ? '<div class="item-actions"><button class="btn danger sm" data-revoke="' + g.grantId + '">撤销</button></div>' : '')
        + '</div>';
    }).join('');
    qa('[data-revoke]').forEach(function(btn){
      btn.onclick = async function(){
        if (!confirm('确认撤销该授权？')) return;
        try { await api('/api/guardian/grants/' + btn.dataset.revoke + '/revoke', { method:'POST' }); loadGrants(); }
        catch(e) { alert(e.message); }
      };
    });
  } catch(e) { el.innerHTML = '<div class="empty">加载失败：' + escH(e.message) + '</div>'; }
}
q('#reload-grants').onclick = loadGrants;

async function loadSessions(){
  var el = q('#sessions-list');
  try {
    var j = await api('/api/guardian/sessions');
    if (!j.sessions.length) { el.innerHTML = '<div class="empty">暂无活跃会话</div>'; return; }
    el.innerHTML = j.sessions.map(function(s){
      var remain = s.exp - Date.now();
      return '<div class="item"><div class="item-head">'
        + '<span class="item-title">' + escH(s.label || '无备注') + '</span>'
        + '<span class="badge ok">活跃 · 剩余 ' + fmtSec(Math.ceil(remain/1000)) + '</span></div>'
        + '<div class="item-sub">页面：' + escH(s.fileKey) + ' · 到期 ' + fmt(s.exp) + '</div>'
        + '<div class="item-actions">'
        + '<button class="btn ghost sm" data-extend="' + s.token + '" data-sec="300">+5分</button>'
        + '<button class="btn ghost sm" data-extend="' + s.token + '" data-sec="900">+15分</button>'
        + '<button class="btn ghost sm" data-extend="' + s.token + '" data-sec="1800">+30分</button>'
        + '<button class="btn danger sm" data-kick="' + s.token + '">踢下线</button>'
        + '</div></div>';
    }).join('');
    qa('[data-extend]').forEach(function(btn){
      btn.onclick = async function(){
        try { await api('/api/guardian/sessions/' + btn.dataset.extend + '/extend', { method:'POST', body: JSON.stringify({ seconds: Number(btn.dataset.sec) }) }); loadSessions(); }
        catch(e) { alert(e.message); }
      };
    });
    qa('[data-kick]').forEach(function(btn){
      btn.onclick = async function(){
        if (!confirm('确认踢下线？用户下次心跳将立即被弹回锁屏。')) return;
        try { await api('/api/guardian/sessions/' + btn.dataset.kick + '/kick', { method:'POST' }); loadSessions(); }
        catch(e) { alert(e.message); }
      };
    });
  } catch(e) { el.innerHTML = '<div class="empty">加载失败：' + escH(e.message) + '</div>'; }
}
q('#reload-sessions').onclick = loadSessions;

var TYPE_LABEL = {
  grant_created:['签发','ok'], grant_revoked:['撤销','err'],
  redeem_success:['核销成功','ok'], redeem_fail:['核销失败','err'],
  session_extended:['延长','warn'], session_kicked:['踢下线','err'],
  guardian_login:['登录',''], guardian_logout:['登出',''],
  page_toggle:['页面开关','warn'], page_config:['页面配置',''],
  page_discovered:['发现新页面','']
};
async function loadAudit(){
  var el = q('#audit-list');
  try {
    var j = await api('/api/guardian/audit?limit=200');
    if (!j.events.length) { el.innerHTML = '<div class="empty">暂无事件</div>'; return; }
    el.innerHTML = j.events.map(function(e){
      var t = TYPE_LABEL[e.type] || ['事件',''];
      var cls = t[1] ? 'badge ' + t[1] : 'badge';
      return '<div class="item"><div class="item-head">'
        + '<span class="item-title">' + t[0] + ' · ' + escH(e.detail) + '</span>'
        + '<span class="' + cls + '">' + fmt(e.ts) + '</span></div></div>';
    }).join('');
  } catch(e) { el.innerHTML = '<div class="empty">加载失败：' + escH(e.message) + '</div>'; }
}
q('#reload-audit').onclick = loadAudit;

q('#logout').onclick = async function(){
  await fetch('/api/guardian/logout', { method:'POST' });
  location.href = '/guardian/login';
};

loadStorageStatus();
loadPageSelector();
`;

function resolvePublicPath(urlPath) {
  let rel;
  try { rel = decodeURIComponent(urlPath); } catch (e) { rel = urlPath; }
  if (rel === '/' || rel === '') rel = '/index.html';
  const n = path.normalize(rel).replace(/^(\.\.[\/\\])+/, '');
  const fp = path.join(DIR_PUB, n);
  if (!fp.startsWith(DIR_PUB + path.sep) && fp !== DIR_PUB) return null;
  return fp;
}

function serveStatic(req, res, urlPath) {
  const fp = resolvePublicPath(urlPath);
  if (!fp) return reply(res, 403, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Forbidden');
  const ext = path.extname(fp).toLowerCase();
  const mt = MIME[ext] || 'application/octet-stream';
  const cc = ext === '.html' ? 'no-store' : 'public, max-age=3600';
  rfile(res, fp, mt, cc);
}

function serveHtmlWithWatchdog(req, res, urlPath) {
  const fp = resolvePublicPath(urlPath);
  if (!fp) return reply(res, 403, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Forbidden');
  fs.readFile(fp, 'utf8', function (err, html) {
    if (err) return reply(res, 404, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Not Found');
    const out = hbInject(html);
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Length': Buffer.byteLength(out),
    });
    res.end(out);
  });
}

function serveHtmlOrLock(req, res, urlPath) {
  let dec;
  try { dec = decodeURIComponent(urlPath); } catch (e) { dec = urlPath; }
  const fileKey = dec.replace(/^\//, '');
  const cfg = cfgStore.pages[fileKey];
  if (!cfg || !cfg.protected) return serveStatic(req, res, urlPath);
  const s = curSess(req);
  if (s && s.siteId === sidOf(cfg)) return serveHtmlWithWatchdog(req, res, urlPath);
  return rhtml(res, 200, lockPage(fileKey, cfg));
}

function sendManifest(res) {
  const manifest = {
    name: '加护方', short_name: '加护', description: '签发一次性访问密码',
    start_url: '/guardian', scope: '/', display: 'standalone',
    orientation: 'portrait', background_color: '#0f1115', theme_color: '#4f8cff',
    lang: 'zh-CN',
    icons: [
      { src: '/icon.svg', sizes: '192x192', type: 'image/svg+xml', purpose: 'any' },
      { src: '/icon.svg', sizes: '512x512', type: 'image/svg+xml', purpose: 'any' },
      { src: '/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'maskable' },
    ],
  };
  reply(res, 200, {
    'Content-Type': 'application/manifest+json; charset=utf-8',
    'Cache-Control': 'public, max-age=3600',
  }, JSON.stringify(manifest));
}

function sendSW(res) {
  const sw = `
self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {});
`;
  reply(res, 200, {
    'Content-Type': 'application/javascript; charset=utf-8',
    'Cache-Control': 'no-cache', 'Service-Worker-Allowed': '/',
  }, sw);
}

function sendIcon(res) {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <rect width="512" height="512" rx="112" fill="#0f1115"/>
  <path d="M256 80 L400 136 V264 C400 352 336 424 256 444 C176 424 112 352 112 264 V136 Z" fill="none" stroke="#4f8cff" stroke-width="26" stroke-linejoin="round"/>
  <rect x="208" y="260" width="96" height="76" rx="14" fill="#4f8cff"/>
  <path d="M228 260 V232 A28 28 0 0 1 284 232 V260" fill="none" stroke="#4f8cff" stroke-width="18" stroke-linecap="round"/>
  <circle cx="256" cy="298" r="7" fill="#0f1115"/>
</svg>`;
  reply(res, 200, {
    'Content-Type': 'image/svg+xml; charset=utf-8',
    'Cache-Control': 'public, max-age=86400',
  }, svg);
}

const server = http.createServer(async function (req, res) {
  const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
  let reqPath = url.pathname;
  const method = req.method;
  const ip = req.socket.remoteAddress || 'unknown';

  try {
    if (method === 'GET' && reqPath === '/manifest.json') return sendManifest(res);
    if (method === 'GET' && reqPath === '/sw.js') return sendSW(res);
    if (method === 'GET' && reqPath === '/icon.svg') return sendIcon(res);

    if (method === 'GET' && reqPath === '/api/session/check') {
      const s = curSess(req);
      if (!s) return rjson(res, 401, { ok: false });
      return rjson(res, 200, { ok: true, exp: s.exp, ttlSec: s.ttlSec });
    }

    if (method === 'GET' && reqPath === '/guardian/login') {
      if (curGuard(req)) return reply(res, 302, { Location: '/guardian' }, '');
      return rhtml(res, 200, guardianLoginPage());
    }

    if (method === 'POST' && reqPath === '/api/guardian/login') {
      let d;
      try { d = await jbody(req); } catch (e) { return rjson(res, 400, { ok: false, error: e.message }); }
      if (String(d.key || '') !== GKEY) {
        auditPush('guardian_login', '登录失败', { ip });
        return rjson(res, 401, { ok: false, error: '密钥无效' });
      }
      const tk = crypto.randomBytes(24).toString('hex');
      gsess.set(tk, { exp: Date.now() + GS_TTL });
      auditPush('guardian_login', '登录成功', { ip });
      const ck = '_gg=' + tk + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + Math.floor(GS_TTL / 1000);
      return rjson(res, 200, { ok: true }, { 'Set-Cookie': ck });
    }

    if (method === 'POST' && reqPath === '/api/guardian/logout') {
      const g = curGuard(req);
      if (g) { gsess.delete(g.token); auditPush('guardian_logout', '已登出', {}); }
      return rjson(res, 200, { ok: true }, { 'Set-Cookie': '_gg=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
    }

    if (method === 'GET' && reqPath === '/guardian') {
      if (!curGuard(req)) return reply(res, 302, { Location: '/guardian/login' }, '');
      return rhtml(res, 200, guardianPage());
    }

    if (reqPath.startsWith('/api/guardian/')) {
      if (!curGuard(req)) return rjson(res, 401, { ok: false, error: '未登录' });
    }

    if (method === 'GET' && reqPath === '/api/guardian/storage-status') {
      return rjson(res, 200, { ok: true, persistent: R_ON });
    }

    if (method === 'GET' && reqPath === '/api/guardian/pages') {
      const list = Object.entries(cfgStore.pages)
        .filter(function (p) { return fs.existsSync(path.join(DIR_PUB, p[0])); })
        .sort(function (a, b) { return a[0].localeCompare(b[0]); })
        .map(function (p) {
          const file = p[0], c = p[1];
          return {
            file: file, protected: !!c.protected,
            title: c.title || file, subtitle: c.subtitle || '',
            shortCode: c.shortCode || '', group: c.group || '',
            backgroundImage: c.backgroundImage || '',
          };
        });
      return rjson(res, 200, { ok: true, pages: list });
    }

    if (method === 'POST' && reqPath === '/api/guardian/pages/toggle') {
      let d;
      try { d = await jbody(req); } catch (e) { return rjson(res, 400, { ok: false, error: e.message }); }
      const file = String(d.file || '');
      const c = cfgStore.pages[file];
      if (!c) return rjson(res, 404, { ok: false, error: '页面不存在' });
      c.protected = !!d.protected;
      await saveConf();
      auditPush('page_toggle', (c.protected ? '开启加护 → ' : '关闭加护 → ') + file, { file: file });
      return rjson(res, 200, { ok: true });
    }

    if (method === 'POST' && reqPath === '/api/guardian/pages/config') {
      let d;
      try { d = await jbody(req); } catch (e) { return rjson(res, 400, { ok: false, error: e.message }); }
      const file = String(d.file || '');
      const c = cfgStore.pages[file];
      if (!c) return rjson(res, 404, { ok: false, error: '页面不存在' });
      if (typeof d.title === 'string') c.title = d.title.slice(0, 100);
      if (typeof d.subtitle === 'string') c.subtitle = d.subtitle.slice(0, 200);
      if (typeof d.shortCode === 'string') c.shortCode = d.shortCode.slice(0, 8).toUpperCase();
      if (typeof d.backgroundImage === 'string') c.backgroundImage = d.backgroundImage.slice(0, 300);
      if (typeof d.group === 'string') c.group = d.group.slice(0, 50);
      await saveConf();
      auditPush('page_config', '更新页面配置 → ' + file, { file: file });
      return rjson(res, 200, { ok: true });
    }

    if (method === 'POST' && reqPath === '/api/guardian/grants') {
      let d;
      try { d = await jbody(req); } catch (e) { return rjson(res, 400, { ok: false, error: e.message }); }
      let created;
      try {
        created = makeGrant({
          templateName: d.template, customPolicy: d.customPolicy,
          label: d.label, fileKey: d.page, override: d.override,
        });
      } catch (e) { return rjson(res, 400, { ok: false, error: e.message }); }
      const g = created.grant;
      return rjson(res, 200, {
        ok: true, grantId: g.grantId, code: created.code, expiresAt: g.expiresAt,
        policy: {
          template: g.policy.template, useWindowSec: g.policy.useWindowSec,
          maxUses: g.policy.maxUses, sessionTtlSec: g.policy.sessionTtlSec,
          label: g.policy.label,
        },
      });
    }

    if (method === 'GET' && reqPath === '/api/guardian/grants') {
      const list = Array.from(gstore.values())
        .sort(function (a, b) { return b.createdAt - a.createdAt; })
        .slice(0, 100)
        .map(function (g) {
          return {
            grantId: g.grantId, fileKey: g.fileKey, template: g.policy.template,
            label: g.policy.label, createdAt: g.createdAt, expiresAt: g.expiresAt,
            usedCount: g.usedCount, maxUses: g.policy.maxUses,
            sessionTtlSec: g.policy.sessionTtlSec, status: gstate(g),
          };
        });
      return rjson(res, 200, { ok: true, grants: list });
    }

    {
      const m = reqPath.match(/^\/api\/guardian\/grants\/([^/]+)\/revoke$/);
      if (method === 'POST' && m) {
        const r = dropGrant(m[1]);
        if (!r.ok) return rjson(res, 400, r);
        return rjson(res, 200, { ok: true });
      }
    }

    if (method === 'GET' && reqPath === '/api/guardian/sessions') {
      const now = Date.now();
      const list = Array.from(sess.values())
        .filter(function (s) { return s.exp > now; })
        .sort(function (a, b) { return b.createdAt - a.createdAt; })
        .map(function (s) {
          return { token: s.token, grantId: s.grantId, fileKey: s.fileKey, label: s.label, createdAt: s.createdAt, exp: s.exp };
        });
      return rjson(res, 200, { ok: true, sessions: list });
    }

    {
      const m = reqPath.match(/^\/api\/guardian\/sessions\/([^/]+)\/extend$/);
      if (method === 'POST' && m) {
        let d;
        try { d = await jbody(req); } catch (e) { return rjson(res, 400, { ok: false, error: e.message }); }
        const r = extendSess(m[1], Number(d.seconds));
        if (!r.ok) return rjson(res, 400, r);
        return rjson(res, 200, { ok: true, exp: r.session.exp });
      }
    }

    {
      const m = reqPath.match(/^\/api\/guardian\/sessions\/([^/]+)\/kick$/);
      if (method === 'POST' && m) {
        const r = killSess(m[1]);
        if (!r.ok) return rjson(res, 400, r);
        return rjson(res, 200, { ok: true });
      }
    }

    if (method === 'GET' && reqPath === '/api/guardian/audit') {
      const limit = Math.min(500, Math.max(1, Number(url.searchParams.get('limit')) || 100));
      return rjson(res, 200, { ok: true, events: audit.slice(0, limit) });
    }

    if (method === 'POST' && reqPath === '/api/redeem') {
      if (!rateOk(ip)) {
        auditPush('redeem_fail', '限速拦截', { ip });
        return rjson(res, 429, { ok: false, error: '尝试过于频繁，请稍后再试' });
      }
      let d;
      try { d = await jbody(req); } catch (e) { return rjson(res, 400, { ok: false, error: e.message }); }
      const fileKey = String(d.page || '');
      const r = doRedeem(fileKey, d.code);
      if (!r.ok) {
        rateFail(ip);
        auditPush('redeem_fail', '密码核销失败（' + r.reason + '）→ ' + fileKey, { reason: r.reason, fileKey: fileKey, ip });
        return rjson(res, 401, { ok: false, error: '密码无效或已过期' });
      }
      const maxAge = Math.max(0, Math.floor((r.session.exp - Date.now()) / 1000));
      const ck = '_gs=' + r.session.token + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + maxAge;
      return rjson(res, 200, { ok: true }, { 'Set-Cookie': ck });
    }

    if (method === 'POST' && reqPath === '/api/logout') {
      const s = curSess(req);
      if (s) sess.delete(s.token);
      return rjson(res, 200, { ok: true }, { 'Set-Cookie': '_gs=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
    }

    if (method === 'GET' && reqPath === '/api/health') return rjson(res, 200, { ok: true });

    if (method === 'GET' && (reqPath === '/' || /\.html?$/i.test(reqPath))) {
      if (reqPath === '/') reqPath = '/index.html';
      return serveHtmlOrLock(req, res, reqPath);
    }

    if (method === 'GET' || method === 'HEAD') return serveStatic(req, res, reqPath);

    return reply(res, 404, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Not Found');
  } catch (e) {
    console.error('[error]', e);
    return reply(res, 500, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Server Error');
  }
});

async function main() {
  await initConf();

  setInterval(async function () {
    if (findPages(null)) await saveConf();
  }, SCAN_MS);

  server.listen(PORT, function () {
    console.log('');
    console.log('  guardian lock running');
    console.log('  ----------------------');
    console.log('  admin:  http://localhost:' + PORT + '/guardian');
    console.log('  pages:  public/  (scan every ' + (SCAN_MS / 1000) + 's)');
    console.log('  heartbeat: ' + (HB_MS / 1000) + 's');
    console.log('  storage: ' + (R_ON ? 'upstash redis' : 'local file'));
    console.log('');
    console.log('  GUARDIAN_KEY: ' + GKEY);
    console.log('');
    const tot = Object.keys(cfgStore.pages).length;
    const lk = Object.values(cfgStore.pages).filter(function (p) { return p.protected; }).length;
    console.log('  pages found: ' + tot + ' (' + lk + ' locked)');
    console.log('');
  });
}

main().catch(function (e) {
  console.error('[fatal]', e);
  process.exit(1);
});