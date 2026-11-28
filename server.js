'use strict';
/* ============================================================
   加护锁 · 通用模板版 (支持密码状态浏览器持久缓存)
   ============================================================ */

const http = require('http');
const fs = require('fs');
const pathMod = require('path');
const crypto = require('crypto');

/* ========== 常量 ========== */
const PORT = Number(process.env.PORT) || 3000;
const K_VERIFY = process.env.K_VERIFY || crypto.randomBytes(32).toString('hex');
const GUARDIAN_KEY = process.env.GUARDIAN_KEY || crypto.randomBytes(6).toString('hex');
const K_VERIFY_VERSION = 1;
const GUARDIAN_SESSION_TTL_MS = 30 * 24 * 3600 * 1000;
const MAX_AUDIT = 1000;
const MAX_SESSION_LIFETIME_MS = 24 * 3600 * 1000;
const MAX_EXTEND_PER_CALL_SEC = 3600;
const RATE_MAX_FAILS = 3;
const RATE_WINDOW_MS = 60 * 1000;
const WATCHDOG_INTERVAL_MS = 8000;
const HOT_SCAN_INTERVAL_MS = 5000;

const ROOT_DIR = __dirname;
const PUBLIC_DIR = pathMod.join(ROOT_DIR, 'public');
const PROTECTED_DIR = pathMod.join(ROOT_DIR, 'protected');
const CONFIG_FILE = pathMod.join(ROOT_DIR, 'guardian-config.json');
const STORAGE_KEY = 'guardian_config';

/* ========== 外部存储（Upstash Redis） ========== */
const STORAGE_URL = process.env.UPSTASH_REDIS_REST_URL || '';
const STORAGE_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || '';
const STORAGE_ENABLED = !!(STORAGE_URL && STORAGE_TOKEN);

async function storageGet(key) {
  if (!STORAGE_ENABLED) return null;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const r = await fetch(`${STORAGE_URL}/get/${key}`, {
      headers: { 'Authorization': `Bearer ${STORAGE_TOKEN}` },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!r.ok) return null;
    const data = await r.json();
    return data.result || null;
  } catch(e) {
    console.error('[storage] get error:', e.message);
    return null;
  }
}
async function storageSet(key, value) {
  if (!STORAGE_ENABLED) return false;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const r = await fetch(`${STORAGE_URL}/set/${key}`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${STORAGE_TOKEN}`,
        'Content-Type': 'text/plain',
      },
      body: value,
      signal: controller.signal,
    });
    clearTimeout(timer);
    return r.ok;
  } catch(e) {
    console.error('[storage] set error:', e.message);
    return false;
  }
}

/* ========== 存储 ========== */
const grants = new Map();
const verifierIndex = new Map();
const sessions = new Map();
const guardianSessions = new Map();
const auditLog = [];
const failBuckets = new Map();

/* ========== MIME ========== */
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

/* ========== 配置管理 ========== */
let pageConfig = { pages: {} };

function randomShortCode(){
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = '';
  for (let i = 0; i < 4; i++) s += chars[crypto.randomInt(chars.length)];
  return s;
}
function defaultPageConfig(filePath){
  const baseName = pathMod.basename(filePath, pathMod.extname(filePath));
  const title = filePath.includes('/') || filePath.includes('\\') ? filePath : baseName;
  return {
    protected: false, title,
    subtitle: '请输入访问密码以访问此页面',
    shortCode: randomShortCode(),
    siteId: 'site_' + crypto.randomBytes(6).toString('hex'),
    group: '', backgroundImage: '/images/6.jpg',
  };
}

function walkHtml(dir, basePath){
  const results = [];
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
  catch(e) { return results; }
  for (const entry of entries) {
    if (entry.name.startsWith('.')) continue;
    if (entry.name === 'node_modules') continue;
    const fullPath = pathMod.join(dir, entry.name);
    const relPath = basePath ? basePath + '/' + entry.name : entry.name;
    if (entry.isDirectory()) {
      results.push(...walkHtml(fullPath, relPath));
    } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.html')) {
      results.push(relPath);
    }
  }
  return results;
}

function discoverPages(migrated){
  let changed = false;
  const found = walkHtml(PUBLIC_DIR, '');
  for (const f of found) {
    if (!pageConfig.pages[f]) {
      const cfg = defaultPageConfig(f);
      if (migrated && migrated.includes(f)) cfg.protected = true;
      pageConfig.pages[f] = cfg;
      changed = true;
      console.log('[discover] 新页面：' + f + '（' + (cfg.protected ? '已加护' : '未加护') + '）');
    }
  }
  return changed;
}

async function persistConfig(){
  const json = JSON.stringify(pageConfig, null, 2);
  try { fs.writeFileSync(CONFIG_FILE, json, 'utf8'); }
  catch(e){ console.error('[config] file write error:', e.message); }
  if (STORAGE_ENABLED) {
    const ok = await storageSet(STORAGE_KEY, json);
    if (ok) console.log('[config] 已同步到 Upstash Redis');
    else console.error('[config] Upstash 写入失败');
  }
}

function migrateProtectedDir(){
  const migrated = [];
  if (!fs.existsSync(PROTECTED_DIR)) return migrated;
  try {
    const files = fs.readdirSync(PROTECTED_DIR);
    for (const f of files) {
      if (!f.toLowerCase().endsWith('.html')) continue;
      const src = pathMod.join(PROTECTED_DIR, f);
      const dst = pathMod.join(PUBLIC_DIR, f);
      try {
        if (fs.statSync(src).isFile() && !fs.existsSync(dst)) {
          fs.copyFileSync(src, dst);
          migrated.push(f);
          console.log('[migrate] ' + f + ' → public/');
        }
      } catch(e){ console.error('[migrate]', f, e.message); }
    }
  } catch(e){ console.error('[migrate] error:', e.message); }
  return migrated;
}

async function loadConfigFromStorage(){
  if (STORAGE_ENABLED) {
    const redisData = await storageGet(STORAGE_KEY);
    if (redisData) {
      try {
        const parsed = JSON.parse(redisData);
        if (parsed && parsed.pages && typeof parsed.pages === 'object') {
          console.log('[config] 从 Upstash Redis 加载');
          return parsed;
        }
      } catch(e){ console.error('[config] Redis 数据损坏：', e.message); }
    }
  }
  try {
    if (fs.existsSync(CONFIG_FILE)) {
      const raw = fs.readFileSync(CONFIG_FILE, 'utf8');
      const data = JSON.parse(raw);
      if (data && data.pages) {
        console.log('[config] 从本地文件加载');
        if (STORAGE_ENABLED) {
          const ok = await storageSet(STORAGE_KEY, raw);
          if (ok) console.log('[config] 已将本地文件上传到 Upstash');
        }
        return data;
      }
    }
  } catch(e){ console.error('[config] 本地文件读取失败：', e.message); }
  return { pages: {} };
}

async function loadConfig(){
  const migrated = migrateProtectedDir();
  let loaded = false;
  try {
    const data = await loadConfigFromStorage();
    if (data && data.pages && Object.keys(data.pages).length > 0) {
      pageConfig = data;
      loaded = true;
    }
  } catch(e){ console.error('[config] 加载错误：', e.message); }
  if (!loaded) pageConfig = { pages: {} };

  const changed = discoverPages(migrated);
  if (changed || !loaded) await persistConfig();
}

function resolveSiteId(cfg){
  if (cfg.group && String(cfg.group).trim()) {
    return 'site_g_' + crypto.createHash('sha256')
      .update('group:' + String(cfg.group).trim()).digest('hex').slice(0, 12);
  }
  return cfg.siteId;
}

/* ========== 字符集与模板 ========== */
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

/* ========== 工具 ========== */
function normalizeCode(raw){ return String(raw||'').replace(/[\s\-_]/g,'').toUpperCase(); }
function hmacVerifier(siteId, normalized){
  return crypto.createHmac('sha256', K_VERIFY).update(siteId+'|'+normalized).digest('hex');
}
function generateCode(charset, length, format){
  if (charset === 'words'){
    const words=[]; for(let i=0;i<length;i++) words.push(WORDS[crypto.randomInt(WORDS.length)]);
    return words.join('-');
  }
  const pool = charset==='digits'?DIGITS:ALNUM;
  let s=''; for(let i=0;i<length;i++) s+=pool[crypto.randomInt(pool.length)];
  if (format==='grouped' && length>=4){
    const parts=[]; for(let i=0;i<s.length;i+=4) parts.push(s.slice(i,i+4));
    return parts.join('-');
  }
  return s;
}
function esc(s){
  return String(s==null?'':s)
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
    .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
function parseCookies(header){
  const out={};
  String(header||'').split(';').forEach(p=>{
    const i=p.indexOf('='); if(i>-1) out[p.slice(0,i).trim()]=decodeURIComponent(p.slice(i+1).trim());
  });
  return out;
}
function readSession(req){
  const token=parseCookies(req.headers.cookie).gl_session;
  if(!token) return null;
  const s=sessions.get(token);
  if(!s) return null;
  if(s.exp<=Date.now()){ sessions.delete(token); return null; }
  return { token, ...s };
}
function readGuardian(req){
  const token=parseCookies(req.headers.cookie).gl_guardian;
  if(!token) return null;
  const s=guardianSessions.get(token);
  if(!s || s.exp<=Date.now()){ guardianSessions.delete(token); return null; }
  return { token, ...s };
}
function logAudit(type, detail, meta){
  auditLog.unshift({ id:crypto.randomUUID(), ts:Date.now(), type:String(type),
    detail:String(detail||''), meta:meta||{} });
  if(auditLog.length>MAX_AUDIT) auditLog.length=MAX_AUDIT;
}
function rateOk(ip){
  const now=Date.now();
  let b=failBuckets.get(ip);
  if(!b || now>b.resetAt){ b={count:0,resetAt:now+RATE_WINDOW_MS}; failBuckets.set(ip,b); }
  return b.count<RATE_MAX_FAILS;
}
function rateFail(ip){
  const b=failBuckets.get(ip); if(b) b.count+=1;
}
function fmtTime(ts){ return new Date(ts).toLocaleString('zh-CN',{hour12:false}); }

/* ========== 核心逻辑 ========== */
function validateCustomPolicy(raw){
  if(!raw||typeof raw!=='object') throw new Error('自定义策略格式错误');
  const charset=raw.charset;
  if(!['digits','alnum','words'].includes(charset)) throw new Error('字符集无效');
  const length=Number(raw.length);
  if(charset==='words'){ if(!Number.isInteger(length)||length<2||length>6) throw new Error('词数需为 2-6'); }
  else { if(!Number.isInteger(length)||length<4||length>32) throw new Error('长度需为 4-32'); }
  const useWindowSec=Number(raw.useWindowSec);
  if(!Number.isFinite(useWindowSec)||useWindowSec<30||useWindowSec>86400) throw new Error('使用窗口需为 30-86400 秒');
  let format='plain';
  if(charset==='words') format='phrase';
  else if(raw.format==='grouped') format='grouped';
  return { name:'自定义', charset, length, format, useWindowSec };
}

function validateOverride(override){
  const out = {};
  if (override && override.sessionTtlSec !== undefined && override.sessionTtlSec !== null && override.sessionTtlSec !== '') {
    const v = Number(override.sessionTtlSec);
    if (!Number.isFinite(v) || v < 60 || v > 604800)
      throw new Error('会话时长需为 60-604800 秒（1 分钟 ~ 7 天）');
    out.sessionTtlSec = Math.floor(v);
  }
  if (override && override.maxUses !== undefined && override.maxUses !== null && override.maxUses !== '') {
    const v = Number(override.maxUses);
    if (!Number.isInteger(v) || v < 1 || v > 1000)
      throw new Error('次数上限需为 1-1000');
    out.maxUses = v;
  }
  return out;
}

function createGrant({ templateName, customPolicy, label, fileKey, override }){
  const cfg = pageConfig.pages[fileKey];
  if(!cfg) throw new Error('目标页面不存在');
  if(!cfg.protected) throw new Error('该页面尚未开启加护');
  const siteId = resolveSiteId(cfg);

  let tpl;
  if(templateName==='custom') tpl=validateCustomPolicy(customPolicy);
  else { tpl=TEMPLATES[templateName]; if(!tpl) throw new Error('模板无效'); }

  const ov = validateOverride(override);
  const finalTpl = {
    ...tpl,
    sessionTtlSec: ov.sessionTtlSec !== undefined ? ov.sessionTtlSec : tpl.sessionTtlSec,
    maxUses: ov.maxUses !== undefined ? ov.maxUses : tpl.maxUses,
  };

  const code = generateCode(finalTpl.charset, finalTpl.length, finalTpl.format);
  const normalized = normalizeCode(code);
  const verifier = hmacVerifier(siteId, normalized);
  if(verifierIndex.has(verifier)) return createGrant({templateName, customPolicy, label, fileKey, override});

  const grantId = crypto.randomUUID();
  const now = Date.now();
  const grant = {
    grantId, siteId, fileKey, verifier,
    keyVersion: K_VERIFY_VERSION,
    policy: {
      template: finalTpl.name, charset: finalTpl.charset, length: finalTpl.length,
      format: finalTpl.format,
      useWindowSec: finalTpl.useWindowSec,
      maxUses: finalTpl.maxUses,
      sessionTtlSec: finalTpl.sessionTtlSec,
      label: String(label||'').slice(0,100),
    },
    createdAt: now, expiresAt: now + finalTpl.useWindowSec*1000,
    usedCount: 0, lastUsedAt: null, revokedAt: null,
  };
  grants.set(grantId, grant);
  verifierIndex.set(verifier, grantId);
  logAudit('grant_created', '签发密码（'+finalTpl.name+'）→ '+fileKey +
    ' [会话'+finalTpl.sessionTtlSec+'s ×'+finalTpl.maxUses+'次]',
    { grantId, fileKey, label: grant.policy.label });
  return { grant, code };
}

function redeem(fileKey, rawCode){
  const cfg = pageConfig.pages[fileKey];
  if(!cfg) return { ok:false, reason:'unknown_page' };
  if(!cfg.protected) return { ok:false, reason:'not_protected' };
  const siteId = resolveSiteId(cfg);

  const normalized = normalizeCode(rawCode);
  if(!normalized) return { ok:false, reason:'empty' };
  const verifier = hmacVerifier(siteId, normalized);
  const grantId = verifierIndex.get(verifier);
  if(!grantId) return { ok:false, reason:'not_found' };
  const g = grants.get(grantId);
  if(!g) return { ok:false, reason:'not_found' };

  const now = Date.now();
  if(g.revokedAt) return { ok:false, reason:'revoked', grant:g };
  if(g.expiresAt <= now) return { ok:false, reason:'expired', grant:g };
  if(g.usedCount >= g.policy.maxUses) return { ok:false, reason:'used_up', grant:g };

  g.usedCount += 1; g.lastUsedAt = now;
  const token = crypto.randomBytes(24).toString('hex');
  const exp = now + g.policy.sessionTtlSec*1000;
  const session = { token, siteId, grantId, fileKey,
    exp, createdAt: now, label: g.policy.label, ttlSec: g.policy.sessionTtlSec };
  sessions.set(token, session);
  logAudit('redeem_success', '密码核销成功 → '+fileKey +
    (g.policy.label?'（'+g.policy.label+'）':''), { grantId, fileKey });
  return { ok:true, session, grant:g };
}

function revokeGrant(grantId){
  const g=grants.get(grantId); if(!g) return { ok:false, error:'授权不存在' };
  if(g.revokedAt) return { ok:false, error:'已经撤销' };
  g.revokedAt=Date.now();
  logAudit('grant_revoked', '撤销授权'+(g.policy.label?'（'+g.policy.label+'）':''), { grantId });
  return { ok:true };
}
function extendSession(token, additionalSec){
  const s=sessions.get(token);
  if(!s) return { ok:false, error:'会话不存在' };
  if(s.exp<=Date.now()){ sessions.delete(token); return { ok:false, error:'会话已过期' }; }
  if(!Number.isFinite(additionalSec)||additionalSec<=0||additionalSec>MAX_EXTEND_PER_CALL_SEC)
    return { ok:false, error:'延长时长无效' };
  const maxExp=s.createdAt + MAX_SESSION_LIFETIME_MS;
  const now=Date.now(); const base=Math.max(s.exp, now);
  const newExp=Math.min(base + additionalSec*1000, maxExp);
  if(newExp<=s.exp) return { ok:false, error:'已达延长上限' };
  s.exp=newExp;
  logAudit('session_extended', '会话延长 '+additionalSec+' 秒'+(s.label?'（'+s.label+'）':''), { grantId:s.grantId });
  return { ok:true, session:s };
}
function kickSession(token){
  const s=sessions.get(token); if(!s) return { ok:false, error:'会话不存在' };
  sessions.delete(token);
  logAudit('session_kicked', '会话被踢下线'+(s.label?'（'+s.label+'）':''), { grantId:s.grantId });
  return { ok:true };
}
function grantStatus(g){
  if(g.revokedAt) return 'revoked';
  if(g.usedCount >= g.policy.maxUses) return 'used_up';
  if(g.expiresAt <= Date.now()) return 'expired';
  return 'active';
}

/* ========== HTTP 辅助 ========== */
function send(res, status, headers, body){ res.writeHead(status, headers); res.end(body); }
function sendJson(res, status, obj, extra){
  send(res, status, {
    'Content-Type':'application/json; charset=utf-8',
    'Cache-Control':'no-store', ...extra,
  }, JSON.stringify(obj));
}
function sendHtml(res, status, html){
  send(res, status, {
    'Content-Type':'text/html; charset=utf-8', 'Cache-Control':'no-store',
  }, html);
}
function sendFile(res, filePath, mime, cache){
  fs.stat(filePath, (err, stat)=>{
    if(err || !stat.isFile()){
      return send(res, 404, {'Content-Type':'text/plain; charset=utf-8'}, 'Not Found');
    }
    res.writeHead(200, {
      'Content-Type': mime,
      'Content-Length': stat.size,
      'Cache-Control': cache || 'public, max-age=3600',
    });
    fs.createReadStream(filePath).pipe(res);
  });
}
function readBody(req){
  return new Promise((resolve, reject)=>{
    let data='';
    req.on('data', c=>{ data+=c; if(data.length>1e6) reject(new Error('too large')); });
    req.on('end', ()=>resolve(data));
    req.on('error', reject);
  });
}
function jsonBody(req){
  return readBody(req).then(b=>{
    try { return JSON.parse(b||'{}'); } catch { throw new Error('请求格式错误'); }
  });
}

/* ========== 锁屏页 ========== */
function renderLockPage(fileKey, cfg){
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
    ${bg ? `background-image: url('${esc(bg)}');` : ''}
    background-color: #1a1a24;
    background-repeat: no-repeat; background-size: cover; background-attachment: fixed;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
    position: relative;
  }
  body::before { content: ""; position: fixed; inset: 0;
    background: rgba(10, 10, 20, 0.35); z-index: 0; }
  html.dark body::before { background: rgba(0, 0, 0, 0.6); }
  .lock-overlay { position: fixed; inset: 0; z-index: 10;
    display: flex; align-items: center; justify-content: center; padding: 20px;
    backdrop-filter: blur(8px); -webkit-backdrop-filter: blur(8px); }
  .lock-card { width: 400px; max-width: 100%;
    background: rgba(205, 205, 212, 0.88); border-radius: 22px;
    box-shadow: 0 30px 80px -20px rgba(0, 0, 0, 0.65),
                0 0 0 1px rgba(255, 255, 255, 0.15) inset;
    padding: 22px; animation: cardIn .38s cubic-bezier(.2,.8,.2,1); }
  html.dark .lock-card { background: rgba(35, 35, 45, 0.9); }
  @keyframes cardIn { from { opacity: 0; transform: translateY(12px) scale(.97); }
    to { opacity: 1; transform: none; } }
  .lock-icon-box { background: #c8102e; border-radius: 14px; aspect-ratio: 1.1 / 1;
    display: flex; align-items: center; justify-content: center;
    margin-bottom: 22px; overflow: hidden; }
  .lock-icon-box svg { width: 72%; height: 72%; }
  .lock-title { font-size: 17px; font-weight: 700; margin: 0 0 6px;
    display: flex; align-items: center; gap: 7px; color: #0a0a0a; }
  html.dark .lock-title { color: #f0f0f5; }
  .lock-title .emoji { font-size: 16px; filter: saturate(1.2); }
  .lock-subtitle { font-size: 12.5px; color: #4a4a52; margin: 0 0 18px; line-height: 1.5; }
  html.dark .lock-subtitle { color: #b0b0bb; }
  .input-wrap { position: relative; margin-bottom: 12px; }
  .input-wrap input { width: 100%; padding: 12px 44px 12px 14px;
    background: rgba(255, 255, 255, 0.85); border: 1px solid rgba(0, 0, 0, 0.08);
    border-radius: 11px; font-size: 14px; outline: none; color: #111;
    transition: border-color .2s, background .2s, box-shadow .2s; }
  html.dark .input-wrap input { background: rgba(255, 255, 255, 0.08);
    border-color: rgba(255, 255, 255, 0.12); color: #eee; }
  .input-wrap input:focus { background: #fff; border-color: #c8102e;
    box-shadow: 0 0 0 3px rgba(200, 16, 46, 0.15); }
  html.dark .input-wrap input:focus { background: rgba(255,255,255,0.14); }
  .eye-btn { position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
    background: transparent; border: none; padding: 8px; cursor: pointer;
    color: #666; border-radius: 8px;
    display: flex; align-items: center; justify-content: center; }
  .eye-btn:hover { color: #333; background: rgba(0,0,0,0.06); }
  html.dark .eye-btn { color: #aaa; }
  html.dark .eye-btn:hover { color: #fff; background: rgba(255,255,255,0.08); }
  .unlock-btn { width: 100%; padding: 13px;
    background: linear-gradient(135deg, #d0122e 0%, #a00d25 100%);
    color: #fff; font-size: 15px; font-weight: 700;
    border: none; border-radius: 11px; cursor: pointer;
    letter-spacing: 6px; padding-left: 22px;
    transition: filter .2s, transform .08s, box-shadow .2s;
    box-shadow: 0 6px 18px -6px rgba(200, 16, 46, 0.6); }
  .unlock-btn:hover { filter: brightness(1.08); }
  .unlock-btn:active { transform: scale(.98); }
  .unlock-btn:disabled { opacity: .65; cursor: default; box-shadow: none; }
  .err-msg { min-height: 18px; color: #b00020; font-size: 12.5px;
    margin-top: 10px; text-align: center; font-weight: 500; }
  html.dark .err-msg { color: #ff8a8a; }
  .lock-footer { margin-top: 14px; padding-top: 13px;
    border-top: 1px solid rgba(0, 0, 0, 0.08);
    text-align: center; font-size: 11px; color: #888; letter-spacing: .2px; }
  html.dark .lock-footer { border-top-color: rgba(255,255,255,0.08); color: #777; }
</style>
</head>
<body>
  <div class="lock-overlay">
    <div class="lock-card">
      <div class="lock-icon-box" aria-hidden="true">
        <svg viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg">
          <path d="M34 54 V36 A16 16 0 0 1 66 36 V54"
                fill="none" stroke="#0a0a0a" stroke-width="12" stroke-linecap="round"/>
          <rect x="22" y="52" width="56" height="34" rx="9" fill="#0a0a0a"/>
          <circle cx="50" cy="69" r="5.5" fill="#c8102e"/>
        </svg>
      </div>
      <h1 class="lock-title"><span class="emoji">🔒</span> 安全验证</h1>
      <p class="lock-subtitle">${esc(cfg.subtitle || '请输入访问密码')}</p>
      <form id="lockForm" autocomplete="off">
        <div class="input-wrap">
          <input type="password" id="pwd" placeholder="请输入密码"
                 autocomplete="current-password" autofocus maxlength="64">
          <button type="button" id="togglePwd" class="eye-btn" aria-label="切换密码可见性">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none"
                 stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/>
              <circle cx="12" cy="12" r="3"/>
            </svg>
          </button>
        </div>
        <button type="submit" class="unlock-btn" id="unlockBtn">解锁</button>
      </form>
      <div id="errMsg" class="err-msg"></div>
      <div class="lock-footer">安全访问网关 &nbsp;|&nbsp; 错误超过 ${RATE_MAX_FAILS} 次将触发锁定</div>
    </div>
  </div>
<script>
(function(){
  var fileKey = ${JSON.stringify(fileKey)};
  var form = document.getElementById('lockForm');
  var pwd = document.getElementById('pwd');
  var btn = document.getElementById('unlockBtn');
  var err = document.getElementById('errMsg');
  var toggle = document.getElementById('togglePwd');
  try { var theme = localStorage.getItem('theme');
    if (theme === 'dark') document.documentElement.classList.add('dark'); } catch(e) {}
  toggle.onclick = function(){
    if (pwd.type === 'password') { pwd.type = 'text'; } else { pwd.type = 'password'; }
  };
  form.onsubmit = async function(e){
    e.preventDefault(); err.textContent = '';
    if (!pwd.value.trim()) { err.textContent = '请输入密码'; pwd.focus(); return; }
    var original = btn.textContent;
    btn.disabled = true; btn.textContent = '验证中…';
    try {
      var r = await fetch('/api/redeem', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({ code: pwd.value, page: fileKey })
      });
      var j = await r.json().catch(function(){ return { ok:false }; });
      if (j.ok) { location.reload(); }
      else { err.textContent = j.error || '密码无效或已过期'; pwd.select(); }
    } catch(e) { err.textContent = '网络错误，请稍后重试'; }
    finally { btn.disabled = false; btn.textContent = original; }
  };
})();
</script>
</body>
</html>`;
}

/* ========== 心跳注入 ========== */
function injectWatchdog(html){
  const script = `<script>(function(){
  var timer = null;
  var kicked = false;
  function showKicked(reason){
    if (kicked) return;
    kicked = true;
    if (timer) { clearInterval(timer); timer = null; }
    var overlay = document.createElement('div');
    overlay.id = '__gl_kicked__';
    overlay.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:rgba(0,0,0,0.88);color:#fff;display:flex;align-items:center;justify-content:center;flex-direction:column;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;backdrop-filter:blur(8px);';
    overlay.innerHTML = '<div style="font-size:30px;margin-bottom:14px">🔒 会话已失效</div>'+
      '<div style="opacity:.7;font-size:14px;margin-bottom:20px">'+ (reason||'正在返回登录页…') +'</div>'+
      '<div style="opacity:.5;font-size:12px">即将自动刷新…</div>';
    document.body.appendChild(overlay);
    setTimeout(function(){ location.reload(); }, 1200);
  }
  async function check(){
    if (document.visibilityState === 'hidden') return;
    try {
      var r = await fetch('/api/session/check', {
        credentials: 'same-origin', cache: 'no-store'
      });
      if (r.status === 401) showKicked('该会话已被终止');
    } catch(e) {}
  }
  function start(){
    if (timer) return;
    check();
    timer = setInterval(check, ${WATCHDOG_INTERVAL_MS});
  }
  document.addEventListener('visibilitychange', function(){
    if (document.visibilityState === 'visible') check();
  });
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else { start(); }
  window.addEventListener('pagehide', function(){ if (timer) clearInterval(timer); });
})();</script>`;
  if (/<\/body\s*>/i.test(html)) return html.replace(/<\/body\s*>/i, script + '</body>');
  return html + script;
}

/* ========== 加护方样式 ========== */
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
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px;
box-shadow:0 10px 30px rgba(0,0,0,.3)}
.badge{display:inline-block;font-size:12px;padding:4px 10px;border-radius:999px;
background:#1f2633;border:1px solid var(--line);color:var(--muted);margin-bottom:12px}
.badge.ok{color:#0b3d1e;background:#a8f0c0;border-color:transparent}
.badge.warn{color:#3d2a00;background:#ffe0a3;border-color:transparent}
.badge.err{color:#3d0000;background:#ffb3b3;border-color:transparent}
h1{font-size:20px;margin:0 0 8px}
p{margin:0 0 16px}
.muted{color:var(--muted)}
.small{font-size:12px}
.field{display:block;margin:12px 0}
.field span{display:block;font-size:12px;color:var(--muted);margin-bottom:6px}
input,select,textarea{width:100%;background:#0f131a;border:1px solid var(--line);border-radius:10px;
color:var(--text);padding:11px 12px;font-size:14px;outline:none;font-family:inherit}
input:focus,select:focus{border-color:var(--accent)}
.btn{width:100%;padding:12px 14px;border-radius:10px;border:1px solid transparent;
background:var(--accent);color:#fff;font-size:15px;font-weight:600;cursor:pointer}
.btn:disabled{opacity:.6;cursor:default}
.btn.ghost{background:transparent;border-color:var(--line);color:var(--text)}
.btn.sm{width:auto;padding:6px 12px;font-size:13px;border-radius:8px}
.btn.danger{background:#3a1a1a;border-color:#5a2626;color:#ffb3b3}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:8px 0;
border-top:1px solid var(--line)}
.msg{min-height:20px;margin-top:12px;font-size:13px;color:var(--muted)}
.msg.err{color:var(--err)}
.msg.ok{color:var(--ok)}
.out{margin-top:16px;padding-top:16px;border-top:1px solid var(--line)}
.bigcode{font:700 28px/1.2 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.15em;
text-align:center;margin:10px 0 16px;color:#fff;word-break:break-all}
.tabs{display:flex;gap:6px;margin-bottom:20px;border-bottom:1px solid var(--line);padding-bottom:12px;
flex-wrap:wrap}
.tabs button{flex:1;padding:9px;border-radius:10px;border:1px solid transparent;background:transparent;
color:var(--muted);font-size:14px;cursor:pointer;font-weight:500;min-width:70px}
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
.switch-slider{position:absolute;cursor:pointer;top:0;left:0;right:0;bottom:0;
background:#2a2f3d;transition:.2s;border-radius:24px}
.switch-slider:before{position:absolute;content:"";height:18px;width:18px;left:3px;bottom:3px;
background:#8b93a3;transition:.2s;border-radius:50%}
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

function guardianLoginPage(){
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>加护方登录</title>${PWA_HEAD}<style>${GUARDIAN_CSS}</style></head><body>
<div class="wrap login-wrap"><div class="card">
<div class="badge">🛡 加护方</div>
<h1>登录</h1>
<p class="muted small">输入启动时终端打印的 GUARDIAN_KEY。<br>登录后 30 天内免登录。</p>
<form id="f">
<label class="field"><span>密钥</span><input id="key" type="password" autocomplete="off" autofocus></label>
<button class="btn" type="submit">登录</button>
</form>
<div id="msg" class="msg"></div>
</div></div>
<script>
const f=document.getElementById('f'),k=document.getElementById('key'),m=document.getElementById('msg');
f.onsubmit=async(e)=>{
  e.preventDefault(); m.textContent='验证中…'; m.className='msg';
  const r=await fetch('/api/secret-admin-x8k2/login',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({key:k.value})});
  const j=await r.json().catch(()=>({ok:false}));
  if(j.ok){location.href='/secret-admin-x8k2'}else{m.textContent='密钥无效';m.className='msg err';k.select()}
};
if('serviceWorker' in navigator){navigator.serviceWorker.register('/sw.js').catch(()=>{})}
</script></body></html>`;
}

function guardianPage(){
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>加护方 App</title>${PWA_HEAD}<style>${GUARDIAN_CSS}</style></head><body>
<div class="wrap"><div class="card">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
<div><div class="badge" style="margin-bottom:0">🛡 加护方 App</div></div>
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
        <span class="config-head-title">🔒 加护此页面</span>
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
      ⚠️ 该页面未开启加护，打开上方开关后才能签发密码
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
const $=s=>document.querySelector(s);
const $$=s=>Array.from(document.querySelectorAll(s));

let allPages = [];
let winTimer = null; // 全局倒计时定时器

// 使用 LocalStorage 持久化每个页面生成的密码状态
let grantsCache = {};
try {
  grantsCache = JSON.parse(localStorage.getItem('gl_grants_cache') || '{}');
} catch(e) { grantsCache = {}; }

function saveGrantsCache() {
  localStorage.setItem('gl_grants_cache', JSON.stringify(grantsCache));
}

function cleanExpiredGrants() {
  const now = Date.now();
  let changed = false;
  for (const k in grantsCache) {
    if (grantsCache[k].winExp <= now) {
      delete grantsCache[k];
      changed = true;
    }
  }
  if (changed) saveGrantsCache();
}

const TEMPLATE_DEFAULTS = {
  standard: { sessionTtlSec: 1800, maxUses: 1 },
  strict:   { sessionTtlSec: 900,  maxUses: 1 },
  loose:    { sessionTtlSec: 3600, maxUses: 3 },
  phrase:   { sessionTtlSec: 1800, maxUses: 1 },
  custom:   { sessionTtlSec: 1800, maxUses: 1 },
};

let deferredPrompt = null;
window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault(); deferredPrompt = e;
  const h = $('#install-hint'); if (h) h.style.display = 'block';
});
const ib = $('#install-btn');
if (ib) ib.onclick = async () => {
  if (!deferredPrompt) return;
  deferredPrompt.prompt();
  const choice = await deferredPrompt.userChoice;
  deferredPrompt = null;
  if (choice.outcome === 'accepted') $('#install-hint').style.display = 'none';
};
window.addEventListener('appinstalled', () => {
  const h = $('#install-hint'); if (h) h.style.display = 'none';
});
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(()=>{});

function fmt(ts){return new Date(ts).toLocaleString('zh-CN',{hour12:false})}
function fmtSec(n){if(n<=0)return'已过期';const d=Math.floor(n/86400),h=Math.floor(n%86400/3600),
m=Math.floor(n%3600/60),s=Math.floor(n%60);if(d)return d+'天'+h+'小时';
if(h)return h+'小时'+m+'分';if(m)return m+'分'+s+'秒';return s+'秒'}
function escHtml(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;')
  .replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;')}

async function api(path,opts){
  const r=await fetch(path,{...opts,headers:{'Content-Type':'application/json',...(opts&&opts.headers||{})}});
  const j=await r.json().catch(()=>({ok:false,error:'网络错误'}));
  if(!r.ok)throw new Error(j.error||('HTTP '+r.status));
  return j;
}

async function loadStorageStatus(){
  try {
    const j = await api('/api/secret-admin-x8k2/storage-status');
    const el = $('#storage-status');
    if (j.persistent) {
      el.className = 'storage-status ok';
      el.textContent = '✓ 配置持久化已启用（Upstash Redis）— 重启后开关保留';
    } else {
      el.className = 'storage-status warn';
      el.textContent = '⚠️ 未配置外部存储 — 本地使用没问题；部署到云端（Render）时建议配置 Upstash';
    }
    el.style.display = 'block';
  } catch(e) {}
}

const loaders={issue:loadPageSelector,grants:loadGrants,sessions:loadSessions,audit:loadAudit};
$$('.tabs button').forEach(b=>{
  b.onclick=()=>{
    $$('.tabs button').forEach(x=>x.classList.remove('active'));
    $$('.panel').forEach(x=>x.classList.remove('active'));
    b.classList.add('active');
    $('#panel-'+b.dataset.tab).classList.add('active');
    const fn=loaders[b.dataset.tab];if(fn)fn();
  }
});

function optionText(cfg){
  return cfg.title + ' (' + cfg.file + ') · ' + (cfg.protected ? '✓ 已加护' : '未加护');
}

/* 根据当前页面键值，更新下方的密码展示区 */
function updatePasswordDisplay(fileKey) {
  const out = $('#out');
  if (!out) return;
  if (winTimer) { clearInterval(winTimer); winTimer = null; }
  
  cleanExpiredGrants();
  
  const grant = grantsCache[fileKey];
  if (!grant) {
    out.hidden = true;
    return;
  }

  // 显示密码及参数
  out.hidden = false;
  $('#bigcode').textContent = grant.code;
  $('#ttl').textContent = fmtSec(grant.sessionTtlSec);
  $('#uses').textContent = grant.maxUses + ' 次';
  
  // 恢复倒计时
  const tick = () => {
    const l = grant.winExp - Date.now();
    if (l <= 0) {
      $('#win').textContent = '已过期';
      clearInterval(winTimer);
      winTimer = null;
      delete grantsCache[fileKey];
      saveGrantsCache();
      out.hidden = true;
    } else {
      $('#win').textContent = fmtSec(Math.ceil(l / 1000));
    }
  };
  tick();
  winTimer = setInterval(tick, 1000);
}

async function loadPageSelector(){
  try{
    const j = await api('/api/secret-admin-x8k2/pages');
    allPages = j.pages;
    const sel = $('#page');
    const current = sel.value;

    if (!allPages.length) {
      $('#page-empty').style.display = 'block';
      $('#page-config-box').style.display = 'none';
      sel.innerHTML = '';
      return;
    }
    $('#page-empty').style.display = 'none';

    sel.innerHTML = allPages.map(p =>
      '<option value="'+escHtml(p.file)+'">'+escHtml(optionText(p))+'</option>'
    ).join('');

    if (current && allPages.some(p => p.file === current)) sel.value = current;
    renderPageConfig(sel.value);
  } catch(e){ console.error(e); }
}

function renderPageConfig(fileKey){
  if (!fileKey) { $('#page-config-box').style.display = 'none'; return; }
  const cfg = allPages.find(p => p.file === fileKey);
  if (!cfg) { $('#page-config-box').style.display = 'none'; return; }

  $('#page-config-box').style.display = 'block';
  $('#cfg-title').value = cfg.title || '';
  $('#cfg-shortCode').value = cfg.shortCode || '';
  $('#cfg-subtitle').value = cfg.subtitle || '';
  $('#cfg-backgroundImage').value = cfg.backgroundImage || '';
  $('#cfg-group').value = cfg.group || '';
  $('#page-protected').checked = !!cfg.protected;
  $('#cfg-msg').textContent = '';
  $('#cfg-msg').className = 'msg small';

  if (cfg.protected) {
    $('#issue-form').style.display = 'block';
    $('#issue-warn').style.display = 'none';
    applyTemplateDefaults($('#tpl').value);
  } else {
    $('#issue-form').style.display = 'none';
    $('#issue-warn').style.display = 'block';
  }
  
  // 根据页面键值恢复对应的密码状态
  updatePasswordDisplay(fileKey);
}

function applyTemplateDefaults(tplVal){
  const d = TEMPLATE_DEFAULTS[tplVal] || TEMPLATE_DEFAULTS.standard;
  $('#ov-ttl').value = d.sessionTtlSec;
  $('#ov-uses').value = d.maxUses;
}

$('#page').onchange = () => renderPageConfig($('#page').value);

$('#page-protected').onchange = async () => {
  const file = $('#page').value;
  const checked = $('#page-protected').checked;
  try {
    await api('/api/secret-admin-x8k2/pages/toggle', {
      method: 'POST', body: JSON.stringify({ file, protected: checked })
    });
    const cfg = allPages.find(p => p.file === file);
    if (cfg) cfg.protected = checked;
    const opt = Array.from($('#page').options).find(o => o.value === file);
    if (opt && cfg) opt.textContent = optionText(cfg);
    $('#issue-form').style.display = checked ? 'block' : 'none';
    $('#issue-warn').style.display = checked ? 'none' : 'block';
    if (checked) applyTemplateDefaults($('#tpl').value);
  } catch(e) {
    alert(e.message);
    $('#page-protected').checked = !checked;
  }
};

$('#cfg-save').onclick = async () => {
  const file = $('#page').value;
  if (!file) return;
  $('#cfg-msg').textContent = '保存中…'; $('#cfg-msg').className = 'msg small';
  try {
    await api('/api/secret-admin-x8k2/pages/config', {
      method: 'POST',
      body: JSON.stringify({
        file,
        title: $('#cfg-title').value,
        shortCode: $('#cfg-shortCode').value,
        subtitle: $('#cfg-subtitle').value,
        backgroundImage: $('#cfg-backgroundImage').value,
        group: $('#cfg-group').value,
      })
    });
    const cfg = allPages.find(p => p.file === file);
    if (cfg) {
      cfg.title = $('#cfg-title').value;
      cfg.subtitle = $('#cfg-subtitle').value;
      cfg.shortCode = $('#cfg-shortCode').value;
      cfg.backgroundImage = $('#cfg-backgroundImage').value;
      cfg.group = $('#cfg-group').value;
      const opt = Array.from($('#page').options).find(o => o.value === file);
      if (opt) opt.textContent = optionText(cfg);
    }
    $('#cfg-msg').textContent = '✓ 已保存'; $('#cfg-msg').className = 'msg small ok';
  } catch(e) {
    $('#cfg-msg').textContent = e.message; $('#cfg-msg').className = 'msg small err';
  }
};

const tpl=$('#tpl'),customBox=$('#custom-box');
if (tpl) tpl.onchange=()=>{
  customBox.style.display = tpl.value === 'custom' ? 'block' : 'none';
  applyTemplateDefaults(tpl.value);
};

const genBtn = $('#gen');
if (genBtn) genBtn.onclick=async()=>{
  const btn=$('#gen'),msg=$('#issue-msg'),out=$('#out');
  msg.textContent='';msg.className='msg';out.hidden=true;btn.disabled=true;
  
  try{
    const body = {
      template: tpl.value,
      label: $('#label').value,
      page: $('#page').value,
      override: {
        sessionTtlSec: Number($('#ov-ttl').value),
        maxUses: Number($('#ov-uses').value),
      },
    };
    if(tpl.value==='custom'){
      body.customPolicy={
        charset:$('#c-charset').value,
        length:Number($('#c-length').value),
        format:$('#c-format').value,
        useWindowSec:Number($('#c-window').value),
      };
    }
    const j=await api('/api/secret-admin-x8k2/grants',{method:'POST',body:JSON.stringify(body)});
    
    // 保存至本地缓存
    grantsCache[body.page] = {
      code: j.code,
      winExp: j.expiresAt,
      sessionTtlSec: j.policy.sessionTtlSec,
      maxUses: j.policy.maxUses
    };
    saveGrantsCache();
    
    // 渲染显示
    updatePasswordDisplay(body.page);
    
  }catch(e){msg.textContent=e.message;msg.className='msg err'}
  finally{btn.disabled=false}
};

function statusBadge(s){
  if(s==='active')return'<span class="badge ok">有效</span>';
  if(s==='used_up')return'<span class="badge">已用完</span>';
  if(s==='expired')return'<span class="badge warn">已过期</span>';
  if(s==='revoked')return'<span class="badge err">已撤销</span>';
  return'';
}
async function loadGrants(){
  const el=$('#grants-list');
  try{
    const j=await api('/api/secret-admin-x8k2/grants');
    if(!j.grants.length){el.innerHTML='<div class="empty">暂无签发记录</div>';return}
    el.innerHTML=j.grants.map(g=>
      '<div class="item"><div class="item-head">'+
      '<span class="item-title">'+escHtml(g.label||'无备注')+'</span>'+
      statusBadge(g.status)+'</div>'+
      '<div class="item-sub">页面：'+escHtml(g.fileKey)+' · 模板：'+escHtml(g.template)+
      ' · 使用 '+g.usedCount+'/'+g.maxUses+
      ' · 会话 '+fmtSec(g.sessionTtlSec)+
      ' · 签发 '+fmt(g.createdAt)+' · 窗口至 '+fmt(g.expiresAt)+'</div>'+
      (g.status==='active'?
        '<div class="item-actions"><button class="btn danger sm" data-revoke="'+g.grantId+'">撤销</button></div>':'')+
      '</div>').join('');
    el.querySelectorAll('[data-revoke]').forEach(btn=>{
      btn.onclick=async()=>{
        if(!confirm('确认撤销该授权？'))return;
        try{await api('/api/secret-admin-x8k2/grants/'+btn.dataset.revoke+'/revoke',{method:'POST'});
          loadGrants();}catch(e){alert(e.message)}
      };
    });
  }catch(e){el.innerHTML='<div class="empty">加载失败：'+escHtml(e.message)+'</div>'}
}
$('#reload-grants').onclick=loadGrants;

async function loadSessions(){
  const el=$('#sessions-list');
  try{
    const j=await api('/api/secret-admin-x8k2/sessions');
    if(!j.sessions.length){el.innerHTML='<div class="empty">暂无活跃会话</div>';return}
    el.innerHTML=j.sessions.map(s=>{
      const remain=s.exp-Date.now();
      return '<div class="item"><div class="item-head">'+
        '<span class="item-title">'+escHtml(s.label||'无备注')+'</span>'+
        '<span class="badge ok">活跃 · 剩余 '+fmtSec(Math.ceil(remain/1000))+'</span></div>'+
        '<div class="item-sub">页面：'+escHtml(s.fileKey)+' · 到期 '+fmt(s.exp)+'</div>'+
        '<div class="item-actions">'+
        '<button class="btn ghost sm" data-extend="'+s.token+'" data-sec="300">+5分</button>'+
        '<button class="btn ghost sm" data-extend="'+s.token+'" data-sec="900">+15分</button>'+
        '<button class="btn ghost sm" data-extend="'+s.token+'" data-sec="1800">+30分</button>'+
        '<button class="btn danger sm" data-kick="'+s.token+'">踢下线</button>'+
        '</div></div>';
    }).join('');
    el.querySelectorAll('[data-extend]').forEach(btn=>{
      btn.onclick=async()=>{
        try{await api('/api/secret-admin-x8k2/sessions/'+btn.dataset.extend+'/extend',
          {method:'POST',body:JSON.stringify({seconds:Number(btn.dataset.sec)})});
          loadSessions();}catch(e){alert(e.message)}
      };
    });
    el.querySelectorAll('[data-kick]').forEach(btn=>{
      btn.onclick=async()=>{
        if(!confirm('确认踢下线？用户下次心跳将立即被弹回锁屏。'))return;
        try{await api('/api/secret-admin-x8k2/sessions/'+btn.dataset.kick+'/kick',{method:'POST'});
          loadSessions();}catch(e){alert(e.message)}
      };
    });
  }catch(e){el.innerHTML='<div class="empty">加载失败：'+escHtml(e.message)+'</div>'}
}
$('#reload-sessions').onclick=loadSessions;

const TYPE_LABEL={
  grant_created:['签发','ok'],grant_revoked:['撤销','err'],
  redeem_success:['核销成功','ok'],redeem_fail:['核销失败','err'],
  session_extended:['延长','warn'],session_kicked:['踢下线','err'],
  guardian_login:['登录',''],guardian_logout:['登出',''],
  page_toggle:['页面开关','warn'],page_config:['页面配置',''],
  page_discovered:['发现新页面','']
};
async function loadAudit(){
  const el=$('#audit-list');
  try{
    const j=await api('/api/secret-admin-x8k2/audit?limit=200');
    if(!j.events.length){el.innerHTML='<div class="empty">暂无事件</div>';return}
    el.innerHTML=j.events.map(e=>{
      const t=TYPE_LABEL[e.type]||['事件',''];
      const cls=t[1]?'badge '+t[1]:'badge';
      return '<div class="item"><div class="item-head">'+
        '<span class="item-title">'+t[0]+' · '+escHtml(e.detail)+'</span>'+
        '<span class="'+cls+'">'+fmt(e.ts)+'</span></div></div>';
    }).join('');
  }catch(e){el.innerHTML='<div class="empty">加载失败：'+escHtml(e.message)+'</div>'}
}
$('#reload-audit').onclick=loadAudit;

$('#logout').onclick=async()=>{
  await fetch('/api/secret-admin-x8k2/logout',{method:'POST'});
  location.href='/secret-admin-x8k2/login';
};

loadStorageStatus();
loadPageSelector();
`;

/* ========== 静态文件服务 ========== */
function resolvePublicPath(urlPath){
  let rel;
  try { rel = decodeURIComponent(urlPath); } catch { rel = urlPath; }
  if(rel === '/' || rel === '') rel = '/index.html';
  const normalized = pathMod.normalize(rel).replace(/^(\.\.[\/\\])+/, '');
  const filePath = pathMod.join(PUBLIC_DIR, normalized);
  if(!filePath.startsWith(PUBLIC_DIR + pathMod.sep) && filePath !== PUBLIC_DIR) return null;
  return filePath;
}
function serveStatic(req, res, urlPath){
  const filePath = resolvePublicPath(urlPath);
  if(!filePath) return send(res, 403, {'Content-Type':'text/plain; charset=utf-8'}, 'Forbidden');
  const ext = pathMod.extname(filePath).toLowerCase();
  const mime = MIME[ext] || 'application/octet-stream';
  const cache = ext === '.html' ? 'no-store' : 'public, max-age=3600';
  sendFile(res, filePath, mime, cache);
}
function serveHtmlWithWatchdog(req, res, urlPath){
  const filePath = resolvePublicPath(urlPath);
  if(!filePath) return send(res, 403, {'Content-Type':'text/plain; charset=utf-8'}, 'Forbidden');
  fs.readFile(filePath, 'utf8', (err, html) => {
    if (err) return send(res, 404, {'Content-Type':'text/plain; charset=utf-8'}, 'Not Found');
    const injected = injectWatchdog(html);
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Length': Buffer.byteLength(injected),
    });
    res.end(injected);
  });
}
function serveHtmlOrLock(req, res, urlPath){
  let decoded;
  try { decoded = decodeURIComponent(urlPath); } catch { decoded = urlPath; }
  const fileKey = decoded.replace(/^\//, '');
  const cfg = pageConfig.pages[fileKey];

  if (!cfg || !cfg.protected) return serveStatic(req, res, urlPath);

  const session = readSession(req);
  const siteId = resolveSiteId(cfg);
  if (session && session.siteId === siteId) {
    return serveHtmlWithWatchdog(req, res, urlPath);
  }
  return sendHtml(res, 200, renderLockPage(fileKey, cfg));
}

/* ========== PWA 资源 ========== */
function sendManifest(res){
  const manifest = {
    name: '加护方', short_name: '加护', description: '签发一次性访问密码',
    start_url: '/secret-admin-x8k2', scope: '/', display: 'standalone',
    orientation: 'portrait', background_color: '#0f1115', theme_color: '#4f8cff',
    lang: 'zh-CN',
    icons: [
      { src: '/icon.svg', sizes: '192x192', type: 'image/svg+xml', purpose: 'any' },
      { src: '/icon.svg', sizes: '512x512', type: 'image/svg+xml', purpose: 'any' },
      { src: '/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'maskable' },
    ],
  };
  send(res, 200, {
    'Content-Type': 'application/manifest+json; charset=utf-8',
    'Cache-Control': 'public, max-age=3600',
  }, JSON.stringify(manifest));
}
function sendSW(res){
  const sw = `
self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {});
`;
  send(res, 200, {
    'Content-Type': 'application/javascript; charset=utf-8',
    'Cache-Control': 'no-cache', 'Service-Worker-Allowed': '/',
  }, sw);
}
function sendIcon(res){
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <rect width="512" height="512" rx="112" fill="#0f1115"/>
  <path d="M256 80 L400 136 V264 C400 352 336 424 256 444 C176 424 112 352 112 264 V136 Z"
        fill="none" stroke="#4f8cff" stroke-width="26" stroke-linejoin="round"/>
  <rect x="208" y="260" width="96" height="76" rx="14" fill="#4f8cff"/>
  <path d="M228 260 V232 A28 28 0 0 1 284 232 V260"
        fill="none" stroke="#4f8cff" stroke-width="18" stroke-linecap="round"/>
  <circle cx="256" cy="298" r="7" fill="#0f1115"/>
</svg>`;
  send(res, 200, {
    'Content-Type': 'image/svg+xml; charset=utf-8',
    'Cache-Control': 'public, max-age=86400',
  }, svg);
}

/* ========== 路由 ========== */
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
  let reqPath = url.pathname;
  const method = req.method;
  const ip = req.socket.remoteAddress || 'unknown';

  try {
    if(method === 'GET' && reqPath === '/manifest.json') return sendManifest(res);
    if(method === 'GET' && reqPath === '/sw.js')         return sendSW(res);
    if(method === 'GET' && reqPath === '/icon.svg')      return sendIcon(res);

    if(method === 'GET' && reqPath === '/api/session/check'){
      const s = readSession(req);
      if(!s) return sendJson(res, 401, { ok:false });
      return sendJson(res, 200, { ok:true, exp:s.exp, ttlSec: s.ttlSec });
    }

    if(method === 'GET' && reqPath === '/secret-admin-x8k2/login'){
      if(readGuardian(req)) return send(res, 302, { Location: '/secret-admin-x8k2' }, '');
      return sendHtml(res, 200, guardianLoginPage());
    }
    if(method === 'POST' && reqPath === '/api/secret-admin-x8k2/login'){
      let data;
      try { data = await jsonBody(req); } catch(e){ return sendJson(res, 400, {ok:false,error:e.message}); }
      if(String(data.key || '') !== GUARDIAN_KEY){
        logAudit('guardian_login', '登录失败', { ip });
        return sendJson(res, 401, { ok:false, error:'密钥无效' });
      }
      const token = crypto.randomBytes(24).toString('hex');
      guardianSessions.set(token, { exp: Date.now() + GUARDIAN_SESSION_TTL_MS });
      logAudit('guardian_login', '登录成功', { ip });
      const cookie = 'gl_guardian=' + token +
        '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + Math.floor(GUARDIAN_SESSION_TTL_MS/1000);
      return sendJson(res, 200, { ok:true }, { 'Set-Cookie': cookie });
    }
    if(method === 'POST' && reqPath === '/api/secret-admin-x8k2/logout'){
      const g = readGuardian(req);
      if(g){ guardianSessions.delete(g.token); logAudit('guardian_logout', '已登出', {}); }
      return sendJson(res, 200, { ok:true },
        { 'Set-Cookie':'gl_guardian=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
    }
    if(method === 'GET' && reqPath === '/secret-admin-x8k2'){
      if(!readGuardian(req)) return send(res, 302, { Location: '/secret-admin-x8k2/login' }, '');
      return sendHtml(res, 200, guardianPage());
    }

    if(reqPath.startsWith('/api/secret-admin-x8k2/')){
      if(!readGuardian(req)) return sendJson(res, 401, { ok:false, error:'未登录' });
    }

    if(method === 'GET' && reqPath === '/api/secret-admin-x8k2/storage-status'){
      return sendJson(res, 200, { ok:true, persistent: STORAGE_ENABLED });
    }

    if(method === 'GET' && reqPath === '/api/secret-admin-x8k2/pages'){
      const list = Object.entries(pageConfig.pages)
        .filter(([file]) => fs.existsSync(pathMod.join(PUBLIC_DIR, file)))
        .sort(([a],[b]) => a.localeCompare(b))
        .map(([file, cfg]) => ({
          file, protected: !!cfg.protected,
          title: cfg.title || file, subtitle: cfg.subtitle || '',
          shortCode: cfg.shortCode || '', group: cfg.group || '',
          backgroundImage: cfg.backgroundImage || '',
        }));
      return sendJson(res, 200, { ok:true, pages:list });
    }
    if(method === 'POST' && reqPath === '/api/secret-admin-x8k2/pages/toggle'){
      let data;
      try { data = await jsonBody(req); } catch(e){ return sendJson(res, 400, {ok:false,error:e.message}); }
      const file = String(data.file || '');
      const cfg = pageConfig.pages[file];
      if(!cfg) return sendJson(res, 404, { ok:false, error:'页面不存在' });
      cfg.protected = !!data.protected;
      await persistConfig();
      logAudit('page_toggle', (cfg.protected?'开启加护 → ':'关闭加护 → ')+file, { file });
      return sendJson(res, 200, { ok:true });
    }
    if(method === 'POST' && reqPath === '/api/secret-admin-x8k2/pages/config'){
      let data;
      try { data = await jsonBody(req); } catch(e){ return sendJson(res, 400, {ok:false,error:e.message}); }
      const file = String(data.file || '');
      const cfg = pageConfig.pages[file];
      if(!cfg) return sendJson(res, 404, { ok:false, error:'页面不存在' });
      if(typeof data.title === 'string') cfg.title = data.title.slice(0, 100);
      if(typeof data.subtitle === 'string') cfg.subtitle = data.subtitle.slice(0, 200);
      if(typeof data.shortCode === 'string') cfg.shortCode = data.shortCode.slice(0, 8).toUpperCase();
      if(typeof data.backgroundImage === 'string') cfg.backgroundImage = data.backgroundImage.slice(0, 300);
      if(typeof data.group === 'string') cfg.group = data.group.slice(0, 50);
      await persistConfig();
      logAudit('page_config', '更新页面配置 → '+file, { file });
      return sendJson(res, 200, { ok:true });
    }

    if(method === 'POST' && reqPath === '/api/secret-admin-x8k2/grants'){
      let data;
      try { data = await jsonBody(req); } catch(e){ return sendJson(res, 400, {ok:false,error:e.message}); }
      let created;
      try {
        created = createGrant({
          templateName: data.template,
          customPolicy: data.customPolicy,
          label: data.label,
          fileKey: data.page,
          override: data.override,
        });
      } catch(e){ return sendJson(res, 400, { ok:false, error:e.message }); }
      const { grant, code } = created;
      return sendJson(res, 200, {
        ok:true, grantId: grant.grantId, code, expiresAt: grant.expiresAt,
        policy: {
          template: grant.policy.template,
          useWindowSec: grant.policy.useWindowSec,
          maxUses: grant.policy.maxUses,
          sessionTtlSec: grant.policy.sessionTtlSec,
          label: grant.policy.label,
        },
      });
    }

    if(method === 'GET' && reqPath === '/api/secret-admin-x8k2/grants'){
      const list = Array.from(grants.values())
        .sort((a,b)=>b.createdAt-a.createdAt)
        .slice(0,100)
        .map(g=>({
          grantId:g.grantId, fileKey:g.fileKey, template:g.policy.template,
          label:g.policy.label, createdAt:g.createdAt, expiresAt:g.expiresAt,
          usedCount:g.usedCount, maxUses:g.policy.maxUses,
          sessionTtlSec:g.policy.sessionTtlSec,
          status:grantStatus(g),
        }));
      return sendJson(res, 200, { ok:true, grants:list });
    }
    {
      const m = reqPath.match(/^\/api\/secret-admin-x8k2\/grants\/([^/]+)\/revoke$/);
      if(method === 'POST' && m){
        const r = revokeGrant(m[1]);
        if(!r.ok) return sendJson(res, 400, r);
        return sendJson(res, 200, { ok:true });
      }
    }

    if(method === 'GET' && reqPath === '/api/secret-admin-x8k2/sessions'){
      const now = Date.now();
      const list = Array.from(sessions.values())
        .filter(s=>s.exp>now)
        .sort((a,b)=>b.createdAt-a.createdAt)
        .map(s=>({
          token:s.token, grantId:s.grantId, fileKey:s.fileKey,
          label:s.label, createdAt:s.createdAt, exp:s.exp,
        }));
      return sendJson(res, 200, { ok:true, sessions:list });
    }
    {
      const m = reqPath.match(/^\/api\/secret-admin-x8k2\/sessions\/([^/]+)\/extend$/);
      if(method === 'POST' && m){
        let data;
        try { data = await jsonBody(req); } catch(e){ return sendJson(res, 400, {ok:false,error:e.message}); }
        const r = extendSession(m[1], Number(data.seconds));
        if(!r.ok) return sendJson(res, 400, r);
        return sendJson(res, 200, { ok:true, exp:r.session.exp });
      }
    }
    {
      const m = reqPath.match(/^\/api\/secret-admin-x8k2\/sessions\/([^/]+)\/kick$/);
      if(method === 'POST' && m){
        const r = kickSession(m[1]);
        if(!r.ok) return sendJson(res, 400, r);
        return sendJson(res, 200, { ok:true });
      }
    }

    if(method === 'GET' && reqPath === '/api/secret-admin-x8k2/audit'){
      const limit = Math.min(500, Math.max(1, Number(url.searchParams.get('limit')) || 100));
      return sendJson(res, 200, { ok:true, events:auditLog.slice(0, limit) });
    }

    if(method === 'POST' && reqPath === '/api/redeem'){
      if(!rateOk(ip)){
        logAudit('redeem_fail', '限速拦截', { ip });
        return sendJson(res, 429, { ok:false, error:'尝试过于频繁，请稍后再试' });
      }
      let data;
      try { data = await jsonBody(req); } catch(e){ return sendJson(res, 400, { ok:false, error:e.message }); }
      const fileKey = String(data.page || '');
      const result = redeem(fileKey, data.code);
      if(!result.ok){
        rateFail(ip);
        logAudit('redeem_fail', '密码核销失败（'+result.reason+'）→ '+fileKey,
          { reason:result.reason, fileKey, ip });
        return sendJson(res, 401, { ok:false, error:'密码无效或已过期' });
      }
      const maxAge = Math.max(0, Math.floor((result.session.exp - Date.now())/1000));
      const cookie = 'gl_session=' + result.session.token +
        '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + maxAge;
      return sendJson(res, 200, { ok:true }, { 'Set-Cookie': cookie });
    }

    if(method === 'POST' && reqPath === '/api/logout'){
      const s = readSession(req);
      if(s) sessions.delete(s.token);
      return sendJson(res, 200, { ok:true },
        { 'Set-Cookie':'gl_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
    }

    if(method === 'GET' && reqPath === '/api/health'){
      return sendJson(res, 200, { ok:true });
    }

    if(method === 'GET' && (reqPath === '/' || /\.html?$/i.test(reqPath))){
      if(reqPath === '/') reqPath = '/index.html';
      return serveHtmlOrLock(req, res, reqPath);
    }

    if(method === 'GET' || method === 'HEAD'){
      return serveStatic(req, res, reqPath);
    }

    return send(res, 404, {'Content-Type':'text/plain; charset=utf-8'}, 'Not Found');
  } catch(e){
    console.error('[error]', e);
    return send(res, 500, {'Content-Type':'text/plain; charset=utf-8'}, 'Server Error');
  }
});

/* ========== 启动 ========== */
async function main() {
  await loadConfig();

  setInterval(async () => {
    const changed = discoverPages(null);
    if (changed) await persistConfig();
  }, HOT_SCAN_INTERVAL_MS);

  server.listen(PORT, '0.0.0.0', () => {
    console.log('');
    console.log('  加护锁 · 通用模板版已启动');
    console.log('  ─────────────────────────────');
    console.log('  加护方后台：  http://localhost:' + PORT + '/secret-admin-x8k2');
    console.log('  网页目录：    public/ （每 ' + (HOT_SCAN_INTERVAL_MS/1000) + ' 秒自动扫描）');
    console.log('  心跳间隔：    ' + (WATCHDOG_INTERVAL_MS/1000) + ' 秒');
    console.log('  配置存储：    ' + (STORAGE_ENABLED ? '✓ Upstash Redis' : '本地文件（部署到云端时建议配置 Upstash）'));
    console.log('');
    console.log('  GUARDIAN_KEY: ' + GUARDIAN_KEY);
    console.log('');
    const total = Object.keys(pageConfig.pages).length;
    const locked = Object.values(pageConfig.pages).filter(p=>p.protected).length;
    console.log('  已发现页面：' + total + ' 个（其中 ' + locked + ' 个已加护）');
    console.log('');
    console.log('  把网页放进 public/ 目录，5 秒内会出现在后台下拉框');
    console.log('');
  });
}
main().catch(e => {
  console.error('[fatal]', e);
  process.exit(1);
});