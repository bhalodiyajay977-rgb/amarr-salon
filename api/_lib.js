// Shared helpers for the Amarr Salon API. Files starting with "_" are not turned into routes by Vercel.
//
// Vercel settings this needs:
//   OWNER_EMAIL, OWNER_PASSWORD  - the salon owner's fixed login (optional: OWNER_NAME)
//   Upstash Redis connected from the Vercel Marketplace (adds KV_REST_API_URL + KV_REST_API_TOKEN)

const crypto = require('crypto');

const SESSION_COOKIE = 'amarr_session';
const SESSION_SECONDS = 30 * 24 * 60 * 60; // stay logged in for 30 days

// ---------- storage (Upstash Redis REST API) ----------
function redisCredentials() {
  const env = process.env;
  let url = env.KV_REST_API_URL || env.UPSTASH_REDIS_REST_URL;
  let token = env.KV_REST_API_TOKEN || env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) {
    for (const key of Object.keys(env)) {
      if (!url && /(_REST_API_URL|REDIS_REST_URL)$/.test(key)) url = env[key];
      if (!token && /(_REST_API_TOKEN|REDIS_REST_TOKEN)$/.test(key) && !/READ_ONLY/.test(key)) token = env[key];
    }
  }
  return url && token ? { url: url.replace(/\/+$/, ''), token } : null;
}

class ApiError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}

async function redis(command) {
  const creds = redisCredentials();
  if (!creds) throw new ApiError(503, 'storage_not_connected');
  let response;
  try {
    response = await fetch(creds.url, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + creds.token, 'Content-Type': 'application/json' },
      body: JSON.stringify(command),
    });
  } catch (e) {
    throw new ApiError(502, 'storage_error');
  }
  const json = await response.json().catch(() => ({}));
  if (!response.ok || json.error) throw new ApiError(502, 'storage_error');
  return json.result;
}

// ---------- request helpers ----------
function send(res, status, body) {
  res.setHeader('Cache-Control', 'no-store');
  return res.status(status).json(body);
}

function readBody(req) {
  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = null; } }
  return body && typeof body === 'object' ? body : {};
}

function clientIp(req) {
  return String(req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || 'unknown').split(',')[0].trim();
}

// Blocks other websites from sending requests with the visitor's login cookie.
function checkOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return;
  let host = '';
  try { host = new URL(origin).host; } catch (e) { /* bad origin */ }
  if (host !== req.headers.host) throw new ApiError(403, 'bad_origin');
}

// Counts an attempt; returns true once the limit is passed.
async function overLimit(key, max, windowSeconds) {
  const count = Number(await redis(['INCR', key])) || 0;
  if (count === 1) await redis(['EXPIRE', key, windowSeconds]);
  return count > max;
}

// ---------- passwords ----------
function hashPassword(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(String(password), salt, 64, (err, key) => (err ? reject(err) : resolve(key.toString('hex'))));
  });
}

async function makePasswordRecord(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { salt, hash: await hashPassword(password, salt) };
}

async function passwordMatches(password, record) {
  if (!record || !record.salt || !record.hash) return false;
  const hash = await hashPassword(password, record.salt);
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(record.hash, 'hex'));
}

function sameText(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}

// ---------- owner ----------
// Ignores spaces or quotes accidentally pasted around the values in Vercel.
function envValue(name) { return String(process.env[name] || '').trim().replace(/^(['"])(.*)\1$/, '$2').trim(); }
// Accepts the setting under several common names, in any capitalisation (OWNER_PASSWORD, owner_pass, OwnerPwd...).
function envAny(pattern) {
  const key = Object.keys(process.env).find((k) => pattern.test(k) && envValue(k));
  return key ? envValue(key) : '';
}
function ownerEmail() { return envAny(/^owner_?(email|mail|id|login|user(name)?)$/i).toLowerCase(); }
function ownerPassword() { return envAny(/^owner_?(password|pass|pwd)$/i); }
function ownerUser() {
  return { name: envAny(/^owner_?name$/i) || 'Owner', email: ownerEmail(), role: 'owner' };
}

// ---------- users ----------
function userKey(email) { return 'user:' + String(email).trim().toLowerCase(); }

async function getUser(email) {
  const raw = await redis(['GET', userKey(email)]);
  return raw ? JSON.parse(raw) : null;
}

async function saveUser(user) {
  await redis(['SET', userKey(user.email), JSON.stringify(user)]);
}

function publicUser(user) {
  if (!user) return null;
  return {
    name: user.name,
    email: user.email,
    phone: user.phone || '',
    role: user.role,                         // customer | pending | admin | owner
    adminRequest: user.adminRequest || 'none', // none | pending | approved | declined | removed
    createdAt: user.createdAt || null,
    requestedAt: user.requestedAt || null,
  };
}

// ---------- sessions ----------
function readCookie(req, name) {
  const header = String(req.headers.cookie || '');
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > -1 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return '';
}

function sessionCookie(token, maxAge) {
  return SESSION_COOKIE + '=' + token + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=' + maxAge;
}

async function startSession(res, who) {
  const token = crypto.randomBytes(32).toString('hex');
  await redis(['SET', 'session:' + token, who, 'EX', SESSION_SECONDS]);
  res.setHeader('Set-Cookie', sessionCookie(token, SESSION_SECONDS));
}

async function endSession(req, res) {
  const token = readCookie(req, SESSION_COOKIE);
  if (/^[0-9a-f]{64}$/.test(token)) await redis(['DEL', 'session:' + token]);
  res.setHeader('Set-Cookie', sessionCookie('', 0));
}

// Returns the logged-in person (role read fresh every time, so removals take effect at once), or null.
async function currentUser(req) {
  const token = readCookie(req, SESSION_COOKIE);
  if (!/^[0-9a-f]{64}$/.test(token)) return null;
  const who = await redis(['GET', 'session:' + token]);
  if (!who) return null;
  if (who === 'owner') return ownerEmail() && ownerPassword() ? ownerUser() : null;
  return getUser(who);
}

function canEdit(user) { return !!user && (user.role === 'admin' || user.role === 'owner'); }

function handle(fn) {
  return async (req, res) => {
    try {
      await fn(req, res);
    } catch (e) {
      if (e instanceof ApiError) return send(res, e.status, { error: e.code });
      console.error(e);
      return send(res, 500, { error: 'server_error' });
    }
  };
}

// Setup status without revealing any values: shows whether each required setting is present.
function setupStatus() {
  return {
    ownerEmail: !!ownerEmail(),
    ownerPassword: !!ownerPassword(),
    storage: !!redisCredentials(),
  };
}

module.exports = {
  setupStatus, ApiError, redis, send, readBody, clientIp, checkOrigin, overLimit,
  makePasswordRecord, passwordMatches, sameText,
  envValue, ownerEmail, ownerPassword, ownerUser, getUser, saveUser, publicUser, userKey,
  startSession, endSession, currentUser, canEdit, handle,
};
