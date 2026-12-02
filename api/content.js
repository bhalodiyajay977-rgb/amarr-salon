// Amarr Salon website content API (Vercel serverless function).
//
// GET  /api/content            -> { data } : the live website content (offers, prices, photos...)
// POST /api/content            -> body { password, data }    : save new content (staff only)
// POST /api/content            -> body { password, verify }  : check the admin password
//
// Needs two things set in the Vercel project:
//   1. ADMIN_PASSWORD environment variable (the staff login password)
//   2. An Upstash Redis store connected from the Vercel Marketplace (adds the REST URL + token env vars)

const crypto = require('crypto');

const CONTENT_KEY = 'amarr:content';
const MAX_JSON_BYTES = 4000000;      // keeps requests under Vercel's 4.5 MB body limit
const MAX_FAILED_LOGINS = 10;        // per IP address
const LOCKOUT_SECONDS = 15 * 60;

function redisCredentials() {
  const env = process.env;
  let url = env.KV_REST_API_URL || env.UPSTASH_REDIS_REST_URL;
  let token = env.KV_REST_API_TOKEN || env.UPSTASH_REDIS_REST_TOKEN;
  // The Marketplace lets people choose a custom prefix for the variables, so fall back to any matching name.
  if (!url || !token) {
    for (const key of Object.keys(env)) {
      if (!url && /(_REST_API_URL|REDIS_REST_URL)$/.test(key)) url = env[key];
      if (!token && /(_REST_API_TOKEN|REDIS_REST_TOKEN)$/.test(key) && !/READ_ONLY/.test(key)) token = env[key];
    }
  }
  return url && token ? { url: url.replace(/\/+$/, ''), token } : null;
}

async function redis(creds, command) {
  const response = await fetch(creds.url, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + creds.token, 'Content-Type': 'application/json' },
    body: JSON.stringify(command),
  });
  const json = await response.json().catch(() => ({}));
  if (!response.ok || json.error) throw new Error(json.error || 'redis status ' + response.status);
  return json.result;
}

function samePassword(given, expected) {
  const a = crypto.createHash('sha256').update(String(given)).digest();
  const b = crypto.createHash('sha256').update(String(expected)).digest();
  return crypto.timingSafeEqual(a, b);
}

function clientIp(req) {
  return String(req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || 'unknown').split(',')[0].trim();
}

function looksLikeContent(d) {
  return d && typeof d === 'object' && !Array.isArray(d)
    && typeof d.name === 'string'
    && Array.isArray(d.offers)
    && d.services && typeof d.services === 'object';
}

function readBody(req) {
  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { body = null; } }
  return body && typeof body === 'object' ? body : {};
}

module.exports = async function handler(req, res) {
  const creds = redisCredentials();

  if (req.method === 'GET') {
    const fresh = req.query && req.query.fresh;
    if (fresh) {
      res.setHeader('Cache-Control', 'no-store');
    } else {
      // Browsers always re-check; Vercel's edge keeps a copy for 10 seconds so the site stays fast.
      res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
      res.setHeader('Vercel-CDN-Cache-Control', 'max-age=10');
    }
    if (!creds) return res.status(404).json({ error: 'storage_not_connected' });
    try {
      const value = await redis(creds, ['GET', CONTENT_KEY]);
      if (!value) return res.status(404).json({ error: 'empty' });
      return res.status(200).json({ data: JSON.parse(value) });
    } catch (e) {
      return res.status(502).json({ error: 'storage_error' });
    }
  }

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'GET, POST');
    return res.status(405).json({ error: 'method_not_allowed' });
  }

  res.setHeader('Cache-Control', 'no-store');
  const adminPassword = process.env.ADMIN_PASSWORD;
  if (!adminPassword) return res.status(503).json({ error: 'password_not_set' });
  if (!creds) return res.status(503).json({ error: 'storage_not_connected' });

  const body = readBody(req);
  const failKey = 'amarr:failed-logins:' + clientIp(req);

  try {
    const failures = Number(await redis(creds, ['GET', failKey])) || 0;
    if (failures >= MAX_FAILED_LOGINS) return res.status(429).json({ error: 'too_many_attempts' });
  } catch (e) {
    return res.status(502).json({ error: 'storage_error' });
  }

  if (!samePassword(body.password || '', adminPassword)) {
    try {
      await redis(creds, ['INCR', failKey]);
      await redis(creds, ['EXPIRE', failKey, LOCKOUT_SECONDS]);
    } catch (e) { /* counting failures is best effort */ }
    return res.status(401).json({ error: 'wrong_password' });
  }
  try { await redis(creds, ['DEL', failKey]); } catch (e) { /* ignore */ }

  if (body.verify) return res.status(200).json({ ok: true });

  if (!looksLikeContent(body.data)) return res.status(400).json({ error: 'invalid_content' });
  const json = JSON.stringify(body.data);
  if (Buffer.byteLength(json) > MAX_JSON_BYTES) return res.status(413).json({ error: 'too_large' });

  try {
    await redis(creds, ['SET', CONTENT_KEY, json]);
  } catch (e) {
    return res.status(502).json({ error: 'storage_error' });
  }
  return res.status(200).json({ ok: true });
};
