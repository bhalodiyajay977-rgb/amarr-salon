// Amarr Salon website content API.
//
// GET  /api/content          -> { data } : the live website content (offers, prices, photos...)
// POST /api/content { data } -> save new content. Only a logged-in admin or the owner can do this.

const lib = require('./_lib');

const CONTENT_KEY = 'amarr:content';
const MAX_JSON_BYTES = 4000000; // keeps requests under Vercel's 4.5 MB body limit

function looksLikeContent(d) {
  return d && typeof d === 'object' && !Array.isArray(d)
    && typeof d.name === 'string'
    && Array.isArray(d.offers)
    && d.services && typeof d.services === 'object';
}

module.exports = lib.handle(async (req, res) => {
  if (req.method === 'GET') {
    if (req.query && req.query.fresh) {
      res.setHeader('Cache-Control', 'no-store');
    } else {
      // Browsers always re-check; Vercel's edge keeps a copy for 10 seconds so the site stays fast.
      res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');
      res.setHeader('Vercel-CDN-Cache-Control', 'max-age=10');
    }
    let value;
    try {
      value = await lib.redis(['GET', CONTENT_KEY]);
    } catch (e) {
      // Storage not connected yet: the page falls back to the content built into index.html.
      return res.status(404).json({ error: e.code || 'storage_error' });
    }
    if (!value) return res.status(404).json({ error: 'empty' });
    return res.status(200).json({ data: JSON.parse(value) });
  }

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'GET, POST');
    return lib.send(res, 405, { error: 'method_not_allowed' });
  }

  lib.checkOrigin(req);
  const user = await lib.currentUser(req);
  if (!user) return lib.send(res, 401, { error: 'not_logged_in' });
  if (!lib.canEdit(user)) return lib.send(res, 403, { error: 'not_admin' });

  const body = lib.readBody(req);
  if (!looksLikeContent(body.data)) return lib.send(res, 400, { error: 'invalid_content' });
  const json = JSON.stringify(body.data);
  if (Buffer.byteLength(json) > MAX_JSON_BYTES) return lib.send(res, 413, { error: 'too_large' });

  await lib.redis(['SET', CONTENT_KEY, json]);
  return lib.send(res, 200, { ok: true });
});
