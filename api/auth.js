// Amarr Salon accounts API.
//
// GET  /api/auth                        -> who is logged in: { user } (null when logged out)
// POST /api/auth  { action: ... }
//   signup         { name, email, phone, password }              staff asking the owner for admin access
//   login          { email, password }                            owner logs in here too (OWNER_EMAIL / OWNER_PASSWORD)
//   logout
//   request-admin                                                 ask again after a decline or removal
//   staff-list                                                    owner only: pending requests + current admins
//   approve | decline | remove   { email }                        owner only

const lib = require('./_lib');

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,189}\.[^\s@]{2,}$/;

function cleanText(v, max) { return String(v == null ? '' : v).trim().slice(0, max); }

async function listUsers(setKey) {
  const emails = (await lib.redis(['SMEMBERS', setKey])) || [];
  if (!emails.length) return [];
  const raws = (await lib.redis(['MGET'].concat(emails.map(lib.userKey)))) || [];
  return raws.filter(Boolean).map((r) => lib.publicUser(JSON.parse(r)));
}

async function requireOwner(req) {
  const me = await lib.currentUser(req);
  if (!me) throw new lib.ApiError(401, 'not_logged_in');
  if (me.role !== 'owner') throw new lib.ApiError(403, 'owner_only');
  return me;
}

async function me(req, res) {
  const user = await lib.currentUser(req);
  const body = { user: lib.publicUser(user), setup: lib.setupStatus() };
  if (user && user.role === 'owner') body.pendingCount = Number(await lib.redis(['SCARD', 'admin:requests'])) || 0;
  return lib.send(res, 200, body);
}

async function signup(req, res, body) {
  if (await lib.overLimit('limit:signup:' + lib.clientIp(req), 10, 60 * 60)) throw new lib.ApiError(429, 'too_many_attempts');
  const name = cleanText(body.name, 60);
  const email = cleanText(body.email, 254).toLowerCase();
  const phone = cleanText(body.phone, 20).replace(/[^\d+\s-]/g, '');
  const password = String(body.password || '');
  if (!name) throw new lib.ApiError(400, 'name_required');
  if (!EMAIL_RE.test(email)) throw new lib.ApiError(400, 'bad_email');
  if (password.length < 8 || password.length > 200) throw new lib.ApiError(400, 'weak_password');
  if (email === lib.ownerEmail()) throw new lib.ApiError(409, 'email_taken');

  const wantsAdmin = true; // customers don't have accounts: every sign-up is a staff request for the owner
  const now = new Date().toISOString();
  const user = Object.assign({
    name, email, phone,
    role: wantsAdmin ? 'pending' : 'customer',
    adminRequest: wantsAdmin ? 'pending' : 'none',
    createdAt: now,
    requestedAt: wantsAdmin ? now : null,
  }, await lib.makePasswordRecord(password));

  const created = await lib.redis(['SET', lib.userKey(email), JSON.stringify(user), 'NX']);
  if (!created) throw new lib.ApiError(409, 'email_taken');
  if (wantsAdmin) await lib.redis(['SADD', 'admin:requests', email]);
  await lib.startSession(res, email);
  return lib.send(res, 200, { user: lib.publicUser(user) });
}

async function login(req, res, body) {
  const email = cleanText(body.email, 254).toLowerCase();
  const password = String(body.password || '');
  const ip = lib.clientIp(req);
  if (await lib.overLimit('limit:login-ip:' + ip, 30, 15 * 60)) throw new lib.ApiError(429, 'too_many_attempts');
  if (await lib.overLimit('limit:login:' + email, 10, 15 * 60)) throw new lib.ApiError(429, 'too_many_attempts');

  if (email && email === lib.ownerEmail()) {
    const ownerPassword = lib.ownerPassword();
    if (!ownerPassword) throw new lib.ApiError(503, 'owner_not_set');
    if (!lib.sameText(password, ownerPassword)) throw new lib.ApiError(401, 'wrong_login');
    await lib.redis(['DEL', 'limit:login:' + email]);
    await lib.startSession(res, 'owner');
    return lib.send(res, 200, { user: lib.ownerUser() });
  }

  const user = email ? await lib.getUser(email) : null;
  if (!user || !(await lib.passwordMatches(password, user))) throw new lib.ApiError(401, 'wrong_login');
  await lib.redis(['DEL', 'limit:login:' + email]);
  await lib.startSession(res, user.email);
  return lib.send(res, 200, { user: lib.publicUser(user) });
}

async function requestAdmin(req, res) {
  const user = await lib.currentUser(req);
  if (!user) throw new lib.ApiError(401, 'not_logged_in');
  if (user.role === 'owner' || user.role === 'admin') return lib.send(res, 200, { user: lib.publicUser(user) });
  user.role = 'pending';
  user.adminRequest = 'pending';
  user.requestedAt = new Date().toISOString();
  await lib.saveUser(user);
  await lib.redis(['SADD', 'admin:requests', user.email]);
  return lib.send(res, 200, { user: lib.publicUser(user) });
}

async function staffList(req, res) {
  await requireOwner(req);
  const requests = await listUsers('admin:requests');
  const admins = await listUsers('admin:list');
  requests.sort((a, b) => String(a.requestedAt).localeCompare(String(b.requestedAt)));
  admins.sort((a, b) => a.name.localeCompare(b.name));
  return lib.send(res, 200, { requests, admins });
}

async function decide(req, res, body, action) {
  await requireOwner(req);
  const email = cleanText(body.email, 254).toLowerCase();
  const user = email ? await lib.getUser(email) : null;
  if (!user) throw new lib.ApiError(404, 'user_not_found');

  if (action === 'approve') {
    if (user.role !== 'pending') throw new lib.ApiError(409, 'no_pending_request');
    user.role = 'admin';
    user.adminRequest = 'approved';
    await lib.saveUser(user);
    await lib.redis(['SREM', 'admin:requests', email]);
    await lib.redis(['SADD', 'admin:list', email]);
  } else if (action === 'decline') {
    if (user.role !== 'pending') throw new lib.ApiError(409, 'no_pending_request');
    user.role = 'customer';
    user.adminRequest = 'declined';
    await lib.saveUser(user);
    await lib.redis(['SREM', 'admin:requests', email]);
  } else if (action === 'remove') {
    if (user.role !== 'admin') throw new lib.ApiError(409, 'not_an_admin');
    user.role = 'customer';
    user.adminRequest = 'removed';
    await lib.saveUser(user);
    await lib.redis(['SREM', 'admin:list', email]);
  }
  return staffList(req, res);
}

module.exports = lib.handle(async (req, res) => {
  if (req.method === 'GET') return me(req, res);
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'GET, POST');
    return lib.send(res, 405, { error: 'method_not_allowed' });
  }
  lib.checkOrigin(req);
  const body = lib.readBody(req);
  switch (body.action) {
    case 'signup': return signup(req, res, body);
    case 'login': return login(req, res, body);
    case 'logout': await lib.endSession(req, res); return lib.send(res, 200, { user: null });
    case 'request-admin': return requestAdmin(req, res);
    case 'staff-list': return staffList(req, res);
    case 'approve':
    case 'decline':
    case 'remove': return decide(req, res, body, body.action);
    default: return lib.send(res, 400, { error: 'unknown_action' });
  }
});
