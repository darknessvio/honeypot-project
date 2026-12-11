'use strict';

const privateFields = new Set([
  'password', 'confirmpassword', 'currentpassword', 'newpassword', 'email',
  'csrf', 'csrftoken', 'csrf_token', '_csrf',
]);
const transportSecrets = new Set([
  'cookie', 'authorization', 'sid', 'session', 'sessionid', 'session_id',
  'session-id', 'remnants.sid', 'rr_sid',
]);

function isRealAccountPath(pathname) {
  return ['/register', '/login', '/logout'].includes(pathname) ||
    pathname === '/account' || pathname.startsWith('/account/');
}

function redactSensitiveValues(value, accountPath) {
  if (Array.isArray(value)) return value.map(child => redactSensitiveValues(child, accountPath));
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value)
    .filter(([key]) => {
      const normalized = key.toLowerCase();
      return !transportSecrets.has(normalized) && (!accountPath || !privateFields.has(normalized));
    })
    .map(([key, child]) => [key, redactSensitiveValues(child, accountPath)]));
}

function safeQuery(req) {
  const rawQuery = req.originalUrl.includes('?') ? req.originalUrl.split('?')[1] : '';
  const query = new URLSearchParams(rawQuery);
  let changed = false;
  for (const key of [...query.keys()]) {
    const normalized = key.toLowerCase();
    if (transportSecrets.has(normalized) ||
        (isRealAccountPath(req.path) && privateFields.has(normalized))) {
      query.delete(key);
      changed = true;
    }
  }
  return changed ? query.toString() : rawQuery;
}

function bodyForLog(req, body) {
  if (!body || (typeof body === 'object' && Object.keys(body).length === 0)) return '';
  if (typeof body === 'string') return body;
  if (req.is('application/json')) return JSON.stringify(body);
  if (body && typeof body === 'object' && !Array.isArray(body) &&
      Object.values(body).every(value =>
        typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean')) {
    return new URLSearchParams(Object.entries(body).map(([key, value]) => [key, String(value)])).toString();
  }
  return JSON.stringify(body);
}

function prepareRequestLog(req) {
  const accountPath = isRealAccountPath(req.path);
  const body = req.body && ['POST', 'PUT', 'PATCH'].includes(req.method)
    ? redactSensitiveValues(req.body, accountPath)
    : req.body;
  return { query: safeQuery(req), body: bodyForLog(req, body) };
}

module.exports = { prepareRequestLog };
