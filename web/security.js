'use strict';

const crypto = require('crypto');

const FORBIDDEN_KEY = /(^\$)|\./;

function isSafeInputObject(value) {
  if (value === undefined) return true;
  if (value == null || typeof value !== 'object' || Array.isArray(value)) return false;
  return Object.entries(value).every(([key, child]) =>
    !FORBIDDEN_KEY.test(key) &&
    (typeof child === 'string' || (typeof child === 'number' && Number.isFinite(child))));
}

function validateRequestInput(req, res, next) {
  if (req.body === undefined && !['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    return res.status(400).render('error', {
      title: 'Invalid request',
      message: 'The request contains unsupported input.',
    });
  }
  if (![req.body, req.query, req.params].every(isSafeInputObject)) {
    return res.status(400).render('error', {
      title: 'Invalid request',
      message: 'The request contains unsupported input.',
    });
  }
  next();
}

function ensureCsrfToken(req, res, next) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  res.locals.csrfToken = req.session.csrfToken;
  next();
}

function requireCsrf(req, res, next) {
  const expected = req.session.csrfToken;
  const supplied = req.body && req.body._csrf;
  if (typeof expected !== 'string' || typeof supplied !== 'string') {
    return res.status(403).render('error', {
      title: 'Request could not be verified',
      message: 'Return to the form and submit it again.',
    });
  }
  const expectedBytes = Buffer.from(expected);
  const suppliedBytes = Buffer.from(supplied);
  if (expectedBytes.length !== suppliedBytes.length ||
      !crypto.timingSafeEqual(expectedBytes, suppliedBytes)) {
    return res.status(403).render('error', {
      title: 'Request could not be verified',
      message: 'Return to the form and submit it again.',
    });
  }
  next();
}

module.exports = {
  ensureCsrfToken,
  requireCsrf,
  validateRequestInput,
};
