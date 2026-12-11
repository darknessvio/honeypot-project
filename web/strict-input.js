'use strict';

const { validateRequestInput } = require('./security');
const { hasInjectionPayload } = require('./injection');

const forbiddenKey = /[$.]/;

function isFlatSafeObject(value) {
  if (value === undefined) return true;
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  return Object.entries(value).every(([key, child]) =>
    !forbiddenKey.test(key) &&
    (typeof child === 'string' || (typeof child === 'number' && Number.isFinite(child)) ||
      typeof child === 'boolean'));
}

function strictInput(req, res, next) {
  if (req.path === '/search' && hasInjectionPayload(req.originalUrl, req.query, req.body)) {
    return res.status(400).render('fake-search-error', { title: 'Search temporarily unavailable' });
  }
  if (![req.body, req.query, req.params].every(isFlatSafeObject)) {
    return res.status(400).render('error', {
      title: 'Invalid request',
      message: 'The request contains unsupported input.',
    });
  }
  return validateRequestInput(req, res, next);
}

module.exports = { strictInput };
