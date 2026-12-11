'use strict';

const express = require('express');
const { rateLimit } = require('express-rate-limit');
const AccessRequest = require('../models/AccessRequest');
const Item = require('../models/Item');
const { ensureCsrfToken, requireCsrf, validateRequestInput } = require('../security');
const { hasInjectionPayload } = require('../injection');
const { sendEvent } = require('../log-event');

const router = express.Router();
const requestLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
});

function renderFakeDbError(res) {
  return res.status(200).render('fake-db-error', { title: 'Request could not be completed' });
}

router.get('/access/request', validateRequestInput, async (req, res) => {
  const itemId = req.query.item;
  if (typeof itemId !== 'string' || !/^[a-f\d]{24}$/i.test(itemId)) {
    return res.status(404).render('error', {
      title: 'Record not found',
      message: 'The requested record is not available.',
    });
  }
  const item = await Item.findOne({ _id: itemId, access: 'restricted' })
    .select('title author year')
    .lean();
  if (!item) {
    return res.status(404).render('error', {
      title: 'Record not found',
      message: 'The requested record is not available.',
    });
  }
  ensureCsrfToken(req, res, () => {});
  res.render('access-request', {
    title: 'Request Restricted Access',
    item,
    error: null,
    submitted: false,
    prefill: req.user ? { name: req.user.username, email: req.user.email } : { name: '', email: '' },
  });
});

router.post('/access/request', requestLimiter, (req, res, next) => {
  if (hasInjectionPayload(req.originalUrl, req.body)) return renderFakeDbError(res);
  validateRequestInput(req, res, next);
}, requireCsrf, async (req, res) => {
  if (req.body.website) sendEvent(req, 'bot_trap', { trap: 'access_request_website' });
  const itemId = req.query.item;
  if (typeof itemId !== 'string' || !/^[a-f\d]{24}$/i.test(itemId)) {
    return res.status(404).render('error', {
      title: 'Record not found',
      message: 'The requested record is not available.',
    });
  }
  const item = await Item.findOne({ _id: itemId, access: 'restricted' }).select('title').lean();
  if (!item) {
    return res.status(404).render('error', {
      title: 'Record not found',
      message: 'The requested record is not available.',
    });
  }

  const name = typeof req.body.name === 'string' ? req.body.name.trim().slice(0, 120) : '';
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase().slice(0, 254) : '';
  const institution = typeof req.body.institution === 'string' ? req.body.institution.trim().slice(0, 160) : '';
  const rawReason = typeof req.body.reason === 'string' ? req.body.reason : '';
  const reason = rawReason.slice(0, 200);
  if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !institution || !reason) {
    return res.status(400).render('access-request', {
      title: 'Request Restricted Access',
      item,
      error: 'Complete each field with valid information.',
      submitted: false,
      prefill: req.user ? { name: req.user.username, email: req.user.email } : { name, email },
    });
  }
  await AccessRequest.create({
    itemId,
    userId: req.user ? req.user._id : null,
    name,
    email,
    institution,
    reason,
  });
  sendEvent(req, 'access_request', {
    item: itemId,
    name,
    email,
    institution,
    reasonLength: rawReason.length,
    reason: reason.slice(0, 200),
  });
  res.render('access-request', {
    title: 'Request Restricted Access',
    item,
    error: null,
    submitted: true,
    prefill: req.user ? { name: req.user.username, email: req.user.email } : { name: '', email: '' },
  });
});

module.exports = router;
