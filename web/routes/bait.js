'use strict';

const express = require('express');
const { hasInjectionPayload } = require('../injection');
const { sendEvent } = require('../log-event');

const router = express.Router();
const fakeApiKey = process.env.HONEYPOT_FAKE_API_KEY || 'FAKE-REMNANTS-API-KEY-2026';
const fakeDbPassword = process.env.HONEYPOT_FAKE_DB_PASSWORD || 'FAKE-REMNANTS-DB-PASSWORD';
const FAKE_LOGIN_ERROR = 'Database error: authentication query failed. Please retry.';

function bait(req, res, baitName, status = 200, contentType = 'html') {
  sendEvent(req, 'bait_hit', { bait: baitName, path: req.path, method: req.method });
  res.status(status);
  if (contentType === 'text') return res.type('text/plain').send(FAKE_LOGIN_ERROR);
  return res.render('fake-bait', { title: 'Staff Archive', message: FAKE_LOGIN_ERROR });
}

function baitLogin(baitName, title) {
  return (req, res) => {
    sendEvent(req, 'bait_hit', { bait: baitName, path: req.path, method: req.method });
    if (hasInjectionPayload(req.originalUrl, req.body)) {
      return res.status(200).render('fake-db-error', { title: 'Staff Sign In' });
    }
    return res.status(200).render('bait-login', { title, action: req.path, baitName });
  };
}

router.get('/staff-login', baitLogin('staff-login', 'Staff Sign In'));
router.post('/staff-login', baitLogin('staff-login', 'Staff Sign In'));
router.get('/admin', baitLogin('admin', 'Staff Administration'));
router.post('/admin', baitLogin('admin', 'Staff Administration'));
router.get('/wp-login.php', baitLogin('wp-login', 'WordPress Sign In'));
router.post('/wp-login.php', baitLogin('wp-login', 'WordPress Sign In'));
router.get('/phpmyadmin', baitLogin('phpmyadmin', 'phpMyAdmin Database Sign In'));
router.post('/phpmyadmin', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: 'phpmyadmin', path: req.path, method: req.method });
  if (hasInjectionPayload(req.originalUrl, req.body)) {
    return res.status(200).render('fake-db-error', { title: 'phpMyAdmin' });
  }
  return res.status(401).type('text/plain')
    .send("Access denied for user 'root'@'localhost' (using password: YES)");
});

router.get('/.env', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: '.env', path: req.path, method: req.method });
  res.type('text/plain').send([
    'APP_NAME=RepositoryOfRemnants',
    `FAKE_API_KEY=${fakeApiKey}`,
    `FAKE_DB_PASSWORD=${fakeDbPassword}`,
  ].join('\n') + '\n');
});

router.get('/.git/config', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: '.git/config', path: req.path, method: req.method });
  res.type('text/plain').send('[remote "origin"]\n\turl = https://example.invalid/repository-of-remnants.git\n');
});

router.get('/backup.zip', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: 'backup.zip', path: req.path, method: req.method });
  res.setHeader('Content-Disposition', 'attachment; filename="backup.zip"');
  res.type('application/zip').send(Buffer.from('PK\x05\x06' + '\x00'.repeat(18), 'binary'));
});

router.get('/db-backup.sql', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: 'db-backup.sql', path: req.path, method: req.method });
  res.type('text/plain').send('-- Simulated archive database backup\n-- No database records are available in this decoy.\n');
});

router.get('/api/v1/users', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: 'api-users', path: req.path, method: req.method });
  res.json({ users: [{ id: 1, username: 'archive-admin', role: 'administrator' }] });
});

router.get('/api/v1/archives', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: 'api-archives', path: req.path, method: req.method });
  res.json({ archives: [{ id: 'AR-2024-018', title: 'Internal Incident Reports 2024', access: 'restricted' }] });
});

router.all('/api/v1/internal', (req, res) => {
  if (req.query.key === fakeApiKey) {
    sendEvent(req, 'honeytoken', { token: 'fake-api-key', path: req.path, via: 'query' });
  }
  return bait(req, res, 'internal-api');
});

router.get('/server-status', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: 'server-status', path: req.path, method: req.method });
  res.type('text/plain').send('Server status: active workers 2; uptime 14 days.\n');
});

router.post('/xmlrpc.php', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: 'xmlrpc', path: req.path, method: req.method });
  res.type('text/xml').send('<?xml version="1.0"?><methodResponse><fault><value><string>Invalid method call</string></value></fault></methodResponse>');
});

router.get('/xmlrpc.php', (req, res) => {
  sendEvent(req, 'bait_hit', { bait: 'xmlrpc', path: req.path, method: req.method });
  res.type('text/xml').send('<?xml version="1.0"?><methodResponse><fault><value><string>Invalid method call</string></value></fault></methodResponse>');
});

router.get('/robots.txt', (req, res, next) => {
  if (req.path !== '/robots.txt') return next();
  sendEvent(req, 'bait_hit', { bait: 'robots.txt', path: req.path, method: req.method });
  res.type('text/plain').send([
    'User-agent: *',
    'Disallow: /admin',
    'Disallow: /staff-login',
    'Disallow: /.env',
    'Disallow: /internal/archive-backup',
  ].join('\n') + '\n');
});

module.exports = router;
