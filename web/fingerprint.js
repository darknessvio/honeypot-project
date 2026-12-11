'use strict';

const crypto = require('crypto');
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { sendEvent } = require('./log-event');

const router = express.Router();
const cookieName = 'rr_sid';
const cookiePattern = /^[a-f0-9]{64}$/;
const seenSessions = new Set();
const MAX_SEEN_SESSIONS = 50000;

const rateLimitMiddleware = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
});

function trackingSidMiddleware(req, res, next) {
  const cookieHeader = typeof req.headers.cookie === 'string' ? req.headers.cookie : '';
  const match = cookieHeader.split(';').map(part => part.trim())
    .find(part => part.startsWith(`${cookieName}=`));
  let token = match ? match.slice(cookieName.length + 1) : '';
  if (!cookiePattern.test(token)) {
    token = crypto.randomBytes(32).toString('hex');
    res.cookie(cookieName, token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: Boolean(req.secure),
      maxAge: 365 * 24 * 60 * 60 * 1000,
      path: '/',
    });
  }
  req.trackingSid = crypto.createHash('sha256').update(token).digest('hex');
  next();
}

function headerNamesInOrder(req) {
  const names = [];
  for (let index = 0; index < req.rawHeaders.length; index += 2) {
    names.push(req.rawHeaders[index]);
  }
  return names;
}

function logFirstHeaderFingerprint(req) {
  const sid = req.trackingSid;
  if (seenSessions.has(sid)) return;
  if (seenSessions.size >= MAX_SEEN_SESSIONS) {
    seenSessions.delete(seenSessions.values().next().value);
  }
  seenSessions.add(sid);

  const headerNames = headerNamesInOrder(req);
  const orderHash = crypto.createHash('sha256').update(headerNames.join('\n')).digest('hex');
  sendEvent(req, 'header_fp', {
    sid,
    headerNames,
    acceptLanguage: req.get('accept-language') || '',
    acceptEncoding: req.get('accept-encoding') || '',
    orderHash,
  });
}

function cleanText(value, maxLength) {
  return typeof value === 'string' ? value.slice(0, maxLength) : '';
}

function cleanNumber(value, max, fallback = 0) {
  return Number.isFinite(value) && value >= 0 ? Math.min(Math.floor(value), max) : fallback;
}

function cleanList(value, maxItems, maxLength) {
  if (!Array.isArray(value)) return [];
  return value.slice(0, maxItems)
    .filter(item => typeof item === 'string')
    .map(item => item.slice(0, maxLength));
}

function normalizeFingerprint(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  if (typeof input.userAgent !== 'string' || typeof input.platform !== 'string' ||
      typeof input.timezone !== 'string') return null;

  const screenInput = input.screen && typeof input.screen === 'object' ? input.screen : {};
  const webglInput = input.webgl && typeof input.webgl === 'object' ? input.webgl : {};
  const behaviorInput = input.behavior && typeof input.behavior === 'object' ? input.behavior : {};
  const screen = {
    width: cleanNumber(screenInput.width, 30000),
    height: cleanNumber(screenInput.height, 30000),
    pixelRatio: Number.isFinite(screenInput.pixelRatio)
      ? Math.max(0, Math.min(screenInput.pixelRatio, 10))
      : 1,
  };

  return {
    userAgent: cleanText(input.userAgent, 500),
    platform: cleanText(input.platform, 120),
    languages: cleanList(input.languages, 10, 40),
    timezone: cleanText(input.timezone, 100),
    screen,
    hardwareConcurrency: cleanNumber(input.hardwareConcurrency, 256),
    deviceMemory: Number.isFinite(input.deviceMemory)
      ? Math.max(0, Math.min(input.deviceMemory, 1024))
      : 0,
    touchPoints: cleanNumber(input.touchPoints, 100),
    canvasHash: cleanText(input.canvasHash, 80),
    webgl: {
      vendor: cleanText(webglInput.vendor, 200),
      renderer: cleanText(webglInput.renderer, 200),
    },
    fonts: cleanList(input.fonts, 24, 80),
    automation: cleanList(input.automation, 10, 80),
    behavior: {
      mouseMoves: cleanNumber(behaviorInput.mouseMoves, 1000000),
      scrolls: cleanNumber(behaviorInput.scrolls, 1000000),
      timeOnPage: cleanNumber(behaviorInput.timeOnPage, 86400),
    },
  };
}

function classifyBrowser(input) {
  const value = `${input.userAgent} ${input.platform}`;
  const os = /Android/i.test(value) ? 'Android'
    : /iPhone|iPad|iPod/i.test(value) ? 'iOS'
      : /Windows/i.test(value) ? 'Windows'
        : /Mac OS|Macintosh|MacIntel/i.test(value) ? 'macOS'
          : /Linux|X11/i.test(value) ? 'Linux' : 'Unknown';
  const browser = /Edg\//i.test(value) ? 'Edge'
    : /Firefox\//i.test(value) ? 'Firefox'
      : /Chrome\//i.test(value) ? 'Chrome'
        : /Safari\//i.test(value) && !/Chrome\//i.test(value) ? 'Safari'
          : /curl\//i.test(value) ? 'curl' : 'Unknown';
  const device = /iPad|Tablet/i.test(value) ? 'tablet'
    : /Mobile|Android|iPhone|iPod/i.test(value) ? 'mobile' : 'desktop';
  return { os, browser, device };
}

function fingerprintHash(fingerprint) {
  const stableFields = {
    userAgent: fingerprint.userAgent,
    platform: fingerprint.platform,
    languages: fingerprint.languages,
    timezone: fingerprint.timezone,
    screen: fingerprint.screen,
    hardwareConcurrency: fingerprint.hardwareConcurrency,
    deviceMemory: fingerprint.deviceMemory,
    touchPoints: fingerprint.touchPoints,
    canvasHash: fingerprint.canvasHash,
    webgl: fingerprint.webgl,
    fonts: fingerprint.fonts,
    automation: fingerprint.automation,
  };
  return crypto.createHash('sha256').update(JSON.stringify(stableFields)).digest('hex');
}

router.post('/', (req, res) => {
  const fingerprint = normalizeFingerprint(req.body);
  if (!fingerprint) return res.status(400).json({ error: 'Invalid fingerprint payload' });
  const { os, browser, device } = classifyBrowser(fingerprint);
  sendEvent(req, 'fingerprint', {
    sid: req.trackingSid,
    fpHash: fingerprintHash(fingerprint),
    os,
    browser,
    device,
    automation: fingerprint.automation,
    screen: fingerprint.screen,
    timezone: fingerprint.timezone,
    languages: fingerprint.languages,
    webgl: fingerprint.webgl,
    canvasHash: fingerprint.canvasHash,
    behavior: fingerprint.behavior,
  });
  return res.sendStatus(204);
});

module.exports = {
  fingerprintHash,
  normalizeFingerprint,
  headerNamesInOrder,
  logFirstHeaderFingerprint,
  rateLimitMiddleware,
  router,
  trackingSidMiddleware,
};
