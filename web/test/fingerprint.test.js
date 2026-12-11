'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {
  fingerprintHash,
  headerNamesInOrder,
  normalizeFingerprint,
  trackingSidMiddleware,
} = require('../fingerprint');

function sampleFingerprint() {
  return {
    userAgent: 'Mozilla/5.0 Chrome/130.0',
    platform: 'Linux x86_64',
    languages: ['en-US', 'en'],
    timezone: 'Europe/London',
    screen: { width: 1920, height: 1080, pixelRatio: 1 },
    hardwareConcurrency: 8,
    deviceMemory: 8,
    touchPoints: 0,
    canvasHash: 'abc123',
    webgl: { vendor: 'Example GPU', renderer: 'Example Renderer' },
    fonts: ['Arial', 'Georgia'],
    automation: [],
    behavior: { mouseMoves: 12, scrolls: 2, timeOnPage: 5 },
  };
}

test('fingerprint payloads are normalized and behavior does not change the stable hash', () => {
  const first = normalizeFingerprint(sampleFingerprint());
  const second = normalizeFingerprint({
    ...sampleFingerprint(),
    behavior: { mouseMoves: 40, scrolls: 9, timeOnPage: 60 },
  });
  assert.ok(first);
  assert.equal(fingerprintHash(first), fingerprintHash(second));
  assert.equal(normalizeFingerprint([]), null);
  assert.equal(normalizeFingerprint({ userAgent: 'browser' }), null);
});

test('tracking cookie is long-lived and only its derived identifier is retained', () => {
  let cookie;
  const response = {
    cookie(name, value, options) {
      cookie = { name, value, options };
    },
  };
  const request = { headers: {}, secure: true };
  trackingSidMiddleware(request, response, () => {});

  assert.equal(cookie.name, 'rr_sid');
  assert.equal(cookie.options.httpOnly, true);
  assert.equal(cookie.options.sameSite, 'lax');
  assert.equal(cookie.options.secure, true);
  assert.ok(cookie.options.maxAge >= 365 * 24 * 60 * 60 * 1000);
  assert.notEqual(request.trackingSid, cookie.value);
  assert.match(request.trackingSid, /^[a-f0-9]{64}$/);
});

test('header names preserve the received order without retaining values', () => {
  const names = headerNamesInOrder({
    rawHeaders: ['Host', 'example.test', 'Accept', '*/*', 'Cookie', 'secret'],
  });
  assert.deepEqual(names, ['Host', 'Accept', 'Cookie']);
});
