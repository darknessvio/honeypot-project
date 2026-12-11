'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { prepareRequestLog } = require('../request-log');

function request(path, body, originalUrl = path) {
  return {
    path,
    method: 'POST',
    originalUrl,
    body,
    is: type => type === 'application/x-www-form-urlencoded',
  };
}

test('real account request logs omit credentials, email, CSRF, and transport secrets', () => {
  const logged = prepareRequestLog(request('/login', {
    username: 'reader',
    password: 'UniqueReal123',
    email: 'reader@example.test',
    csrf_token: 'csrf-secret',
    sessionId: 'session-secret',
    cookie: 'cookie-secret',
    authorization: 'authorization-secret',
  }, '/login?email=reader%40example.test&password=UniqueReal123&sid=session-secret'));

  for (const secret of [
    'UniqueReal123', 'reader@example.test', 'csrf-secret', 'session-secret',
    'cookie-secret', 'authorization-secret',
  ]) {
    assert.ok(!JSON.stringify(logged).includes(secret), `logged ${secret}`);
  }
  assert.match(logged.body, /username=reader/);
});

test('bait login request retains submitted passwords but never transport secrets', () => {
  const logged = prepareRequestLog(request('/admin', {
    username: 'staff',
    password: 'UniqueBait456',
    sessionId: 'session-secret',
    cookie: 'cookie-secret',
    authorization: 'authorization-secret',
  }));

  assert.match(logged.body, /password=UniqueBait456/);
  for (const secret of ['session-secret', 'cookie-secret', 'authorization-secret']) {
    assert.ok(!logged.body.includes(secret), `logged ${secret}`);
  }
});
