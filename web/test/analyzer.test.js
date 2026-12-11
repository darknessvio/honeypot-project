'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { analyzeEvents, buildReport } = require('../../analyze/analyze');

const at = seconds => new Date(Date.UTC(2026, 11, 11, 12, 0, seconds)).toISOString();

test('shared sid and fingerprint hashes merge attackers and expose device and tool profiles', () => {
  const sid = 'derived-session-a';
  const fpHash = 'stable-fingerprint-a';
  const common = { sid };
  const events = [
    {
      time: at(0), source: 'web', ip: '198.51.100.10', type: 'fingerprint',
      data: {
        ...common, fpHash, os: 'Linux', browser: 'Chrome', device: 'desktop',
        automation: ['webdriver'], screen: { width: 1440, height: 900, pixelRatio: 1 },
        timezone: 'Europe/London', languages: ['en-GB'], webgl: { vendor: 'GPU', renderer: 'Renderer' },
        canvasHash: 'canvas-a', behavior: { mouseMoves: 0, scrolls: 0, timeOnPage: 1 },
      },
    },
    {
      time: at(1), source: 'web', ip: '203.0.113.15', type: 'header_fp',
      data: { ...common, headerNames: ['Host', 'User-Agent'], acceptLanguage: '', acceptEncoding: 'gzip', orderHash: 'order-a' },
    },
    {
      time: at(2), source: 'web', ip: '203.0.113.15', type: 'http_request',
      data: {
        method: 'POST', path: '/staff-login', query: '', userAgent: 'sqlmap/1.7',
        body: 'username%5B%24ne%5D=x', ...common,
      },
    },
    { time: at(3), source: 'web', ip: '198.51.100.10', type: 'honeytoken', data: { ...common, token: 'fake-api-key', path: '/api/v1/internal', via: 'query' } },
    { time: at(4), source: 'web', ip: '198.51.100.10', type: 'bot_trap', data: { ...common, trap: 'register_website' } },
    { time: at(4), source: 'web', ip: '203.0.113.20', type: 'bot_trap', data: { sid: 'other-session', fpHash, trap: 'access_request_website' } },
    ...[5, 6, 7].map(second => ({
      time: at(second), source: 'web', ip: '198.51.100.10', type: 'access_request',
      data: { ...common, item: 'record', name: 'Researcher', email: 'r@example.test', institution: 'Institute', reasonLength: 10 },
    })),
  ];

  const stats = analyzeEvents(events);
  const attacker = stats.attackers[0];
  assert.equal(attacker.ip, '198.51.100.10');
  assert.deepEqual(attacker.mergedIps, ['203.0.113.15', '203.0.113.20']);
  assert.equal(attacker.device.fpHash, fpHash);
  assert.equal(attacker.device.os, 'Linux');
  assert.equal(attacker.behavior.toolName, 'sqlmap');
  assert.ok(attacker.attackTypes.includes('NoSQL Injection'));
  assert.ok(attacker.attackTypes.includes('Honeytoken Triggered'));
  assert.ok(attacker.attackTypes.includes('Bot Trap Triggered'));
  assert.ok(attacker.attackTypes.includes('Access Request Abuse'));
  assert.ok(['High', 'Critical'].includes(attacker.severity));
  assert.ok(attacker.mitre.includes('T1190'));
  assert.match(buildReport(stats), /Merged IPs/);
  assert.match(buildReport(stats), /Identified client:\*\* sqlmap/);
});

test('honeytoken risk is at least High and every extra point has a factor', () => {
  const stats = analyzeEvents([{
    time: at(0), source: 'web', ip: '192.0.2.22', type: 'honeytoken',
    data: { token: 'fake-api-key', path: '/api/v1/internal', via: 'query' },
  }]);
  const attacker = stats.attackers[0];
  assert.equal(attacker.score, 50);
  assert.equal(attacker.severity, 'High');
  assert.equal(attacker.risk.factors.reduce((sum, factor) => sum + factor.points, 0), attacker.score);
});

test('ordered curl-like headers can identify a client without a user agent', () => {
  const stats = analyzeEvents([
    {
      time: at(0), source: 'web', ip: '192.0.2.25', type: 'header_fp',
      data: { sid: 'header-only', headerNames: ['Host', 'User-Agent', 'Accept'], acceptLanguage: '', acceptEncoding: '', orderHash: 'curl-order' },
    },
    {
      time: at(1), source: 'web', ip: '192.0.2.25', type: 'http_request',
      data: { method: 'GET', path: '/search', query: 'q=1%27%20OR%201%3D1--', userAgent: '', sid: 'header-only' },
    },
  ]);
  assert.equal(stats.attackers[0].behavior.toolName, 'curl');
});

test('missing browser fingerprints with broad page requests look automated; browser activity looks human', () => {
  const botEvents = Array.from({ length: 5 }, (_, index) => ({
    time: at(index), source: 'web', ip: '192.0.2.30', type: 'http_request',
    data: { method: 'GET', path: `/page-${index}`, userAgent: 'python-requests/2.31.0' },
  }));
  const bot = analyzeEvents(botEvents).attackers[0];
  assert.equal(bot.botOrHuman, 'likely bot');
  assert.match(bot.botEvidence.join(' '), /without a JavaScript fingerprint/);

  const humanEvents = [
    {
      time: at(0), source: 'web', ip: '192.0.2.31', type: 'fingerprint',
      data: {
        sid: 'human-session', fpHash: 'human-hash', os: 'Linux', browser: 'Firefox', device: 'desktop',
        automation: [], screen: { width: 1280, height: 800, pixelRatio: 1 },
        timezone: 'Europe/London', languages: ['en'], webgl: {}, canvasHash: 'human-canvas',
        behavior: { mouseMoves: 20, scrolls: 3, timeOnPage: 40 },
      },
    },
    {
      time: at(10), source: 'web', ip: '192.0.2.31', type: 'http_request',
      data: { method: 'GET', path: '/search', query: 'q=<script>alert(1)</script>', userAgent: 'Mozilla/5.0 Firefox/130.0' },
    },
  ];
  assert.equal(analyzeEvents(humanEvents).attackers[0].botOrHuman, 'likely human');
});
