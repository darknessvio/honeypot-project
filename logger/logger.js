'use strict';
// Logger (collector): receives events from the web + SSH honeypots, cleans them into the exact
// shape analyze/analyze.js expects, and appends them to data/events.jsonl.
const express = require('express');
const fs = require('fs');
const path = require('path');

const PORT  = Number(process.env.LOGGER_PORT) || 4000;
const HOST  = process.env.LOGGER_HOST || '127.0.0.1';  // use the LAN IP if a honeypot runs on the other laptop
const TOKEN = process.env.LOGGER_TOKEN || 'change-me';
const QUIET = process.env.LOGGER_QUIET === '1';

const dataDir = path.join(__dirname, '..', 'data');
fs.mkdirSync(dataDir, { recursive: true });

// events.jsonl       -> what the analysis engine reads
// other-events.jsonl -> valid events of other types (ssh_connect, ...): kept, but kept out of the analysis
// rejected.jsonl     -> broken events, saved with the reason so nothing is silently lost
const FILES = { events: 'events.jsonl', other: 'other-events.jsonl', rejected: 'rejected.jsonl' };
const sinks = {}, counts = { events: 0, other: 0, rejected: 0 };
for (const [name, file] of Object.entries(FILES)) {
  sinks[name] = fs.createWriteStream(path.join(dataDir, file), { flags: 'a' });
  sinks[name].on('error', e => console.error(`Write error (${file}):`, e.message));
}

const KNOWN = new Set(['http_request', 'ssh_login', 'ssh_command']);
const ALIASES = { http: 'http_request', web_request: 'http_request', ssh_auth: 'ssh_login', ssh_cmd: 'ssh_command' };
const MAX_STR = 5000;

// ---------- cleaning helpers ----------
function clamp(v, depth = 0) {                     // cap sizes so one huge payload can't bloat the log
  if (typeof v === 'string') return v.slice(0, MAX_STR);
  if (v == null || typeof v === 'number' || typeof v === 'boolean') return v;
  if (depth >= 4) return String(v).slice(0, 200);
  if (Array.isArray(v)) return v.slice(0, 50).map(x => clamp(x, depth + 1));
  if (typeof v === 'object') {
    const o = {};
    for (const [k, x] of Object.entries(v).slice(0, 60)) o[k.slice(0, 100)] = clamp(x, depth + 1);
    return o;
  }
  return String(v).slice(0, 200);
}

function cleanIp(ip) {
  let s = String(ip ?? '').trim();
  if (s.startsWith('::ffff:')) s = s.slice(7);
  if (s === '::1') s = '127.0.0.1';
  return s.slice(0, 64);
}

function cleanTime(t, now) {                       // the engine skips events whose time doesn't parse
  const ms = typeof t === 'number' ? t : Date.parse(t);
  if (Number.isNaN(ms) || ms > now + 86_400_000) return new Date(now).toISOString();
  return new Date(ms).toISOString();
}

function bodyToString(b) {                         // the engine needs a STRING (it parses credentials from it)
  if (b == null) return '';
  if (typeof b === 'string') return b;
  if (Buffer.isBuffer(b)) return b.toString('utf8');
  if (typeof b === 'object' && !Array.isArray(b) &&
      Object.values(b).every(v => ['string', 'number', 'boolean'].includes(typeof v))) {
    return new URLSearchParams(Object.entries(b).map(([k, v]) => [k, String(v)])).toString();
  }
  try { return JSON.stringify(b); } catch { return String(b); }
}

function normHttp(d) {
  let p = String(d.path ?? d.url ?? '/').replace(/^[a-z]+:\/\/[^/?#]+/i, '');  // absolute-form request line
  let q = d.query == null ? '' : typeof d.query === 'object' ? new URLSearchParams(d.query).toString() : String(d.query);
  const i = p.indexOf('?');
  if (i !== -1) { if (!q) q = p.slice(i + 1); p = p.slice(0, i); }
  if (!p.startsWith('/')) p = '/' + p;
  return {
    ...d,
    method: String(d.method || 'GET').toUpperCase().slice(0, 16),
    path: p.slice(0, 1000),
    query: q.replace(/^\?/, ''),
    body: bodyToString(d.body),
    userAgent: String(d.userAgent ?? d.headers?.['user-agent'] ?? ''),
  };
}

function normLogin(d) {
  const n = Number(d.attempt);
  return { ...d, attempt: Number.isFinite(n) ? n : d.attempt, username: String(d.username ?? ''),
           password: String(d.password ?? ''), success: d.success === true || d.success === 'true' };
}

const normCommand = d => ({ ...d, command: String(d.command ?? '') });

// raw event -> { sink, event }
function prepare(raw, now = Date.now()) {
  const receivedAt = new Date(now).toISOString();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { sink: 'rejected', event: { receivedAt, reason: 'event is not a JSON object', raw: clamp(raw) } };
  }
  const t0 = String(raw.type ?? '').trim(), type = ALIASES[t0] || t0, ip = cleanIp(raw.ip);
  if (!ip || !type) {
    return { sink: 'rejected', event: { receivedAt, reason: 'missing ip or type', raw: clamp(raw) } };
  }
  const d0 = raw.data && typeof raw.data === 'object' && !Array.isArray(raw.data) ? raw.data : {};
  const data = type === 'http_request' ? normHttp(d0) : type === 'ssh_login' ? normLogin(d0)
             : type === 'ssh_command' ? normCommand(d0) : d0;
  return {
    sink: KNOWN.has(type) ? 'events' : 'other',
    event: {
      time: cleanTime(raw.time, now),
      receivedAt,
      source: String(raw.source || (type === 'http_request' ? 'web' : type.startsWith('ssh') ? 'ssh' : 'unknown')).slice(0, 50),
      ip, type, data: clamp(data),
    },
  };
}

// ---------- writing ----------
function show(ev) {                                // one live line per event (handy for the demo)
  if (QUIET) return;
  const d = ev.data;
  const what = ev.type === 'http_request' ? `${d.method} ${d.path}${d.query ? '?' + d.query : ''}`
    : ev.type === 'ssh_login' ? `${d.username}/${d.password} ${d.success ? 'OK' : 'fail'}`
    : ev.type === 'ssh_command' ? d.command : '';
  console.log(`${ev.time} [${ev.source}] ${ev.ip} ${ev.type} ${String(what).slice(0, 100)}`);
}

function save(items, cb) {
  const lines = {};
  for (const { sink, event } of items) {
    (lines[sink] ||= []).push(JSON.stringify(event));
    counts[sink]++;
    if (sink !== 'rejected') show(event);
  }
  const names = Object.keys(lines);
  let pending = names.length, failed = false;
  if (!pending) return cb(null);
  names.forEach(n => sinks[n].write(lines[n].join('\n') + '\n', err => {
    if (err) failed = true;
    if (--pending === 0) cb(failed ? new Error('write failed') : null);
  }));
}

// ---------- routes ----------
const app = express();
const auth = (req, res, next) => (req.get('x-logger-token') === TOKEN ? next() : res.sendStatus(401));
const parse = express.json({ limit: '1mb' });
const parseBatch = express.json({ limit: '10mb' });

app.post('/event', auth, parse, (req, res) => {
  const item = prepare(req.body);
  save([item], err => {
    if (err) return res.status(500).json({ error: 'Failed to write event' });
    if (item.sink === 'rejected') return res.status(202).json({ stored: 'rejected', reason: item.event.reason });
    res.sendStatus(204);
  });
});

// replay many events at once (e.g. a honeypot's fallback file)
app.post('/events', auth, parseBatch, (req, res) => {
  if (!Array.isArray(req.body) || req.body.length > 5000) {
    return res.status(400).json({ error: 'Send a JSON array of up to 5000 events' });
  }
  const items = req.body.map(e => prepare(e)), stored = { events: 0, other: 0, rejected: 0 };
  items.forEach(i => stored[i.sink]++);
  save(items, err => (err ? res.status(500).json({ error: 'Failed to write events' }) : res.json({ received: items.length, stored })));
});

app.get('/health', (req, res) => res.json({ ok: true, written: counts }));

app.use((err, req, res, next) => {                 // bad JSON, body too large, ...
  console.error('Bad request:', err.type || err.message);
  res.status(err.status || 400).json({ error: 'Bad request' });
});

const server = app.listen(PORT, HOST, () => console.log(`Logger listening on http://${HOST}:${PORT}`));

function shutdown() {                              // flush files before exiting
  server.close();
  let n = Object.keys(sinks).length;
  Object.values(sinks).forEach(s => s.end(() => { if (--n === 0) process.exit(0); }));
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
