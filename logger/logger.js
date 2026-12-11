'use strict';
// Logger (collector): receives events from the web + SSH honeypots, cleans them into the exact
// shape analyze/analyze.js expects, and appends them to data/events.jsonl.
require('dotenv').config();
const express = require('express');
const fs = require('fs');
const path = require('path');
const mongoose = require('mongoose');
const Event = require('./Event');
const { prepare } = require('./validation');
const { createFloodLimiter } = require('./flood');

const PORT  = Number(process.env.LOGGER_PORT) || 4000;
const HOST  = '127.0.0.1';
const TOKEN = process.env.LOGGER_TOKEN || 'change-me';
const QUIET = process.env.LOGGER_QUIET === '1';

const dataDir = path.join(__dirname, '..', 'data');
fs.mkdirSync(dataDir, { recursive: true });
for (const file of Object.values({ events: 'events.jsonl', other: 'other-events.jsonl', rejected: 'rejected.jsonl' })) {
  fs.closeSync(fs.openSync(path.join(dataDir, file), 'a'));
}

// events.jsonl       -> what the analysis engine reads
// other-events.jsonl -> valid events of other types (ssh_connect, ...): kept, but kept out of the analysis
// rejected.jsonl     -> broken events, saved with the reason so nothing is silently lost
const FILES = { events: 'events.jsonl', other: 'other-events.jsonl', rejected: 'rejected.jsonl' };
const sinks = {}, counts = { events: 0, other: 0, rejected: 0, byType: {} };
for (const [name, file] of Object.entries(FILES)) {
  sinks[name] = fs.createWriteStream(path.join(dataDir, file), { flags: 'a' });
  sinks[name].on('error', e => console.error(`Write error (${file}):`, e.message));
}

const floodLimit = createFloodLimiter();
const mongoUri = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/remnants';
let mongoConnectionAttempt = null;
let mongoRetryTimer = null;

mongoose.connection.on('error', error => console.error('Logger MongoDB error:', error.message));

function connectMongo() {
  if (mongoose.connection.readyState === 1 || mongoConnectionAttempt) return;
  mongoConnectionAttempt = mongoose.connect(mongoUri, { serverSelectionTimeoutMS: 3000 })
    .then(() => {
      console.log(`Logger connected to MongoDB database "${mongoose.connection.name}".`);
      Event.createIndexes().catch(error => {
        console.error('Failed to create logger event indexes:', error.message);
      });
    })
    .catch(error => {
      console.error('Logger MongoDB unavailable; JSONL collection continues:', error.message);
      if (!mongoRetryTimer) {
        mongoRetryTimer = setTimeout(() => {
          mongoRetryTimer = null;
          connectMongo();
        }, 10000);
        mongoRetryTimer.unref();
      }
    })
    .finally(() => {
      mongoConnectionAttempt = null;
    });
}

function persistMongo(items) {
  if (mongoose.connection.readyState !== 1 || items.length === 0) return;
  const documents = items.map(({ event }) => ({
    ...event,
    time: new Date(event.time),
    receivedAt: new Date(event.receivedAt),
    sid: event.data.sid,
    fpHash: event.data.fpHash,
  }));
  Event.insertMany(documents, { ordered: false }).catch(error => {
    console.error('Failed to persist events to MongoDB; JSONL remains available:', error.message);
  });
}

connectMongo();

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
    if (sink !== 'rejected') counts.byType[event.type] = (counts.byType[event.type] || 0) + 1;
    if (sink !== 'rejected') show(event);
  }
  const names = Object.keys(lines);
  let pending = names.length, failed = false;
  if (!pending) return cb(null);
  names.forEach(n => sinks[n].write(lines[n].join('\n') + '\n', err => {
    if (err) failed = true;
    if (--pending === 0) {
      if (!failed) persistMongo(items.filter(item => item.sink !== 'rejected'));
      cb(failed ? new Error('write failed') : null);
    }
  }));
}

// ---------- routes ----------
const app = express();
const auth = (req, res, next) => (req.get('x-logger-token') === TOKEN ? next() : res.sendStatus(401));
const parse = express.json({ limit: '1mb' });
const parseBatch = express.json({ limit: '10mb' });

app.post('/event', auth, parse, (req, res) => {
  const item = prepare(req.body);
  save(floodLimit(item), err => {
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
  const items = req.body.flatMap(e => floodLimit(prepare(e)));
  const stored = { events: 0, other: 0, rejected: 0 };
  items.forEach(i => stored[i.sink]++);
  save(items, err => (err
    ? res.status(500).json({ error: 'Failed to write events' })
    : res.json({ received: req.body.length, stored })));
});

app.get('/health', (req, res) => res.json({
  ok: true,
  written: { events: counts.events, other: counts.other, rejected: counts.rejected },
  countsByType: counts.byType,
  rejectedCount: counts.rejected,
  mongoConnected: mongoose.connection.readyState === 1,
}));

app.get('/events/tail', auth, async (req, res) => {
  const since = req.query.since;
  const rawLimit = req.query.limit;
  let limit = 500;
  if (since !== undefined &&
      (typeof since !== 'string' ||
       !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(since) ||
       !Number.isFinite(Date.parse(since)))) {
    return res.status(400).json({ error: 'since must be an ISO timestamp' });
  }
  if (rawLimit !== undefined) {
    if (typeof rawLimit !== 'string' || !/^\d+$/.test(rawLimit) ||
        Number(rawLimit) < 1 || Number(rawLimit) > 500) {
      return res.status(400).json({ error: 'limit must be between 1 and 500' });
    }
    limit = Number(rawLimit);
  }
  if (mongoose.connection.readyState !== 1) {
    return res.status(503).json({ error: 'MongoDB event store is unavailable' });
  }
  const filter = since ? { time: { $gte: new Date(since) } } : {};
  const stored = await Event.find(filter).sort({ time: -1 }).limit(limit).lean();
  const events = stored.map(({ _id, ...event }) => ({
    ...event,
    time: new Date(event.time).toISOString(),
    receivedAt: new Date(event.receivedAt).toISOString(),
  }));
  return res.json({ events });
});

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
