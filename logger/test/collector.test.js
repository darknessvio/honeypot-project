'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const Event = require('../Event');
const { prepare } = require('../validation');
const { createFloodLimiter } = require('../flood');

const baseEvent = {
  time: '2026-12-11T12:00:00.000Z',
  source: 'web',
  ip: '198.51.100.4',
  type: 'bait_hit',
  data: { bait: '.env', path: '/.env', method: 'GET' },
};

test('valid events receive UUIDs and timestamps; unknown types stay separate', () => {
  const known = prepare(baseEvent, Date.parse('2026-12-11T12:01:00Z'));
  assert.equal(known.sink, 'events');
  assert.match(known.event.id, /^[0-9a-f-]{36}$/);
  assert.equal(known.event.receivedAt, '2026-12-11T12:01:00.000Z');

  const unknown = prepare({ ...baseEvent, type: 'future_event' });
  assert.equal(unknown.sink, 'other');
});

test('all contract sample event types validate and MongoDB indexes cover tail filters', () => {
  const samplePath = path.join(__dirname, '..', '..', 'data', 'sample-events-full.jsonl');
  const lines = fs.readFileSync(samplePath, 'utf8').trim().split('\n');
  const prepared = lines.map(line => prepare(JSON.parse(line)));
  assert.ok(prepared.every(item => item.sink === 'events'));
  assert.equal(Event.collection.name, 'events');
  const indexedFields = Event.schema.indexes().flatMap(([fields]) => Object.keys(fields));
  for (const field of ['time', 'ip', 'type', 'sid', 'fpHash']) {
    assert.ok(indexedFields.includes(field), `missing MongoDB index for ${field}`);
  }
});

test('invalid timestamps and required fields are rejected without retaining payloads', () => {
  const invalidTime = prepare({ ...baseEvent, time: 'yesterday' });
  assert.equal(invalidTime.sink, 'rejected');
  assert.match(invalidTime.event.reason, /ISO timestamp/);
  assert.equal(Object.hasOwn(invalidTime.event, 'raw'), false);

  const missingData = prepare({ ...baseEvent, data: { bait: '.env' } });
  assert.equal(missingData.sink, 'rejected');
  assert.match(missingData.event.reason, /required fields/);
});

test('fingerprint payloads with invalid device measurements or oversized fields are rejected', () => {
  const fingerprint = JSON.parse(fs.readFileSync(
    path.join(__dirname, '..', '..', 'data', 'sample-events-full.jsonl'),
    'utf8',
  ).split('\n').find(line => JSON.parse(line).type === 'fingerprint'));

  assert.equal(prepare(fingerprint).sink, 'events');
  assert.equal(prepare({
    ...fingerprint,
    data: { ...fingerprint.data, screen: { ...fingerprint.data.screen, width: -1 } },
  }).sink, 'rejected');
  assert.equal(prepare({
    ...fingerprint,
    data: { ...fingerprint.data, webgl: { vendor: 'x'.repeat(201), renderer: '' } },
  }).sink, 'rejected');
});

test('flooded IPs are summarized at ten-second intervals', () => {
  const limit = createFloodLimiter({ limit: 2, windowMs: 60000, summaryIntervalMs: 10000 });
  const first = prepare(baseEvent, Date.parse(baseEvent.time));
  assert.equal(limit(first, 1000).length, 1);
  assert.equal(limit(prepare(baseEvent), 2000).length, 1);
  assert.equal(limit(prepare(baseEvent), 3000).length, 0);

  const summary = limit(prepare(baseEvent), 13000);
  assert.equal(summary.length, 1);
  assert.equal(summary[0].sink, 'other');
  assert.equal(summary[0].event.type, 'flood_summary');
  assert.equal(summary[0].event.data.suppressed, 2);
});
