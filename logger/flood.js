'use strict';

const crypto = require('crypto');

function createFloodLimiter({ limit = 120, windowMs = 60000, summaryIntervalMs = 10000 } = {}) {
  const byIp = new Map();

  return function applyFloodLimit(item, now = Date.now()) {
    if (item.sink === 'rejected') return [item];
    const { ip } = item.event;
    let state = byIp.get(ip);
    if (!state || now - state.windowStart >= windowMs) {
      state = { windowStart: now, accepted: 0, suppressed: 0, floodStarted: null, lastSummary: null };
      byIp.delete(ip);
      byIp.set(ip, state);
    }
    if (byIp.size > 10000) byIp.delete(byIp.keys().next().value);

    if (state.accepted < limit) {
      state.accepted += 1;
      return [item];
    }

    state.suppressed += 1;
    if (state.floodStarted === null) {
      state.floodStarted = now;
      state.lastSummary = now;
      return [];
    }
    if (now - state.lastSummary < summaryIntervalMs) return [];

    const summary = {
      sink: 'other',
      event: {
        id: crypto.randomUUID(),
        time: new Date(now).toISOString(),
        receivedAt: new Date(now).toISOString(),
        source: 'logger',
        ip,
        type: 'flood_summary',
        data: { suppressed: state.suppressed, windowMs },
      },
    };
    state.suppressed = 0;
    state.lastSummary = now;
    return [summary];
  };
}

module.exports = { createFloodLimiter };
