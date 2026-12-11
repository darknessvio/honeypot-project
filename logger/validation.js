'use strict';

const crypto = require('crypto');
const net = require('net');

const KNOWN = new Set([
  'http_request', 'ssh_login', 'ssh_command', 'fingerprint', 'header_fp',
  'bait_hit', 'honeytoken', 'access_request', 'bot_trap',
]);
const ALIASES = {
  http: 'http_request',
  web_request: 'http_request',
  ssh_auth: 'ssh_login',
  ssh_cmd: 'ssh_command',
};
const MAX_EVENT_BYTES = 64 * 1024;
const MAX_STRING = 5000;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

function clamp(value, depth = 0) {
  if (typeof value === 'string') return value.slice(0, MAX_STRING);
  if (value == null || typeof value === 'number' || typeof value === 'boolean') return value;
  if (depth >= 4) return String(value).slice(0, 200);
  if (Array.isArray(value)) return value.slice(0, 50).map(item => clamp(item, depth + 1));
  if (typeof value === 'object') {
    const result = Object.create(null);
    for (const [key, child] of Object.entries(value).slice(0, 60)) {
      result[key.slice(0, 100)] = clamp(child, depth + 1);
    }
    return result;
  }
  return String(value).slice(0, 200);
}

function reject(reason, receivedAt) {
  return {
    sink: 'rejected',
    event: { receivedAt, reason },
  };
}

function hasString(data, field, max = MAX_STRING) {
  return typeof data[field] === 'string' && data[field].length > 0 && data[field].length <= max;
}

function isStringList(value, maxLength, maxItems) {
  return Array.isArray(value) && value.length <= maxItems &&
    value.every(item => typeof item === 'string' && item.length <= maxLength);
}

function boundedNumber(value, max) {
  return Number.isFinite(value) && value >= 0 && value <= max;
}

function validFingerprint(data) {
  const { screen, webgl, behavior } = data;
  return hasString(data, 'sid', 128) && hasString(data, 'fpHash', 128) &&
    hasString(data, 'os', 100) && hasString(data, 'browser', 100) &&
    hasString(data, 'device', 100) && isStringList(data.automation, 100, 20) &&
    screen && typeof screen === 'object' && !Array.isArray(screen) &&
    boundedNumber(screen.width, 30000) && boundedNumber(screen.height, 30000) &&
    boundedNumber(screen.pixelRatio, 10) &&
    hasString(data, 'timezone', 100) && isStringList(data.languages, 40, 10) &&
    webgl && typeof webgl === 'object' && !Array.isArray(webgl) &&
    typeof webgl.vendor === 'string' && webgl.vendor.length <= 200 &&
    typeof webgl.renderer === 'string' && webgl.renderer.length <= 200 &&
    typeof data.canvasHash === 'string' && data.canvasHash.length <= 128 &&
    behavior && typeof behavior === 'object' && !Array.isArray(behavior) &&
    boundedNumber(behavior.mouseMoves, 1000000) &&
    boundedNumber(behavior.scrolls, 1000000) &&
    boundedNumber(behavior.timeOnPage, 86400);
}

function validData(type, data) {
  if (type === 'http_request') {
    return hasString(data, 'method', 16) && hasString(data, 'path', 1000) &&
      ['query', 'userAgent', 'body', 'sid'].every(field =>
        data[field] === undefined || (typeof data[field] === 'string' && data[field].length <= MAX_STRING));
  }
  if (type === 'ssh_login') {
    return hasString(data, 'username', 200) &&
      typeof data.password === 'string' && data.password.length <= MAX_STRING &&
      Number.isInteger(data.attempt) && data.attempt >= 1 &&
      typeof data.success === 'boolean';
  }
  if (type === 'ssh_command') {
    return hasString(data, 'username', 200) && hasString(data, 'command');
  }
  if (type === 'bait_hit') {
    return hasString(data, 'bait', 200) && hasString(data, 'path', 1000) &&
      hasString(data, 'method', 16);
  }
  if (type === 'honeytoken') {
    return hasString(data, 'token', 200) && hasString(data, 'path', 1000) &&
      hasString(data, 'via', 100);
  }
  if (type === 'access_request') {
    return hasString(data, 'item', 200) && hasString(data, 'name', 200) &&
      hasString(data, 'email', 254) && hasString(data, 'institution', 200) &&
      Number.isInteger(data.reasonLength) && data.reasonLength >= 0 &&
      typeof data.reason === 'string' && data.reason.length <= 200;
  }
  if (type === 'bot_trap') return hasString(data, 'trap', 200);
  if (type === 'header_fp') {
    return hasString(data, 'sid', 128) && isStringList(data.headerNames, 100, 100) &&
      typeof data.acceptLanguage === 'string' && data.acceptLanguage.length <= 500 &&
      typeof data.acceptEncoding === 'string' && data.acceptEncoding.length <= 500 &&
      hasString(data, 'orderHash', 128);
  }
  if (type === 'fingerprint') {
    return validFingerprint(data);
  }
  return true;
}

function prepare(raw, now = Date.now()) {
  const receivedAt = new Date(now).toISOString();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return reject('event is not a JSON object', receivedAt);
  }

  let serialized;
  try {
    serialized = JSON.stringify(raw);
  } catch {
    return reject('event cannot be serialized', receivedAt);
  }
  if (Buffer.byteLength(serialized, 'utf8') > MAX_EVENT_BYTES) {
    return reject('event exceeds the 64 KB size limit', receivedAt);
  }

  const originalType = typeof raw.type === 'string' ? raw.type.trim() : '';
  const type = ALIASES[originalType] || originalType;
  const ip = typeof raw.ip === 'string' ? raw.ip.trim().replace(/^::ffff:/, '') : '';
  const source = typeof raw.source === 'string' ? raw.source.trim() : '';
  if (!ip || ip.length > 64 || (ip !== 'unknown' && net.isIP(ip) === 0)) {
    return reject('missing or invalid ip', receivedAt);
  }
  if (!type || type.length > 80 || !source || source.length > 50) {
    return reject('missing or invalid type or source', receivedAt);
  }
  if (typeof raw.time !== 'string' || !ISO_TIME.test(raw.time) || !Number.isFinite(Date.parse(raw.time))) {
    return reject('time must be an ISO timestamp', receivedAt);
  }
  if (!raw.data || typeof raw.data !== 'object' || Array.isArray(raw.data)) {
    return reject('data must be a JSON object', receivedAt);
  }
  if (KNOWN.has(type) && !validData(type, raw.data)) {
    return reject(`missing or invalid required fields for ${type}`, receivedAt);
  }

  return {
    sink: KNOWN.has(type) ? 'events' : 'other',
    event: {
      id: crypto.randomUUID(),
      time: new Date(raw.time).toISOString(),
      receivedAt,
      source,
      ip: ip === '::1' ? '127.0.0.1' : ip,
      type,
      data: clamp(raw.data),
    },
  };
}

module.exports = { KNOWN, MAX_EVENT_BYTES, clamp, prepare };
