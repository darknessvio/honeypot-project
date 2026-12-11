'use strict';

const LOGGER_URL = process.env.LOGGER_URL || 'http://127.0.0.1:4000/event';

function sendEvent(req, type, data) {
  const payload = {
    time: new Date().toISOString(),
    source: 'web',
    ip: req.ip || (req.socket.remoteAddress || '127.0.0.1').replace(/^::ffff:/, ''),
    type,
    data,
  };
  fetch(LOGGER_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-logger-token': process.env.LOGGER_TOKEN || 'change-me',
    },
    body: JSON.stringify(payload),
  }).catch(error => console.error('Logger unreachable:', error.message));
}

module.exports = { sendEvent };
