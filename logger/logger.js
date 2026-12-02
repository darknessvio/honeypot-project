// C2 - Logger (Team 2, Person 3) - port 4000, 127.0.0.1 only
const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = 4000;
const HOST = '127.0.0.1';

const dataDir = path.join(__dirname, '..', 'data');
const logFile = path.join(dataDir, 'events.jsonl');

// Ensure data directory exists on startup
fs.mkdirSync(dataDir, { recursive: true });

app.use(express.json());

// Receive events from web and ssh honeypots
app.post('/event', (req, res) => {
  const { time, source, ip, type, data } = req.body || {};

  // Validate required fields per contract
  if (!source || !ip || !type) {
    return res.status(400).json({ error: 'Missing required fields: source, ip, type' });
  }

  const event = {
    time: time || new Date().toISOString(),
    source: String(source),
    ip: String(ip),
    type: String(type),
    data: data && typeof data === 'object' ? data : {}
  };

  const line = JSON.stringify(event) + '\n';

  // Append one JSON line to data/events.jsonl
  fs.appendFile(logFile, line, 'utf8', (err) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to write event' });
    }
    return res.sendStatus(204);
  });
});

app.listen(PORT, HOST, () => {
  console.log(`Logger listening on http://${HOST}:${PORT}`);
});
