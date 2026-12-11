

# Shared contract (both teams must agree before changing anything here)

## Ports and binding
| Service | Port | Listens on |
|---|---|---|
| web.js | 8080 | all interfaces |
| ssh.js | 2222 | all interfaces |
| logger.js | 4000 (suggested) | 127.0.0.1 only |
| dashboard.js | 3000 | 127.0.0.1 only |

## Event format
Honeypots send `POST http://127.0.0.1:4000/event` (JSON). The logger appends one line per event to `data/events.jsonl`.
IP = `X-Forwarded-For` header if present, otherwise the real connection address.

Events require an ISO timestamp, source, IP address, type, and object-valued `data`. The logger
adds a UUID `id` and `receivedAt`. `data.query` is the URL-decoded query string (kept as received
if decoding fails). `data.body` is the form body as `key=value&key=value`. Long fields are bounded.
The web service trusts `X-Forwarded-For` only from 127.0.0.1 unless `TRUST_XFF_ANYONE=1`.

Types: `http_request`, `ssh_login`, `ssh_command`, `bait_hit`, `honeytoken`,
`access_request`, `bot_trap`, `fingerprint`, `header_fp`.

```json
{"time":"2026-11-20T14:03:22Z","source":"web","ip":"10.10.1.5","type":"http_request","data":{"method":"GET","path":"/.env","query":"","userAgent":"sqlmap/1.7","body":""}}
{"time":"...","source":"ssh","ip":"192.168.1.30","type":"ssh_login","data":{"username":"root","password":"123456","attempt":2,"success":false}}
{"time":"...","source":"ssh","ip":"192.168.1.30","type":"ssh_command","data":{"username":"root","command":"cat /etc/passwd"}}
{"time":"...","source":"web","ip":"10.10.1.5","type":"bait_hit","data":{"bait":".env","path":"/.env","method":"GET"}}
{"time":"...","source":"web","ip":"10.10.1.5","type":"honeytoken","data":{"token":"fake-api-key","path":"/api/v1/internal","via":"query"}}
{"time":"...","source":"web","ip":"10.10.1.5","type":"access_request","data":{"item":"record-id","name":"Example","email":"example@example.test","institution":"Example Institute","reasonLength":24,"reason":"Research access request"}}
{"time":"...","source":"web","ip":"10.10.1.5","type":"bot_trap","data":{"trap":"register_website"}}
{"time":"...","source":"web","ip":"10.10.1.5","type":"header_fp","data":{"sid":"derived-id","headerNames":["Host","User-Agent","Accept"],"acceptLanguage":"","acceptEncoding":"gzip","orderHash":"sha256"}}
{"time":"...","source":"web","ip":"10.10.1.5","type":"fingerprint","data":{"sid":"derived-id","fpHash":"sha256","os":"Linux","browser":"Firefox","device":"desktop","automation":[],"screen":{"width":1440,"height":900,"pixelRatio":1},"timezone":"Europe/London","languages":["en-GB"],"webgl":{"vendor":"GPU","renderer":"Renderer"},"canvasHash":"hash","behavior":{"mouseMoves":8,"scrolls":1,"timeOnPage":12}}}
```

Event data may be extended additively. Browser/session telemetry uses `sid` (a derived identifier),
never a cookie value or session id. Account-route request logs omit passwords, email addresses,
CSRF tokens, and password-change fields; bait login request bodies remain unredacted for research.
All fake routes return fixed content and never execute submitted input or use it in database queries.

## Analysis output
`analyze/analyze.js` exports:
- `analyze(path)` -> stats object (below). Missing or empty file gives zeros, never an error. Results are cached until the file changes.
- `analyzeEvents(arrayOfEvents)` -> same object, from events already in memory.
- `buildReport(stats)` -> Markdown string.

`shared/sample-stats.json` is the real output for `data/sample-events-full.jsonl`. Build the dashboard against it.

**Top level**

| Field | Meaning |
|---|---|
| `generatedAt, totalEvents, skippedEvents, uniqueIps, benignVisitors, firstEvent, lastEvent` | Totals. `benignVisitors` = IPs with no attack detected |
| `services` | `{web, ssh}` event counts |
| `attackTypes` | Events per attack type (all 11 keys always present) |
| `severityCounts` | Attackers per level: Critical, High, Medium, Low |
| `botCounts` | Attackers: `bot`, `human`, `uncertain` |
| `multiVectorAttackers, multiStageAttackers, compromisedAttackers` | How many attackers combined attack types / progressed through stages / logged in over SSH |
| `mitreSummary` | `[{id, name, tactic, count}]` |
| `eventsOverTime` | `[{time (minute), count}]`, last 60 minutes, for a line chart |
| `topPaths, topUsernames, topPasswords` | Top lists with `count` |
| `attackers` | Array, **highest risk first** (below) |
| `recentEvents` | Last 20 raw events, newest first |

**Each attacker**

| Field | Meaning |
|---|---|
| `ip, mergedIps[], score (0-100), severity, firstSeen, lastSeen` | Primary identity, merged addresses, and risk |
| `device` | `{os, browser, automation[], fpHash, timezone, languages[], screen}` |
| `botOrHuman` (`likely bot` / `likely human` / `uncertain`), `botConfidence`, `botScore`, `botEvidence[]` | Heuristic guess with the reasons |
| `attackTypes[]`, `detectionCounts{}`, `mitre[]` (IDs), `mitreDetails[]` | What it did |
| `risk.factors[{label, points}]` | Why the score is what it is (show as a breakdown) |
| `combined` | `multiVector`, `multiStage`, `tactics[]`, `chain[]`, `chainText`, `description` |
| `stage`, `compromised`, `profile`, `summary`, `recommendation` | Behaviour analysis in plain words |
| `behavior` | `eventCount, durationSeconds, requestsPerMinute, peakBurst10s, targets{web,ssh}, topPaths, userAgents, tools, toolName, headerOrderHashes[], loginAttempts, loginSucceeded, usernamesTried, passwordsTried, commands, commandCategories` |
| `timeline[{time, type, detail, service}]` | Up to 100 entries. `type` is an attack type or `Activity`. `timelineTruncated` = entries left out |

## Scoring rules (implemented in analyze.js)
Risk score per attacker = sum of the points below, capped at 100. Every point appears in `risk.factors`.

| Rule | Points |
|---|---|
| Scanning / Sensitive File Probing | 10 each |
| XSS | 15 |
| Path Traversal / Brute Force | 20 each |
| SQL Injection / NoSQL Injection / SSH Command Execution | 25 each |
| Honeytoken Triggered | 25; minimum total score 50 (High) |
| Bot Trap Triggered | 10 |
| Access Request Abuse | 15 |
| Repetition of the same type | +1 per doubling of events, max +10 |
| Combined attacks (several types) | +8 per extra type, max +24 |
| Progression across stages (Reconnaissance, Initial Access, Credential Access, Execution) | +10 for 2 stages, +20 for 3 or more |
| SSH login succeeded | +10, or +20 after failed attempts |
| High-risk SSH commands (credential files, download, persistence, privilege escalation, destructive, reverse shell) | +15 per category, max +30 |
| Known attack tool in user agent | +5 |

**Severity:** Low 0-24, Medium 25-49, High 50-79, Critical 80-100.

**Detections:** SQLi / NoSQLi / XSS / traversal by patterns in path, query and body (decoded up to twice). NoSQLi includes operator keys such as `$ne`, `$gt`, `$where`, and `$regex`. Access-request abuse is repeated submissions in a short window. Honeytoken and bot-trap events are explicit detections. Sensitive file probing by path (`.env`, backups, `.git`, `phpmyadmin`, `wp-*`, `robots.txt`...). Scanning = known scanner in the user agent, or 5 or more different non-site paths within 60 s. Brute force = 3 or more logins (web login forms or SSH) from one IP. SSH command execution = any command.

**Bot vs human** (heuristic, not certainty): points for webdriver/headless hints, filled hidden fields, attack tools, scripted clients, many pages without a JavaScript fingerprint, bursts of actions, machine-speed or very regular timing, rapid SSH logins, and pasted commands. Points against for browser user agents, mouse/scroll activity, and human-like pauses. 3 or more = likely bot, -1 or less = likely human, otherwise uncertain. Events sharing a derived `sid` or `fpHash` are merged and retain their distinct IPs in `mergedIps`.

**Tool profile:** user-agent signatures identify `sqlmap`, `nikto`, `nmap`, `gobuster`, `curl`, `python-requests`, browser clients, or `unknown`. Header-order names/hash and request patterns supplement that heuristic.

## Safety rules
- The fake site and fake SSH never run, read or save attacker input. They only log it and reply with fixed fake content.
- No real files are served. No real commands are executed.

