# Project Facts

Facts below are taken from the repository source. `Not found` means the requested information was not present in the inspected project files.

## 1. Top-level folders and main files

| Path | Purpose |
|---|---|
| `analyze/` | Reads event JSONL, classifies activity, scores attacker groups, and creates reports. |
| `analyze/analyze.js` | Analysis rules, grouping, scoring, dashboard-statistics shape, and Markdown report generation. |
| `dashboard/` | Local dashboard API, static interface, and dashboard tests. |
| `dashboard/dashboard.js` | Serves static dashboard files, `/api/stats`, and `/report` on `127.0.0.1:3000`. |
| `dashboard/public/` | Dashboard HTML, CSS, and polling/rendering JavaScript. |
| `data/` | Event JSONL streams, sample event fixtures, and downloaded manuscript data. |
| `data/manuscripts/` | Downloaded text files and the Gutenberg manifest used by the seed. |
| `docs/` | Project documentation and screenshot placeholder directory. |
| `logger/` | Event validation, rate limiting, file/Mongo persistence, and tests. |
| `logger/logger.js` | Authenticated local event collector and its HTTP endpoints. |
| `logger/validation.js` | Event type aliases, common checks, type-specific field checks, and data clamping. |
| `logger/flood.js` | In-memory per-IP event suppression and flood summaries. |
| `logger/Event.js` | Mongoose event schema and indexes. |
| `scripts/` | Gutenberg download, event reset, and access-flow smoke-test scripts. |
| `scripts/download-manuscripts.js` | Downloads configured Project Gutenberg texts and writes a manifest. |
| `scripts/reset-data.js` | Truncates three event files and deletes MongoDB `events` documents when given `--yes`. |
| `scripts/test-access-login.js` | Creates a temporary account and verifies signed-in access-request prefill. |
| `shared/` | Shared project documentation and sample statistics; the root README identifies `contract.md` as the ports/event/analysis-output contract. |
| `shared/contract.md` | Cross-component contract for ports, event format, and analysis output (as described by the root README). |
| `shared/sample-stats.json` | Sample statistics JSON fixture. |
| `simulate/` | Local request simulation. |
| `simulate/simulate.sh` | Sends scanner, SQLi, XSS, path traversal, bait-login, and ordinary browsing requests to a target URL (default loopback). |
| `ssh/` | SSH honeypot service. |
| `ssh/ssh.js` | Accepts SSH password attempts, emits SSH events, and returns fixed shell responses. |
| `web/` | Archive application, EJS views, models, route modules, browser fingerprint code, and web tests. |
| `web/web.js` | Express setup, middleware order, route mounting, fallback responses, and web listener. |
| `web/db.js` | Mongoose connection, disconnect, and graceful-shutdown helpers. |
| `web/data.js` | Static section and collection configuration. The route implementation builds collections from item tags instead of using the exported collection array. |
| `web/content.js` | Seed article content. |
| `web/seed.js` | Validates and upserts sections, manuscripts, articles, and restricted records. |
| `web/fingerprint.js` | Tracking cookie, header fingerprint, payload normalization, browser classification, and `POST /fp`. |
| `web/public/js/fp.js` | Browser-side passive fingerprint collection and same-origin POST to `/fp`. |
| `web/log-event.js` | Sends route-level events to the configured logger URL. |
| `web/request-log.js` | Redacts selected fields and prepares request data for HTTP event logging. |
| `web/security.js` | Scalar input validation, CSRF token creation, and CSRF validation. |
| `web/strict-input.js` | Rejects unsupported nested/operator-shaped values and suspicious search input. |
| `web/injection.js` | SQL/NoSQL pattern detection used for decoy handling. |
| `web/routes/` | Access request, bait, public archive, authentication, and archive route modules. |
| `web/models/` | Mongoose schemas for archive records, accounts, bookmarks, and access requests. |
| `web/views/` | EJS pages for the archive, accounts, reader, access requests, and decoys. |
| `web/test/` | Analyzer integration, content, fingerprint, request-log, and security tests. |
| `package.json` | npm scripts, CommonJS metadata, ISC package metadata, and direct dependencies. |
| `package-lock.json` | Locked dependency versions; BSON declares Node.js `>=20.19.0`. |
| `README.md` | Project setup, architecture, usage, route, security, and deployment documentation. |
| `Dockerfile`, `docker-compose.yml`, `.env.example`, root `LICENSE` | Not found. |

## 2. Data model

Mongoose schema indexes below are explicit schema indexes and unique field indexes. MongoDB’s default `_id` index is not repeated.

| Model | Fields and types | Indexes |
|---|---|---|
| `User` (`web/models/User.js`) | `username: String` (required, 3–24 chars, trimmed, unique); `email: String` (required, lowercase, trimmed, unique); `passwordHash: String` (required, `select: false`); `role: String` (`member` or `admin`, default `member`); `createdAt: Date` (default now). | Unique `username`; unique `email`. |
| `Section` (`web/models/Section.js`) | `slug: String` (required, unique); `name: String` (required); `blurb: String` (required); `order: Number` (required). | Unique `slug`; `{ order: 1 }`. |
| `Item` (`web/models/Item.js`) | `slug: String` (required, unique); `section`, `title`, `author`, `year`, `summary`, `intro: String` (required); `chapters: [{ title: String, body: String }]` (both required, subdocument `_id` disabled); `access: String` (`public`, `members`, `restricted`; default `public`); `source`, `coverUrl: String` (default empty); `tags: [String]` (default empty); `createdAt: Date` (default now). | Unique `slug`; `{ section: 1 }`; text index on `title`, `author`, `summary`, `tags`, and `chapters.body`. |
| `Bookmark` (`web/models/Bookmark.js`) | `userId: ObjectId` ref `User` (required); `itemId: ObjectId` ref `Item` (required); `createdAt: Date` (default now). | Unique compound `{ userId: 1, itemId: 1 }`. |
| `AccessRequest` (`web/models/AccessRequest.js`) | `itemId: ObjectId` ref `Item` (required); `userId: ObjectId` ref `User` (default `null`); `name: String` (required, max 120, trimmed); `email: String` (required, max 254, trimmed, lowercase); `institution: String` (required, max 160, trimmed); `reason: String` (required, max 200); `createdAt: Date` (default now). | `{ itemId: 1, createdAt: -1 }`; `{ userId: 1, createdAt: -1 }`. |
| `Event` (`logger/Event.js`) | `id: String` (required); `time`, `receivedAt: Date` (required); `source`, `ip`, `type: String` (required); `sid`, `fpHash: String`; `data: Mixed` (required). Collection name `events`; `strict: false`; no version key. | `{ time: -1 }`, `{ ip: 1 }`, `{ type: 1 }`, `{ sid: 1 }`, `{ fpHash: 1 }`. |

Connect-Mongo stores web sessions in the MongoDB `sessions` collection; this is not a Mongoose model in the repository.

## 3. Web request middleware order

The order in `web/web.js` is:

1. Configure Express: disable `x-powered-by`, configure `trust proxy`, EJS engine, and views path.
2. Helmet security headers and the configured content-security policy.
3. `/fp` rate limiter.
4. `/fp` POST content-type guard.
5. `/fp` JSON parser (8 KB limit).
6. URL-encoded body parser (32 KB limit).
7. General JSON body parser (32 KB limit).
8. Tracking-session cookie and derived `req.trackingSid`.
9. Request logger: first-header fingerprint, request-field redaction, asynchronous `http_request` POST.
10. Static files from `web/public`.
11. MongoDB-backed Express session.
12. CSRF token locals and secure-cookie update.
13. `loadUser`.
14. Fingerprint router at `/fp`.
15. Route modules in this order: access, bait, public, auth, archive.
16. Legacy inline route handlers in `web/web.js`.
17. Unknown-route handler, which emits `bait_hit` with `bait: "unknown-route"`.
18. Error handler.

Because request logging precedes static files, sessions, user loading, and route handlers, it records requests before knowing their route outcome or authenticated user.

## 4. Event types

All submitted events require top-level `time` (ISO timestamp), `source` (non-empty string, max 50), `ip` (valid IP or `unknown`, max 64), `type` (non-empty string, max 80), and object-valued `data`. The collector adds a UUID `id` and `receivedAt`. Known-type `data` checks listed below are applied by `logger/validation.js`; unlisted data keys are not rejected and are clamped. The logger accepts `http`, `web_request`, `ssh_auth`, and `ssh_cmd` as aliases.

| Type | Emitted at (file / function) | Required `data` fields | Optional `data` fields |
|---|---|---|---|
| `http_request` | `web/web.js`, request-logging middleware | `method` (string, max 16), `path` (string, max 1000) | `query`, `userAgent`, `body`, `sid` (strings, max 5000) |
| `header_fp` | `web/fingerprint.js`, `logFirstHeaderFingerprint()` | `sid`; `headerNames` (≤100 strings, each ≤100); `acceptLanguage`, `acceptEncoding` (≤500); `orderHash` | None in emitter |
| `fingerprint` | `web/fingerprint.js`, `POST /` route handler | `sid`, `fpHash`, `os`, `browser`, `device`; `automation` (≤20 strings, ≤100 each); `screen.width`, `screen.height` (0–30000), `screen.pixelRatio` (0–10); `timezone`; `languages` (≤10 strings, ≤40 each); `webgl.vendor`, `webgl.renderer` (≤200); `canvasHash` (≤128); `behavior.mouseMoves`, `scrolls` (0–1,000,000), `timeOnPage` (0–86400) | None in validator |
| `bait_hit` | `web/routes/bait.js`, `bait()`, `baitLogin()`, and bait handlers; also `web/web.js` unknown-route handler | `bait`, `path`, `method` | None in emitter |
| `honeytoken` | `web/routes/bait.js`, `/api/v1/internal` handler | `token`, `path`, `via` | None in emitter |
| `bot_trap` | `web/routes/auth.js`, registration POST middleware; `web/routes/access.js`, access-request POST handler | `trap` | None in emitter |
| `access_request` | `web/routes/access.js`, access-request POST handler | `item`, `name`, `email`, `institution`, `reasonLength` (nonnegative integer), `reason` (≤200 chars) | None in emitter |
| `ssh_login` | `ssh/ssh.js`, client `authentication` handler | `username`, `password`, `attempt` (integer ≥1), `success` (boolean) | None in emitter |
| `ssh_command` | `ssh/ssh.js`, shell `data` and session `exec` handlers | `username`, `command` | None in emitter |
| `flood_summary` | `logger/flood.js`, `applyFloodLimit()` | Generated internally: `suppressed`, `windowMs` | None; source is `logger`, sink is `other` |

`header_fp`, `fingerprint`, `bait_hit`, `honeytoken`, `bot_trap`, `access_request`, `ssh_login`, and `ssh_command` are sent through the event helper or SSH HTTP client. The flood limiter constructs its summary internally. Unknown types are stored in the `other` stream without type-specific required fields; malformed events are stored in `rejected`.

## 5. Logger

### Validation and storage

- Binds to `127.0.0.1`; default port `4000`, configurable with `LOGGER_PORT`.
- Requires `x-logger-token` equal to `LOGGER_TOKEN` on `POST /event`, `POST /events`, and `GET /events/tail`. Default token is `change-me`.
- `POST /event` parses JSON up to 1 MB. `POST /events` parses up to 10 MB and accepts at most 5,000 events.
- A serialized event is limited to 64 KB. Times must match the ISO timestamp pattern and parse as a date.
- IP must be a valid IP literal or `unknown`; IPv4-mapped IPv6 is normalized, and `::1` becomes `127.0.0.1`.
- `data` must be a JSON object. Type-specific fields and bounds are detailed in the event table above.
- Clamping limits strings to 5,000 characters, arrays to 50 entries, object keys to 60 entries and 100 characters per key, and nesting to four levels (deeper values become strings).
- Known types go to `data/events.jsonl`; unknown valid types go to `data/other-events.jsonl`; invalid events go to `data/rejected.jsonl` with a reason and receipt time.
- Non-rejected events are inserted into MongoDB collection `events` when MongoDB is available. JSONL remains the analysis source and fallback.
- Logger MongoDB connection retries every 10 seconds after a connection failure.

### Rate limits and endpoints

| Limit/endpoint | Behavior |
|---|---|
| Flood limit | Per IP, 120 accepted events per 60 seconds; subsequent events are suppressed. |
| Flood summary | At most one `flood_summary` per IP per 10-second summary interval while suppression continues. |
| `POST /event` | Authenticated single event; returns 204 on accepted storage or 202 for a stored rejection. |
| `POST /events` | Authenticated batch; accepts up to 5,000 items and returns per-sink counts. |
| `GET /health` | Unauthenticated loopback health and process-local written counters. |
| `GET /events/tail` | Authenticated MongoDB query; optional ISO `since`, `limit` 1–500 (default 500); returns 503 when MongoDB is unavailable. |

The three JSONL files are `data/events.jsonl`, `data/other-events.jsonl`, and `data/rejected.jsonl`. The logger creates them if absent.

## 6. Analyzer

### Base scoring and MITRE ATT&CK

| Type | Base points | MITRE ID | Technique | Tactic |
|---|---:|---|---|---|
| Scanning | 10 | T1595 | Active Scanning | Reconnaissance |
| Sensitive File Probing | 10 | T1595.003 | Active Scanning: Wordlist Scanning | Reconnaissance |
| SQL Injection | 25 | T1190 | Exploit Public-Facing Application | Initial Access |
| NoSQL Injection | 25 | T1190 | Exploit Public-Facing Application | Initial Access |
| XSS | 15 | T1190 | Exploit Public-Facing Application | Initial Access |
| Path Traversal | 20 | T1190 | Exploit Public-Facing Application | Initial Access |
| Command Injection | 25 | T1059 | Command and Scripting Interpreter | Execution |
| SSRF | 25 | T1190 | Exploit Public-Facing Application | Initial Access |
| XXE | 25 | T1190 | Exploit Public-Facing Application | Initial Access |
| Brute Force | 20 | T1110 | Brute Force | Credential Access |
| SSH Command Execution | 25 | T1059 | Command and Scripting Interpreter | Execution |
| Honeytoken Triggered | 25 | T1552 | Unsecured Credentials | Credential Access |
| Bot Trap Triggered | 10 | T1595 | Active Scanning | Reconnaissance |
| Access Request Abuse | 15 | T1190 | Exploit Public-Facing Application | Initial Access |

Each detected attack type contributes its base points once, plus `min(10, floor(log2(count)))` for that type’s event count. Other factors:

| Factor | Points |
|---|---:|
| Each extra distinct attack type | +8, capped at +24 |
| Tactic progression through two stages | +10 |
| Tactic progression through three or more stages | +20 |
| Successful SSH login | +10 |
| Successful SSH login after failed attempts | +20 |
| Each high-risk SSH command category | +15, capped at +30 |
| Detected attack-tool user agent | +5 |
| Honeytoken minimum | Raises summed risk to at least 50 |

Factors are summed and the final score is capped at 100. Severity thresholds are `Critical >= 80`, `High >= 50`, `Medium >= 25`, `Low >= 0`.

### Detection and scan thresholds

- SQLi, NoSQLi, XSS, path traversal, command injection, SSRF, and XXE use regex patterns against the decoded and raw request path/query/body. Decoding is limited to two passes.
- Sensitive-file probing matches request paths containing listed names/suffixes such as `.env`, backup/archive extensions, `.git`, phpMyAdmin/WordPress paths, config files, private-key filenames, `server-status`, and `robots.txt`.
- A scan is inferred when at least five distinct non-site paths occur within 60 seconds. Repeated counts of an identical path do not satisfy the five-distinct-path condition.
- An offensive scanner user agent also tags its HTTP event `Scanning` when the signature’s kind is `scan`.
- Brute force is tagged when there are at least three web POSTs to `/login`, `/admin`, or `/phpmyadmin`, or at least three SSH login events.
- `Access Request Abuse` is tagged on each of three or more access-request events in a rolling group of three whose first-to-last time is at most ten minutes.
- SSH command events always receive `SSH Command Execution`; command text also contributes high-risk category points.

### SSH command categories

The analyzer checks submitted SSH commands for: Credential access; Download / transfer; Persistence; Privilege escalation; Destructive; Reverse shell / code execution. Each distinct category adds 15 points, up to 30. These are pattern labels, not executed results.

### Severity and bot-versus-human rules

Severity is derived only after all score factors are summed and capped. The bot/human score is separate:

| Evidence | Change |
|---|---:|
| Fingerprint automation hint matching webdriver/headless/phantom/nightmare | +4 |
| No browser fingerprint and at least five distinct requested web paths | +3 |
| Bot trap event | +4 |
| Fingerprint has at least 5 mouse moves, 2 scrolls, or 15 seconds on page | -2 |
| Known offensive-tool user agent | +4 |
| Scripted client UA (only when no offensive tool was detected) | +1 |
| Missing web user agent | +1 |
| Mozilla/5.0 user agent with no known tool or scripted-UA match | -1 |
| Peak burst of at least 10 events in 10 seconds | +3 |
| Peak burst of at least 5 events in 10 seconds | +1 |
| At least three event gaps and median gap below 1 second | +3 |
| At least three event gaps and median gap above 5 seconds | -2 |
| At least five gaps and gap standard-deviation/mean below 0.25 | +2 |
| At least three SSH logins with every inter-login gap below 2 seconds | +3 |
| Any SSH command gap below 1 second | +3 |
| At least two SSH command gaps with median gap at least 3 seconds | -2 |

Scores `>=3` are `likely bot`; scores `<=-1` are `likely human`; other scores are `uncertain`. Confidence is high at absolute score `>=6`, medium at `>=3`, otherwise low. No evidence yields “Not enough activity to tell.”

### Tool detection

The offensive user-agent list is: Nikto, Nmap, Gobuster, DirBuster, dirb, ffuf, wfuzz, feroxbuster, masscan, Nuclei, WhatWeb, Acunetix, Nessus, OpenVAS, zgrab, sqlmap, Hydra, Medusa, Burp Suite, and OWASP ZAP. HTTP user agents are searched; an SSH-only connection does not supply an HTTP user agent to this rule.

`toolName` separately checks user agents for sqlmap, nikto, nmap, gobuster, curl, and python-requests; then browser user agents/header order; then Python-requests and curl header-order heuristics; otherwise `unknown`.

### Analyzer JSON output shape

`analyzeEvents()` returns:

- `generatedAt`, `totalEvents`, `skippedEvents`, `services: { web, ssh }`, `uniqueIps`, `benignVisitors`, `firstEvent`, `lastEvent`.
- `attackTypes` (label-to-count map), `severityCounts`, `botCounts`, `multiVectorAttackers`, `multiStageAttackers`, `compromisedAttackers`.
- `mitreSummary` entries `{ id, name, tactic, count }`; `eventsOverTime` entries `{ time, count }`; `topPaths`, `topUsernames`, `topPasswords`; `attackers`; `recentEvents` (latest 20 raw accepted analyzer inputs).

Each attacker has `ip`, `mergedIps`, `score`, `severity`, `botOrHuman`, `botScore`, `botConfidence`, `botEvidence`, `device`, `attackTypes`, `detectionCounts`, `mitre`, `mitreDetails`, `stage`, `compromised`, `profile`, `summary`, `recommendation`, `risk: { score, severity, factors: [{ label, points }] }`, `combined`, `behavior`, `firstSeen`, `lastSeen`, `timeline`, and `timelineTruncated`.

`combined` contains `multiVector`, `multiStage`, `typeCount`, `tactics`, `chain`, `chainText`, and `description`. `behavior` contains `eventCount`, `durationSeconds`, `requestsPerMinute`, `peakBurst10s`, `targets`, `topPaths`, `userAgents`, `tools`, `toolName`, `headerOrderHashes`, `loginAttempts`, `loginSucceeded`, `usernamesTried`, `passwordsTried`, `commands`, `reconCommands`, and `commandCategories`. `device` contains `os`, `browser`, `automation`, `fpHash`, `timezone`, `languages`, and `screen`. Timeline entries are `{ time, detail, service, type }`; at most 100 are returned per attacker.

## 7. Dashboard

| Endpoint/panel | Behavior and source |
|---|---|
| Static dashboard | `dashboard/public/` served by `dashboard/dashboard.js`; listener is `127.0.0.1:3000`. |
| `GET /api/stats` | Returns analyzer output for `data/events.jsonl`; supports optional ISO `since`. Invalid `since` returns 400. |
| `GET /report` | Downloads a Markdown report from the current analyzer output. |
| Summary cards | Total events, unique detected attackers, and high/critical attacker count. |
| Attack Types Breakdown | Bar display of analyzer attack-type counters. |
| Severity Distribution | Bar display of severity counts. |
| Detected Attackers | IP, score, severity, profile, attack types, and MITRE IDs. |
| Attacker Timeline | Selected attacker’s event timeline; selecting the row again deselects it. |
| Recent Raw Events | Latest 20 analyzer input events, including raw `data`. |
| Refresh | Browser fetches statistics immediately and then every 3 seconds. |
| Clear view | Stores a start timestamp in `sessionStorage` and filters subsequent requests with `?since=...`; it does not modify JSONL or MongoDB. |

`DEMO_SAMPLE=1` switches the data source to `data/sample-events.jsonl`. The dashboard does not query MongoDB directly. The dashboard has no authentication; local-only binding is its protection.

## 8. Fingerprint script

### Collected in the browser

`web/public/js/fp.js` reads: user agent, platform, languages, IANA timezone, screen width/height/device pixel ratio, hardware concurrency, device memory, touch-point count, a canvas hash, WebGL vendor/renderer, detected font names from a fixed probe list, automation hints, mouse-move count, scroll count, and elapsed seconds on the page. It does not collect keystrokes or MAC addresses.

The script sends one payload per pathname per `sessionStorage` session, after three seconds or on `pagehide`, using same-origin `POST /fp` with JSON and `credentials: "same-origin"`. The server rate-limits `/fp` to 20 requests per 15 minutes per IP and normalizes field sizes/ranges. It classifies OS, browser, and device from user-agent/platform; calculates a server SHA-256 `fpHash` from stable browser fields; then sends a `fingerprint` event to the logger. The event excludes raw `userAgent`, `platform`, `fonts`, hardware concurrency, device memory, and touch-point count, but includes the stable hash and selected browser/behavior fields.

### HTTP-header fingerprint

`logFirstHeaderFingerprint()` records the ordered header names, `Accept-Language`, `Accept-Encoding`, a SHA-256 hash of the ordered names, and the derived tracking SID. Header values other than those two negotiation headers are not recorded in this event. A process-local set limits this to the first observation per SID (with a 50,000-entry cap).

The tracking cookie is `rr_sid`, 32 random bytes encoded as hex; the value is hashed with SHA-256 before use as `sid`. The cookie is HTTP-only, SameSite Lax, uses `secure` when the request is secure, and has a one-year max age.

## 9. SSH honeypot

| Property | Implemented behavior |
|---|---|
| Bind/port | `0.0.0.0:2222` |
| Host key | Reads `ssh/host.key` synchronously at startup; no key is present in the repository |
| Accepted credentials | Requires the SSH `password` method; rejects the first two password attempts and accepts the third attempt on the same connection, regardless of username/password value |
| Login event | `ssh_login`: username, submitted password, attempt number, and success boolean |
| Shell behavior | Returns fixed outputs for `whoami`, `pwd`, `id`, `ls`, `uname -a`, `cat notes.txt`, and `cat /etc/passwd` |
| Unknown command | Returns `bash: <first token>: command not found` |
| Command event | `ssh_command`: username and submitted command, for shell input and SSH exec requests |
| Execution | No real shell or host command execution |

SSH sends events to `127.0.0.1:4000/event` using `LOGGER_TOKEN` (default `change-me`). The code currently implements the first-two-reject/third-accept and fake-shell behaviors despite stale TODO comments. SSH errors from logger transport are ignored by its client handler.

## 10. Known limitations and bugs

- `ssh/host.key` is not present. `ssh/ssh.js` reads it at module startup, so the SSH service cannot start until the operator generates the file.
- TODO comments in `ssh/ssh.js` still describe password handling, event emission, and fake-shell behavior that is already implemented.
- `web/web.js` contains legacy inline route handlers after the route modules. Those duplicate several module routes; they also call `escapeHtml`, which is not imported or defined in `web.js`. The mounted route modules handle matching paths first, so these inline handlers are stale and ordinarily shadowed.
- Access-request names, emails, institution names, and reasons are included in both the request body log for `/access/request` and the `access_request` event. `request-log.js` redacts account fields only on account paths; this route is not an account path.
- SSH and bait form password attempts are intentionally logged in clear text as decoy telemetry. The local-only logger/dashboard boundary is important; do not use real credentials.
- `dashboard/dashboard.js` analyzes JSONL, not MongoDB. Its whole-file statistics path overwrites analyzer `totalEvents` with a physical JSONL line count, which can differ from valid parsed events if the file contains malformed lines.
- Dashboard `Clear view` is a time filter, not deletion. `npm run reset-data -- --yes` is the available event reset, and it also truncates invalid/other event files.
- The fixed collection array in `web/data.js` is exported but collection routes group items by their tags instead.
- Logger and dashboard bind to loopback, but web and SSH bind to all interfaces. No deployment firewall/reverse-proxy/process-manager configuration is supplied.
- The default logger token is `change-me`; the development session secret is a source-code fallback. Production must set a 32-character-or-longer `SESSION_SECRET` and a non-default shared logger token.
- The package metadata has no `engines` declaration, no Dockerfile/Compose file, no `.env.example`, and no root `LICENSE` file.
- Detection and tool identification depend on patterns and self-reported headers/user agents; labels do not establish identity, successful exploitation, or actual use of a tool.
- No staff-facing workflow for reviewing or approving access requests was found.

## 11. TODO and FIXME comments

Only the following TODO comments were found in the application source directories:

| File and line | Commented item | Current code status |
|---|---|---|
| `ssh/ssh.js:159` | Generate `ssh/host.key` once; do not commit it. | Still required; the key file is absent. |
| `ssh/ssh.js:160` | Reject first two passwords, accept third, emit `ssh_login` for attempts. | Implemented in the authentication handler. |
| `ssh/ssh.js:161` | Fake shell with hard-coded command output. | Implemented in the shell and exec handlers; unknown commands return a fixed “command not found” string. |
