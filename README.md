# Repository of Remnants

**A production-style honeypot disguised as a digital archive.** Visitors get a working library of public-domain manuscripts. Every request, probe and login attempt is logged, scored and shown on a private threat-analysis dashboard.

![Node.js](https://img.shields.io/badge/Node.js-20.19%2B-3c873a) ![Express](https://img.shields.io/badge/Express-5-black) ![MongoDB](https://img.shields.io/badge/MongoDB-Mongoose-47a248) ![Purpose](https://img.shields.io/badge/purpose-education%20%26%20research-c9a24b)

> Built for a university Web and Network Programming course. Use the attack tools described here only against your own instance.

---

## Table of contents

1. [Overview](#overview)
2. [Screenshots](#screenshots)
3. [Features](#features)
4. [Architecture](#architecture)
5. [Tech stack](#tech-stack)
6. [Quick start](#quick-start)
7. [Configuration](#configuration)
8. [Demo and attack testing](#demo-and-attack-testing)
9. [Event reference](#event-reference)
10. [Analyzer](#analyzer)
11. [Project structure](#project-structure)
12. [Security and privacy design](#security-and-privacy-design)
13. [Deployment](#deployment)
14. [Known limitations](#known-limitations)
15. [Team](#team)
16. [Acknowledgments](#acknowledgments)
17. [Disclaimer](#disclaimer)

---

## Overview

Repository of Remnants looks and works like a normal digital archive: visitors can register, log in, search, browse collections, read manuscripts and bookmark items. Behind the scenes it is a honeypot. Decoy pages, fake credentials and a fake SSH server attract attackers, and every action is recorded.

**What it captures**

- Every HTTP request: method, path, query, user agent and a redacted body.
- Decoy interactions: bait route hits, honeytoken use, bot-trap triggers and access-request activity.
- Device evidence: browser fingerprint, HTTP header order and a tracking cookie that links requests from one visitor.
- SSH behaviour: password attempts and every command typed in a fake shell.
- Intelligence per source: attack types, MITRE ATT&CK techniques, a risk score with its reasons, a bot-versus-human verdict and a recommendation.

**Design principles**

| Principle | How it is met |
|---|---|
| Believable | Real accounts, real search and full-text manuscripts from Project Gutenberg |
| Safe | Attacker input is never executed; decoys return fixed content; the SSH shell runs nothing |
| Explainable | Rule-based analyzer; every point in a risk score has a visible reason |

---

## Screenshots

Add the images to `docs/img/` and they will appear here.

| Page | File |
|---|---|
| Archive home | `docs/img/site-home.png` |
| Manuscript reader | `docs/img/reader.png` |
| Dashboard | `docs/img/dashboard.png` |
| Attacker profile | `docs/img/attacker-profile.png` |

---

## Features

**Real archive**
- Registration, login, logout, account page and bookmarks (sessions stored in MongoDB)
- Full-text search using a MongoDB text index
- Manuscript reader with chapters, and collections built from item tags
- Public, members-only and restricted items, with an access-request form for restricted ones

**Bait layer**
- Decoy admin and login pages, fake sensitive files and a fake internal API
- Honeytoken: using the fake API key proves the attacker read a stolen file
- Bot traps: a hidden form field and a hidden link
- SQL and NoSQL injection payloads receive fixed decoy responses

**Fingerprinting (passive only)**
- Browser fingerprint (canvas, WebGL, screen, timezone, languages, behaviour counts)
- HTTP header-order fingerprint and a tracking cookie (`rr_sid`)

**Logger**
- Token-protected, validates and clamps every event, rate limits floods
- Stores events in JSONL files and in MongoDB

**Analyzer**
- Attack classification, MITRE ATT&CK mapping, risk scoring, attacker grouping by session and fingerprint
- Bot-versus-human scoring and tool detection

**SSH honeypot**
- Fake shell with fixed responses; records credentials and commands

**Dashboard**
- Local-only live view that refreshes every 3 seconds, with attacker timelines and a downloadable report

---

## Architecture

```mermaid
flowchart LR
    V[Visitors and attackers] -->|HTTPS| C[Caddy<br/>production only]
    C --> W[Archive site<br/>web/web.js :8080]
    V -->|SSH| S[SSH honeypot<br/>ssh/ssh.js :2222]
    W -->|POST /event| L[Logger<br/>127.0.0.1:4000]
    S -->|POST /event| L
    L --> J[(events.jsonl<br/>other-events.jsonl<br/>rejected.jsonl)]
    L --> M[(MongoDB<br/>events)]
    W --> M
    J --> A[Analyzer<br/>analyze/analyze.js]
    A --> D[Dashboard<br/>127.0.0.1:3000]
```

**Ports and exposure**

| Service | Bind address | Port | Exposure |
|---|---|---|---|
| Archive site (`web/web.js`) | 0.0.0.0 | 8080 | Public (put Caddy in front in production) |
| SSH honeypot (`ssh/ssh.js`) | 0.0.0.0 | 2222 | Public by design |
| Logger (`logger/logger.js`) | 127.0.0.1 | 4000 | Local only, token protected |
| Dashboard (`dashboard/dashboard.js`) | 127.0.0.1 | 3000 | Local only, no authentication |
| MongoDB | 127.0.0.1 (recommended) | 27017 | Local only |

**Request pipeline (`web/web.js`)**

Express setup, Helmet, `/fp` limits and parsers, body parsers, tracking cookie, request logger, static files, MongoDB session, CSRF, `loadUser`, the `/fp` router, route modules (access, bait, public, auth, archive), unknown-route handler (logs a `bait_hit`), error handler. The request logger runs before routing, so every request is recorded.

---

## Tech stack

| Layer | Technology | Purpose |
|---|---|---|
| Runtime | Node.js 20.19+ | All services |
| Web framework | Express 5, EJS | Archive site, route modules, views |
| Database | MongoDB with Mongoose, connect-mongo | Archive data, sessions, events |
| Security | Helmet, CSRF tokens, scalar-only input validation, rate limiting | Protects the real parts of the site |
| SSH | ssh2 | Fake SSH server |
| Storage | JSON Lines files | Append-only event log, analysis source |
| Content | Project Gutenberg (via Gutendex) | Public-domain manuscripts |

---

## Quick start

**Prerequisites:** Node.js 20.19 or newer, npm, Docker (for MongoDB) and git. Commands below are written for fish and also work in bash unless noted.

```fish
git clone https://github.com/darknessvio/honeypot-project
cd honeypot-project
npm install

# MongoDB
docker run -d --name remnants-mongo -p 127.0.0.1:27017:27017 mongo:7

# SSH host key (one time, never commit it)
ssh-keygen -t rsa -b 2048 -m PEM -f ssh/host.key -N ""

# Content
npm run manuscripts      # downloads Gutenberg texts and data/manuscripts/manifest.json
npm run seed             # loads sections, manuscripts, articles and restricted items
```

Start each service in its own terminal:

```fish
npm run logger       # 127.0.0.1:4000
npm run web          # 8080
npm run ssh          # 2222
npm run dashboard    # 127.0.0.1:3000
```

Open the site at <http://127.0.0.1:8080> and the dashboard at <http://127.0.0.1:3000>.

**Reset all collected events** (truncates the three JSONL files and deletes the MongoDB `events` collection), then restart the services:

```fish
npm run reset-data -- --yes
```

---

## Configuration

| Variable | Meaning |
|---|---|
| `LOGGER_TOKEN` | Shared secret between the web app, SSH honeypot and logger. Default `change-me`. Always change it in production. |
| `LOGGER_PORT` | Logger port. Default `4000`. |
| `SESSION_SECRET` | Session secret. Production must set 32 or more characters. A development fallback exists in the source. |
| `DEMO_SAMPLE` | Set to `1` to make the dashboard read `data/sample-events.jsonl`. |
| `MONGODB_URI` | MongoDB connection string. |
| `TRUST_XFF_ANYONE` | Set to `1` to trust `X-Forwarded-For` from any client (local testing only). |

In fish, set a variable for one command with `env`:

```fish
env LOGGER_TOKEN=mysecret npm run logger
```

---

## Demo and attack testing

Run attack tools only against your own instance (`127.0.0.1`, or your own server). Install them on Arch-based systems with:

```fish
sudo pacman -S nmap sqlmap nikto gobuster hydra ffuf
```

Before each test, reset the data and watch events arrive:

```fish
npm run reset-data -- --yes
tail -f data/events.jsonl | cut -c1-150
```

| Goal | Command (fish) | Expected label |
|---|---|---|
| Scanning only | `for p in a1 b2 c3 d4 e5 f6 g7 h8; curl -s -o /dev/null http://127.0.0.1:8080/$p; end` | Scanning |
| Scanning with nmap | `nmap -sT -p 8080 --script http-title,http-headers 127.0.0.1` | Scanning, tool Nmap |
| Sensitive files | `for p in .env .git/config backup.zip phpmyadmin wp-login.php robots.txt; curl -s -o /dev/null http://127.0.0.1:8080/$p; end` | Sensitive File Probing |
| SQL injection | `curl -G http://127.0.0.1:8080/search --data-urlencode "q=' OR 1=1--"` | SQL Injection |
| NoSQL injection | `curl 'http://127.0.0.1:8080/search?q[$ne]=x'` | NoSQL Injection |
| XSS | `curl -G http://127.0.0.1:8080/search --data-urlencode "q=<script>alert(1)</script>"` | XSS |
| Path traversal | `curl --path-as-is "http://127.0.0.1:8080/section/../../../../etc/passwd"` | Path Traversal |
| Brute force | `for p in 123456 password admin root letmein qwerty; curl -s -o /dev/null -X POST -d "username=admin&password=$p" http://127.0.0.1:8080/admin; end` | Brute Force |
| Honeytoken | `curl -s http://127.0.0.1:8080/.env`, then `curl "http://127.0.0.1:8080/api/v1/internal?key=KEY_FROM_ENV"` | Honeytoken Triggered (High or above) |
| SSH | `ssh -o StrictHostKeyChecking=no -p 2222 root@127.0.0.1` then `ls`, `whoami`, `cat /etc/passwd` | SSH Command Execution |
| sqlmap | `sqlmap -u "http://127.0.0.1:8080/search?q=test" -p q --technique=B --level=1 --risk=1 --threads=1 --batch --flush-session` | SQL Injection plus side probes (XSS, Path Traversal), tool sqlmap |
| nikto | `nikto -h http://127.0.0.1:8080 -maxtime 120s` | Scanning, Sensitive File Probing, tool Nikto |

Notes:

- Automated tools such as sqlmap, nikto and nmap with scripts send side probes, so they produce several labels. The analyzer records each one.
- Locally every request comes from `127.0.0.1`, so there is one attacker row. To simulate several attackers, start the web server with `env TRUST_XFF_ANYONE=1 npm run web` and send an `X-Forwarded-For` header.
- ffuf's default user agent is not in the tool list. Add `-H "User-Agent: ffuf/2.1"` to have it recognised.
- `simulate/simulate.sh` sends a ready-made mix of attacks: `bash simulate/simulate.sh`.

---

## Event reference

Every event has `time` (ISO), `source`, `ip`, `type` and an object `data`. The logger adds `id` and `receivedAt`.

```json
{"time":"2026-12-12T14:03:22Z","source":"web","ip":"203.0.113.9","type":"bait_hit",
 "data":{"bait":"env","path":"/.env","method":"GET"}}
```

| Type | Emitted by | Meaning |
|---|---|---|
| `http_request` | Web request logger | Every web request |
| `header_fp` | `web/fingerprint.js` | Ordered header names and their hash, once per session |
| `fingerprint` | `web/fingerprint.js` (`POST /fp`) | Browser and behaviour fingerprint with `fpHash` |
| `bait_hit` | Bait routes, unknown-route handler | A decoy route was requested |
| `honeytoken` | Bait routes | The fake API key was used |
| `bot_trap` | Register and access forms | Hidden field filled or hidden link followed |
| `access_request` | Access request form | Restricted-item request |
| `ssh_login` | `ssh/ssh.js` | Password attempt with success flag |
| `ssh_command` | `ssh/ssh.js` | Command typed in the fake shell |
| `flood_summary` | Logger | Summary of suppressed events from a flooding IP |

Events are written to `data/events.jsonl` (known types), `data/other-events.jsonl` (unknown valid types) and `data/rejected.jsonl` (invalid, with a reason), and to the MongoDB `events` collection.

**Logger limits:** 1 MB per `POST /event`, 64 KB per serialized event, 5,000 events per batch, 120 events per IP per 60 seconds before suppression. Endpoints: `POST /event`, `POST /events`, `GET /health`, `GET /events/tail`.

---

## Analyzer

`analyze/analyze.js` reads `data/events.jsonl`, groups events into attackers (merging sources that share a session or fingerprint) and scores them. It is rule-based and explainable.

| Attack type | Points | MITRE ATT&CK |
|---|---:|---|
| Scanning | 10 | T1595 Active Scanning |
| Sensitive File Probing | 10 | T1595.003 Wordlist Scanning |
| SQL Injection, NoSQL Injection | 25 each | T1190 |
| XSS | 15 | T1190 |
| Path Traversal | 20 | T1190 |
| Command Injection, SSRF, XXE | 25 each | T1059 / T1190 |
| Brute Force | 20 | T1110 |
| SSH Command Execution | 25 | T1059 |
| Honeytoken Triggered | 25 | T1552 |
| Bot Trap Triggered | 10 | T1595 |
| Access Request Abuse | 15 | T1190 |

Each detected type adds its base points once, plus up to 10 for repeated events (`floor(log2(count))`). Extra factors: +8 per additional attack type (max +24), +10 or +20 for progression through two or three tactic stages, successful SSH login (+10, or +20 after failures), +15 per high-risk SSH command category (max +30), +5 for a known attack tool. A honeytoken raises the score to at least 50. The total is capped at 100.

**Severity:** Critical 80+, High 50+, Medium 25+, otherwise Low.

**Bot versus human:** a separate score from evidence such as automation hints, burst rate, event timing regularity, user agent, mouse and scroll behaviour. Score 3 or more means likely bot, -1 or less means likely human, otherwise uncertain.

**Detected tools (user agent):** Nikto, Nmap, Gobuster, DirBuster, dirb, ffuf, wfuzz, feroxbuster, masscan, Nuclei, WhatWeb, Acunetix, Nessus, OpenVAS, zgrab, sqlmap, Hydra, Medusa, Burp Suite, OWASP ZAP.

Run the analysis and report:

```fish
npm run analyze -- --report
```

---

## Project structure

```text
.
├── analyze/            analyze.js: classification, scoring, reports
├── dashboard/          dashboard.js (API and static UI), public/, tests
├── data/               JSONL streams, sample fixtures, manuscripts/ (texts and manifest.json)
├── docs/               documentation and screenshots (docs/img/)
├── logger/             logger.js, validation.js, flood.js, Event.js, tests
├── scripts/            download-manuscripts.js, reset-data.js, test-access-login.js
├── shared/             contract.md (event and output contract), sample-stats.json
├── simulate/           simulate.sh: sample attack traffic
├── ssh/                ssh.js: fake SSH honeypot
└── web/
    ├── web.js          Express setup, middleware order, route mounting
    ├── routes/         access, bait, public, auth, archive
    ├── models/         User, Section, Item, Bookmark, AccessRequest
    ├── views/          EJS pages
    ├── public/         static files and js/fp.js (fingerprint script)
    ├── fingerprint.js  tracking cookie, header fingerprint, POST /fp
    ├── request-log.js  field redaction for request logging
    ├── security.js     CSRF and scalar input validation
    ├── strict-input.js rejects operator-shaped values
    ├── injection.js    SQL and NoSQL pattern detection for decoys
    ├── seed.js         database seeding
    └── test/           analyzer, content, fingerprint, request-log and security tests
```

---

## Security and privacy design

- **Fake vulnerabilities only.** Decoy routes return fixed content, the SSH shell executes nothing, and injection payloads never reach MongoDB.
- **Hardened real routes.** Scalar-only input, rejection of operator-shaped objects and suspicious search input, CSRF tokens, Helmet headers, hashed passwords.
- **Credential handling.** Real account fields are redacted in request logs on account paths. Decoy logins and SSH attempts record the submitted password in clear text on purpose, so never enter real credentials into them.
- **Local-only internals.** The logger and dashboard bind to `127.0.0.1`; the logger requires a shared token.
- **Passive collection only.** The system does not scan visitors back and does not collect MAC addresses (impossible over the internet).
- **Flood protection.** Per-IP suppression in the logger and a rate limit on `/fp`.

---

## Deployment

The repository has no Dockerfile, compose file or Caddyfile, so deployment is manual. Recommended layout:

- A small Ubuntu VPS with nothing else installed, and a domain pointing at it.
- **Caddy** as a reverse proxy with automatic HTTPS:

  ```text
  yourdomain.com {
      reverse_proxy 127.0.0.1:8080
  }
  ```
- Firewall (ufw): allow 22, 80, 443 and 2222; block 8080, 4000, 3000 and 27017.
- MongoDB bound to `127.0.0.1` with authentication enabled.
- Set a non-default `LOGGER_TOKEN` and a `SESSION_SECRET` of 32+ characters in the environment.
- Run the four services with pm2 (or Docker Compose) so they restart after a crash or reboot.
- Open the dashboard from your laptop through an SSH tunnel; never expose it:

  ```fish
  ssh -L 3000:127.0.0.1:3000 user@SERVER_IP
  ```

  then browse to <http://127.0.0.1:3000>.

---

## Known limitations

- `ssh/host.key` is not in the repository. Generate it once per machine (see Quick start).
- The brute-force rule counts POSTs to `/login`, which is also the real login, so repeated real failures can be flagged.
- Reconnaissance-only activity has no score cap and can reach High.
- The dashboard reads the JSONL file, not MongoDB, and has no authentication.
- Access-request fields (name, email, institution, reason) appear in the request log and the `access_request` event.
- Detection is pattern based. Labels do not prove identity or successful exploitation.
- There is no Dockerfile, `.env.example` or license file yet.

---

## Team

| Name | Role | GitHub |
|---|---|---|
| | | |
| | | |
| | | |
| | | |
| | | |

---

## Acknowledgments

- Public-domain texts from [Project Gutenberg](https://www.gutenberg.org), discovered through the [Gutendex](https://gutendex.com) API.
- Open-source libraries: Express, EJS, Mongoose, connect-mongo, Helmet, ssh2.
- Attack techniques are mapped to [MITRE ATT&CK](https://attack.mitre.org).

---

## Disclaimer

This is an educational project. Do not deploy it with real data or real credentials, and use attack tools only against systems you own or have written permission to test.
