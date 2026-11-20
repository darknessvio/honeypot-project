# Honeypot & Cyber Threat Detection System

Web and Network Programming course project. Node.js. Lab network only. Never expose to the internet.

## Components
| # | Component | File | Port | Team | Owner |
|---|-----------|------|------|------|-------|
| C1 | Fake website | `web/web.js` | 8080 (all interfaces) | 1 | Person 1 |
| C2 | Logger | `logger/logger.js` | 4000 (127.0.0.1 only) | 2 | Person 3 |
| C3 | Analysis engine | `analyze/analyze.js` | - | 2 | Person 4 |
| C4 | Dashboard (backend + frontend) | `dashboard/dashboard.js`, `dashboard/public/` | 3000 (127.0.0.1 only) | 1 | Person 5 |
| C5 | Fake SSH | `ssh/ssh.js` | 2222 (all interfaces) | 2 | Person 2 |
| C6 | Attack simulator | `simulate/simulate.sh` | - | 1 | Person 5 |

## Fake site
**Repository of Remnants** - a small fake digital library (sections: Cybersecurity, Classic Books, Linux Documentation, Research Papers).
Catalog is a fixed fake list in `web/data.js` (no database). Pages: `/`, `/section/<name>`, `/item/<id>`, `/search?q=`, `/login`, `/admin`.
Bait: `/.env`, `/backup.zip`, `/robots.txt`, `/phpmyadmin`. Input is only logged, never executed or stored. Logins always fail.

Flow: attack -> web.js / ssh.js -> POST /event -> logger.js -> data/events.jsonl -> analyze.js -> dashboard.js -> browser.

## Setup
```bash
git clone <repo-url>
cd honeypot-project
npm install express ssh2     # first person only, then commit package.json; others run: npm install
```

## Run (one terminal each)
```bash
npm run logger
npm run web
npm run ssh
npm run dashboard
npm run analyze        # prints analysis of data/events.jsonl
```

## Git rules
- Only edit your own folder. Changes in `shared/` need both teams to agree.
- Team 1 works on branch `team1`, Team 2 on branch `team2`. Nobody pushes to `main` until testing day.
- `git pull --rebase origin <branch>` before every push.

See `shared/contract.md` for ports, event format and analysis output.
