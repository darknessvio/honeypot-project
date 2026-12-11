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
**Repository of Remnants** - a digital library with public, member, and restricted records. MongoDB stores the catalogue and accounts; restricted records have an access-request form.
Bait routes return fixed fake responses. Submitted input is never executed, and fake credentials are only logged on bait routes. Browser fingerprinting is passive, excludes keystrokes and MAC addresses, and is described on `/privacy`.

Flow: attack -> web.js / ssh.js -> POST /event -> logger.js -> `data/events.jsonl` and MongoDB `events` -> analyze.js -> dashboard.js -> browser.

## Setup
```bash
git clone <repo-url>
cd honeypot-project
npm install
# Start a local MongoDB service, or set MONGODB_URI to your MongoDB connection string.
```

For production, set `SESSION_SECRET` to a random value of at least 32 characters and configure a non-default `LOGGER_TOKEN`. Optional settings include `TRUST_XFF_ANYONE=1` (only for trusted lab simulations), `HONEYPOT_FAKE_API_KEY`, `HONEYPOT_FAKE_DB_PASSWORD`, `LOGGER_URL`, `LOGGER_PORT`, `LOGGER_QUIET`, and `MONGODB_URI`.

## Running locally
Start MongoDB:
```bash
docker run --name remnants-mongo -p 27017:27017 -d mongo
npm install
npm run manuscripts
npm run seed
```
Reset all recorded data (requires confirmation):
```bash
npm run reset-data -- --yes
```
Start services in separate terminals:
```bash
npm run logger
npm run web
npm run dashboard
npm run ssh
```
The dashboard starts empty. To display the explicit test fixture, set `DEMO_SAMPLE=1` only when starting the dashboard:
```bash
DEMO_SAMPLE=1 npm run dashboard
```
Analyze the live JSONL file with:
```bash
npm run analyze
npm run analyze -- --report
```

## Git rules
- Only edit your own folder. Changes in `shared/` need both teams to agree.
- Team 1 works on branch `team1`, Team 2 on branch `team2`. Nobody pushes to `main` until testing day.
- `git pull --rebase origin <branch>` before every push.

See `shared/contract.md` for ports, event format and analysis output.
