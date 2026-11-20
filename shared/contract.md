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

`data.query` is the URL-decoded query string (kept as received if decoding fails). `data.body` is the form body as `key=value&key=value`. Long fields are cut at 500 characters.

Types: `http_request`, `ssh_login`, `ssh_command`.

```json
{"time":"2026-11-20T14:03:22Z","source":"web","ip":"10.10.1.5","type":"http_request","data":{"method":"GET","path":"/.env","query":"","userAgent":"sqlmap/1.7","body":""}}
{"time":"...","source":"ssh","ip":"192.168.1.30","type":"ssh_login","data":{"username":"root","password":"123456","attempt":2,"success":false}}
{"time":"...","source":"ssh","ip":"192.168.1.30","type":"ssh_command","data":{"username":"root","command":"cat /etc/passwd"}}
```

## Analysis output
`analyze/analyze.js` exports:
- `analyze(path)` -> object shaped like `shared/sample-stats.json`
- `buildReport(stats)` -> Markdown string

Dashboard backend calls these directly.

## Scoring rules (Person 4 fills this in)
- Points per detection: TBD
- Severity thresholds (Low / Medium / High / Critical): TBD
- Bot vs human heuristics: TBD

## Safety rules
- The fake site and fake SSH never run, read or save attacker input. They only log it and reply with fixed fake content.
- No real files are served. No real commands are executed.
