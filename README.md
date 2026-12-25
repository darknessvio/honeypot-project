# Repository of Remnants

A honeypot disguised as a digital archive. Visitors see a normal library of classic manuscripts. Behind the scenes, every request and login attempt is recorded, analyzed and shown on a live dashboard.
<img width="1920" height="1080" alt="20261215020008" src="https://github.com/user-attachments/assets/c3999590-1544-4e4f-8a2a-a2c8c9de1cb6" />


<img width="1920" height="1080" alt="20261215020032" src="https://github.com/user-attachments/assets/5c7b10c1-6674-4678-9e4d-31e4439ddce7" />

## The idea

A honeypot is a system built to be attacked. Nothing on it is valuable, so anyone probing its hidden corners is, by definition, up to something. Repository of Remnants hides that trap inside a believable website: a real archive with accounts, search and readable books. Attackers who poke around trigger decoys, and the system turns everything they do into data: who they are, which tools they use, what they try, and how dangerous they are.

## What it does

- **Real archive:** register, log in, search, read manuscripts, bookmark items.
- **Bait:** fake admin pages, a fake `.env` file, a fake API key (honeytoken), hidden links and form fields.
- **Fingerprinting:** browser and device details plus HTTP header order, used to recognize the same attacker across requests.
- **Fake SSH server:** records passwords and every command typed.
- **Analyzer:** groups activity per attacker, names the attack types, maps them to MITRE ATT&CK, scores the risk and judges bot or human.
- **Dashboard:** a live view that refreshes every 3 seconds.

## How it works

```mermaid
flowchart LR
    V[Visitor or attacker] --> W[Archive site :8080]
    V --> S[Fake SSH :2222]
    W --> L[Logger :4000]
    S --> L
    L --> F[(events.jsonl + MongoDB)]
    F --> A[Analyzer]
    A --> D[Dashboard :3000]
```

1. The site and the SSH server send every event to the **logger**.
2. The logger checks each event and saves it to `data/events.jsonl` and MongoDB.
3. The **analyzer** reads the events and builds a profile for each attacker.
4. The **dashboard** shows the profiles, scores and timelines.

Nothing an attacker sends is ever executed. Decoy pages return fixed content, and the SSH shell only prints prepared answers. The logger and dashboard listen on `127.0.0.1` only.

**Built with:** Node.js, Express 5, EJS, MongoDB (Mongoose), ssh2, Helmet.

## How to use it

You need Node.js 20.19+, npm, Docker and git.

**1. Install**

```fish
git clone https://github.com/darknessvio/honeypot-project
cd honeypot-project
npm install
```

**2. Start MongoDB and create the SSH host key**

```fish
docker run -d --name remnants-mongo -p 127.0.0.1:27017:27017 mongo:7
ssh-keygen -t rsa -b 2048 -m PEM -f ssh/host.key -N ""
```

**3. Load the books**

```fish
npm run manuscripts
npm run seed
```

**4. Start everything** (one terminal each)

```fish
npm run logger
npm run web
npm run ssh
npm run dashboard
```

**5. Open it**

- Archive site: http://127.0.0.1:8080
- Dashboard: http://127.0.0.1:3000

To clear the collected data and start fresh, run `npm run reset-data -- --yes` and restart the services.

**Settings**

| Variable | Meaning |
|---|---|
| `LOGGER_TOKEN` | Shared secret between the site, SSH server and logger |
| `SESSION_SECRET` | Secret for login sessions |
| `MONGODB_URI` | MongoDB connection string |

## Try it out

Run these from another terminal while the dashboard is open, against your own instance:

| Attack | Command | Dashboard shows |
|---|---|---|
| Sensitive file | `curl http://127.0.0.1:8080/.env` | Sensitive File Probing |
| SQL injection | `curl -G http://127.0.0.1:8080/search --data-urlencode "q=' OR 1=1--"` | SQL Injection |
| XSS | `curl -G http://127.0.0.1:8080/search --data-urlencode "q=<script>alert(1)</script>"` | XSS |
| Path traversal | `curl --path-as-is "http://127.0.0.1:8080/section/../../../../etc/passwd"` | Path Traversal |
| Scan | `nmap -sT -p 8080 --script http-title,http-headers 127.0.0.1` | Scanning, tool Nmap |
| SSH | `ssh -p 2222 root@127.0.0.1` then `ls`, `whoami` | SSH Command Execution |
| Many at once | `bash simulate/simulate.sh` | Several attack types |

Tools like sqlmap and nikto send extra probes, so they produce several labels.

## How attackers are scored

Each attack type adds points (for example SQL injection 25, brute force 20, scanning 10). Combining attack types, moving through attack stages and running dangerous SSH commands add more. The score is capped at 100, and every score lists the reasons behind it.

| Score | Severity |
|---|---|
| 80+ | Critical |
| 50+ | High |
| 25+ | Medium |
| below 25 | Low |

For a full written report, run `npm run analyze -- --report`.

## Deploying

For a public deployment, put Caddy in front of the site for automatic HTTPS (`reverse_proxy 127.0.0.1:8080`), open only ports 22, 80, 443 and 2222 in the firewall, set your own `LOGGER_TOKEN` and `SESSION_SECRET`, and run the four services with pm2. View the dashboard from your laptop through an SSH tunnel:

```fish
ssh -L 3000:127.0.0.1:3000 user@SERVER_IP
```

## Project layout

```text
analyze/     scoring and reports
dashboard/   dashboard server and page
logger/      event collector
ssh/         fake SSH server
web/         archive site (routes, models, views, fingerprint script)
scripts/     manuscript download, data reset
simulate/    sample attack traffic
shared/      event format (contract.md)
data/        event files and manuscript texts
```



## Credits

Books from [Project Gutenberg](https://www.gutenberg.org) (public domain). Attack techniques follow [MITRE ATT&CK](https://attack.mitre.org).
