'use strict';
// C3 - Analysis engine (Team 2, Person 4)
// Reads events (format: shared/contract.md), detects attacks, scores the risk of every attacker, checks whether the
// attacker COMBINES attacks (multi-vector / multi-stage), profiles behaviour, and returns ONE object the dashboard
// can show directly. No dependencies. Exports: analyze(path), analyzeEvents(events), buildReport(stats).
const fs = require('fs');
const path = require('path');

const DEFAULT_FILE = path.join(__dirname, '..', 'data', 'events.jsonl');

// ---------- scoring rules (also written in shared/contract.md) ----------
const BASE_POINTS = {
  'Scanning': 10,
  'Sensitive File Probing': 10,
  'SQL Injection': 25,
  'NoSQL Injection': 25,
  'XSS': 15,
  'Path Traversal': 20,
  'Command Injection': 25,
  'SSRF': 25,
  'XXE': 25,
  'Brute Force': 20,
  'SSH Command Execution': 25,
  'Honeytoken Triggered': 25,
  'Bot Trap Triggered': 10,
  'Access Request Abuse': 15,
};
const SEVERITY = [['Critical', 80], ['High', 50], ['Medium', 25], ['Low', 0]]; // score >= min
const BRUTE_MIN = 3;            // login attempts from one IP = brute force
const SCAN_PATHS = 5;           // this many different non-site paths ...
const SCAN_WINDOW_MS = 60000;   // ... inside this window = scanning
const T1190 = { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' };
const T1552 = { id: 'T1552', name: 'Unsecured Credentials', tactic: 'Credential Access' };
const MITRE = { // Person 4: double-check these at attack.mitre.org
  'Scanning': { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' },
  'Sensitive File Probing': { id: 'T1595.003', name: 'Active Scanning: Wordlist Scanning', tactic: 'Reconnaissance' },
  'SQL Injection': T1190, 'NoSQL Injection': T1190, 'XSS': T1190, 'Path Traversal': T1190,
  'Command Injection': { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution' },
  'SSRF': T1190, 'XXE': T1190,
  'Brute Force': { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
  'SSH Command Execution': { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution' },
  'Honeytoken Triggered': T1552,
  'Bot Trap Triggered': { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' },
  'Access Request Abuse': T1190,
};
const TACTIC_ORDER = ['Reconnaissance', 'Initial Access', 'Credential Access', 'Execution']; // attack progression
const TYPES = Object.keys(BASE_POINTS);

// ---------- detection patterns ----------
const RULES = {
  'SQL Injection': [/'\s*(or|and)\s*['"(\d]/i, /\b(or|and)\s+\d+\s*=\s*\d+/i, /\bunion\b[\s\S]{0,40}\bselect\b/i, /\bselect\b[\s\S]{1,60}\bfrom\b/i,
    /['"]\s*(--|#|\/\*)/, /\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay/i, /;\s*(drop|insert|update|delete)\b/i, /information_schema|xp_cmdshell/i],
  'NoSQL Injection': [
    /\$(?:ne|gt|gte|lt|lte|where|regex|in|nin|or|and|exists)\b/i,
    /[\w.-]+\[\$(?:ne|gt|gte|lt|lte|where|regex)\]/i,
    /["']\$(?:ne|gt|gte|lt|lte|where|regex)\s*["']\s*:/i,
  ],
  'XSS': [/<\s*\/?\s*script/i, /\bon(error|load|click|mouseover|focus|toggle)\s*=/i, /javascript\s*:/i, /<\s*(img|svg|iframe|body|video|audio|details)\b[^>]*>/i,
    /\b(alert|prompt|confirm)\s*\(/i, /document\.(cookie|location|write)/i],
  'Path Traversal': [/\.\.[\/\\]/, /(%2e|\.){2}(%2f|%5c)/i, /\/etc\/(passwd|shadow|hosts|group)\b/i, /\b(boot|win)\.ini\b/i, /\/proc\/self\//i],
  'Command Injection': [
    /(?:;|&&|\|\||\|)\s*(?:cat|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b/i,
    /`[^`]+`|\$\([^)]*\)/,
    /\b(?:bash|sh|cmd(?:\.exe)?|powershell)\s+-c\b/i,
  ],
  'SSRF': [
    /(?:https?|gopher|file):\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.169\.254|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?:[:/]|$)/i,
    /\bmetadata\.google\.internal\b/i,
  ],
  'XXE': [
    /<!DOCTYPE[\s\S]{0,200}\b(?:SYSTEM|ENTITY)\b/i,
    /<!ENTITY\s+\w+\s+(?:SYSTEM|PUBLIC)\s+["'](?:file|https?):/i,
  ],
};
const SENSITIVE = [ // checked against the request path only
  /(^|\/)\.env(\.|$)/i, /\.(zip|tar|tgz|gz|bak|old|sql|swp|7z|rar)$/i, /(^|\/)\.(git|svn|hg|htaccess|htpasswd|ds_store)/i,
  /(^|\/)phpmyadmin/i, /(^|\/)(wp-admin|wp-login|wp-config|xmlrpc)/i, /(^|\/)(config|configuration|settings)\.(php|json|ya?ml|ini|xml)$/i,
  /id_rsa|\.pem$|\.key$/i, /(^|\/)(backup|backups|dump|database)(\/|$|\.)/i, /(^|\/)(server-status|server-info|cgi-bin|administrator|admin\.php|cpanel)/i, /(^|\/)robots\.txt$/i,
];
const OFFENSIVE_TOOLS = [ // [name, user-agent regex, kind]  kind 'scan' also counts as Scanning
  ['Nikto', /nikto/i, 'scan'], ['Nmap', /nmap/i, 'scan'], ['Gobuster', /gobuster/i, 'scan'], ['DirBuster', /dirbuster/i, 'scan'], ['dirb', /\bdirb\b/i, 'scan'],
  ['ffuf', /ffuf/i, 'scan'], ['wfuzz', /wfuzz/i, 'scan'], ['feroxbuster', /feroxbuster/i, 'scan'], ['masscan', /masscan/i, 'scan'], ['Nuclei', /nuclei/i, 'scan'],
  ['WhatWeb', /whatweb/i, 'scan'], ['Acunetix', /acunetix/i, 'scan'], ['Nessus', /nessus/i, 'scan'], ['OpenVAS', /openvas/i, 'scan'], ['zgrab', /zgrab/i, 'scan'],
  ['sqlmap', /sqlmap/i, 'attack'], ['Hydra', /hydra/i, 'attack'], ['Medusa', /medusa/i, 'attack'], ['Burp Suite', /burp/i, 'attack'], ['OWASP ZAP', /\bzap\b/i, 'attack'],
];
const SCRIPTED_UA = /^(curl|wget|python-requests|python-urllib|go-http-client|libwww-perl|okhttp|java|axios|node-fetch|httpie|aiohttp|scrapy)/i;
const LOGIN_PATH = /^\/(login|admin|phpmyadmin)\/?$/i;
const isSitePath = p => p === '/' ||
  /^\/(login|register|logout|search|download|about|privacy|request-access|account|collections|style\.css|favicon\.ico)\/?$/.test(p) ||
  /^\/(collections|section|item|assets|fp)\//.test(p) ||
  /^\/access\/request\/?$/.test(p) ||
  /^\/account\/(?:password|bookmarks\/[^/]+\/remove)\/?$/.test(p) ||
  /^\/item\/[^/]+\/bookmark\/?$/.test(p) ||
  /^\/js\/fp\.js$/.test(p);

const CMD_CATEGORIES = [ // each category an attacker touches adds 15 points (max 30)
  ['Credential access', /\/etc\/(passwd|shadow)|\.ssh\/|id_rsa|\.bash_history|\.aws|\.env\b/i],
  ['Download / transfer', /\b(wget|curl|tftp|scp|ftp|nc|ncat|netcat)\b/i],
  ['Persistence', /\b(crontab|authorized_keys|useradd|adduser|usermod|rc\.local|\.bashrc)\b|systemctl\s+enable/i],
  ['Privilege escalation', /\b(sudo|pkexec)\b|\bsu\s+(-|root)|chmod\s+(\+s|[0-7]*[4-7][0-7]{2}\b)/i],
  ['Destructive', /\brm\s+-[a-z]*r|\bmkfs\b|\bdd\s+if=|\bshred\b|:\(\)\s*\{/i],
  ['Reverse shell / code execution', /bash\s+-i|\/dev\/tcp\/|\bpython\d?\s+-c|\bperl\s+-e|base64\s+-d|\|\s*(sh|bash)\b/i],
];
const RECON_CMD = /^\s*(whoami|id|pwd|ls|uname|hostname|ifconfig|ps|who|last|env|netstat|df|uptime|history|cat\s+notes\.txt)\b/i;
const RECOMMENDATION = {
  Critical: 'Treat as a successful intrusion on the decoy: review the commands it ran, block the IP, and record the techniques.',
  High: 'Block or rate-limit this IP and review the attacks it attempted.',
  Medium: 'Monitor this IP and rate-limit the endpoints it targeted.',
  Low: 'Keep logging. No action needed beyond monitoring.',
};

// ---------- small helpers ----------
const clip = (s, n = 120) => { s = String(s ?? ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
const inc = (o, k, n = 1) => { o[k] = (o[k] || 0) + n; };
const median = a => { if (!a.length) return 0; const s = [...a].sort((x, y) => x - y), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const toList = (o, n, key) => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, n).map(([k, c]) => ({ [key]: k, count: c }));
const sevOf = score => SEVERITY.find(([, min]) => score >= min)[0];
const isTrue = v => v === true || v === 'true';
const fmtDur = s => (s < 1 ? 'under 1 s' : s < 60 ? `${Math.round(s)} s` : `${Math.round(s / 60)} min`);
function safeDecode(s) { // decode up to twice (catches %252e%252e)
  let out = String(s ?? '');
  for (let i = 0; i < 2; i++) { try { const d = decodeURIComponent(out.replace(/\+/g, ' ')); if (d === out) break; out = d; } catch { break; } }
  return out;
}
function normalize(e) {
  if (!e || typeof e !== 'object' || !e.ip || !e.type) return null;
  const t = Date.parse(e.time);
  if (Number.isNaN(t)) return null;
  return { raw: e, t, ip: String(e.ip), type: String(e.type), data: e.data && typeof e.data === 'object' ? e.data : {} };
}
function describe(ev) {
  const d = ev.data;
  if (ev.type === 'http_request') return clip(`${d.method || 'GET'} ${d.path || '/'}${d.query ? '?' + d.query : ''}${d.body ? '  [' + d.body + ']' : ''}`);
  if (ev.type === 'ssh_login') return `SSH login attempt ${d.attempt ?? '?'} as ${d.username || '?'} ${isTrue(d.success) ? 'succeeded' : 'failed'}`;
  if (ev.type === 'ssh_command') return clip(`SSH command: ${d.command || ''}`);
  return clip(ev.type);
}
function creds(ev) { // username / password tried (SSH login or web login form)
  const d = ev.data;
  if (ev.type === 'ssh_login') return { u: d.username, p: d.password };
  if (ev.type === 'http_request' && d.body) {
    const b = new URLSearchParams(d.body), u = b.get('username') ?? b.get('user'), p = b.get('password') ?? b.get('pass');
    if (u != null || p != null) return { u, p };
  }
  return null;
}
function detectContent(ev) { // SQLi, XSS, traversal, sensitive files in one web request
  const d = ev.data, p = safeDecode(d.path), found = [];
  const isHttp = ev.type === 'http_request';
  const submitted = ev.type === 'access_request'
    ? [d.name, d.email, d.institution, d.reason]
    : [];
  const hay = [p, safeDecode(d.query), safeDecode(d.body), ...submitted.map(safeDecode)].join(' ');
  const raw = [d.path, d.query, d.body, ...submitted].join(' ');
  for (const [type, rules] of Object.entries(RULES)) if (rules.some(r => r.test(hay) || r.test(raw))) found.push(type);
  if (isHttp && SENSITIVE.some(r => r.test(p))) found.push('Sensitive File Probing');
  return found;
}

// ---------- bot vs human (heuristic, not certainty) ----------
function classifyBot(evs, gaps, tools, cmds, logins) {
  const evidence = []; let s = 0;
  const add = (pts, msg) => { s += pts; evidence.push(msg); };
  const web = evs.filter(e => e.type === 'http_request'), uas = [...new Set(web.map(e => String(e.data.userAgent || '')))];
  const fingerprints = evs.filter(e => e.type === 'fingerprint').map(e => e.data);
  const automation = [...new Set(fingerprints.flatMap(fp => Array.isArray(fp.automation) ? fp.automation : []))];
  if (automation.some(hint => /webdriver|headless|phantom|nightmare/i.test(hint))) {
    add(4, `Browser automation hints: ${automation.join(', ')}`);
  }
  if (!fingerprints.length && new Set(web.map(e => e.data.path)).size >= 5) {
    add(3, 'Many pages requested without a JavaScript fingerprint');
  }
  if (evs.some(e => e.type === 'bot_trap')) add(4, 'A hidden bot-trap field was filled');
  const behavior = fingerprints.map(fp => fp.behavior || {});
  if (behavior.some(b => Number(b.mouseMoves) >= 5 || Number(b.scrolls) >= 2 || Number(b.timeOnPage) >= 15)) {
    add(-2, 'Mouse or scroll activity and time on page resemble human browsing');
  }
  if (tools.size) add(4, `Known attack tool in user agent: ${[...tools.keys()].join(', ')}`);
  const scripted = uas.find(u => SCRIPTED_UA.test(u));
  if (scripted && !tools.size) add(1, `Scripted HTTP client (${clip(scripted, 30)})`);
  if (web.some(e => !e.data.userAgent)) add(1, 'Request without a user agent');
  if (web.length && !tools.size && !scripted && uas.every(u => /mozilla\/5\.0/i.test(u))) add(-1, 'Normal browser user agent');
  let peak = 0; for (let i = 0, j = 0; i < evs.length; i++) { while (evs[i].t - evs[j].t > 10000) j++; peak = Math.max(peak, i - j + 1); }
  if (peak >= 10) add(3, `${peak} actions within 10 seconds`); else if (peak >= 5) add(1, `${peak} actions within 10 seconds`);
  if (gaps.length >= 3) {
    const med = median(gaps);
    if (med < 1) add(3, `Median ${med.toFixed(1)} s between actions (machine speed)`);
    else if (med > 5) add(-2, `Human-like pauses (median ${Math.round(med)} s between actions)`);
  }
  if (gaps.length >= 5) {
    const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length, sd = Math.sqrt(gaps.reduce((a, g) => a + (g - mean) ** 2, 0) / gaps.length);
    if (mean > 0 && sd / mean < 0.25) add(2, 'Very regular timing between actions');
  }
  const lg = logins.slice(1).map((e, i) => (e.t - logins[i].t) / 1000);
  if (logins.length >= 3 && lg.every(g => g < 2)) add(3, 'Rapid-fire SSH login attempts');
  const cg = cmds.slice(1).map((e, i) => (e.t - cmds[i].t) / 1000);
  if (cg.length >= 1 && cg.some(g => g < 1)) add(3, 'SSH commands sent faster than a person can type (pasted or scripted)');
  else if (cg.length >= 2 && median(cg) >= 3) add(-2, 'Interactive pacing between SSH commands');
  const botOrHuman = s >= 3 ? 'likely bot' : s <= -1 ? 'likely human' : 'uncertain';
  if (!evidence.length) evidence.push('Not enough activity to tell');
  return { botOrHuman, botScore: s, botConfidence: Math.abs(s) >= 6 ? 'high' : Math.abs(s) >= 3 ? 'medium' : 'low', botEvidence: evidence, peakBurst10s: peak };
}

function identifyTool(evs) {
  const web = evs.filter(e => e.type === 'http_request');
  const userAgents = web.map(e => String(e.data.userAgent || ''));
  const signatures = [
    ['sqlmap', /\bsqlmap\b/i],
    ['nikto', /\bnikto\b/i],
    ['nmap', /\bnmap\b/i],
    ['gobuster', /\bgobuster\b/i],
    ['curl', /\bcurl\/|\bcurl\b/i],
    ['python-requests', /\bpython-requests\b/i],
  ];
  for (const [tool, pattern] of signatures) {
    if (userAgents.some(agent => pattern.test(agent))) return tool;
  }
  const headerFingerprints = evs.filter(e => e.type === 'header_fp').map(e => e.data);
  const browserOrder = headerFingerprints.some(fp => {
    const names = Array.isArray(fp.headerNames) ? fp.headerNames.map(name => String(name).toLowerCase()) : [];
    return Boolean(fp.orderHash) &&
      (names.some(name => name.startsWith('sec-fetch-')) ||
       (names.includes('sec-ch-ua') && names.includes('accept-language')));
  });
  if (browserOrder || userAgents.some(agent => /mozilla\/|firefox\/|chrome\/|safari\//i.test(agent))) {
    return 'browser';
  }
  const pythonOrder = headerFingerprints.some(fp => {
    const names = Array.isArray(fp.headerNames) ? fp.headerNames.map(name => String(name).toLowerCase()) : [];
    return Boolean(fp.orderHash) && names.includes('accept-encoding') &&
      names.includes('accept') && names.includes('connection') &&
      names.indexOf('accept-encoding') < names.indexOf('accept');
  });
  if (pythonOrder) return 'python-requests';
  const curlOrder = headerFingerprints.some(fp => {
    const names = Array.isArray(fp.headerNames) ? fp.headerNames.map(name => String(name).toLowerCase()) : [];
    return Boolean(fp.orderHash) && names.includes('host') && names.includes('user-agent') &&
      names.includes('accept') && !names.includes('accept-language');
  });
  if (curlOrder) return 'curl';
  return 'unknown';
}

function deviceProfile(evs) {
  const fp = evs.find(e => e.type === 'fingerprint')?.data || {};
  return {
    os: fp.os || 'Unknown',
    browser: fp.browser || 'Unknown',
    automation: Array.isArray(fp.automation) ? fp.automation : [],
    fpHash: fp.fpHash || '',
    timezone: fp.timezone || '',
    languages: Array.isArray(fp.languages) ? fp.languages : [],
    screen: fp.screen || {},
  };
}

// ---------- one attacker (events connected by IP, sid, or fingerprint hash) ----------
function analyzeIp(ips, evs) {
  evs.sort((a, b) => a.t - b.t);
  const ip = ips[0];
  const tags = evs.map(() => new Set()), tools = new Map(), accessRequestIdx = [];
  evs.forEach((ev, i) => {
    if (ev.type === 'http_request') {
      detectContent(ev).forEach(t => tags[i].add(t));
      const tool = OFFENSIVE_TOOLS.find(([, re]) => re.test(String(ev.data.userAgent || '')));
      if (tool) { tools.set(tool[0], tool[2]); if (tool[2] === 'scan') tags[i].add('Scanning'); }
    } else if (ev.type === 'ssh_command') tags[i].add('SSH Command Execution');
    else if (ev.type === 'honeytoken') tags[i].add('Honeytoken Triggered');
    else if (ev.type === 'bot_trap') tags[i].add('Bot Trap Triggered');
    else if (ev.type === 'access_request') {
      accessRequestIdx.push(i);
      detectContent(ev).forEach(t => tags[i].add(t));
    }
  });
  for (let index = 2; index < accessRequestIdx.length; index++) {
    const recent = accessRequestIdx.slice(index - 2, index + 1);
    if (evs[recent[2]].t - evs[recent[0]].t <= 10 * 60 * 1000) {
      recent.forEach(eventIndex => tags[eventIndex].add('Access Request Abuse'));
    }
  }
  // scanning by behaviour: many different non-site paths in a short window
  const odd = []; evs.forEach((ev, i) => { if (ev.type === 'http_request' && !isSitePath(ev.data.path || '')) odd.push(i); });
  const win = new Map(); let lo = 0, scanning = false;
  for (let k = 0; k < odd.length && !scanning; k++) {
    const p = evs[odd[k]].data.path || ''; win.set(p, (win.get(p) || 0) + 1);
    while (evs[odd[k]].t - evs[odd[lo]].t > SCAN_WINDOW_MS) { const q = evs[odd[lo]].data.path || '', c = win.get(q) - 1; c ? win.set(q, c) : win.delete(q); lo++; }
    if (win.size >= SCAN_PATHS) scanning = true;
  }
  if (scanning) odd.forEach(i => tags[i].add('Scanning'));
  // brute force: repeated logins (web login forms or SSH)
  const loginIdx = []; evs.forEach((ev, i) => { if (ev.type === 'ssh_login' || (ev.type === 'http_request' && String(ev.data.method).toUpperCase() === 'POST' && LOGIN_PATH.test(ev.data.path || ''))) loginIdx.push(i); });
  if (loginIdx.length >= BRUTE_MIN) loginIdx.forEach(i => tags[i].add('Brute Force'));

  const counts = {}, first = {};
  evs.forEach((ev, i) => tags[i].forEach(t => { inc(counts, t); if (first[t] === undefined) first[t] = ev.t; }));
  const chain = Object.keys(counts).sort((a, b) => first[a] - first[b]);
  if (!chain.length) return null; // benign visitor
  const tactics = TACTIC_ORDER.filter(t => chain.some(x => MITRE[x].tactic === t));

  const sshLogins = evs.filter(e => e.type === 'ssh_login'), cmds = evs.filter(e => e.type === 'ssh_command');
  const success = sshLogins.find(e => isTrue(e.data.success));
  const failsBefore = success ? sshLogins.filter(e => e.t <= success.t && !isTrue(e.data.success)).length : 0;
  const cats = new Set(); cmds.forEach(c => CMD_CATEGORIES.forEach(([n, re]) => { if (re.test(String(c.data.command || ''))) cats.add(n); }));
  const reconCmds = cmds.filter(c => String(c.data.command || '').split(/;|&&|\|\|?/).some(x => RECON_CMD.test(x))).length;

  // ----- risk assessment (every point is explained in `factors`) -----
  const factors = chain.map(t => { const n = counts[t]; return { label: `${t} (${n} event${n > 1 ? 's' : ''})`, points: BASE_POINTS[t] + Math.min(10, Math.floor(Math.log2(n))) }; });
  if (chain.length > 1) factors.push({ label: `Combined attacks: ${chain.length} different types`, points: Math.min(24, 8 * (chain.length - 1)) });
  if (tactics.length > 1) factors.push({ label: `Progression across ${tactics.length} stages (${tactics.join(' → ')})`, points: tactics.length >= 3 ? 20 : 10 });
  if (success) factors.push(failsBefore ? { label: `SSH login succeeded after ${failsBefore} failed attempt${failsBefore > 1 ? 's' : ''}`, points: 20 } : { label: 'SSH login succeeded', points: 10 });
  if (cats.size) factors.push({ label: `High-risk SSH activity: ${[...cats].join(', ')}`, points: Math.min(30, 15 * cats.size) });
  if (tools.size) factors.push({ label: `Attack tool detected: ${[...tools.keys()].join(', ')}`, points: 5 });
  const honeytokenFloor = counts['Honeytoken Triggered']
    ? Math.max(0, 50 - factors.reduce((sum, factor) => sum + factor.points, 0))
    : 0;
  if (honeytokenFloor) factors.push({ label: 'Honeytoken severity minimum (High)', points: honeytokenFloor });
  factors.sort((a, b) => b.points - a.points);
  const score = Math.min(100, factors.reduce((s, f) => s + f.points, 0)), severity = sevOf(score);

  // ----- behaviour -----
  const dur = (evs[evs.length - 1].t - evs[0].t) / 1000, gaps = evs.slice(1).map((e, i) => (e.t - evs[i].t) / 1000);
  const bot = classifyBot(evs, gaps, tools, cmds, sshLogins);
  const stage = tactics[tactics.length - 1], compromised = !!success;
  let profile;
  if (tactics.length >= 3) profile = 'Multi-stage attacker';
  else if (chain.includes('SSH Command Execution')) profile = bot.botOrHuman === 'likely bot' ? 'Automated SSH intruder' : bot.botOrHuman === 'likely human' ? 'Interactive SSH intruder (human)' : 'SSH intruder';
  else if (chain.every(t => t === 'Scanning' || t === 'Sensitive File Probing')) profile = 'Reconnaissance scanner';
  else if (chain.every(t => ['Brute Force', 'Scanning', 'Sensitive File Probing'].includes(t))) profile = 'Credential brute-forcer';
  else profile = bot.botOrHuman === 'likely bot' ? 'Automated web exploit bot' : 'Web exploit attacker';
  const chainText = chain.join(' → ');
  const combined = {
    multiVector: chain.length > 1, multiStage: tactics.length > 1, typeCount: chain.length, tactics, chain, chainText,
    description: tactics.length > 1 ? `Escalated through ${tactics.length} stages (${tactics.join(' → ')}) by combining ${chain.length} attack types.`
      : chain.length > 1 ? `Combined ${chain.length} attack types within one stage (${tactics[0]}).` : `Single attack type: ${chain[0]}.`,
  };
  const web = evs.filter(e => e.type === 'http_request'), pathCount = {}, uaCount = {}, users = new Set(), pwds = new Set();
  const ssh = evs.filter(e => e.raw.source === 'ssh' || e.type.startsWith('ssh_'));
  const toolName = identifyTool(evs);
  const headerOrderHashes = [...new Set(evs
    .filter(e => e.type === 'header_fp' && e.data.orderHash)
    .map(e => e.data.orderHash))];
  web.forEach(e => { inc(pathCount, e.data.path || '/'); if (e.data.userAgent) inc(uaCount, clip(e.data.userAgent, 80)); });
  evs.forEach(e => { const c = creds(e); if (c) { if (c.u) users.add(c.u); if (c.p) pwds.add(c.p); } });
  const behavior = {
    eventCount: evs.length, durationSeconds: Math.round(dur), requestsPerMinute: +(evs.length / (Math.max(dur, 1) / 60)).toFixed(1), peakBurst10s: bot.peakBurst10s,
    targets: { web: evs.filter(e => e.raw.source === 'web' || e.type === 'http_request').length, ssh: ssh.length },
    topPaths: toList(pathCount, 5, 'path'), userAgents: Object.keys(uaCount).slice(0, 3),
    tools: [...tools.keys()], toolName, headerOrderHashes,
    loginAttempts: loginIdx.length, loginSucceeded: compromised, usernamesTried: [...users].slice(0, 5), passwordsTried: pwds.size,
    commands: [...new Set(cmds.map(c => clip(c.data.command, 80)))].slice(0, 10), reconCommands: reconCmds, commandCategories: [...cats],
  };
  const summary = `${profile}: ${ip} (${bot.botOrHuman}${toolName !== 'unknown' ? ', using ' + toolName : ''}) performed ${chainText} in ${fmtDur(dur)}. ` +
    `Furthest stage: ${stage}${compromised ? '; logged in over SSH' : ''}. Risk: ${severity} (${score}/100).`;
  const timeline = [];
  evs.forEach((ev, i) => { const d = describe(ev), base = { time: ev.raw.time, detail: d, service: ev.raw.source === 'ssh' ? 'ssh' : 'web' };
    if (tags[i].size) tags[i].forEach(t => timeline.push({ ...base, type: t })); else timeline.push({ ...base, type: 'Activity' }); });
  const mitreDetails = []; chain.forEach(t => { if (!mitreDetails.some(m => m.id === MITRE[t].id)) mitreDetails.push({ ...MITRE[t] }); });
  return {
    ip, mergedIps: ips.slice(1), score, severity, botOrHuman: bot.botOrHuman, botScore: bot.botScore, botConfidence: bot.botConfidence, botEvidence: bot.botEvidence,
    device: deviceProfile(evs),
    attackTypes: chain, detectionCounts: counts, mitre: mitreDetails.map(m => m.id), mitreDetails, stage, compromised, profile, summary,
    recommendation: severity === 'Critical' && !compromised ? 'Block this IP and review the full chain of attacks it combined.' : RECOMMENDATION[severity], risk: { score, severity, factors }, combined, behavior,
    firstSeen: evs[0].raw.time, lastSeen: evs[evs.length - 1].raw.time, timeline: timeline.slice(0, 100), timelineTruncated: Math.max(0, timeline.length - 100),
  };
}

// ---------- everything: stats for the dashboard ----------
function analyzeEvents(events, skippedLines = 0) {
  const evs = []; let skipped = skippedLines;
  events.forEach(e => { const n = normalize(e); n ? evs.push(n) : skipped++; });
  const parent = new Map();
  const find = ip => {
    if (!parent.has(ip)) parent.set(ip, ip);
    if (parent.get(ip) !== ip) parent.set(ip, find(parent.get(ip)));
    return parent.get(ip);
  };
  const union = (left, right) => {
    const rootLeft = find(left), rootRight = find(right);
    if (rootLeft !== rootRight) parent.set(rootRight, rootLeft);
  };
  const identityOwners = new Map();
  evs.forEach(ev => {
    find(ev.ip);
    for (const [kind, value] of [['sid', ev.data.sid], ['fpHash', ev.data.fpHash]]) {
      if (typeof value !== 'string' || !value) continue;
      const identity = `${kind}:${value}`;
      if (identityOwners.has(identity)) union(ev.ip, identityOwners.get(identity));
      else identityOwners.set(identity, ev.ip);
    }
  });
  const grouped = new Map();
  evs.forEach(ev => {
    const root = find(ev.ip);
    if (!grouped.has(root)) grouped.set(root, { ips: new Set(), events: [] });
    const group = grouped.get(root);
    group.ips.add(ev.ip);
    group.events.push(ev);
  });
  const attackers = []; let benign = 0;
  for (const group of grouped.values()) {
    const ips = [...group.ips].sort();
    const a = analyzeIp(ips, group.events);
    if (a) attackers.push(a);
    else benign += ips.length;
  }
  attackers.sort((a, b) => b.score - a.score || a.ip.localeCompare(b.ip));

  const attackTypes = Object.fromEntries(TYPES.map(t => [t, 0])), severityCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const botCounts = { bot: 0, human: 0, uncertain: 0 }, mitreAgg = {};
  attackers.forEach(a => {
    inc(severityCounts, a.severity); inc(botCounts, a.botOrHuman === 'likely bot' ? 'bot' : a.botOrHuman === 'likely human' ? 'human' : 'uncertain');
    Object.entries(a.detectionCounts).forEach(([t, n]) => { inc(attackTypes, t, n); const m = MITRE[t]; mitreAgg[m.id] ||= { ...m, count: 0 }; mitreAgg[m.id].count += n; });
  });
  const paths = {}, users = {}, pwds = {}, perMinute = {}, services = { web: 0, ssh: 0 };
  evs.forEach(e => {
    if (e.type === 'http_request') inc(paths, e.data.path || '/');
    if (e.raw.source === 'web' || e.type === 'http_request') services.web++;
    else if (e.raw.source === 'ssh' || e.type.startsWith('ssh_')) services.ssh++;
    const c = creds(e); if (c) { if (c.u) inc(users, c.u); if (c.p) inc(pwds, c.p); }
    inc(perMinute, new Date(e.t - (e.t % 60000)).toISOString());
  });
  const times = evs.map(e => e.t);
  return {
    generatedAt: new Date().toISOString(), totalEvents: evs.length, skippedEvents: skipped, services,
    uniqueIps: new Set(evs.map(e => e.ip)).size, benignVisitors: benign,
    firstEvent: evs.length ? new Date(Math.min(...times)).toISOString() : null, lastEvent: evs.length ? new Date(Math.max(...times)).toISOString() : null,
    attackTypes, severityCounts, botCounts, multiVectorAttackers: attackers.filter(a => a.combined.multiVector).length,
    multiStageAttackers: attackers.filter(a => a.combined.multiStage).length, compromisedAttackers: attackers.filter(a => a.compromised).length,
    mitreSummary: Object.values(mitreAgg).sort((a, b) => b.count - a.count),
    eventsOverTime: Object.keys(perMinute).sort().slice(-60).map(k => ({ time: k, count: perMinute[k] })),
    topPaths: toList(paths, 10, 'path'), topUsernames: toList(users, 5, 'username'), topPasswords: toList(pwds, 5, 'password'),
    attackers, recentEvents: [...evs].sort((a, b) => b.t - a.t).slice(0, 20).map(e => e.raw),
  };
}

let cache = { key: '', stats: null }; // re-analyse only when the file changed (the dashboard asks every 3 s)
function analyze(filePath = DEFAULT_FILE) {
  let st; try { st = fs.statSync(filePath); } catch { return analyzeEvents([]); } // no events yet
  const key = `${filePath}|${st.mtimeMs}|${st.size}`;
  if (cache.key === key) return cache.stats;
  const events = []; let skipped = 0;
  for (const line of fs.readFileSync(filePath, 'utf8').split('\n')) { if (!line.trim()) continue; try { events.push(JSON.parse(line)); } catch { skipped++; } }
  const stats = analyzeEvents(events, skipped);
  cache = { key, stats };
  return stats;
}

// ---------- Markdown threat report ----------
const cell = s => String(s).replace(/\|/g, '\\|').replace(/\n/g, ' ');
function buildReport(s) {
  const L = ['# Threat Report', '', `Generated: ${s.generatedAt}`, '', '## Summary', '',
    `- Total events: **${s.totalEvents}** (web ${s.services.web}, SSH ${s.services.ssh})` + (s.firstEvent ? `, from ${s.firstEvent} to ${s.lastEvent}` : ''),
    `- Attackers: **${s.attackers.length}** (benign visitors: ${s.benignVisitors})`,
    `- Severity: Critical ${s.severityCounts.Critical}, High ${s.severityCounts.High}, Medium ${s.severityCounts.Medium}, Low ${s.severityCounts.Low}`,
    `- Likely bots: ${s.botCounts.bot}, likely humans: ${s.botCounts.human}, uncertain: ${s.botCounts.uncertain}`,
    `- Combined attacks: ${s.multiVectorAttackers} attacker(s) used several attack types, ${s.multiStageAttackers} progressed through several stages, ${s.compromisedAttackers} logged in over SSH`, ''];
  if (!s.attackers.length) return L.concat('No attacks detected yet.', '').join('\n');
  L.push('## Attack types', '', '| Type | Events |', '|---|---|', ...Object.entries(s.attackTypes).filter(([, n]) => n).map(([t, n]) => `| ${t} | ${n} |`), '');
  L.push('## MITRE ATT&CK mapping', '', '| ID | Technique | Tactic | Events |', '|---|---|---|---|', ...s.mitreSummary.map(m => `| ${m.id} | ${m.name} | ${m.tactic} | ${m.count} |`), '');
  L.push('## Attackers (highest risk first)', '');
  s.attackers.forEach(a => {
    const b = a.behavior;
    L.push(`### ${a.ip} - ${a.severity} (${a.score}/100) - ${a.botOrHuman}`, '', `> ${a.summary}`, '',
      `- **Profile:** ${a.profile}`, `- **Furthest stage:** ${a.stage}${a.compromised ? ' (SSH login succeeded)' : ''}`,
      `- **Attack chain:** ${a.combined.chainText}`, `- **Combined attacks:** ${a.combined.description}`,
      `- **MITRE:** ${a.mitreDetails.map(m => `${m.id} ${m.name}`).join('; ')}`,
      `- **Bot or human (${a.botConfidence} confidence):** ${a.botEvidence.join('; ')}`,
      `- **Activity:** ${b.eventCount} events in ${fmtDur(b.durationSeconds)} (${b.requestsPerMinute}/min, peak ${b.peakBurst10s} in 10 s); web ${b.targets.web}, SSH ${b.targets.ssh}`);
    if (b.tools.length) L.push(`- **Tools:** ${b.tools.join(', ')}`);
    L.push(`- **Identified client:** ${b.toolName || 'unknown'}`);
    L.push(`- **Device:** ${a.device.os} / ${a.device.browser}; ${a.device.automation.join(', ') || 'no automation hints'}`);
    if (a.mergedIps.length) L.push(`- **Merged IPs:** ${a.mergedIps.join(', ')}`);
    if (b.loginAttempts) L.push(`- **Logins:** ${b.loginAttempts} attempts, ${b.passwordsTried} different passwords, usernames: ${b.usernamesTried.join(', ') || '-'}`);
    if (b.commands.length) L.push(`- **SSH commands:** ${b.commands.map(c => '`' + c.replace(/`/g, "'") + '`').join(', ')}`);
    L.push(`- **Recommendation:** ${a.recommendation}`, '', '| Risk factor | Points |', '|---|---|', ...a.risk.factors.map(f => `| ${cell(f.label)} | +${f.points} |`), '',
      '| Time | Type | Detail |', '|---|---|---|', ...a.timeline.slice(0, 15).map(t => `| ${t.time} | ${t.type} | ${cell(t.detail)} |`));
    const more = a.timeline.length + a.timelineTruncated - 15; if (more > 0) L.push('', `_...and ${more} more timeline entries._`);
    L.push('');
  });
  return L.join('\n');
}

module.exports = { analyze, analyzeEvents, buildReport };

if (require.main === module) { // node analyze/analyze.js [events-file] [--report]
  const args = process.argv.slice(2), file = args.find(a => !a.startsWith('--')) || DEFAULT_FILE, stats = analyze(file);
  if (args.includes('--report')) { const out = path.join(process.cwd(), 'report.md'); fs.writeFileSync(out, buildReport(stats)); console.log('Report written to ' + out); }
  else console.log(JSON.stringify(stats, null, 2));
}
