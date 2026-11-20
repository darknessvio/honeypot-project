// C1 - Fake website "Repository of Remnants" (Team 1, Person 1) - port 8080, all interfaces.
// Honeypot rules: input is only logged, never executed, stored or used in file paths. Replies are fixed fake content.
const express = require('express');
const path = require('path');
const { sections, items } = require('./data');

const PORT = 8080;
const LOGGER_URL = process.env.LOGGER_URL || 'http://127.0.0.1:4000/event';
const app = express();
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: false, limit: '10kb' }));

// ---------- helpers ----------
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const cut = (s, n = 500) => String(s ?? '').slice(0, n);
const clientIp = req => {
  const xff = req.headers['x-forwarded-for'];
  const ip = xff ? xff.split(',')[0].trim() : req.socket.remoteAddress || 'unknown';
  return ip.replace(/^::ffff:/, '');
};
const decode = s => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; } };

// ---------- logging middleware (sends every request to the logger) ----------
app.use('/assets', express.static(path.join(__dirname, 'public'))); // before logging: CSS is not an event
app.use((req, res, next) => {
  const event = {
    time: new Date().toISOString(),
    source: 'web',
    ip: clientIp(req),
    type: 'http_request',
    data: {
      method: req.method,
      path: cut(req.path),
      query: cut(decode(req.url.split('?')[1] || '')),
      userAgent: cut(req.headers['user-agent'], 200),
      body: req.body && Object.keys(req.body).length ? cut(new URLSearchParams(req.body).toString()) : '',
    },
  };
  fetch(LOGGER_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(event), signal: AbortSignal.timeout(500) })
    .catch(() => {}); // logger down? ignore. Never crash.
  next();
});

// ---------- page template ----------
const layout = (title, body) => `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(title)} | Repository of Remnants</title>
<link rel="stylesheet" href="/assets/style.css"></head><body>
<header><a class="brand" href="/">Repository <span>of</span> Remnants</a>
<nav>${Object.entries(sections).map(([k, s]) => `<a href="/section/${k}">${esc(s.name)}</a>`).join('')}<a href="/login">Member login</a></nav>
<form class="search" action="/search" method="get"><input name="q" placeholder="Search the archive"><button>Search</button></form></header>
<main>${body}</main>
<footer>Repository of Remnants &middot; fragments of knowledge, preserved &middot; <a href="/admin">Staff</a></footer></body></html>`;
const itemCard = i => `<a class="card" href="/item/${i.id}"><small>${esc(sections[i.section].name)}</small><h3>${esc(i.title)}</h3><p>${esc(i.author)}, ${i.year}</p></a>`;
const loginForm = (title, action, msg = '') => layout(title, `<section class="narrow"><h1>${esc(title)}</h1>${msg ? `<p class="err">${esc(msg)}</p>` : ''}
<form method="post" action="${action}"><label>Username<input name="username"></label><label>Password<input name="password" type="password"></label><button>Sign in</button></form></section>`);

// ---------- shop (library) pages ----------
app.get('/', (req, res) => res.send(layout('Home', `<section class="hero"><h1>Repository of Remnants</h1><p>Fragments of knowledge, preserved.</p></section>
<h2>Browse sections</h2><div class="grid">${Object.entries(sections).map(([k, s]) => `<a class="card" href="/section/${k}"><h3>${esc(s.name)}</h3><p>${esc(s.blurb)}</p></a>`).join('')}</div>
<h2>Recently added</h2><div class="grid">${items.slice(-6).map(itemCard).join('')}</div>`)));

app.get('/section/:name', (req, res) => {
  const s = sections[req.params.name];
  if (!s) return res.status(404).send(layout('Not found', '<h1>Section not found</h1>'));
  res.send(layout(s.name, `<h1>${esc(s.name)}</h1><p>${esc(s.blurb)}</p><div class="grid">${items.filter(i => i.section === req.params.name).map(itemCard).join('')}</div>`));
});

app.get('/item/:id', (req, res) => {
  const i = items.find(x => x.id === Number(req.params.id));
  if (!i) return res.status(404).send(layout('Not found', '<h1>Item not found</h1>'));
  res.send(layout(i.title, `<h1>${esc(i.title)}</h1><p><b>${esc(i.author)}</b>, ${i.year} &middot; ${esc(sections[i.section].name)}</p><p>${esc(i.desc)}</p>
<p><a class="btn" href="/login">Sign in to download</a></p>`));
});

app.get('/search', (req, res) => {
  const q = String(req.query.q || '').slice(0, 100); // only used for filtering and escaped display
  const hits = q ? items.filter(i => (i.title + ' ' + i.author).toLowerCase().includes(q.toLowerCase())) : [];
  res.send(layout('Search', `<h1>Search</h1><p>${q ? `${hits.length} result(s) for "${esc(q)}"` : 'Type something to search.'}</p><div class="grid">${hits.map(itemCard).join('')}</div>`));
});

app.get('/login', (req, res) => res.send(loginForm('Member login', '/login')));
app.post('/login', (req, res) => res.status(401).send(loginForm('Member login', '/login', 'Invalid username or password.')));
app.get('/admin', (req, res) => res.send(loginForm('Staff administration', '/admin')));
app.post('/admin', (req, res) => res.status(401).send(loginForm('Staff administration', '/admin', 'Invalid username or password.')));

// ---------- bait (fixed fake content only) ----------
app.get('/.env', (req, res) => res.type('text/plain').send(
  'APP_NAME=RepositoryOfRemnants\nAPP_ENV=production\nDB_HOST=localhost\nDB_USER=remnants_admin\nDB_PASSWORD=fake_password_not_real\nSECRET_KEY=fake_secret_for_honeypot_only\n'));
app.get('/backup.zip', (req, res) => res.type('application/zip').set('Content-Disposition', 'attachment; filename="backup.zip"')
  .send(Buffer.from('504b0506000000000000000000000000000000000000', 'hex'))); // valid empty zip
app.get('/robots.txt', (req, res) => res.type('text/plain').send('User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\nDisallow: /phpmyadmin\n'));
const pma = (msg = '') => `<!doctype html><html><head><meta charset="utf-8"><title>phpMyAdmin</title><link rel="stylesheet" href="/assets/style.css"></head><body><main><section class="narrow">
<h1>phpMyAdmin</h1>${msg ? `<p class="err">${msg}</p>` : ''}<form method="post" action="/phpmyadmin"><label>Username<input name="username"></label><label>Password<input name="password" type="password"></label><button>Go</button></form></section></main></body></html>`;
app.get('/phpmyadmin', (req, res) => res.send(pma()));
app.post('/phpmyadmin', (req, res) => res.status(401).send(pma('#1045 - Access denied for user.')));

app.use((req, res) => res.status(404).send(layout('Not found', '<h1>404 - Page not found</h1>')));
app.listen(PORT, '0.0.0.0', () => console.log(`Repository of Remnants (fake site) on port ${PORT}`));
