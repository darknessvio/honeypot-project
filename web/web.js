const express = require("express");
const path = require("path");

const app = express();
const PORT = 8080;
const LOGGER_URL = "http://127.0.0.1:4000/event";

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// دالة تعقيم النصوص لمنع تنفيذ أي كود XSS حقيقي في المتصفح
function escapeHtml(text) {
  return String(text || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// كتالوج المحتوى الثابت (Fixed Content) - شروحات ومقتطفات حقيقية آمنة
const SECTIONS = {
  cybersecurity: {
    title: "Cybersecurity",
    description: "Field guides, incident response notebooks, and decoy architecture manuals."
  },
  "classic-books": {
    title: "Classic Books",
    description: "Preserved public-domain editions: Frankenstein, Dracula, and The Time Machine."
  },
  "linux-docs": {
    title: "Linux Documentation",
    description: "Filesystem hierarchy references, shell scripting basics, and permissions."
  },
  "research-papers": {
    title: "Research Papers",
    description: "Technical reports by the Remnants Research Group on network telemetry."
  }
};

const ARCHIVE_ITEMS = [
  {
    id: "101",
    section: "linux-docs",
    title: "Linux Filesystem Hierarchy Standard (FHS) Guide",
    author: "System Archive Maintainer",
    year: "2024",
    classification: "Public Reference",
    summary: "Complete breakdown of core Linux directories (/etc, /var, /bin, /usr, /proc) and where critical configuration files reside.",
    content: `
      <p>In Unix-like operating systems, every file and device is organized under a single unified tree starting at the root directory (<code>/</code>).</p>
      <ul>
        <li><strong>/etc:</strong> System-wide configuration files such as <code>/etc/passwd</code> (user account metadata), <code>/etc/hosts</code>, and network settings.</li>
        <li><strong>/var/log:</strong> Dynamic system and authentication logs (<code>auth.log</code>, <code>syslog</code>) monitored during incident investigations.</li>
        <li><strong>/bin &amp; /usr/bin:</strong> Essential user command binaries like <code>ls</code>, <code>cat</code>, <code>grep</code>, and <code>bash</code>.</li>
        <li><strong>/proc:</strong> Virtual filesystem exposing real-time kernel and running process information.</li>
      </ul>
    `
  },
  {
    id: "102",
    section: "linux-docs",
    title: "Linux File Permissions & Ownership (chmod / chown)",
    author: "System Archive Maintainer",
    year: "2024",
    classification: "Public Reference",
    summary: "Understanding read (4), write (2), and execute (1) octal permission bits and securing sensitive server files.",
    content: `
      <p>Linux controls file access across three levels: <strong>Owner (u)</strong>, <strong>Group (g)</strong>, and <strong>Others (o)</strong>.</p>
      <ul>
        <li><strong>Octal Values:</strong> Read = 4, Write = 2, Execute = 1. Combining them produces standard masks like <code>755</code> (rwxr-xr-x) for scripts and <code>600</code> (rw-------) for private keys.</li>
        <li><strong>Changing Permissions:</strong> Use <code>chmod 600 ~/.ssh/id_rsa</code> to restrict private SSH key access strictly to the owner.</li>
        <li><strong>Changing Ownership:</strong> Use <code>chown root:root /etc/shadow</code> to ensure critical credential stores remain owned by root.</li>
      </ul>
    `
  },
  {
    id: "201",
    section: "cybersecurity",
    title: "Deception Architecture: How Honeypots Capture Threat Telemetry",
    author: "Remnants Security Lab",
    year: "2025",
    classification: "Restricted Monograph",
    summary: "Architectural overview of low-interaction web and SSH decoys used to detect automated scanners and credential brute-forcing.",
    content: `
      <p>A <strong>honeypot</strong> is an isolated decoy resource designed to resemble legitimate infrastructure while silently logging every interaction.</p>
      <ul>
        <li><strong>Zero Legitimate Traffic:</strong> Because real users have no business accessing decoy endpoints (such as <code>/.env</code> or fake admin panels), every connection is high-signal telemetry.</li>
        <li><strong>Bot vs. Human Profiling:</strong> Automated tools like Nikto, SQLMap, and Hydra leave distinct User-Agent signatures and rapid request bursts, whereas human operators exhibit irregular typing delays.</li>
        <li><strong>MITRE ATT&amp;CK Mapping:</strong> Logged actions map directly to tactics such as Active Scanning (T1595), Exploit Public-Facing Application (T1190), and Brute Force (T1110).</li>
      </ul>
    `
  },
  {
    id: "202",
    section: "cybersecurity",
    title: "Incident Response Field Notebook: Triage & Log Correlation",
    author: "Remnants Security Lab",
    year: "2025",
    classification: "Internal Field Guide",
    summary: "Step-by-step checklist for isolating suspicious source IPs, analyzing HTTP payloads, and building attack timelines.",
    content: `
      <p>Effective incident triage requires reconstructing the chronological sequence of events across network and application logs.</p>
      <ul>
        <li><strong>Step 1 — Identification:</strong> Flag anomalous HTTP status patterns (spikes in <code>401</code> or <code>403</code> responses) and SQL/XSS payloads in query strings.</li>
        <li><strong>Step 2 — Correlation:</strong> Group events by source IP address to link reconnaissance probes (<code>/robots.txt</code>) with subsequent exploitation attempts.</li>
        <li><strong>Step 3 — Containment &amp; Reporting:</strong> Block confirmed malicious IPs at the host firewall and export structured Markdown incident summaries.</li>
      </ul>
    `
  },
  {
    id: "301",
    section: "classic-books",
    title: "Frankenstein; or, The Modern Prometheus (1818) — Excerpt",
    author: "Mary Shelley",
    year: "1818",
    classification: "Public Domain Edition",
    summary: "Preserved opening chapter excerpt from Mary Shelley's classic gothic novel.",
    content: `
      <p><em>Letter I — To Mrs. Saville, England (St. Petersburgh, Dec. 11th, 17—)</em></p>
      <p>"You will rejoice to hear that no disaster has accompanied the commencement of an enterprise which you have regarded with such evil forebodings. I arrived here yesterday, and my first task is to assure my dear sister of my welfare and increasing confidence in the success of my undertaking."</p>
      <p>"I am already far north of London, and as I walk in the streets of Petersburgh, I feel a cold northern breeze play upon my cheeks, which braces my nerves and fills me with delight."</p>
    `
  },
  {
    id: "302",
    section: "classic-books",
    title: "Dracula (1897) — Jonathan Harker's Journal Excerpt",
    author: "Bram Stoker",
    year: "1897",
    classification: "Public Domain Edition",
    summary: "Preserved manuscript transcription from Chapter I of Bram Stoker's Dracula.",
    content: `
      <p><em>3 May. Bistritz.</em> — "Left Munich at 8:35 P.M., on 1st May, arriving at Vienna early next morning; should have arrived at 6:46, but train was an hour late. Buda-Pesth seems a wonderful place, from the glimpse which I got of it from the train and the little I could walk through the streets."</p>
      <p>"The impression I had was that we were leaving the West and entering the East; the most western of splendid bridges over the Danube, which is here of noble width and depth, took us among the traditions of Turkish rule."</p>
    `
  },
  {
    id: "401",
    section: "research-papers",
    title: "Credential Stuffing & SSH Brute-Force Patterns on Exposed Ports",
    author: "Remnants Research Group",
    year: "2026",
    classification: "Research Paper #RRG-09",
    summary: "Empirical analysis of dictionary attacks targeting root accounts over non-standard SSH ports.",
    content: `
      <p><strong>Abstract:</strong> Automated credential-testing bots continuously scan IPv4 ranges for open SSH daemons. Over 78% of initial authentication attempts target the <code>root</code> or <code>admin</code> accounts using top-100 leaked password dictionaries within the first 5 seconds of connection.</p>
      <p><strong>Conclusion:</strong> Recording failed authentication sequences alongside post-login shell commands provides complete visibility into automated malware staging scripts.</p>
    `
  },
  {
    id: "402",
    section: "research-papers",
    title: "Passive Fingerprinting of Automated Web Vulnerability Scanners",
    author: "Remnants Research Group",
    year: "2026",
    classification: "Research Paper #RRG-12",
    summary: "Behavioral heuristics for distinguishing scripted directory enumeration from human browsing.",
    content: `
      <p><strong>Abstract:</strong> Directory brute-forcers (such as Gobuster and Nikto) request sensitive paths (<code>/.env</code>, <code>/backup.zip</code>, <code>/phpmyadmin</code>) at rates exceeding 10 requests per second while omitting static asset requests.</p>
      <p><strong>Conclusion:</strong> Combining inter-request timing variance with HTTP header inspection achieves high accuracy in classifying automated bots versus human analysts.</p>
    `
  }
];

// قالب موحد لكل الصفحات بنفس ثيم الأرشيف القديم
function renderLayout(title, bodyContent) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>${escapeHtml(title)} - Repository of Remnants</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <header id="site-header">
    <h1>Repository of Remnants</h1>
    <p class="tagline"><em>Fragments of knowledge, preserved.</em></p>
    <nav>
      <a href="/">Home</a> |
      <a href="/section/cybersecurity">Cybersecurity</a> |
      <a href="/section/classic-books">Classic Books</a> |
      <a href="/section/linux-docs">Linux Docs</a> |
      <a href="/section/research-papers">Research Papers</a> |
      <a href="/login">Member Login</a>
    </nav>
  </header>

  <section class="search-box">
    <form action="/search" method="GET">
      <input type="text" name="q" placeholder="Search manuscripts, Linux guides, books..." required>
      <button class="btn" type="submit">Search Archive</button>
    </form>
  </section>

  ${bodyContent}

  <footer style="margin-top: 36px; padding-top: 14px; border-top: 1px solid #4d3f2a; font-size: 0.9em; color: #a8997e;">
    Repository of Remnants Digital Archive &bull; <a href="/admin">Staff Portal</a>
  </footer>
</body>
</html>`;
}

// Middleware لتسجيل كل طلب وإرساله إلى Logger (Component 2)
app.use((req, res, next) => {
  if (req.path === "/style.css") return next();

  const forwardedIp = req.headers["x-forwarded-for"];
  const clientIp = forwardedIp
    ? forwardedIp.split(",")[0].trim()
    : req.socket.remoteAddress || "127.0.0.1";

  const queryString = req.originalUrl.includes("?")
    ? req.originalUrl.split("?")[1]
    : "";

  const bodyString =
    req.body && Object.keys(req.body).length > 0
      ? JSON.stringify(req.body)
      : "";

  const eventPayload = {
    time: new Date().toISOString(),
    source: "web",
    ip: clientIp,
    type: "http_request",
    data: {
      method: req.method,
      path: req.path,
      query: queryString,
      userAgent: req.headers["user-agent"] || "",
      body: bodyString
    }
  };

  fetch(LOGGER_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(eventPayload)
  }).catch(() => {});

  next();
});

// تقديم الملفات الثابتة (index.html و style.css)
app.use(express.static(path.join(__dirname, "public")));

// 1. صفحات الأقسام (تعرض العناصر الحقيقية الخاصة بكل قسم)
app.get("/section/:name", (req, res) => {
  const rawName = req.params.name;
  const safeName = escapeHtml(rawName);
  const sectionInfo = SECTIONS[rawName];
  const items = ARCHIVE_ITEMS.filter((item) => item.section === rawName);

  if (!sectionInfo || items.length === 0) {
    return res.send(
      renderLayout(
        `Section: ${safeName}`,
        `<main class="card">
          <h2>Archive Section: ${safeName}</h2>
          <p>No public manuscripts found under this directory path.</p>
          <a class="btn" href="/">Return to Archive</a>
        </main>`
      )
    );
  }

  const cardsHtml = items
    .map(
      (item) => `
      <article class="card">
        <small>${escapeHtml(item.classification)} &bull; ${escapeHtml(item.year)}</small>
        <h3>${escapeHtml(item.title)}</h3>
        <p>${escapeHtml(item.summary)}</p>
        <a class="btn" href="/item/${escapeHtml(item.id)}">Read Manuscript</a>
      </article>`
    )
    .join("");

  res.send(
    renderLayout(
      sectionInfo.title,
      `<h2>${escapeHtml(sectionInfo.title)}</h2>
       <p>${escapeHtml(sectionInfo.description)}</p>
       <main class="grid">${cardsHtml}</main>`
    )
  );
});

// 2. صفحة قراءة المقال أو الوثيقة كاملة + زر إغراء التحميل
app.get("/item/:id", (req, res) => {
  const safeId = escapeHtml(req.params.id);
  const item = ARCHIVE_ITEMS.find((entry) => entry.id === req.params.id);

  if (!item) {
    return res.status(404).send(
      renderLayout(
        "Record Not Found",
        `<main class="card">
          <h2>Archive Record #${safeId}</h2>
          <p>This manuscript is sealed or does not exist in the public index.</p>
          <a class="btn" href="/login">Sign in for Restricted Access</a>
        </main>`
      )
    );
  }

  res.send(
    renderLayout(
      item.title,
      `<main class="card">
        <small>${escapeHtml(item.classification)} &bull; Author: ${escapeHtml(item.author)} (${escapeHtml(item.year)})</small>
        <h2>${escapeHtml(item.title)}</h2>
        <hr style="border-color: #4d3f2a;">
        ${item.content}
        <hr style="border-color: #4d3f2a; margin: 20px 0;">
        <p><strong>Full Dataset &amp; Original PDF Attachment:</strong> Restricted to verified archive members.</p>
        <a class="btn" href="/login">Sign in to Download Full PDF</a>
        &nbsp;
        <a href="/section/${escapeHtml(item.section)}">&larr; Back to Section</a>
      </main>`
    )
  );
});

// 3. صفحة البحث (تبحث فعلياً في الكتالوج + تعقم الإدخال ضد XSS)
app.get("/search", (req, res) => {
  const rawQuery = String(req.query.q || "").trim();
  const safeQuery = escapeHtml(rawQuery);
  const lowerQuery = rawQuery.toLowerCase();

  const matches = lowerQuery
    ? ARCHIVE_ITEMS.filter(
        (item) =>
          item.title.toLowerCase().includes(lowerQuery) ||
          item.summary.toLowerCase().includes(lowerQuery) ||
          item.content.toLowerCase().includes(lowerQuery) ||
          item.author.toLowerCase().includes(lowerQuery)
      )
    : [];

  const resultsHtml =
    matches.length > 0
      ? `<div class="grid">${matches
          .map(
            (item) => `
            <article class="card">
              <small>${escapeHtml(item.classification)}</small>
              <h3>${escapeHtml(item.title)}</h3>
              <p>${escapeHtml(item.summary)}</p>
              <a class="btn" href="/item/${escapeHtml(item.id)}">Open Record</a>
            </article>`
          )
          .join("")}</div>`
      : `<div class="card"><p>0 public records matched your query.</p></div>`;

  res.send(
    renderLayout(
      "Search Archive",
      `<h2>Search Results</h2>
       <p>Showing archive matches for: <strong>${safeQuery}</strong> (${matches.length} found)</p>
       ${resultsHtml}`
    )
  );
});

// 4. تسجيل دخول الأعضاء (يفشل دائماً بـ 401 لتسجيل Brute Force)
app.get("/login", (req, res) => {
  res.send(
    renderLayout(
      "Member Login",
      `<main class="card" style="max-width: 440px;">
        <h2>Member &amp; Researcher Login</h2>
        <p>Authenticate to download full PDF manuscripts, raw datasets, and restricted papers.</p>
        <form method="POST" action="/login">
          <label>Username or Archive ID:<br>
            <input type="text" name="username" placeholder="e.g. researcher01" required>
          </label><br><br>
          <label>Password:<br>
            <input type="password" name="password" placeholder="••••••••" required>
          </label><br><br>
          <button class="btn" type="submit">Sign In</button>
        </form>
      </main>`
    )
  );
});

app.post("/login", (req, res) => {
  res.status(401).send(
    renderLayout(
      "Login Failed",
      `<main class="card" style="max-width: 440px;">
        <h2>Authentication Failed</h2>
        <p class="error">Invalid username or password. Access denied.</p>
        <a class="btn" href="/login">Try Again</a>
      </main>`
    )
  );
});

// 5. لوحة الإدارة الوهمية /admin (تفشل دائماً بـ 403)
app.get("/admin", (req, res) => {
  res.send(
    renderLayout(
      "Staff Administration",
      `<main class="card" style="max-width: 440px;">
        <h2>Staff Administration Portal</h2>
        <p>Authorized archivists only. All authentication attempts are monitored.</p>
        <form method="POST" action="/admin">
          <label>Admin ID:<br>
            <input type="text" name="username" required>
          </label><br><br>
          <label>Passphrase:<br>
            <input type="password" name="password" required>
          </label><br><br>
          <button class="btn" type="submit">Authenticate</button>
        </form>
      </main>`
    )
  );
});

app.post("/admin", (req, res) => {
  res.status(403).send(
    renderLayout(
      "Access Denied",
      `<main class="card" style="max-width: 440px;">
        <h2>Access Denied</h2>
        <p class="error">Invalid staff credentials. Security event logged.</p>
        <a class="btn" href="/admin">Return</a>
      </main>`
    )
  );
});

// 6. الملفات الفخ المطلوبة (Bait Files)
app.get("/.env", (req, res) => {
  res
    .type("text/plain")
    .send(
      "APP_NAME=RepositoryOfRemnants\nDB_HOST=10.0.0.12\nDB_USER=archive_admin\nDB_PASS=Remnants_Fake_Pass_2026!\nSECRET_KEY=fake_secret_token_99182\n"
    );
});

app.get("/backup.zip", (req, res) => {
  res.setHeader("Content-Disposition", 'attachment; filename="backup.zip"');
  res.type("application/zip").send(Buffer.from("PK\x05\x06" + "\x00".repeat(18), "binary"));
});

app.get("/robots.txt", (req, res) => {
  res
    .type("text/plain")
    .send("User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\nDisallow: /phpmyadmin\n");
});

app.get("/phpmyadmin", (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head><meta charset="UTF-8"><title>phpMyAdmin 5.2</title><link rel="stylesheet" href="/style.css"></head>
    <body>
      <main class="card" style="max-width: 440px;">
        <h2>phpMyAdmin - Archive Database</h2>
        <form method="POST" action="/phpmyadmin">
          <label>Username: <input type="text" name="pma_username" value="root"></label><br><br>
          <label>Password: <input type="password" name="pma_password"></label><br><br>
          <button class="btn" type="submit">Go</button>
        </form>
      </main>
    </body>
    </html>
  `);
});

app.post("/phpmyadmin", (req, res) => {
  res.status(401).send("Access denied for user 'root'@'localhost' (using password: YES)");
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Fake Archive Site running on http://0.0.0.0:${PORT}`);
});