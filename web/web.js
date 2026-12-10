const express = require("express");
const path = require("path");

const app = express();
const PORT = 8080;
const LOGGER_URL = "http://127.0.0.1:4000/event";
const OPEN_LIBRARY_SEARCH = "https://openlibrary.org/search.json";

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// دالة تعقيم النصوص لمنع تنفيذ كود XSS حقيقي في المتصفح مع تسجيل الهجوم كاملاً
function escapeHtml(text) {
  return String(text || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// إعدادات الأقسام الأربعة واستعلاماتها على Open Library API
const SECTION_CONFIG = {
  cybersecurity: {
    label: "Cybersecurity",
    apiQuery: "network security cryptography",
    subtitle: "Monographs on cryptography, intrusion detection, and network defense."
  },
  "classic-books": {
    label: "Classic Books",
    apiQuery: "frankenstein dracula classic gothic novel",
    subtitle: "Preserved public-domain literary works and historical manuscripts."
  },
  "linux-docs": {
    label: "Linux Docs",
    apiQuery: "linux operating system unix programming",
    subtitle: "Kernel architecture manuals, POSIX references, and shell handbooks."
  },
  "research-papers": {
    label: "Research Papers",
    apiQuery: "computer networks distributed systems",
    subtitle: "Academic studies on network protocols, telemetry, and system architecture."
  }
};

// كتب احتياطية (Offline Fallback) في حال فصل الإنترنت داخل شبكة المعمل
const FALLBACK_BOOKS = [
  {
    id: "OL45804W",
    section: "classic-books",
    sectionLabel: "Classic Books",
    title: "Frankenstein; or, The Modern Prometheus",
    author: "Mary Shelley",
    year: "1818",
    editions: 412,
    subjects: ["Gothic Fiction", "Science Fiction", "Classic Literature"],
    summary: "Complete 1818 text preserved from Open Library archival editions. Full EPUB and annotated PDF available to verified archive researchers."
  },
  {
    id: "OL85892W",
    section: "classic-books",
    sectionLabel: "Classic Books",
    title: "Dracula",
    author: "Bram Stoker",
    year: "1897",
    editions: 389,
    subjects: ["Vampires", "Gothic Horror", "Epistolary Novel"],
    summary: "Transcribed epistolary manuscript from the 1897 Archibald Constable & Co. first edition."
  },
  {
    id: "OL27482W",
    section: "cybersecurity",
    sectionLabel: "Cybersecurity",
    title: "Applied Cryptography: Protocols, Algorithms, and Source Code",
    author: "Bruce Schneier",
    year: "1994",
    editions: 28,
    subjects: ["Cryptography", "Computer Security", "Encryption Protocols"],
    summary: "Comprehensive reference covering symmetric ciphers, public-key infrastructure, and cryptographic hash functions."
  },
  {
    id: "OL5735363W",
    section: "cybersecurity",
    sectionLabel: "Cybersecurity",
    title: "Secrets and Lies: Digital Security in a Networked World",
    author: "Bruce Schneier",
    year: "2000",
    editions: 19,
    subjects: ["Network Security", "Threat Modeling", "Risk Analysis"],
    summary: "Analysis of threat actors, attack trees, and defensive monitoring architectures."
  },
  {
    id: "OL1812594W",
    section: "linux-docs",
    sectionLabel: "Linux Docs",
    title: "The Linux Programming Interface",
    author: "Michael Kerrisk",
    year: "2010",
    editions: 14,
    subjects: ["Linux Kernel", "POSIX", "Systems Programming"],
    summary: "Definitive guide to Linux system calls, file permissions, processes, sockets, and IPC mechanisms."
  },
  {
    id: "OL1168083W",
    section: "linux-docs",
    sectionLabel: "Linux Docs",
    title: "UNIX Network Programming",
    author: "W. Richard Stevens",
    year: "1990",
    editions: 34,
    subjects: ["Sockets API", "TCP/IP", "UNIX Systems"],
    summary: "Foundational manual on client-server socket architecture, daemon processes, and network I/O."
  },
  {
    id: "OL151411W",
    section: "research-papers",
    sectionLabel: "Research Papers",
    title: "Computer Networks",
    author: "Andrew S. Tanenbaum",
    year: "1981",
    editions: 65,
    subjects: ["Network Protocols", "TCP/IP Stack", "Routing"],
    summary: "Reference volume examining physical, data-link, network, transport, and application layer protocols."
  },
  {
    id: "OL262421W",
    section: "research-papers",
    sectionLabel: "Research Papers",
    title: "Structure and Interpretation of Computer Programs",
    author: "Harold Abelson & Gerald Jay Sussman",
    year: "1984",
    editions: 47,
    subjects: ["Computer Science", "Abstraction", "Compilers"],
    summary: "Classic MIT text on computational processes, data abstraction, and symbolic evaluation."
  }
];

// تخزين مؤقت في الذاكرة (Cache) لسرعة الاستجابة وحماية السيرفر من Rate Limits
const CACHE_TTL_MS = 10 * 60 * 1000; // 10 دقائق
const QUERY_CACHE = new Map();
const BOOK_BY_ID = new Map();

for (const book of FALLBACK_BOOKS) {
  BOOK_BY_ID.set(book.id, book);
}

// تحويل نتيجة Open Library إلى شكل موحد لبطاقات الأرشيف
function normalizeOpenLibraryDoc(doc, sectionKey = "research-papers") {
  const rawKey = String(doc.key || "");
  const cleanId = rawKey.replace("/works/", "").replace(/[^a-zA-Z0-9_-]/g, "") || `OL${Math.floor(Math.random() * 900000)}W`;
  const sectionLabel = SECTION_CONFIG[sectionKey]?.label || "Archive Collection";
  const authors = Array.isArray(doc.author_name) && doc.author_name.length > 0
    ? doc.author_name.slice(0, 2).join(", ")
    : "Unknown Archivist";
  const subjects = Array.isArray(doc.subject) && doc.subject.length > 0
    ? doc.subject.slice(0, 4)
    : [sectionLabel, "Digital Archive", "Open Library"];

  const normalized = {
    id: cleanId,
    section: sectionKey,
    sectionLabel,
    title: doc.title || "Untitled Manuscript",
    author: authors,
    year: doc.first_publish_year ? String(doc.first_publish_year) : "n.d.",
    editions: doc.edition_count || 1,
    subjects,
    summary: `Cataloged in Open Library under work identifier ${cleanId} (${doc.edition_count || 1} preserved editions). Full digital scan and raw metadata require researcher authentication.`
  };

  BOOK_BY_ID.set(cleanId, normalized);
  return normalized;
}

// جلب الكتب من Open Library API مع Cache و Fallback تلقائي
async function fetchBooksFromOpenLibrary(query, sectionKey = "research-papers", limit = 8) {
  const cacheKey = `${sectionKey}::${query.toLowerCase()}::${limit}`;
  const cached = QUERY_CACHE.get(cacheKey);
  if (cached && Date.now() - cached.timestamp < CACHE_TTL_MS) {
    return { books: cached.books, live: cached.live };
  }

  try {
    const url = `${OPEN_LIBRARY_SEARCH}?q=${encodeURIComponent(query)}&limit=${limit}&fields=key,title,author_name,first_publish_year,subject,edition_count`;
    const response = await fetch(url, {
      headers: { "User-Agent": "RepositoryOfRemnants-AcademicArchive/1.0" },
      signal: AbortSignal.timeout(4500)
    });

    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    const docs = Array.isArray(data.docs) ? data.docs : [];

    if (docs.length > 0) {
      const books = docs.map((doc) => normalizeOpenLibraryDoc(doc, sectionKey));
      QUERY_CACHE.set(cacheKey, { books, live: true, timestamp: Date.now() });
      return { books, live: true };
    }
  } catch (_) {
    // في حالة انقطاع الإنترنت أو بطء الشبكة ننتقل للنسخة الاحتياطية فوراً
  }

  const lowerQ = query.toLowerCase();
  let fallback = FALLBACK_BOOKS.filter((b) => b.section === sectionKey);
  if (fallback.length === 0) {
    fallback = FALLBACK_BOOKS.filter(
      (b) =>
        b.title.toLowerCase().includes(lowerQ) ||
        b.author.toLowerCase().includes(lowerQ) ||
        b.subjects.some((s) => s.toLowerCase().includes(lowerQ))
    );
  }
  if (fallback.length === 0) fallback = FALLBACK_BOOKS.slice(0, limit);

  QUERY_CACHE.set(cacheKey, { books: fallback, live: false, timestamp: Date.now() });
  return { books: fallback, live: false };
}

// توليد بطاقة كتاب بأسلوب Standard Ebooks
function renderBookCard(book) {
  return `
    <article class="book-item">
      <a class="book-cover" href="/item/${escapeHtml(book.id)}">
        <span class="cover-imprint">${escapeHtml(book.sectionLabel)}</span>
        <h3 class="cover-title">${escapeHtml(book.title)}</h3>
        <span class="cover-ornament">&#10022; &#10022; &#10022;</span>
        <div class="cover-author-band">${escapeHtml(book.author)}</div>
      </a>
      <div class="book-meta">
        <span class="book-call-no">CALL NO. ${escapeHtml(book.id)} &bull; ${escapeHtml(book.year)}</span>
        <p class="book-subjects">${escapeHtml(book.subjects.join(", "))}</p>
        <div class="book-actions">
          <a class="btn" href="/item/${escapeHtml(book.id)}">Inspect Volume</a>
        </div>
      </div>
    </article>`;
}

// قالب HTML الموحد لكل صفحات الأرشيف
function renderPage(title, activeNav, contentHtml) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(title)} — Repository of Remnants</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <header id="site-header">
    <span class="archive-badge">Open Library Federated Catalog &bull; Est. 1998</span>
    <h1>Repository of Remnants</h1>
    <p class="tagline">Fragments of knowledge, preserved in curated public-domain &amp; technical editions.</p>
    <nav class="main-nav">
      <a href="/" class="${activeNav === "home" ? "active" : ""}">Catalog</a>
      <a href="/section/cybersecurity" class="${activeNav === "cybersecurity" ? "active" : ""}">Cybersecurity</a>
      <a href="/section/classic-books" class="${activeNav === "classic-books" ? "active" : ""}">Classic Books</a>
      <a href="/section/linux-docs" class="${activeNav === "linux-docs" ? "active" : ""}">Linux Docs</a>
      <a href="/section/research-papers" class="${activeNav === "research-papers" ? "active" : ""}">Research Papers</a>
      <a href="/login" class="${activeNav === "login" ? "active" : ""}">Member Login</a>
    </nav>
  </header>

  <section class="catalog-toolbar">
    <div class="filter-pills">
      <a class="pill" href="/">Featured Volumes</a>
      <a class="pill ${activeNav === "cybersecurity" ? "active" : ""}" href="/section/cybersecurity">Cybersecurity</a>
      <a class="pill ${activeNav === "classic-books" ? "active" : ""}" href="/section/classic-books">Classic Books</a>
      <a class="pill ${activeNav === "linux-docs" ? "active" : ""}" href="/section/linux-docs">Linux Docs</a>
      <a class="pill ${activeNav === "research-papers" ? "active" : ""}" href="/section/research-papers">Research Papers</a>
    </div>
    <form class="search-form" action="/search" method="GET">
      <input type="text" name="q" placeholder="Search Open Library books, authors, ISBN..." required>
      <button class="btn" type="submit">Search</button>
    </form>
  </section>

  ${contentHtml}

  <footer id="site-footer">
    <span>Repository of Remnants &bull; Powered by Open Library API</span>
    <span><a href="/admin">Archivist Portal</a> &bull; <a href="/robots.txt">Index Policy</a></span>
  </footer>
</body>
</html>`;
}

// Middleware لتسجيل جميع الطلبات وإرسالها إلى Logger (Component 2)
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

// API داخلي للصفحة الرئيسية يجلب أحدث الكتب من Open Library للأقسام الأربعة
app.get("/api/books", async (req, res) => {
  const [cyber, classic, linux, research] = await Promise.all([
    fetchBooksFromOpenLibrary(SECTION_CONFIG.cybersecurity.apiQuery, "cybersecurity", 2),
    fetchBooksFromOpenLibrary(SECTION_CONFIG["classic-books"].apiQuery, "classic-books", 2),
    fetchBooksFromOpenLibrary(SECTION_CONFIG["linux-docs"].apiQuery, "linux-docs", 2),
    fetchBooksFromOpenLibrary(SECTION_CONFIG["research-papers"].apiQuery, "research-papers", 2)
  ]);

  const combined = [
    ...classic.books.slice(0, 2),
    ...cyber.books.slice(0, 2),
    ...linux.books.slice(0, 2),
    ...research.books.slice(0, 2)
  ];

  res.json({
    source: "openlibrary.org",
    count: combined.length,
    books: combined
  });
});

// 1. صفحات الأقسام (تجلب كتباً حقيقية من Open Library حسب القسم)
app.get("/section/:name", async (req, res) => {
  const rawName = req.params.name;
  const safeName = escapeHtml(rawName);
  const config = SECTION_CONFIG[rawName];

  if (!config) {
    return res.send(
      renderPage(
        `Section: ${safeName}`,
        "",
        `<main class="card">
          <h2>Directory Path: /${safeName}</h2>
          <p>No public collection is mounted at this archive path.</p>
          <a class="btn" href="/">Return to Catalog</a>
        </main>`
      )
    );
  }

  const { books, live } = await fetchBooksFromOpenLibrary(config.apiQuery, rawName, 8);
  const gridHtml = books.map(renderBookCard).join("");

  res.send(
    renderPage(
      config.label,
      rawName,
      `<div class="section-header">
        <div>
          <h2>${escapeHtml(config.label)}</h2>
          <p style="margin: 4px 0 0; color: var(--text-muted);">${escapeHtml(config.subtitle)}</p>
        </div>
        <span class="source-tag">${live ? "Open Library Live API" : "Archive Cache"} &bull; ${books.length} volumes</span>
      </div>
      <main class="book-grid">${gridHtml}</main>`
    )
  );
});

// 2. صفحة تفاصيل الكتاب الواحد (/item/:id) + زر إغراء التحميل
app.get("/item/:id", async (req, res) => {
  const rawId = req.params.id;
  const safeId = escapeHtml(rawId);
  let book = BOOK_BY_ID.get(rawId);

  // إذا طُلب معرف Open Library مباشر غير موجود في الذاكرة نحاول جلبه من Open Library Works API
  if (!book && /^OL\d+W$/i.test(rawId)) {
    try {
      const workRes = await fetch(`https://openlibrary.org/works/${rawId}.json`, {
        signal: AbortSignal.timeout(4000)
      });
      if (workRes.ok) {
        const workData = await workRes.json();
        const desc = typeof workData.description === "string"
          ? workData.description
          : workData.description?.value || "Preserved digital edition indexed from Open Library.";
        book = {
          id: rawId,
          section: "classic-books",
          sectionLabel: "Open Library Work",
          title: workData.title || `Archive Work ${rawId}`,
          author: "Open Library Contributor",
          year: workData.first_publish_date || "Preserved Edition",
          editions: 1,
          subjects: Array.isArray(workData.subjects) ? workData.subjects.slice(0, 5) : ["Archival Record"],
          summary: desc.slice(0, 420)
        };
        BOOK_BY_ID.set(rawId, book);
      }
    } catch (_) {}
  }

  if (!book) {
    return res.status(404).send(
      renderPage(
        `Record #${safeId}`,
        "",
        `<main class="card">
          <h2>Restricted Archive Record #${safeId}</h2>
          <p>This manuscript identifier is sealed or requires staff clearance.</p>
          <a class="btn" href="/login">Sign in for Restricted Access</a>
        </main>`
      )
    );
  }

  res.send(
    renderPage(
      book.title,
      book.section,
      `<main class="volume-detail">
        <div>
          <div class="book-cover" style="min-height: 340px;">
            <span class="cover-imprint">${escapeHtml(book.sectionLabel)}</span>
            <h3 class="cover-title">${escapeHtml(book.title)}</h3>
            <span class="cover-ornament">&#10022; &#10022; &#10022;</span>
            <div class="cover-author-band">${escapeHtml(book.author)}</div>
          </div>
        </div>
        <div class="volume-info">
          <span class="book-call-no">OPEN LIBRARY WORK ID: ${escapeHtml(book.id)}</span>
          <h2>${escapeHtml(book.title)}</h2>
          <p style="color: var(--text-muted); margin-top: 0;">By <strong>${escapeHtml(book.author)}</strong></p>
          <p>${escapeHtml(book.summary)}</p>

          <table class="meta-table">
            <tr><td>Collection</td><td>${escapeHtml(book.sectionLabel)}</td></tr>
            <tr><td>First Published</td><td>${escapeHtml(book.year)}</td></tr>
            <tr><td>Editions Indexed</td><td>${escapeHtml(String(book.editions))}</td></tr>
            <tr><td>Subjects</td><td>${escapeHtml(book.subjects.join(" • "))}</td></tr>
          </table>

          <div class="download-box">
            <p style="margin: 0 0 10px;"><strong>Full Unabridged EPUB / PDF &amp; Raw XML Scan:</strong> Available to registered researchers.</p>
            <a class="btn btn-solid" href="/login">Sign in to Download EPUB / PDF</a>
            &nbsp;
            <a class="btn" href="/section/${escapeHtml(book.section)}">&larr; Back to ${escapeHtml(book.sectionLabel)}</a>
          </div>
        </div>
      </main>`
    )
  );
});

// 3. صفحة البحث الحية عبر Open Library API (وتعقم الإدخال ضد XSS)
app.get("/search", async (req, res) => {
  const rawQuery = String(req.query.q || "").trim();
  const safeQuery = escapeHtml(rawQuery);

  if (!rawQuery) {
    return res.send(
      renderPage(
        "Search Catalog",
        "",
        `<main class="card"><p>Enter a book title, author, or subject above to query Open Library.</p></main>`
      )
    );
  }

  const { books, live } = await fetchBooksFromOpenLibrary(rawQuery, "research-papers", 8);
  const gridHtml = books.map(renderBookCard).join("");

  res.send(
    renderPage(
      `Search: ${safeQuery}`,
      "",
      `<div class="section-header">
        <div>
          <h2>Search Results for &ldquo;${safeQuery}&rdquo;</h2>
          <p style="margin: 4px 0 0; color: var(--text-muted);">Showing ${books.length} matching records</p>
        </div>
        <span class="source-tag">${live ? "Open Library Search API" : "Local Fallback Index"}</span>
      </div>
      <main class="book-grid">${gridHtml}</main>`
    )
  );
});

// 4. صفحة تسجيل دخول الأعضاء (يفشل دائماً بـ 401 لتسجيل محاولات Brute Force)
app.get("/login", (req, res) => {
  res.send(
    renderPage(
      "Member Login",
      "login",
      `<main class="card auth-card">
        <h2>Researcher &amp; Member Login</h2>
        <p style="color: var(--text-muted);">Sign in to download unabridged EPUB/PDF volumes and restricted datasets.</p>
        <form method="POST" action="/login">
          <label>Archive Username or Email:<br>
            <input type="text" name="username" placeholder="researcher@remnants.org" required>
          </label><br><br>
          <label>Password:<br>
            <input type="password" name="password" placeholder="••••••••" required>
          </label><br><br>
          <button class="btn btn-solid" type="submit">Sign In</button>
        </form>
      </main>`
    )
  );
});

app.post("/login", (req, res) => {
  res.status(401).send(
    renderPage(
      "Authentication Failed",
      "login",
      `<main class="card auth-card">
        <h2>Authentication Failed</h2>
        <p class="error">Invalid researcher credentials. Access denied.</p>
        <a class="btn" href="/login">Try Again</a>
      </main>`
    )
  );
});

// 5. لوحة الإدارة الوهمية /admin (تفشل دائماً بـ 403)
app.get("/admin", (req, res) => {
  res.send(
    renderPage(
      "Archivist Portal",
      "",
      `<main class="card auth-card">
        <h2>Staff &amp; Archivist Administration</h2>
        <p style="color: var(--text-muted);">Authorized catalog maintainers only. All sessions are audited.</p>
        <form method="POST" action="/admin">
          <label>Admin ID:<br>
            <input type="text" name="username" required>
          </label><br><br>
          <label>Passphrase:<br>
            <input type="password" name="password" required>
          </label><br><br>
          <button class="btn btn-solid" type="submit">Authenticate</button>
        </form>
      </main>`
    )
  );
});

app.post("/admin", (req, res) => {
  res.status(403).send(
    renderPage(
      "Access Denied",
      "",
      `<main class="card auth-card">
        <h2>Access Denied</h2>
        <p class="error">Invalid staff credentials. Security incident recorded.</p>
        <a class="btn" href="/admin">Return</a>
      </main>`
    )
  );
});

// 6. الملفات والمسارات الفخ المطلوبة (Bait Files)
app.get("/.env", (req, res) => {
  res
    .type("text/plain")
    .send(
      "APP_NAME=RepositoryOfRemnants\nOPENLIBRARY_ENDPOINT=https://openlibrary.org/search.json\nDB_HOST=10.0.0.12\nDB_USER=archive_admin\nDB_PASS=Remnants_Fake_Pass_2026!\nSECRET_KEY=fake_secret_token_99182\n"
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
  res.send(
    renderPage(
      "phpMyAdmin 5.2",
      "",
      `<main class="card auth-card">
        <h2>phpMyAdmin — Catalog Database</h2>
        <form method="POST" action="/phpmyadmin">
          <label>Username:<br><input type="text" name="pma_username" value="root"></label><br><br>
          <label>Password:<br><input type="password" name="pma_password"></label><br><br>
          <button class="btn btn-solid" type="submit">Go</button>
        </form>
      </main>`
    )
  );
});

app.post("/phpmyadmin", (req, res) => {
  res.status(401).send("Access denied for user 'root'@'localhost' (using password: YES)");
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Fake Archive Site (Open Library Edition) running on http://0.0.0.0:${PORT}`);
});