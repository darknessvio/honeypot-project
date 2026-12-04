const express = require("express");
const path = require("path");

const app = express();
const PORT = 8080;
const LOGGER_URL = "http://127.0.0.1:4000/event";

// قراءة البيانات المرسلة من نماذج HTML (مثل Login و Admin)
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// دالة لتعقيم النصوص المعروضة في الصفحة لمنع تنفيذ كود XSS فعلياً
function escapeHtml(text) {
  return String(text || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// Middleware لتسجيل كل طلب وإرساله إلى Logger (Component 2)
app.use((req, res, next) => {
  // تجاهل ملف التنسيق لتقليل الضوضاء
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
      body: bodyString,
    },
  };

  // إرسال الحدث للـ Logger
  fetch(LOGGER_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-logger-token": process.env.LOGGER_TOKEN || "change-me",
    },
    body: JSON.stringify(eventPayload),
  }).catch(e => console.error("Logger unreachable:", e.message));

  next();
});

// تقديم الملفات الثابتة من مجلد web/public
app.use(express.static(path.join(__dirname, "public")));

// 1. صفحات الأقسام والملفات (تستدرج محاولات Path Traversal)
app.get("/section/:name", (req, res) => {
  const sectionName = escapeHtml(req.params.name);
  res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head><meta charset="UTF-8"><title>${sectionName} - Repository of Remnants</title><link rel="stylesheet" href="/style.css"></head>
    <body>
      <header id="site-header"><h1>Archive Section: ${sectionName}</h1><a href="/">← Back to Archive</a></header>
      <main class="card">
        <h3>Classified Manuscript #104</h3>
        <p>Restricted archive item. Authentication required for full download.</p>
        <a class="btn" href="/item/104">View Record</a>
      </main>
    </body>
    </html>
  `);
});

app.get("/item/:id", (req, res) => {
  const itemId = escapeHtml(req.params.id);
  res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head><meta charset="UTF-8"><title>Item #${itemId}</title><link rel="stylesheet" href="/style.css"></head>
    <body>
      <header id="site-header"><h1>Archive Record #${itemId}</h1><a href="/">← Back to Archive</a></header>
      <main class="card">
        <p>Status: <strong>Preserved / Restricted</strong></p>
        <a class="btn" href="/login">Sign in to download</a>
      </main>
    </body>
    </html>
  `);
});

// 2. صفحة البحث (تستدرج SQL Injection و XSS)
app.get("/search", (req, res) => {
  const q = escapeHtml(req.query.q || "");
  res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head><meta charset="UTF-8"><title>Search Archive</title><link rel="stylesheet" href="/style.css"></head>
    <body>
      <header id="site-header"><h1>Search Results</h1><a href="/">← Back to Archive</a></header>
      <main class="card">
        <p>Showing archive matches for: <strong>${q}</strong></p>
        <p>0 public records matched your query.</p>
      </main>
    </body>
    </html>
  `);
});

// 3. تسجيل دخول الأعضاء (يفشل دائماً - يستدرج Brute Force)
app.get("/login", (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head><meta charset="UTF-8"><title>Member Login</title><link rel="stylesheet" href="/style.css"></head>
    <body>
      <header id="site-header"><h1>Member Login</h1><a href="/">← Back to Archive</a></header>
      <main class="card">
        <form method="POST" action="/login">
          <label>Username: <input type="text" name="username" required></label><br><br>
          <label>Password: <input type="password" name="password" required></label><br><br>
          <button class="btn" type="submit">Sign In</button>
        </form>
      </main>
    </body>
    </html>
  `);
});

app.post("/login", (req, res) => {
  res.status(401).send(`
    <!DOCTYPE html>
    <html lang="en">
    <head><meta charset="UTF-8"><title>Login Failed</title><link rel="stylesheet" href="/style.css"></head>
    <body>
      <main class="card">
        <p class="error">Invalid username or password.</p>
        <a href="/login">Try again</a>
      </main>
    </body>
    </html>
  `);
});

// 4. لوحة الإدارة الوهمية /admin (تستدرج Brute Force)
app.get("/admin", (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head><meta charset="UTF-8"><title>Staff Administration</title><link rel="stylesheet" href="/style.css"></head>
    <body>
      <header id="site-header"><h1>Staff Administration Portal</h1></header>
      <main class="card">
        <form method="POST" action="/admin">
          <label>Admin ID: <input type="text" name="username" required></label><br><br>
          <label>Passphrase: <input type="password" name="password" required></label><br><br>
          <button class="btn" type="submit">Authenticate</button>
        </form>
      </main>
    </body>
    </html>
  `);
});

app.post("/admin", (req, res) => {
  res.status(403).send(`
    <!DOCTYPE html>
    <html lang="en">
    <head><meta charset="UTF-8"><title>Access Denied</title><link rel="stylesheet" href="/style.css"></head>
    <body>
      <main class="card">
        <p class="error">Access denied. Invalid staff credentials.</p>
        <a href="/admin">Return</a>
      </main>
    </body>
    </html>
  `);
});

// 5. الملفات الفخ المطلوبة (Bait Files)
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
      <main class="card">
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

// الاستماع على جميع الواجهات (0.0.0.0) ليتمكن جهاز المهاجم (Laptop B) من الوصول إليه
app.listen(PORT, "0.0.0.0", () => {
  console.log(`Fake Archive Site running on http://0.0.0.0:${PORT}`);
});