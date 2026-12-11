require("dotenv").config();
const crypto = require("crypto");
const express = require("express");
const path = require("path");
const helmet = require("helmet");
const session = require("express-session");
const MongoStore = require("connect-mongo");
const { connect, disconnect, installGracefulShutdown, mongoose } = require("./db");
const { sendEvent } = require("./log-event");
const {
  logFirstHeaderFingerprint,
  rateLimitMiddleware: fingerprintRateLimit,
  router: fingerprintRouter,
  trackingSidMiddleware,
} = require("./fingerprint");

const app = express();
const PORT = 8080;
const LOGGER_URL = "http://127.0.0.1:4000/event";
const trustedProxy = address =>
  process.env.TRUST_XFF_ANYONE === "1" ||
  String(address || "").replace(/^::ffff:/, "") === "127.0.0.1";

app.disable("x-powered-by");
app.set("trust proxy", trustedProxy);
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(helmet());
app.use("/fp", fingerprintRateLimit);
app.use("/fp", (req, res, next) => {
  if (req.method === "POST" && !req.is("application/json")) {
    return res.status(415).json({ error: "Fingerprint data must be JSON" });
  }
  next();
});
app.use("/fp", express.json({ limit: "8kb" }));
app.use(express.urlencoded({ extended: false, limit: "32kb" }));
app.use(express.json({ limit: "32kb" }));

const privateFields = new Set([
  "password", "confirmpassword", "currentpassword", "newpassword", "email",
  "csrf", "csrftoken", "_csrf",
]);
const isRealAccountPath = pathname =>
  ["/register", "/login", "/logout"].includes(pathname) || pathname === "/account" || pathname.startsWith("/account/");

function redactSensitiveValues(value) {
  if (Array.isArray(value)) return value.map(redactSensitiveValues);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value)
    .filter(([key]) => !privateFields.has(key.toLowerCase()))
    .map(([key, child]) => [key, redactSensitiveValues(child)]));
}

function logSafeQuery(req, queryString) {
  if (!isRealAccountPath(req.path)) return queryString;
  const query = new URLSearchParams(queryString);
  let changed = false;
  for (const key of query.keys()) {
    if (privateFields.has(key.toLowerCase())) {
      query.delete(key);
      changed = true;
    }
  }
  return changed ? query.toString() : queryString;
}

app.use(trackingSidMiddleware);

app.use((req, res, next) => {
  logFirstHeaderFingerprint(req);
  const rawQuery = req.originalUrl.includes("?")
    ? req.originalUrl.split("?")[1]
    : "";
  const queryString = logSafeQuery(req, rawQuery);

  const body = req.body && ["POST", "PUT", "PATCH"].includes(req.method) &&
    isRealAccountPath(req.path)
    ? redactSensitiveValues(req.body)
    : req.body;
  const bodyString =
    body && Object.keys(body).length > 0
      ? JSON.stringify(body)
      : "";

  const eventPayload = {
    time: new Date().toISOString(),
    source: "web",
    ip: req.ip || (req.socket.remoteAddress || "127.0.0.1").replace(/^::ffff:/, ""),
    type: "http_request",
    data: {
      method: req.method,
      path: req.path,
      query: queryString,
      userAgent: req.headers["user-agent"] || "",
      body: bodyString,
      sid: req.trackingSid,
    },
  };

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

app.use(express.static(path.join(__dirname, "public"), { index: false }));

const sessionSecret = process.env.SESSION_SECRET ||
  (process.env.NODE_ENV === "production" ? "" : "local-development-session-secret-change-me");
if (sessionSecret.length < 32) {
  throw new Error("SESSION_SECRET must contain at least 32 characters in production.");
}
const mongoClientPromise = connect().then(() => mongoose.connection.getClient());
const sessionStore = MongoStore.create({
  clientPromise: mongoClientPromise,
  collectionName: "sessions",
  ttl: 7 * 24 * 60 * 60,
});
app.use(session({
  name: "remnants.sid",
  secret: sessionSecret,
  store: sessionStore,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
    maxAge: 7 * 24 * 60 * 60 * 1000,
  },
}));
app.use((req, res, next) => {
  req.session.cookie.secure = Boolean(req.secure);
  if (req.session.user && !req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  }
  res.locals.currentUser = req.session.user || null;
  res.locals.csrfToken = req.session.csrfToken || null;
  next();
});
app.use("/fp", fingerprintRouter);
app.use(require("./routes/access"));
app.use(require("./routes/bait"));
app.use(require("./routes/public"));
app.use(require("./routes/auth"));
app.use(require("./routes/archive"));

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

app.get("/favicon.ico", (req, res) => res.sendStatus(204));

app.use((req, res) => {
  sendEvent(req, "bait_hit", { bait: "unknown-route", path: req.path, method: req.method });
  res.status(404).render("error", {
    title: "Record not found",
    message: "The requested page is not part of this archive.",
  });
});

app.use((error, req, res, next) => {
  console.error("Web request failed:", error.message);
  if (res.headersSent) return next(error);
  const status = Number(error.statusCode || error.status);
  const safeStatus = Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
  res.status(safeStatus).render("error", {
    title: "The archive is temporarily unavailable",
    message: "The request could not be completed. Please try again later.",
  });
});

mongoClientPromise
  .then(() => {
    const server = app.listen(PORT, "0.0.0.0", () => {
      console.log(`Repository of Remnants running on http://0.0.0.0:${PORT}`);
    });
    installGracefulShutdown(server);
  })
  .catch(async error => {
    console.error("Web service failed to start:", error.message);
    process.exitCode = 1;
    try {
      await disconnect();
    } catch (disconnectError) {
      console.error("Failed to disconnect from MongoDB:", disconnectError.message);
      process.exitCode = 1;
    }
  });

module.exports = app;