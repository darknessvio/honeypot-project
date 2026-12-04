const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = 3000;

const EVENTS_FILE = path.join(__dirname, "..", "data", "events.jsonl");
const SAMPLE_STATS_FILE = path.join(__dirname, "..", "shared", "sample-stats.json");
const ANALYZE_MODULE = path.join(__dirname, "..", "analyze", "analyze.js");

// بيانات تجريبية افتراضية تعمل تلقائياً لحين انتهاء Team 2 من محرك التحليل
const FALLBACK_STATS = {
  totalEvents: 42,
  attackTypes: {
    "SQL Injection": 14,
    "Scanning": 16,
    "Brute Force": 8,
    "XSS": 4
  },
  attackers: [
    {
      ip: "10.10.1.5",
      score: 85,
      severity: "High",
      botOrHuman: "likely bot",
      attackTypes: ["SQL Injection", "Scanning"],
      mitre: ["T1190", "T1595"],
      firstSeen: "2026-12-03T18:01:10Z",
      lastSeen: "2026-12-03T18:04:22Z",
      timeline: [
        { time: "2026-12-03T18:01:10Z", type: "Scanning", detail: "GET /robots.txt" },
        { time: "2026-12-03T18:02:15Z", type: "Scanning", detail: "GET /.env" },
        { time: "2026-12-03T18:04:22Z", type: "SQL Injection", detail: "GET /search?q=' OR 1=1--" }
      ]
    },
    {
      ip: "192.168.1.30",
      score: 55,
      severity: "Medium",
      botOrHuman: "likely human",
      attackTypes: ["Brute Force", "SSH Command"],
      mitre: ["T1110", "T1059"],
      firstSeen: "2026-12-03T18:05:00Z",
      lastSeen: "2026-12-03T18:07:40Z",
      timeline: [
        { time: "2026-12-03T18:05:00Z", type: "Brute Force", detail: "SSH login failed (root)" },
        { time: "2026-12-03T18:06:12Z", type: "Brute Force", detail: "SSH login accepted (root)" },
        { time: "2026-12-03T18:07:40Z", type: "SSH Command", detail: "cat /etc/passwd" }
      ]
    }
  ],
  recentEvents: [
    { time: "2026-12-03T18:07:40Z", source: "ssh", ip: "192.168.1.30", type: "ssh_command", data: { command: "cat /etc/passwd" } },
    { time: "2026-12-03T18:04:22Z", source: "web", ip: "10.10.1.5", type: "http_request", data: { method: "GET", path: "/search", query: "q=' OR 1=1--" } },
    { time: "2026-12-03T18:02:15Z", source: "web", ip: "10.10.1.5", type: "http_request", data: { method: "GET", path: "/.env", query: "" } }
  ]
};

// دالة لجلب الإحصائيات (من محرك Team 2 إن وجد، أو من الملف التجريبي)
function getCurrentStats() {
  if (fs.existsSync(ANALYZE_MODULE) && fs.existsSync(EVENTS_FILE)) {
    const engine = require(ANALYZE_MODULE);
    if (typeof engine.analyze === "function") {
      return engine.analyze(EVENTS_FILE);
    }
  }
  if (fs.existsSync(SAMPLE_STATS_FILE)) {
    return JSON.parse(fs.readFileSync(SAMPLE_STATS_FILE, "utf8"));
  }
  return FALLBACK_STATS;
}

// دالة لبناء تقرير Markdown للتحميل
function getMarkdownReport(stats) {
  if (fs.existsSync(ANALYZE_MODULE)) {
    const engine = require(ANALYZE_MODULE);
    if (typeof engine.buildReport === "function") {
      return engine.buildReport(stats);
    }
  }

  let md = `# Honeypot Threat Detection Report\n\n`;
  md += `- **Generated At:** ${new Date().toISOString()}\n`;
  md += `- **Total Recorded Events:** ${stats.totalEvents}\n`;
  md += `- **Detected Attackers:** ${stats.attackers.length}\n\n`;
  md += `## Attackers Summary\n\n`;
  for (const a of stats.attackers) {
    md += `### IP: ${a.ip} (${a.severity} - ${a.botOrHuman})\n`;
    md += `- **Score:** ${a.score}\n`;
    md += `- **Attacks:** ${a.attackTypes.join(", ")}\n`;
    md += `- **MITRE ATT&CK:** ${a.mitre.join(", ")}\n\n`;
  }
  return md;
}

// تقديم ملفات الواجهة الأمامية من dashboard/public
app.use(express.static(path.join(__dirname, "public")));

// API: إرجاع الإحصائيات بصيغة JSON
app.get("/api/stats", (req, res) => {
  try {
    const stats = getCurrentStats();
    res.json(stats);
  } catch (err) {
    res.status(500).json({ error: "Failed to load stats", details: err.message });
  }
});

// API: تحميل التقرير بصيغة Markdown
app.get("/report", (req, res) => {
  try {
    const stats = getCurrentStats();
    const markdown = getMarkdownReport(stats);
    res.setHeader("Content-Type", "text/markdown; charset=utf-8");
    res.setHeader("Content-Disposition", 'attachment; filename="honeypot-report.md"');
    res.send(markdown);
  } catch (err) {
    res.status(500).send("Error generating report.");
  }
});

// الاستماع على 127.0.0.1 فقط لحماية لوحة التحكم كما هو متفق عليه
app.listen(PORT, "127.0.0.1", () => {
  console.log(`Dashboard running privately on http://127.0.0.1:${PORT}`);
});