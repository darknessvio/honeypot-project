const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = 3000;

const EVENTS_FILE = path.join(__dirname, "..", "data", "events.jsonl");
const DEMO_EVENTS_FILE = path.join(__dirname, "..", "data", "sample-events.jsonl");
const ANALYZE_MODULE = path.join(__dirname, "..", "analyze", "analyze.js");

function countJsonlLines(filePath) {
  if (!fs.existsSync(filePath)) return 0;
  const content = fs.readFileSync(filePath, "utf8");
  if (!content.trim()) return 0;
  const newlineCount = (content.match(/\n/g) || []).length;
  return content.endsWith("\n") ? newlineCount : newlineCount + 1;
}

function emptyStats() {
  return {
    empty: true,
    generatedAt: new Date().toISOString(),
    totalEvents: 0,
    skippedEvents: 0,
    services: { web: 0, ssh: 0 },
    uniqueIps: 0,
    benignVisitors: 0,
    firstEvent: null,
    lastEvent: null,
    attackTypes: {},
    severityCounts: { Critical: 0, High: 0, Medium: 0, Low: 0 },
    botCounts: { bot: 0, human: 0, uncertain: 0 },
    attackers: [],
    recentEvents: [],
  };
}

function getStatsSince(filePath, since) {
  const engine = require(ANALYZE_MODULE);
  if (typeof engine.analyzeEvents !== "function") throw new Error("Analysis engine cannot filter events.");
  const events = [];
  for (const line of fs.readFileSync(filePath, "utf8").split("\n")) {
    if (!line.trim()) continue;
    try {
      const event = JSON.parse(line);
      if (Date.parse(event.time) > since) events.push(event);
    } catch {
      continue;
    }
  }
  const stats = engine.analyzeEvents(events);
  stats.empty = stats.totalEvents === 0;
  return stats;
}

// دالة لجلب الإحصائيات (من محرك Team 2 إن وجد، أو من الملف التجريبي)
function getCurrentStats(since = null) {
  const useDemo = process.env.DEMO_SAMPLE === "1";
  const filePath = useDemo ? DEMO_EVENTS_FILE : EVENTS_FILE;
  const lineCount = countJsonlLines(filePath);
  if (lineCount === 0) return emptyStats();
  if (!fs.existsSync(ANALYZE_MODULE)) return emptyStats();
  const engine = require(ANALYZE_MODULE);
  if (typeof engine.analyze !== "function") return emptyStats();
  if (since !== null) return getStatsSince(filePath, since);
  const stats = engine.analyze(filePath);
  stats.empty = false;
  stats.totalEvents = lineCount;
  return stats;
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
    const since = req.query.since;
    if (since !== undefined && (typeof since !== "string" || Number.isNaN(Date.parse(since)))) {
      return res.status(400).json({ error: "Invalid view start time" });
    }
    const stats = getCurrentStats(since === undefined ? null : Date.parse(since));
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
if (require.main === module) {
  app.listen(PORT, "127.0.0.1", () => {
    console.log(`Dashboard running privately on http://127.0.0.1:${PORT}`);
  });
}

module.exports = { app, getCurrentStats, getStatsSince };