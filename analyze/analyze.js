// C3 - Analysis engine (Team 2, Person 4)
// Contract: see shared/contract.md. Exports analyze(path) and buildReport(stats).
// TODO: read the JSONL file, group by IP, detect: SQL Injection, XSS, Path Traversal,
//       Sensitive File Probing, Scanning, Brute Force, SSH Command Execution.
// TODO: severity (Low/Medium/High/Critical), bot vs human, timeline, MITRE mapping, Markdown report.
const fs = require('fs');
const path = require('path');

function analyze(filePath) {
  // STUB: returns the sample so the dashboard can be built before the real engine exists.
  return JSON.parse(fs.readFileSync(path.join(__dirname, '../shared/sample-stats.json'), 'utf8'));
}

function buildReport(stats) {
  return `# Threat Report\n\nTotal events: ${stats.totalEvents}\n\n(TODO: full report)\n`;
}

module.exports = { analyze, buildReport };

if (require.main === module) {
  const stats = analyze(process.argv[2] || 'data/events.jsonl');
  console.log(JSON.stringify(stats, null, 2));
}
