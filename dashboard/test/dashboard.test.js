"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { getStatsSince } = require("../dashboard");

test("dashboard clear-view filtering keeps stored events unchanged", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "honeypot-dashboard-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const file = path.join(directory, "events.jsonl");
  const events = [
    { time: "2026-01-01T00:00:00.000Z", source: "web", ip: "192.0.2.50", type: "honeytoken", data: {} },
    { time: "2026-01-01T00:00:02.000Z", source: "web", ip: "192.0.2.51", type: "http_request", data: { method: "GET", path: "/download", query: "path=..%2Fetc%2Fpasswd" } },
  ];
  fs.writeFileSync(file, `${events.map(event => JSON.stringify(event)).join("\n")}\n`);
  const before = fs.readFileSync(file, "utf8");

  const stats = getStatsSince(file, Date.parse("2026-01-01T00:00:01.000Z"));

  assert.equal(stats.totalEvents, 1);
  assert.equal(stats.attackers.length, 1);
  assert.ok(stats.attackers[0].attackTypes.includes("Path Traversal"));
  assert.equal(stats.attackTypes["Honeytoken Triggered"], 0);
  assert.equal(fs.readFileSync(file, "utf8"), before);
});
