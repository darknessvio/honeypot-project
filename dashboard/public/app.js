let selectedIp = null;
let latestAttackers = [];

// رسم أشرطة النسب (للأنواع ومستويات الخطورة)
function renderBars(containerId, dataMap) {
  const container = document.getElementById(containerId);
  const entries = Object.entries(dataMap || {});
  if (entries.length === 0) {
    container.innerHTML = `<p class="muted">No data recorded yet.</p>`;
    return;
  }

  const maxVal = Math.max(...entries.map(([, count]) => count), 1);
  container.innerHTML = entries
    .map(([label, count]) => {
      const pct = Math.round((count / maxVal) * 100);
      return `
        <div class="bar-row">
          <div class="bar-meta">
            <span>${label}</span>
            <strong>${count}</strong>
          </div>
          <div class="bar-track">
            <div class="bar-fill" style="width: ${pct}%"></div>
          </div>
        </div>
      `;
    })
    .join("");
}

// عرض الخط الزمني للمهاجم المختار
function renderTimeline(attacker) {
  const titleEl = document.getElementById("timeline-title");
  const hintEl = document.getElementById("timeline-hint");
  const listEl = document.getElementById("timeline-list");

  if (!attacker) {
    titleEl.textContent = "Attacker Timeline";
    hintEl.style.display = "block";
    listEl.innerHTML = "";
    return;
  }

  titleEl.textContent = `Timeline: ${attacker.ip} (${attacker.botOrHuman})`;
  hintEl.style.display = "none";

  const items = attacker.timeline || [];
  listEl.innerHTML = items
    .map(
      (step) => `
      <li>
        <strong>[${step.type}]</strong> ${step.detail}<br>
        <small class="muted">${step.time}</small>
      </li>
    `
    )
    .join("");
}

// تحديث الواجهة بالكامل عند وصول بيانات جديدة من /api/stats
function updateDashboard(stats) {
  const attackers = stats.attackers || [];
  latestAttackers = attackers;

  document.getElementById("total-events").textContent = stats.totalEvents || 0;
  document.getElementById("total-attackers").textContent = attackers.length;

  const highCount = attackers.filter(
    (a) => a.severity === "High" || a.severity === "Critical"
  ).length;
  document.getElementById("high-threats").textContent = highCount;

  // 1. رسم مخطط أنواع الهجمات
  renderBars("attack-types-chart", stats.attackTypes || {});

  // 2. حساب ورسم مخطط مستويات الخطورة
  const sevCounts = { Low: 0, Medium: 0, High: 0, Critical: 0 };
  attackers.forEach((a) => {
    if (sevCounts[a.severity] !== undefined) sevCounts[a.severity]++;
  });
  renderBars("severity-chart", sevCounts);

  // 3. تعبئة جدول المهاجمين
  const tbody = document.getElementById("attackers-tbody");
  tbody.innerHTML = attackers
    .map((a) => {
      const isSelected = a.ip === selectedIp ? "selected" : "";
      return `
        <tr class="${isSelected}" data-ip="${a.ip}">
          <td><strong>${a.ip}</strong></td>
          <td>${a.score}</td>
          <td><span class="badge sev-${a.severity}">${a.severity}</span></td>
          <td><span class="badge">${a.botOrHuman}</span></td>
          <td>${(a.attackTypes || []).join(", ")}</td>
          <td>${(a.mitre || []).join(", ")}</td>
        </tr>
      `;
    })
    .join("");

  // ربط حدث النقر على كل صف لعرض الخط الزمني
  tbody.querySelectorAll("tr").forEach((row) => {
    row.addEventListener("click", () => {
      selectedIp = row.getAttribute("data-ip");
      const found = latestAttackers.find((item) => item.ip === selectedIp);
      renderTimeline(found);
      updateDashboard(stats);
    });
  });

  // تحديث الخط الزمني تلقائياً إذا كان هناك مهاجم محدد بالفعل
  if (selectedIp) {
    const activeAttacker = attackers.find((a) => a.ip === selectedIp);
    if (activeAttacker) renderTimeline(activeAttacker);
  }

  // 4. تعبئة جدول آخر الأحداث الخام
  const recentTbody = document.getElementById("recent-events-tbody");
  const recent = (stats.recentEvents || []).slice(0, 20);
  recentTbody.innerHTML = recent
    .map((ev) => {
      const detail = ev.data
        ? ev.data.path || ev.data.command || JSON.stringify(ev.data)
        : "";
      return `
        <tr>
          <td>${ev.time || ""}</td>
          <td>${ev.source || ""}</td>
          <td>${ev.ip || ""}</td>
          <td>${ev.type || ""}</td>
          <td><code>${detail}</code></td>
        </tr>
      `;
    })
    .join("");

  document.getElementById("last-updated").textContent =
    "Updated: " + new Date().toLocaleTimeString();
}

// جلب البيانات من الباك إند
async function fetchStats() {
  try {
    const res = await fetch("/api/stats");
    if (!res.ok) return;
    const data = await res.json();
    updateDashboard(data);
  } catch (err) {
    document.getElementById("last-updated").textContent = "Offline";
  }
}

// تشغيل التحديث فوراً ثم كل 3 ثوانٍ
fetchStats();
setInterval(fetchStats, 3000);