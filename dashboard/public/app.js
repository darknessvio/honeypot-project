let selectedIp = null;
let latestAttackers = [];
let viewStart = sessionStorage.getItem("dashboard-view-start") || "";

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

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
            <span>${escapeHtml(label)}</span>
            <strong>${escapeHtml(count)}</strong>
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

  titleEl.textContent = `Timeline: ${attacker.ip} (${attacker.botOrHuman || "unknown profile"})`;
  hintEl.style.display = "none";

  const items = attacker.timeline || [];
  listEl.innerHTML = items
    .map(
      (step) => `
      <li>
        <strong>[${escapeHtml(step.type)}]</strong> ${escapeHtml(step.detail)}<br>
        <small class="muted">${escapeHtml(step.time)}</small>
      </li>
    `
    )
    .join("");
}

// تحديث الواجهة بالكامل عند وصول بيانات جديدة من /api/stats
function updateDashboard(stats) {
  const attackers = stats.attackers || [];
  const emptyState = document.getElementById("empty-state");
  if (emptyState) emptyState.hidden = !stats.empty;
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
  const sevCounts = stats.severityCounts || { Low: 0, Medium: 0, High: 0, Critical: 0 };
  renderBars("severity-chart", sevCounts);

  // 3. تعبئة جدول المهاجمين
  const tbody = document.getElementById("attackers-tbody");
  tbody.innerHTML = attackers
    .map((a) => {
      const isSelected = a.ip === selectedIp ? "selected" : "";
      return `
        <tr class="${isSelected}" data-ip="${a.ip}">
          <td><strong>${escapeHtml(a.ip)}</strong></td>
          <td>${escapeHtml(a.score)}</td>
          <td><span class="badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
          <td><span class="badge">${escapeHtml(a.botOrHuman)}</span></td>
          <td>${(a.attackTypes || []).map(escapeHtml).join(", ")}</td>
          <td>${(a.mitre || []).map(escapeHtml).join(", ")}</td>
        </tr>
      `;
    })
    .join("");

  // ربط حدث النقر على كل صف لعرض الخط الزمني
  tbody.querySelectorAll("tr").forEach((row) => {
    row.addEventListener("click", () => {
      const clickedIp = row.getAttribute("data-ip");
      selectedIp = selectedIp === clickedIp ? null : clickedIp;
      const found = latestAttackers.find((item) => item.ip === selectedIp);
      renderTimeline(selectedIp ? found : null);
      tbody.querySelectorAll("tr").forEach((item) => {
        item.classList.toggle("selected", item.getAttribute("data-ip") === selectedIp);
      });
    });
  });

  // تحديث الخط الزمني تلقائياً إذا كان هناك مهاجم محدد بالفعل
  if (selectedIp) {
    const activeAttacker = attackers.find((a) => a.ip === selectedIp);
    if (activeAttacker) renderTimeline(activeAttacker);
    else {
      selectedIp = null;
      renderTimeline(null);
    }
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
          <td>${escapeHtml(ev.time)}</td>
          <td>${escapeHtml(ev.source)}</td>
          <td>${escapeHtml(ev.ip)}</td>
          <td>${escapeHtml(ev.type)}</td>
          <td><code>${escapeHtml(detail)}</code></td>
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
    const query = viewStart ? `?since=${encodeURIComponent(viewStart)}` : "";
    const res = await fetch(`/api/stats${query}`);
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
document.getElementById("clear-view").addEventListener("click", () => {
  viewStart = new Date().toISOString();
  sessionStorage.setItem("dashboard-view-start", viewStart);
  selectedIp = null;
  fetchStats();
});