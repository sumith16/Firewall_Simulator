(function () {
  const fields = {search:"log-search",decision:"filter-action",protocol:"filter-protocol",risk_level:"filter-risk",ip:"filter-ip",port:"filter-port"};
  let debounce;
  async function loadLogs() {
    const params = new URLSearchParams();
    Object.entries(fields).forEach(([key,id]) => { const value = document.getElementById(id).value.trim(); if (value) params.set(key,value); });
    try {
      const logs = await Sentinel.api("/api/logs?" + params.toString());
      document.getElementById("logs-body").innerHTML = logs.map(row => `<tr><td>${Sentinel.escapeHtml(Sentinel.formatTime(row.created_at))}</td><td>#${row.id}</td>
        <td>${Sentinel.escapeHtml(row.source_ip)}:${row.source_port ?? "—"}</td><td>${Sentinel.escapeHtml(row.destination_ip)}:${row.destination_port ?? "—"}</td>
        <td>${Sentinel.escapeHtml(row.protocol)}</td><td>${Sentinel.escapeHtml(row.direction)}</td><td><span class="pill ${row.decision.toLowerCase()}">${row.decision}</span></td><td><span class="pill ${row.risk_level.toLowerCase()}">${row.risk_level}</span></td>
        <td title="${Sentinel.escapeHtml(row.reason)}">${Sentinel.escapeHtml(row.matched_rule || row.attack_type || row.reason)}</td></tr>`).join("") || '<tr><td colspan="9" class="empty-state">No packet logs match these filters.</td></tr>';
    } catch (error) { Sentinel.toast(error.message, true); }
  }
  async function loadAlerts() {
    try {
      const alerts = await Sentinel.api("/api/alerts");
      document.getElementById("alerts-body").innerHTML = alerts.map(alert => `<tr><td>${Sentinel.escapeHtml(Sentinel.formatTime(alert.created_at))}</td><td><span class="pill ${alert.severity.toLowerCase()}">${Sentinel.escapeHtml(alert.severity)}</span></td><td>${Sentinel.escapeHtml(alert.title)}</td><td>${Sentinel.escapeHtml(alert.source_ip)}</td><td>${Sentinel.escapeHtml(alert.details)}</td></tr>`).join("") || '<tr><td colspan="5" class="empty-state">No IDS alerts generated.</td></tr>';
    } catch (error) { Sentinel.toast(error.message, true); }
  }
  Object.values(fields).forEach(id => document.getElementById(id).addEventListener("input", () => { clearTimeout(debounce); debounce = setTimeout(loadLogs, 250); }));
  document.getElementById("clear-logs").addEventListener("click", async () => {
    if (!confirm("Permanently clear all packet logs and security alerts?")) return;
    try { await Sentinel.api("/api/logs",{method:"DELETE"}); await Promise.all([loadLogs(),loadAlerts()]); Sentinel.toast("Logs and alerts cleared."); }
    catch (error) { Sentinel.toast(error.message,true); }
  });
  document.querySelectorAll("#filter-action,#filter-protocol,#filter-risk").forEach(element => element.addEventListener("change",loadLogs));
  loadLogs(); loadAlerts();
  setInterval(() => { loadLogs(); loadAlerts(); }, 5000);
})();
