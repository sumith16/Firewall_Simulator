(async function () {
  const $ = id => document.getElementById(id);
  const esc = Sentinel.escapeHtml;
  async function load() {
    try {
      const data = await Sentinel.api("/api/dashboard-stats");
      [["stat-total",data.total_packets],["stat-allowed",data.allowed],["stat-blocked",data.blocked],["stat-attacks",data.detected_attacks],["stat-rules",data.active_rules],["stat-ips",data.blocked_ips]].forEach(([id,value]) => { if ($(id)) $(id).textContent = Number(value).toLocaleString(); });
      $("alert-count").textContent = data.alerts.length + " recent";
      $("fw-status").className = data.firewall_status === "ACTIVE" ? "green-text" : "red-text";
      if (window.SentinelCharts) SentinelCharts.refresh(data);
      $("recent-alerts").innerHTML = data.alerts.length ? data.alerts.map(alert => `<div class="alert-row"><span class="alert-severity">${esc(alert.severity)}</span><div><strong>${esc(alert.title)}</strong><p>${esc(alert.details)}</p></div><span class="alert-time">${esc(Sentinel.formatTime(alert.created_at))}</span></div>`).join("") : '<div class="empty-state">No alerts recorded. Submit a packet scenario to exercise IDS detection.</div>';
    } catch (error) { Sentinel.toast(error.message, true); }
  }
  await load();
  setInterval(load, 5000);
})();
