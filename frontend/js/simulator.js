(function () {
  const form = document.getElementById("packet-form");
  const scenarios = {
    http:{source_ip:"192.168.1.60",destination_ip:"192.168.1.10",protocol:"TCP",direction:"OUTBOUND",source_port:51000,destination_port:80,payload:"Normal HTTP request"},
    https:{source_ip:"203.0.113.10",destination_ip:"192.168.1.10",protocol:"TCP",direction:"INBOUND",source_port:52000,destination_port:443,payload:"HTTPS request"},
    ssh:{source_ip:"45.33.32.156",destination_ip:"192.168.1.50",protocol:"TCP",direction:"INBOUND",source_port:44000,destination_port:22,payload:"Repeated SSH password attempts"},
    scan:{source_ip:"45.33.32.156",destination_ip:"192.168.1.10",protocol:"TCP",direction:"INBOUND",source_port:41000,destination_port:20,payload:"Port scan probe"},
    sql:{source_ip:"198.51.100.44",destination_ip:"192.168.1.20",protocol:"TCP",direction:"INBOUND",source_port:43000,destination_port:3306,payload:"SELECT * FROM accounts"},
    ping:{source_ip:"45.33.32.156",destination_ip:"192.168.1.10",protocol:"ICMP",direction:"INBOUND",source_port:"",destination_port:"",packet_size:1200,payload:"ICMP echo request flood"},
    dns:{source_ip:"192.168.1.50",destination_ip:"8.8.8.8",protocol:"UDP",direction:"OUTBOUND",source_port:53000,destination_port:53,payload:"DNS query"},
    db:{source_ip:"198.51.100.44",destination_ip:"192.168.1.20",protocol:"TCP",direction:"INBOUND",source_port:43001,destination_port:3306,payload:"Unauthorized database login"},
    student:{source_ip:"192.168.1.60",destination_ip:"198.51.100.20",protocol:"TCP",direction:"OUTBOUND",source_port:52000,destination_port:443,payload:"Student PC request to unapproved destination"},
    file:{source_ip:"45.33.32.156",destination_ip:"192.168.1.30",protocol:"TCP",direction:"INBOUND",source_port:45000,destination_port:445,payload:"External SMB access"}
  };
  function setValues(values) {
    Object.keys(values).forEach(key => { if (form.elements[key]) form.elements[key].value = values[key]; });
  }
  document.getElementById("scenario").addEventListener("change", event => { if (scenarios[event.target.value]) setValues(scenarios[event.target.value]); });
  function showResult(data) {
    const packet = data.packet;
    document.getElementById("packet-result").innerHTML = `<div class="result-summary ${data.decision.toLowerCase()}"><h2><span>${data.decision === "ALLOWED" ? "✓" : "⊘"}</span>${data.decision}</h2><p>${Sentinel.escapeHtml(data.reason)}</p></div>
      <div class="result-details"><div class="result-detail"><small>Matched rule</small><strong>${Sentinel.escapeHtml(data.matched_rule?.name || "Default policy")}</strong></div><div class="result-detail"><small>Priority</small><strong>${data.rule_priority ?? "—"}</strong></div>
      <div class="result-detail"><small>Risk level</small><strong><span class="pill ${data.risk_level.toLowerCase()}">${data.risk_level}</span></strong></div><div class="result-detail"><small>Attack type</small><strong>${Sentinel.escapeHtml(data.attack_type || "None detected")}</strong></div>
      <div class="result-detail span-2"><small>Packet</small><strong>${Sentinel.escapeHtml(packet.source_ip)}:${packet.source_port ?? "—"} → ${Sentinel.escapeHtml(packet.destination_ip)}:${packet.destination_port ?? "—"} / ${packet.protocol}</strong></div>
      ${data.alert ? `<div class="result-detail span-2"><small>Security alert</small><strong class="orange-text">${Sentinel.escapeHtml(data.alert.title)} · ${Sentinel.escapeHtml(data.alert.severity)}</strong></div>` : ""}</div>`;
  }
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(form));
    ["source_port","destination_port"].forEach(key => { if (data[key] === "") data[key] = null; else data[key] = Number(data[key]); });
    data.packet_size = Number(data.packet_size);
    const scenario = document.getElementById("scenario").value;
    const repeats = scenario === "scan" ? 6 : scenario === "ping" ? 9 : 1;
    try {
      let result;
      for (let i=0;i<repeats;i++) {
        const packet = {...data};
        if (scenario === "scan") packet.destination_port = [21,22,23,80,443,8080][i];
        result = await Sentinel.api("/api/packet/check", {method:"POST",body:packet});
      }
      showResult(result);
      if (repeats > 1) Sentinel.toast(`${repeats} packets sent to demonstrate ${scenario === "scan" ? "port scanning" : "ICMP flood"} detection.`);
    } catch (error) { Sentinel.toast(error.message, true); }
  });
  let timer = null;
  const state = document.getElementById("traffic-state");
  function addFeed(data) {
    const feed = document.getElementById("traffic-feed");
    const row = document.createElement("div");
    row.className = "feed-item";
    row.innerHTML = `<b class=" ${data.decision === "ALLOWED" ? "green-text" : "red-text"}">${Sentinel.escapeHtml(data.decision)}</b>${Sentinel.escapeHtml(data.packet.protocol)} · ${Sentinel.escapeHtml(data.packet.source_ip)} → ${Sentinel.escapeHtml(data.packet.destination_ip)}${data.attack_type ? ` · ${Sentinel.escapeHtml(data.attack_type)}` : ""}`;
    feed.prepend(row);
    while (feed.children.length > 12) feed.lastElementChild.remove();
  }
  async function tick() {
    try { const result = await Sentinel.api("/api/traffic/generate", {method:"POST",body:{mode:document.getElementById("traffic-mode").value}}); addFeed(result); }
    catch (error) { Sentinel.toast(error.message, true); stop(); }
  }
  function stop() {
    clearInterval(timer); timer = null; state.textContent = "STOPPED";
    document.getElementById("traffic-start").disabled = false; document.getElementById("traffic-stop").disabled = true;
    Sentinel.api("/api/traffic/stop", {method:"POST"}).catch(() => {});
  }
  document.getElementById("traffic-start").addEventListener("click", async () => {
    try {
      await Sentinel.api("/api/traffic/start", {method:"POST"});
      document.getElementById("traffic-start").disabled = true; document.getElementById("traffic-stop").disabled = false;
      state.textContent = "RUNNING";
      const speed = document.getElementById("traffic-speed").value;
      const delay = speed === "LOW" ? 1800 : speed === "HIGH" ? 350 : speed === "ATTACK" ? 180 : 850;
      await tick(); timer = setInterval(tick, delay);
    } catch (error) { Sentinel.toast(error.message, true); }
  });
  document.getElementById("traffic-stop").addEventListener("click", stop);
})();
