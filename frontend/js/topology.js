(function () {
  const svg = document.getElementById("network-map");
  const packetLayer = document.getElementById("packet-layer");
  const stage = document.getElementById("map-stage");
  const stateText = document.getElementById("topology-status");
  const pauseButton = document.getElementById("topology-pause");
  const startButton = document.getElementById("topology-start");
  const api = window.Sentinel.api;
  const escapeHtml = window.Sentinel.escapeHtml;
  const positions = {
    internet: [82, 300], attacker: [82, 300], externalOffice: [82, 300], publicDns: [82, 300],
    "isp-router": [260, 300], firewall: [495, 300], "dmz-switch": [798, 132],
    "web-server": [937, 132], "reverse-proxy": [1065, 132], "mail-server": [937, 204],
    "core-switch": [770, 487], "database-server": [937, 454], "file-server": [1082, 454],
    "admin-pc": [937, 548], "student-pc-1": [1082, 548], "student-pc-2": [937, 625], printer: [1082, 625]
  };
  const connectionRoutes = {
    "internet:isp-router": [[136,300],[205,300]],
    "isp-router:firewall": [[315,300],[424,300]],
    "firewall:dmz-switch": [[566,267],[692,132],[748,132]],
    "dmz-switch:web-server": [[848,132],[883,132]],
    "dmz-switch:mail-server": [[798,162],[798,204],[884,204]],
    "dmz-switch:reverse-proxy": [[848,132],[965,132]],
    "firewall:core-switch": [[566,333],[692,487],[718,487]],
    "core-switch:database-server": [[822,487],[883,454]],
    "core-switch:file-server": [[822,487],[1028,454]],
    "core-switch:admin-pc": [[822,487],[883,548]],
    "core-switch:student-pc-1": [[822,487],[1028,548]],
    "core-switch:student-pc-2": [[822,487],[883,625]],
    "core-switch:printer": [[822,487],[1028,625]]
  };
  const packetScenarios = [
    {source_id:"student-pc-1",destination_id:"web-server",source_ip:"192.168.1.60",destination_ip:"192.168.1.10",protocol:"TCP",source_port:52014,destination_port:80,direction:"OUTBOUND",payload:"HTTP request · topology demonstration"},
    {source_id:"attacker",destination_id:"database-server",source_ip:"45.33.32.156",destination_ip:"192.168.1.20",protocol:"TCP",source_port:48122,destination_port:3306,direction:"INBOUND",payload:"External database access attempt"},
    {source_id:"attacker",destination_id:"web-server",source_ip:"45.33.32.156",destination_ip:"192.168.1.10",protocol:"TCP",source_port:49202,destination_port:22,direction:"INBOUND",payload:"SSH brute-force attempt"},
    {source_id:"admin-pc",destination_id:"publicDns",source_ip:"192.168.1.50",destination_ip:"8.8.8.8",protocol:"UDP",source_port:53000,destination_port:53,direction:"OUTBOUND",payload:"DNS resolution request"},
    {source_id:"attacker",destination_id:"file-server",source_ip:"45.33.32.156",destination_ip:"192.168.1.30",protocol:"TCP",source_port:51024,destination_port:445,direction:"INBOUND",payload:"External SMB access attempt"},
    {source_id:"student-pc-2",destination_id:"internet",source_ip:"192.168.1.61",destination_ip:"8.8.8.8",protocol:"ICMP",source_port:null,destination_port:null,direction:"OUTBOUND",payload:"ICMP echo request · ping protection demo"},
    {source_id:"externalOffice",destination_id:"reverse-proxy",source_ip:"203.0.113.10",destination_ip:"192.168.1.18",protocol:"TCP",source_port:52110,destination_port:443,direction:"INBOUND",payload:"Trusted office HTTPS connection"},
    {source_id:"student-pc-1",destination_id:"mail-server",source_ip:"192.168.1.60",destination_ip:"192.168.1.15",protocol:"TCP",source_port:52018,destination_port:587,direction:"OUTBOUND",payload:"Mail submission"}
  ];
  const attackScenarios = [
    ...[21,22,23,80,443,3306,445,3389].map((port, index) => ({
      source_id:"attacker",destination_id:"database-server",source_ip:"45.33.32.156",destination_ip:"192.168.1.20",
      protocol:"TCP",source_port:40000 + index,destination_port:port,direction:"INBOUND",payload:`Port-scan probe · TCP ${port}`
    })),
    {source_id:"attacker",destination_id:"web-server",source_ip:"45.33.32.156",destination_ip:"192.168.1.10",protocol:"TCP",source_port:40100,destination_port:22,direction:"INBOUND",payload:"SSH brute-force authentication attempt"},
    {source_id:"attacker",destination_id:"database-server",source_ip:"45.33.32.156",destination_ip:"192.168.1.20",protocol:"TCP",source_port:40101,destination_port:3306,direction:"INBOUND",payload:"SQL injection string: ' OR '1'='1"},
    {source_id:"attacker",destination_id:"firewall",source_ip:"45.33.32.156",destination_ip:"192.168.1.1",protocol:"ICMP",source_port:null,destination_port:null,direction:"INBOUND",payload:"ICMP ping flood probe"}
  ];
  const intervals = {LOW:3300, MEDIUM:2100, HIGH:1050, ATTACK:560};
  let devices = [];
  let feed = [];
  let selectedFilter = "ALL";
  let intensity = "MEDIUM";
  let running = false;
  let paused = false;
  let attackToggle = false;
  let nextPacket = 0;
  let timer = null;
  let refreshTimer = null;
  let deviceRefreshTimer = null;
  let activeMotions = new Set();
  let recentEvents = [];
  let tooltip;

  function deviceById(id) { return devices.find(device => device.id === id); }
  function addTooltip() {
    tooltip = document.createElement("div");
    tooltip.className = "node-tooltip";
    tooltip.hidden = true;
    stage.appendChild(tooltip);
  }
  function setStatus(message, mode) {
    stateText.textContent = message;
    const light = document.getElementById("simulation-light");
    light.className = "state-light" + (mode ? " " + mode : "");
  }
  function svgNode(name, attrs) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", name);
    Object.keys(attrs).forEach(key => node.setAttribute(key, attrs[key]));
    return node;
  }
  function formatTime(value) {
    if (!value) return "NOW";
    const parsed = new Date(String(value).replace(" ", "T") + (String(value).endsWith("Z") ? "" : "Z"));
    return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"});
  }
  function statusClass(device) {
    const value = (device.security_status || "").toLowerCase();
    return value === "blocked" || value === "suspicious" ? "warn" : "";
  }
  function renderDeviceList() {
    const container = document.getElementById("device-list");
    const search = document.getElementById("device-search").value.trim().toLowerCase();
    const visible = devices.filter(device => !search || [device.name, device.ip, device.zone].join(" ").toLowerCase().includes(search));
    container.innerHTML = visible.map(device => `
      <button class="device-row${device.selected ? " selected" : ""}" type="button" data-device-select="${escapeHtml(device.id)}">
        <span class="device-row-icon">${escapeHtml(device.icon || "◇")}</span>
        <span class="device-row-copy"><b>${escapeHtml(device.name)}</b><small>${escapeHtml(device.ip || device.zone)}</small></span>
        <i class="device-row-status ${statusClass(device)}"></i>
      </button>`).join("") || '<p class="feed-empty">No matching devices.</p>';
    document.getElementById("device-count").textContent = String(devices.length).padStart(2, "0");
    document.getElementById("zone-internet").textContent = devices.filter(item => item.zone === "Internet").length;
    document.getElementById("zone-dmz").textContent = devices.filter(item => item.zone === "DMZ").length;
    document.getElementById("zone-lan").textContent = devices.filter(item => item.zone === "LAN").length;
  }
  function renderInspector(device) {
    const inspector = document.getElementById("device-inspector");
    if (!device) {
      inspector.innerHTML = '<div class="inspector-empty"><span class="inspector-symbol">⌖</span><div><span class="section-kicker">DEVICE INSPECTOR</span><h3>Select a device to inspect telemetry</h3><p>MAC address, services, connection counters and the latest five packets will appear here.</p></div></div>';
      return;
    }
    const status = (device.security_status || "Safe").toLowerCase();
    const packets = (device.recent_traffic || []).slice(0, 5);
    const services = Array.isArray(device.services) ? device.services.join(", ") : (device.services || "No advertised services");
    inspector.innerHTML = `
      <div class="inspector-content">
        <div class="inspector-device"><span class="inspector-device-icon">${escapeHtml(device.icon || "◇")}</span><div><span class="section-kicker">${escapeHtml(device.zone || "Network")} DEVICE</span><h3>${escapeHtml(device.name)}</h3><p>${escapeHtml(device.ip || "Address not assigned")} · ${escapeHtml(device.mac || "MAC unavailable")}</p></div></div>
        <div class="inspector-value"><small>STATUS / SECURITY</small><strong>${escapeHtml(device.status || "Online")} · ${escapeHtml(device.security_status || "Safe")}</strong><p><span class="security-tag ${escapeHtml(status)}">${escapeHtml(status.toUpperCase())}</span></p></div>
        <div class="inspector-value"><small>SERVICES / CONNECTIONS</small><strong>${escapeHtml(services)}</strong><p>${Number(device.allowed_connections || 0)} allowed · ${Number(device.blocked_connections || 0)} blocked</p></div>
        <div class="inspector-value"><small>LAST 5 PACKETS</small><div class="inspector-packets">${packets.length ? packets.map(packet => `<div class="inspector-packet"><span>${escapeHtml(packet.protocol || "—")} : ${escapeHtml(packet.destination_port || "—")} · ${escapeHtml(packet.direction || "traffic")}</span><b class="${String(packet.decision).toLowerCase()}">${escapeHtml(packet.decision || "—")}</b></div>`).join("") : '<span class="feed-empty">No packet history yet.</span>'}</div><p>${escapeHtml(device.last_alert || "No recent security alert")}</p></div>
      </div>`;
  }
  function selectDevice(id) {
    const device = deviceById(id);
    if (!device) return;
    devices.forEach(item => { item.selected = item.id === id; });
    document.querySelectorAll(".node").forEach(node => node.classList.toggle("selected", node.dataset.device === id));
    renderDeviceList();
    renderInspector(device);
  }
  function showTooltip(node, event) {
    const device = deviceById(node.dataset.device);
    if (!device) return;
    const rect = stage.getBoundingClientRect();
    tooltip.innerHTML = `<b>${escapeHtml(device.name)}</b><span>${escapeHtml(device.ip || device.zone)} · ${escapeHtml(device.zone)}</span><small>${escapeHtml(device.status || "Online")} / ${escapeHtml(device.security_status || "Safe")}</small>`;
    tooltip.hidden = false;
    const x = event.clientX - rect.left + 12;
    const y = event.clientY - rect.top + 10;
    tooltip.style.left = Math.min(x, Math.max(8, rect.width - 190)) + "px";
    tooltip.style.top = Math.min(y, Math.max(8, rect.height - 65)) + "px";
  }
  function nodeFor(id) { return svg.querySelector(`[data-device="${CSS.escape(id)}"]`); }
  function routePoints(sourceId, destinationId) {
    const source = positions[sourceId] || positions.internet;
    const destination = positions[destinationId] || positions.internet;
    const isExternal = id => ["internet", "attacker", "externalOffice", "publicDns"].includes(id);
    const isDmz = id => ["web-server", "reverse-proxy", "mail-server", "dmz-switch"].includes(id);
    if (sourceId === "firewall" || destinationId === "firewall") return [source, destination];
    if (isExternal(sourceId)) {
      if (isExternal(destinationId)) return [source, [260,300], [495,300], destination];
      if (isDmz(destinationId)) return [source, [260,300], [495,300], [692,132], positions["dmz-switch"], destination];
      return [source, [260,300], [495,300], [692,487], positions["core-switch"], destination];
    }
    if (isExternal(destinationId)) return [source, positions["core-switch"], [692,487], [495,300], [260,300], destination];
    if (isDmz(destinationId)) return [source, positions["core-switch"], [692,487], [495,300], [692,132], positions["dmz-switch"], destination];
    if (isDmz(sourceId)) return [source, positions["dmz-switch"], [692,132], [495,300], [692,487], positions["core-switch"], destination];
    return [source, positions["core-switch"], destination];
  }
  function firewallPointIndex(points) {
    const index = points.findIndex(point => point[0] === 495 && point[1] === 300);
    return index < 0 ? Math.max(1, Math.floor(points.length / 2)) : index;
  }
  function makePath(points) {
    return "M" + points.map(point => point[0] + " " + point[1]).join(" L");
  }
  function renderConnections(connections) {
    const layer = document.getElementById("connection-layer");
    const hidden = layer.classList.contains("links-hidden");
    layer.replaceChildren();
    (connections || []).forEach(connection => {
      const points = connectionRoutes[`${connection.source}:${connection.target}`];
      if (!points) return;
      const linkClass = connection.type === "untrusted" || connection.type === "wan"
        ? "internet-link"
        : connection.type === "dmz" && connection.source === "firewall" ? "trunk-link" : `${connection.type || "lan"}-link`;
      const path = svgNode("path", {class:`connection ${linkClass}`, d:makePath(points)});
      layer.appendChild(path);
    });
    layer.classList.toggle("links-hidden", hidden);
    layer.setAttribute("aria-label", `${(connections || []).length} network connections`);
  }
  function waitUntilResumed() {
    return new Promise(resolve => {
      const check = () => paused && running ? window.setTimeout(check, 90) : resolve();
      check();
    });
  }
  function animatePath(path, circle, trail, label, startLength, endLength, duration) {
    return new Promise(resolve => {
      const length = path.getTotalLength();
      const first = Math.max(0, Math.min(length, startLength));
      const last = Math.max(first, Math.min(length, endLength));
      const distance = last - first;
      let elapsed = 0;
      let previous = null;
      const tick = timestamp => {
        if (paused && running) {
          previous = timestamp;
          requestAnimationFrame(tick);
          return;
        }
        if (!running) { resolve(); return; }
        if (previous !== null) elapsed += timestamp - previous;
        previous = timestamp;
        const progress = Math.min(1, elapsed / duration);
        const current = first + distance * (1 - Math.pow(1 - progress, 2));
        const point = path.getPointAtLength(current);
        circle.setAttribute("cx", point.x);
        circle.setAttribute("cy", point.y);
        label.setAttribute("x", point.x + 8);
        label.setAttribute("y", point.y - 8);
        trail.setAttribute("d", path.getAttribute("d"));
        trail.setAttribute("stroke-dasharray", `${Math.max(0, current - Math.min(25, current))} ${length + 1}`);
        trail.setAttribute("stroke-dashoffset", String(-Math.max(0, current - 25)));
        if (progress >= 1) resolve();
        else requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
  }
  function showInspection(packet, decision) {
    const card = document.getElementById("inspection-card");
    const fields = document.getElementById("inspection-fields");
    const matchedRule = packet.matched_rule;
    const ruleName = typeof matchedRule === "string" ? matchedRule : (matchedRule && matchedRule.name) || "Default policy";
    const values = [
      ["SOURCE", `${packet.source_ip}:${packet.source_port || "—"}`],
      ["DESTINATION", `${packet.destination_ip}:${packet.destination_port || "—"}`],
      ["PROTOCOL", packet.protocol || "—"],
      ["RULE / DECISION", `${ruleName} · ${decision}`]
    ];
    fields.innerHTML = values.map(([label, value]) => `<div class="inspection-field"><small>${escapeHtml(label)}</small><b>${escapeHtml(value)}</b></div>`).join("");
    card.hidden = false;
    window.clearTimeout(card.hideTimer);
    card.hideTimer = window.setTimeout(() => { card.hidden = true; }, decision === "BLOCKED" ? 1700 : 1200);
  }
  async function renderPacket(result, scenario) {
    if (!running) return;
    const packet = result.packet || scenario;
    const decision = result.decision || "BLOCKED";
    const suspicious = ["MEDIUM", "HIGH", "CRITICAL"].includes(String(result.risk_level || "").toUpperCase()) || Boolean(result.attack_type);
    const tone = decision === "BLOCKED" ? "blocked" : suspicious ? "suspicious" : "allowed";
    const points = routePoints(scenario.source_id, scenario.destination_id);
    const path = svgNode("path", {d:makePath(points), fill:"none", stroke:"transparent", "stroke-width":"1"});
    packetLayer.appendChild(path);
    const trail = svgNode("path", {class:`packet-trail ${tone}`, d:path.getAttribute("d")});
    const circle = svgNode("circle", {class:`packet-particle ${tone}`, r:"5", cx:points[0][0], cy:points[0][1]});
    packetLayer.append(trail, circle);
    const label = svgNode("text", {class:"packet-label", x:points[0][0] + 8, y:points[0][1] - 8});
    label.textContent = `${packet.protocol || scenario.protocol} ${packet.destination_port || scenario.destination_port || ""}`.trim();
    if (document.getElementById("toggle-labels").checked) packetLayer.appendChild(label);

    const totalLength = path.getTotalLength();
    const firewallIndex = firewallPointIndex(points);
    const tempBefore = svgNode("path", {d:makePath(points.slice(0, firewallIndex + 1)), fill:"none", stroke:"transparent"});
    const beforeLength = tempBefore.getTotalLength();
    const firewall = document.querySelector(".firewall-device");
    activeMotions.add(circle);
    await animatePath(path, circle, trail, label, 0, beforeLength, 1150);
    if (!running) {
      circle.remove(); trail.remove(); path.remove(); label.remove(); activeMotions.delete(circle);
      return;
    }
    await waitUntilResumed();
    firewall.classList.add("inspecting");
    if (tone === "blocked" || tone === "suspicious") firewall.classList.add("alert");
    showInspection({...packet, matched_rule:result.matched_rule}, "INSPECTING");
    await new Promise(resolve => window.setTimeout(resolve, 460));
    await waitUntilResumed();
    firewall.classList.remove("inspecting");
    if (tone === "blocked") {
      showInspection({...packet, matched_rule:result.matched_rule}, "BLOCKED");
      circle.setAttribute("r", "7");
      const badge = svgNode("text", {class:"packet-label packet-badge", x:points[firewallIndex][0] + 12, y:points[firewallIndex][1] - 13, fill:"#ff6477"});
      badge.textContent = "BLOCKED";
      packetLayer.appendChild(badge);
      recentEvents.unshift({decision:"BLOCKED",title:"Firewall rejected packet",time:new Date().toISOString(),suspicious:true});
      window.setTimeout(() => { circle.remove(); trail.remove(); path.remove(); label.remove(); badge.remove(); activeMotions.delete(circle); }, 1000);
      return;
    }
    firewall.classList.remove("alert");
    showInspection({...packet, matched_rule:result.matched_rule}, decision);
    await animatePath(path, circle, trail, label, beforeLength, totalLength, 1250);
    const destinationNode = nodeFor(scenario.destination_id);
    if (destinationNode) {
      destinationNode.classList.add("connection-success");
      window.setTimeout(() => destinationNode.classList.remove("connection-success"), 700);
    }
    recentEvents.unshift({decision,title:`${scenario.protocol} connection completed`,time:new Date().toISOString(),suspicious});
    window.setTimeout(() => { circle.remove(); trail.remove(); path.remove(); label.remove(); activeMotions.delete(circle); }, 350);
  }
  function addFeedEntry(result) {
    const packet = result.packet || result;
    const entry = {
      id:packet.id || `live-${Date.now()}-${Math.random()}`,
      source_ip:packet.source_ip,
      destination_ip:packet.destination_ip,
      protocol:packet.protocol,
      source_port:packet.source_port,
      destination_port:packet.destination_port,
      decision:result.decision || packet.decision || "INSPECTING",
      matched_rule:result.matched_rule && (result.matched_rule.name || result.matched_rule) || packet.matched_rule || "Default policy",
      risk_level:result.risk_level || packet.risk_level || "LOW",
      attack_type:result.attack_type || packet.attack_type,
      created_at:packet.created_at || new Date().toISOString(),
      is_demo:false
    };
    feed = [entry, ...feed.filter(item => String(item.id) !== String(entry.id))].slice(0, 30);
    renderFeed();
  }
  function isSuspicious(packet) {
    return ["MEDIUM", "HIGH", "CRITICAL"].includes(String(packet.risk_level || "").toUpperCase()) || Boolean(packet.attack_type);
  }
  function renderFeed() {
    const container = document.getElementById("packet-feed");
    const filtered = feed.filter(packet => {
      if (selectedFilter === "ALL") return true;
      if (selectedFilter === "SUSPICIOUS") return isSuspicious(packet);
      return String(packet.decision).toUpperCase() === selectedFilter;
    });
    document.getElementById("feed-count").textContent = `${filtered.length} events`;
    container.innerHTML = filtered.slice(0, 16).map(packet => {
      const decision = String(packet.decision || "INSPECTING").toUpperCase();
      const className = decision === "BLOCKED" ? "blocked" : isSuspicious(packet) ? "suspicious" : "";
      const actionLabel = isSuspicious(packet) && decision !== "BLOCKED" ? "SUSPICIOUS" : decision;
      return `<article class="feed-item ${className}">
        <div class="feed-item-top"><b class="feed-action">${escapeHtml(actionLabel)}${packet.is_demo ? " · SAMPLE" : ""}</b><time>${escapeHtml(formatTime(packet.created_at))}</time></div>
        <span class="feed-route">${escapeHtml(packet.source_ip || "—")} → ${escapeHtml(packet.destination_ip || "—")}</span>
        <span class="feed-meta">${escapeHtml(packet.protocol || "—")} ${packet.source_port ? `:${escapeHtml(packet.source_port)}` : ""} → ${escapeHtml(packet.destination_port || "—")}</span>
        <span class="feed-rule">${escapeHtml(packet.matched_rule || (packet.is_demo ? "Sample event · illustrative" : "Default policy"))}</span>
      </article>`;
    }).join("") || '<div class="feed-empty">No matching packets. Start a simulation to generate traffic.</div>';
  }
  function renderAlerts(alerts) {
    const list = document.getElementById("alert-feed");
    document.getElementById("alert-count").textContent = String(alerts.length);
    list.innerHTML = alerts.slice(0, 5).map(alert => `<article class="alert-item">
      <strong>${escapeHtml(alert.title || "Security event")}</strong>
      <p>${escapeHtml(alert.details || alert.source_ip || "Firewall event")}</p>
      <small>${escapeHtml(alert.severity || "MEDIUM")} · ${escapeHtml(formatTime(alert.created_at))}${alert.is_demo ? " · SAMPLE" : ""}</small>
    </article>`).join("") || '<div class="alert-empty">No active alerts. Perimeter monitoring is clear.</div>';
  }
  function renderBlockedSources(sources) {
    const list = document.getElementById("blocked-ip-list");
    list.innerHTML = sources.slice(0, 5).map(item => `<div class="blocked-ip-row"><b>${escapeHtml(item.source_ip || item.ip)}</b><span>${Number(item.total || item.count || 0)} drops</span></div>`).join("") || '<div class="feed-empty">No blocked sources recorded.</div>';
  }
  function renderProtocols(protocols) {
    const list = document.getElementById("protocol-bars");
    const entries = ["TCP", "UDP", "ICMP"].map(key => [key, Number(protocols && protocols[key] || 0)]);
    const max = Math.max(1, ...entries.map(item => item[1]));
    list.innerHTML = entries.map(([name, count]) => `<div class="protocol-row"><span>${name}</span><div class="protocol-track"><div class="protocol-fill" style="width:${Math.max(count ? 5 : 0, count / max * 100)}%"></div></div><b>${count}</b></div>`).join("");
  }
  function renderTimeline(events) {
    const list = document.getElementById("event-timeline");
    const merged = [...recentEvents, ...events].slice(0, 5);
    list.innerHTML = merged.map(event => {
      const blocked = String(event.decision || "").toUpperCase() === "BLOCKED";
      const suspicious = event.suspicious || ["HIGH","CRITICAL","MEDIUM"].includes(String(event.severity || "").toUpperCase());
      return `<div class="event-row"><i class="event-mark ${blocked ? "blocked" : suspicious ? "suspicious" : ""}"></i><span>${escapeHtml(event.title || `${event.decision || "Traffic"} packet inspected`)}</span><small>${escapeHtml(formatTime(event.time || event.created_at))}</small></div>`;
    }).join("") || '<div class="feed-empty">Waiting for network events.</div>';
  }
  async function refreshData() {
    try {
      const [statistics, packets, alerts] = await Promise.all([
        api("/api/topology/statistics"), api("/api/topology/live-packets"), api("/api/topology/alerts")
      ]);
      document.getElementById("metric-firewall").textContent = statistics.firewall_status || "ACTIVE";
      document.getElementById("metric-firewall").classList.toggle("inactive", statistics.firewall_status !== "ACTIVE");
      document.getElementById("firewall-svg-status").textContent = `${statistics.firewall_status || "ACTIVE"} · STATEFUL`;
      document.getElementById("metric-rules").textContent = `${statistics.active_rules ?? 0} active rules`;
      document.getElementById("metric-allowed").textContent = Number(statistics.allowed || 0).toLocaleString();
      document.getElementById("metric-blocked").textContent = Number(statistics.blocked || 0).toLocaleString();
      document.getElementById("metric-throughput").textContent = Number(statistics.throughput_mbps || 0).toFixed(2);
      if (statistics.simulation_active && !running) setStatus("Simulation active in another view", "paused");
      renderProtocols(statistics.protocols || {});
      renderBlockedSources(statistics.blocked_sources || []);
      renderTimeline(statistics.timeline || []);
      renderAlerts(alerts || []);
      if (packets && packets.length) {
        const known = new Set(feed.map(item => String(item.id)));
        packets.forEach(packet => { if (!known.has(String(packet.id))) feed.push(packet); });
        feed.sort((a,b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
        feed = feed.slice(0, 30);
        renderFeed();
      } else if (!feed.length) {
        feed = packets || [];
        renderFeed();
      }
    } catch (error) {
      document.getElementById("connection-state").textContent = "API UNAVAILABLE";
      setStatus(`Telemetry unavailable · ${error.message}`, "error");
    }
  }
  async function refreshDevices() {
    try {
      const selectedId = (devices.find(device => device.selected) || {}).id;
      devices = await api("/api/topology/devices");
      renderDeviceList();
      if (selectedId) selectDevice(selectedId);
    } catch (error) {
      Sentinel.toast(`Device telemetry unavailable: ${error.message}`, true);
    }
  }
  function scenarioForTick() {
    const attacksOn = attackToggle || intensity === "ATTACK";
    if (attacksOn && Math.random() < (intensity === "ATTACK" ? .88 : .35)) {
      return {...attackScenarios[nextPacket++ % attackScenarios.length]};
    }
    return {...packetScenarios[nextPacket++ % packetScenarios.length]};
  }
  async function generatePacket() {
    if (!running || paused) return;
    const scenario = scenarioForTick();
    const body = {...scenario};
    delete body.source_id;
    delete body.destination_id;
    try {
      const result = await api("/api/packet/check", {method:"POST", body});
      addFeedEntry(result);
      renderPacket(result, scenario);
      if (result.decision === "BLOCKED" || result.attack_type) {
        recentEvents.unshift({decision:result.decision,title:result.attack_type || "Suspicious packet blocked",time:new Date().toISOString(),suspicious:true});
        recentEvents = recentEvents.slice(0, 5);
        const source = document.querySelector('[data-device="internet"]');
        const target = nodeFor(scenario.destination_id);
        if (scenario.source_id === "attacker" && source) source.classList.add("threat-source");
        if (scenario.source_id === "attacker" && target) target.classList.add("threat-target");
        window.setTimeout(() => {
          if (source) source.classList.remove("threat-source");
          if (target) target.classList.remove("threat-target");
        }, 1000);
      }
      await refreshData();
    } catch (error) {
      setStatus(`Packet simulation stopped · ${error.message}`, "error");
      Sentinel.toast(error.message, true);
      stopSimulation(false);
      return;
    }
    if (running) timer = window.setTimeout(generatePacket, intervals[intensity] || intervals.MEDIUM);
  }
  async function startSimulation() {
    if (running) return;
    intensity = document.getElementById("traffic-intensity").value;
    attackToggle = document.getElementById("toggle-attacks").checked;
    try {
      await api("/api/topology/start", {method:"POST",body:{intensity,attack_simulation:attackToggle}});
      running = true;
      paused = false;
      startButton.disabled = true;
      pauseButton.disabled = false;
      pauseButton.innerHTML = "<span>Ⅱ</span> Pause";
      document.getElementById("connection-state").textContent = "SIMULATION ACTIVE";
      setStatus(intensity === "ATTACK" || attackToggle ? "Attack simulation active" : "Synthetic traffic inspection active");
      generatePacket();
    } catch (error) {
      Sentinel.toast(error.message, true);
      setStatus(`Unable to start · ${error.message}`, "error");
    }
  }
  async function togglePause() {
    if (!running) return;
    if (!paused) {
      paused = true;
      window.clearTimeout(timer);
      try { await api("/api/topology/pause", {method:"POST"}); }
      catch (error) { Sentinel.toast(error.message, true); }
      pauseButton.innerHTML = "<span>▶</span> Resume";
      setStatus("Simulation paused", "paused");
      document.getElementById("connection-state").textContent = "SIMULATION PAUSED";
      return;
    }
    try {
      intensity = document.getElementById("traffic-intensity").value;
      attackToggle = document.getElementById("toggle-attacks").checked;
      await api("/api/topology/start", {method:"POST",body:{intensity,attack_simulation:attackToggle}});
      paused = false;
      pauseButton.innerHTML = "<span>Ⅱ</span> Pause";
      setStatus("Synthetic traffic inspection active");
      document.getElementById("connection-state").textContent = "SIMULATION ACTIVE";
      generatePacket();
    } catch (error) { Sentinel.toast(error.message, true); }
  }
  async function stopSimulation(callApi) {
    running = false;
    paused = false;
    window.clearTimeout(timer);
    activeMotions.clear();
    packetLayer.replaceChildren();
    document.querySelector(".firewall-device").classList.remove("inspecting", "alert");
    startButton.disabled = false;
    pauseButton.disabled = true;
    pauseButton.innerHTML = "<span>Ⅱ</span> Pause";
    document.getElementById("connection-state").textContent = "LOCAL MONITORING";
    setStatus("Ready · demo telemetry loaded");
    if (callApi !== false) {
      try { await api("/api/topology/reset", {method:"POST"}); }
      catch (error) { Sentinel.toast(error.message, true); }
    }
    await refreshData();
    if (callApi !== false) await refreshDevices();
  }
  function bindEvents() {
    startButton.addEventListener("click", startSimulation);
    pauseButton.addEventListener("click", togglePause);
    document.getElementById("topology-reset").addEventListener("click", () => stopSimulation(true));
    document.getElementById("device-search").addEventListener("input", renderDeviceList);
    document.getElementById("device-list").addEventListener("click", event => {
      const row = event.target.closest("[data-device-select]");
      if (row) selectDevice(row.dataset.deviceSelect);
    });
    document.getElementById("packet-filter").addEventListener("change", event => {
      selectedFilter = event.target.value;
      renderFeed();
    });
    document.getElementById("traffic-intensity").addEventListener("change", event => {
      intensity = event.target.value;
      if (intensity === "ATTACK") document.getElementById("toggle-attacks").checked = true;
      if (running && !paused) {
        window.clearTimeout(timer);
        timer = window.setTimeout(generatePacket, 100);
      }
    });
    document.getElementById("toggle-attacks").addEventListener("change", event => {
      attackToggle = event.target.checked;
      if (running && !paused) {
        window.clearTimeout(timer);
        timer = window.setTimeout(generatePacket, 100);
      }
    });
    document.getElementById("toggle-lines").addEventListener("change", event => {
      document.getElementById("connection-layer").classList.toggle("links-hidden", !event.target.checked);
    });
    document.getElementById("toggle-labels").addEventListener("change", event => {
      packetLayer.querySelectorAll(".packet-label:not(.packet-badge)").forEach(label => label.style.display = event.target.checked ? "" : "none");
    });
    document.getElementById("close-inspection").addEventListener("click", () => { document.getElementById("inspection-card").hidden = true; });
    svg.addEventListener("click", event => {
      const node = event.target.closest(".node");
      if (node) selectDevice(node.dataset.device);
    });
    svg.addEventListener("keydown", event => {
      if ((event.key === "Enter" || event.key === " ") && event.target.classList.contains("node")) {
        event.preventDefault();
        selectDevice(event.target.dataset.device);
      }
    });
    svg.addEventListener("pointerover", event => {
      const node = event.target.closest(".node");
      if (node) showTooltip(node, event);
    });
    svg.addEventListener("pointermove", event => {
      const node = event.target.closest(".node");
      if (node && !tooltip.hidden) showTooltip(node, event);
    });
    svg.addEventListener("pointerout", event => {
      if (event.target.closest(".node")) tooltip.hidden = true;
    });
  }
  async function initialize() {
    addTooltip();
    bindEvents();
    try {
      const [loadedDevices, connections] = await Promise.all([
        api("/api/topology/devices"), api("/api/topology/connections")
      ]);
      devices = loadedDevices;
      renderConnections(connections);
      renderDeviceList();
      const initialDevice = deviceById("firewall");
      if (initialDevice) selectDevice("firewall");
    } catch (error) {
      setStatus(`Unable to load devices · ${error.message}`, "error");
      Sentinel.toast(error.message, true);
    }
    await refreshData();
    refreshTimer = window.setInterval(refreshData, 4000);
    deviceRefreshTimer = window.setInterval(refreshDevices, 8000);
    window.addEventListener("beforeunload", () => {
      window.clearInterval(refreshTimer);
      window.clearInterval(deviceRefreshTimer);
      window.clearTimeout(timer);
    });
  }
  initialize();
})();
