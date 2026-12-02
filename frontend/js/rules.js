(function () {
  const $ = id => document.getElementById(id);
  const dialog = $("rule-dialog"), form = $("rule-form");
  let allRules = [];
  function render() {
    const query = $("rule-search").value.toLowerCase();
    const action = $("rule-filter").value;
    const rules = allRules.filter(rule => (!action || rule.action === action) &&
      [rule.name, rule.description, rule.source_ip, rule.destination_ip, rule.protocol].join(" ").toLowerCase().includes(query));
    $("rule-count").textContent = allRules.length;
    $("rules-body").innerHTML = rules.map(rule => `<tr>
      <td><span class="count-badge">${rule.priority}</span></td>
      <td><span class="rule-name">${Sentinel.escapeHtml(rule.name)}</span><span class="cell-sub">${Sentinel.escapeHtml(rule.description)}</span></td>
      <td><span class="pill ${rule.action.toLowerCase()}">${rule.action}</span></td>
      <td>${Sentinel.escapeHtml(rule.source_ip)}</td><td>${Sentinel.escapeHtml(rule.destination_ip)}</td>
      <td>${Sentinel.escapeHtml(rule.protocol)}<span class="cell-sub">dst ${Sentinel.escapeHtml(rule.destination_port)}</span></td>
      <td>${rule.hit_count}</td><td><input class="toggle" type="checkbox" data-toggle="${rule.id}" ${rule.enabled ? "checked" : ""} aria-label="Toggle ${Sentinel.escapeHtml(rule.name)}"></td>
      <td><div class="rule-actions"><button class="tiny-btn" data-move="up" data-id="${rule.id}" title="Move up">↑</button><button class="tiny-btn" data-move="down" data-id="${rule.id}" title="Move down">↓</button><button class="tiny-btn" data-edit="${rule.id}">Edit</button><button class="tiny-btn" data-delete="${rule.id}">×</button></div></td>
    </tr>`).join("") || '<tr><td colspan="9" class="empty-state">No matching rules found.</td></tr>';
  }
  async function load() {
    try { allRules = await Sentinel.api("/api/rules"); render(); }
    catch (error) { Sentinel.toast(error.message, true); }
  }
  function openRule(rule) {
    form.reset();
    form.elements.id.value = rule ? rule.id : "";
    $("rule-dialog-title").textContent = rule ? "Edit firewall rule" : "Add firewall rule";
    const values = rule || {name:"",description:"",action:"ALLOW",protocol:"ANY",source_ip:"ANY",destination_ip:"ANY",source_port:"ANY",destination_port:"ANY",direction:"BOTH",priority:(allRules.length+1)*10,start_time:"",end_time:"",enabled:true};
    Object.keys(values).forEach(key => { if (form.elements[key]) form.elements[key].type === "checkbox" ? form.elements[key].checked = Boolean(values[key]) : form.elements[key].value = values[key] ?? ""; });
    $("rule-error").textContent = "";
    dialog.showModal();
  }
  $("add-rule").addEventListener("click", () => openRule(null));
  $("close-rule").addEventListener("click", () => dialog.close());
  $("cancel-rule").addEventListener("click", () => dialog.close());
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(form));
    data.enabled = form.elements.enabled.checked ? 1 : 0;
    data.priority = Number(data.priority);
    for (const key of ["start_time","end_time"]) if (!data[key]) data[key] = null;
    const id = data.id; delete data.id;
    try {
      await Sentinel.api(id ? `/api/rules/${id}` : "/api/rules", {method:id ? "PUT" : "POST", body:data});
      dialog.close(); await load(); Sentinel.toast(id ? "Rule updated." : "Rule created.");
    } catch (error) { $("rule-error").textContent = error.message; }
  });
  $("rules-body").addEventListener("click", async event => {
    const button = event.target.closest("button");
    if (!button) return;
    const id = Number(button.dataset.id || button.dataset.edit || button.dataset.delete);
    try {
      if (button.dataset.edit) openRule(allRules.find(rule => rule.id === id));
      if (button.dataset.delete) {
        if (!confirm("Delete this firewall rule?")) return;
        await Sentinel.api(`/api/rules/${id}`, {method:"DELETE"}); await load(); Sentinel.toast("Rule deleted.");
      }
      if (button.dataset.move) {
        await Sentinel.api(`/api/rules/${id}`, {method:"PUT", body:{move:button.dataset.move}}); await load();
      }
    } catch (error) { Sentinel.toast(error.message, true); }
  });
  $("rules-body").addEventListener("change", async event => {
    const id = event.target.dataset.toggle;
    if (!id) return;
    const rule = allRules.find(item => item.id === Number(id));
    try { await Sentinel.api(`/api/rules/${id}`, {method:"PUT", body:{...rule, enabled:event.target.checked ? 1 : 0}}); await load(); }
    catch (error) { Sentinel.toast(error.message, true); }
  });
  $("rule-search").addEventListener("input", render);
  $("rule-filter").addEventListener("change", render);
  $("import-rules").addEventListener("click", () => $("rules-file").click());
  $("rules-file").addEventListener("change", async event => {
    const file = event.target.files[0]; if (!file) return;
    try { const rules = JSON.parse(await file.text()); const result = await Sentinel.api("/api/rules/import", {method:"POST",body:{rules}}); await load(); Sentinel.toast(`${result.imported} rules imported.`); }
    catch (error) { Sentinel.toast(error.message, true); }
    event.target.value = "";
  });
  load();
})();
