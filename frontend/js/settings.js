(function () {
  const form = document.getElementById("settings-form");
  function parseList(text) {
    return text.split(/\r?\n/).map(ip=>ip.trim()).filter(Boolean).map(ip=>({ip,note:"Configured in settings"}));
  }
  async function load() {
    try {
      const data = await Sentinel.api("/api/settings"), settings = data.settings;
      ["firewall_enabled","logging_enabled"].forEach(key => { form.elements[key].checked = settings[key] === "true"; });
      ["default_policy","alert_threshold","port_scan_threshold","ping_flood_threshold","simulation_speed"].forEach(key => { form.elements[key].value = settings[key]; });
      form.elements.blacklist.value = data.blacklist.map(row=>row.ip).join("\n");
      form.elements.whitelist.value = data.whitelist.map(row=>row.ip).join("\n");
    } catch (error) { Sentinel.toast(error.message,true); }
  }
  form.addEventListener("submit",async event=>{
    event.preventDefault();
    const settings = {};
    ["firewall_enabled","logging_enabled"].forEach(key=>settings[key]=form.elements[key].checked);
    ["default_policy","alert_threshold","port_scan_threshold","ping_flood_threshold","simulation_speed"].forEach(key=>settings[key]=form.elements[key].value);
    try {
      await Sentinel.api("/api/settings",{method:"PUT",body:{settings,blacklist:parseList(form.elements.blacklist.value),whitelist:parseList(form.elements.whitelist.value)}});
      Sentinel.toast("Settings saved.");
    } catch (error) { Sentinel.toast(error.message,true); }
  });
  load();
})();
