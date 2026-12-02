window.Sentinel = (() => {
  let toastTimer;
  async function api(url, options = {}) {
    const config = {...options, headers:{...(options.headers || {})}};
    if (config.body && typeof config.body !== "string") {
      config.headers["Content-Type"] = "application/json";
      config.body = JSON.stringify(config.body);
    }
    const response = await fetch(url, config);
    let result;
    try { result = await response.json(); } catch (_) { throw new Error("The server returned an invalid response."); }
    if (response.status === 401) {
      location.href = "/login.html";
      throw new Error("Your session has expired.");
    }
    if (!response.ok || result.status === "error") throw new Error(result.message || "Request failed.");
    return result.data;
  }
  function toast(message, error = false) {
    const element = document.getElementById("toast");
    if (!element) return;
    element.textContent = message;
    element.className = "toast visible" + (error ? " error" : "");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => element.classList.remove("visible"), 3000);
  }
  function formatTime(value) {
    if (!value) return "—";
    return new Date(value.replace(" ", "T") + (value.endsWith("Z") ? "" : "Z")).toLocaleString();
  }
  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  }
  document.addEventListener("DOMContentLoaded", () => {
    const logout = document.getElementById("logout-btn");
    if (logout) logout.addEventListener("click", async () => {
      try { await api("/api/logout", {method:"POST"}); location.href = "/login.html"; }
      catch (error) { toast(error.message, true); }
    });
  });
  return {api, toast, formatTime, escapeHtml};
})();
